#include "platform/serve_daemon.hpp"

#include <chrono>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <string>
#include <thread>

#include <signal.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <QDeadlineTimer>
#include <QObject>
#include <QTemporaryDir>
#include <QTest>

// The daemon execs /proc/self/exe, which here is this test binary: run with
// FakeLogin first, it plays the console client. It reads the password and
// code from stdin and answers on fd 3 by the password it got.
namespace
{
    constexpr const char *FakeLogin = "--fake-login";
    constexpr const char *IdleStatus = R"({"connected":false})";

    // Where a connected fake login leaves a mark once SIGTERM has ended it.
    // It takes a while to go, as a tunnel does while vpnc-script tears down,
    // so a daemon that does not wait for it is caught.
    constexpr const char *StoppedMarkEnv = "FAKE_LOGIN_STOPPED_MARK";
    constexpr std::chrono::milliseconds TeardownTime{300};
    constexpr std::chrono::milliseconds UpTime{200};
    volatile std::sig_atomic_t stopRequested = 0;

    void RequestStop(int)
    {
        stopRequested = 1;
    }

    int StopSlowly(const std::string &mark)
    {
        while (stopRequested == 0)
        {
            pause();
        }
        std::this_thread::sleep_for(TeardownTime);
        std::ofstream(mark) << "stopped\n";
        return 0;
    }

    int RunFakeLogin()
    {
        std::string password;
        std::string code;
        if (!std::getline(std::cin, password) || !std::getline(std::cin, code))
        {
            return 2;
        }

        const auto report = [](const std::string &line)
        {
            const std::string text = line + "\n";
            const ssize_t written = write(ServeDaemon::ChildEventsFd, text.data(), text.size());
            static_cast<void>(written);
        };

        // A login that takes a while, for what the daemon does meanwhile.
        if (password == "slow")
        {
            sleep(1);
            password = "good";
        }

        if (password == "good" && code == "123456")
        {
            const char *mark = std::getenv(StoppedMarkEnv);
            if (mark != nullptr)
            {
                static_cast<void>(signal(SIGTERM, RequestStop));
                report("connected");
                return StopSlowly(mark);
            }
            report("connected");
            // Up until --serve sends SIGTERM, which ends us by default.
            for (;;)
            {
                pause();
            }
        }
        // Up for a moment, then ended the way the password names.
        if (password == "ends" || password == "expires" || password == "drops")
        {
            report("connected");
            std::this_thread::sleep_for(UpTime);
            if (password == "ends")
            {
                report("ended gateway");
                return 1;
            }
            if (password == "expires")
            {
                report("ended ttl");
                return 0;
            }
            return 1;
        }
        if (password == "good")
        {
            report("failed code_refused");
            return 1;
        }
        if (password == "crash")
        {
            return 1;
        }
        report("failed password_refused");
        return 1;
    }

    enum class AfterSending
    {
        KeepOpen,
        CloseWriting
    };

    std::string Ask(const std::string &socketPath, const std::string &request,
                    AfterSending after = AfterSending::KeepOpen);
    int Dial(const std::string &socketPath);
    std::string Exchange(int fd, const std::string &request, AfterSending after);

    std::string Ask(const std::string &socketPath, const std::string &request, AfterSending after)
    {
        const int fd = Dial(socketPath);
        if (fd < 0)
        {
            return "connect failed";
        }
        return Exchange(fd, request, after);
    }

    int Dial(const std::string &socketPath)
    {
        const int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0)
        {
            return -1;
        }
        struct sockaddr_un address{};
        address.sun_family = AF_UNIX;
        std::strncpy(address.sun_path, socketPath.c_str(), sizeof(address.sun_path) - 1);
        if (connect(fd, reinterpret_cast<const struct sockaddr *>(&address), sizeof(address)) != 0)
        {
            close(fd);
            return -1;
        }

        // A daemon that never answers fails the test instead of hanging it.
        const struct timeval limit{10, 0};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof(limit));
        return fd;
    }

    std::string Exchange(int fd, const std::string &request, AfterSending after)
    {
        const ssize_t sent = send(fd, request.data(), request.size(), MSG_NOSIGNAL);
        static_cast<void>(sent);
        if (after == AfterSending::CloseWriting)
        {
            shutdown(fd, SHUT_WR);
        }

        std::string answer;
        char chunk[256];
        for (ssize_t got = recv(fd, chunk, sizeof(chunk), 0); got > 0;
             got = recv(fd, chunk, sizeof(chunk), 0))
        {
            answer.append(chunk, static_cast<std::size_t>(got));
        }
        close(fd);
        return answer;
    }

    double ProcessSeconds()
    {
        struct timespec now{};
        clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &now);
        return static_cast<double>(now.tv_sec) + static_cast<double>(now.tv_nsec) / 1e9;
    }

    // Long enough for the slowest test to send its request after dialling.
    constexpr std::chrono::milliseconds RequestTimeout{1000};

    ServeConfig FakeConfig(const std::string &socketPath)
    {
        ServeConfig config;
        config.socketPath = socketPath;
        config.childArguments = {FakeLogin};
        config.requestTimeout = RequestTimeout;
        config.status = []
        {
            return std::optional<std::string>(IdleStatus);
        };
        return config;
    }

    // Until the daemon has bound its socket.
    bool WaitForSocket(const std::string &socketPath)
    {
        for (int attempt = 0; attempt < 200; ++attempt)
        {
            if (access(socketPath.c_str(), F_OK) == 0)
            {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        return false;
    }

    class TestServeDaemon : public QObject
    {
        Q_OBJECT

    private Q_SLOTS:
        void init()
        {
            QVERIFY(directory.isValid());
            socketPath = directory.filePath("control").toStdString();

            Start();
        }

        void cleanup()
        {
            Stop();
            QVERIFY(access(socketPath.c_str(), F_OK) != 0);
        }

        void statusCarriesThePhase()
        {
            QCOMPARE(Ask(socketPath, "status\n"),
                     std::string(R"({"phase":"idle","connected":false})") + "\n");
        }

        void anUnknownVerbIsInvalid()
        {
            QCOMPARE(Ask(socketPath, "reboot\n"), std::string("{\"result\":\"invalid\"}\n"));
        }

        void disconnectWithNothingUp()
        {
            QCOMPARE(Ask(socketPath, "disconnect\n"),
                     std::string("{\"result\":\"not_connected\"}\n"));
        }

        void connectThenDisconnect()
        {
            QCOMPARE(Ask(socketPath, "connect\ngood\n123456\n"),
                     std::string("{\"result\":\"connected\"}\n"));
            QVERIFY(Ask(socketPath, "status\n").rfind(R"({"phase":"connected",)", 0) == 0);
            QCOMPARE(Ask(socketPath, "connect\ngood\n123456\n"),
                     std::string("{\"result\":\"busy\"}\n"));

            QCOMPARE(Ask(socketPath, "disconnect\n"),
                     std::string("{\"result\":\"disconnected\"}\n"));
            // A disconnect someone asked for needs no explaining.
            QCOMPARE(Ask(socketPath, "status\n"),
                     std::string(R"({"phase":"idle","connected":false})") + "\n");
        }

        void aSessionTheGatewayEndsIsNamed()
        {
            QCOMPARE(Ask(socketPath, "connect\nends\n123456\n"),
                     std::string("{\"result\":\"connected\"}\n"));
            QCOMPARE(StatusOnceIdle(),
                     std::string(R"({"phase":"idle","ended":"gateway","connected":false})") + "\n");
        }

        void aSessionThatReachesItsTtlIsNamed()
        {
            QCOMPARE(Ask(socketPath, "connect\nexpires\n123456\n"),
                     std::string("{\"result\":\"connected\"}\n"));
            QCOMPARE(StatusOnceIdle(),
                     std::string(R"({"phase":"idle","ended":"ttl","connected":false})") + "\n");
        }

        void aSessionThatDiesWithoutAWordIsLost()
        {
            QCOMPARE(Ask(socketPath, "connect\ndrops\n123456\n"),
                     std::string("{\"result\":\"connected\"}\n"));
            QCOMPARE(StatusOnceIdle(),
                     std::string(R"({"phase":"idle","ended":"lost","connected":false})") + "\n");
        }

        // The reason belongs to the session that ended, not to the next login.
        void aNewLoginClearsHowTheLastEnded()
        {
            QCOMPARE(Ask(socketPath, "connect\nends\n123456\n"),
                     std::string("{\"result\":\"connected\"}\n"));
            QVERIFY(StatusOnceIdle().find(R"("ended":"gateway")") != std::string::npos);

            QCOMPARE(Ask(socketPath, "connect\nwrong\n123456\n"),
                     std::string(R"({"result":"failed","reason":"password_refused"})") + "\n");
            QCOMPARE(Ask(socketPath, "status\n"),
                     std::string(R"({"phase":"idle","connected":false})") + "\n");
        }

        void aRefusedPasswordIsNamed()
        {
            QCOMPARE(Ask(socketPath, "connect\nwrong\n123456\n"),
                     std::string(R"({"result":"failed","reason":"password_refused"})") + "\n");
        }

        void aRefusedCodeIsNamed()
        {
            QCOMPARE(Ask(socketPath, "connect\ngood\n000000\n"),
                     std::string(R"({"result":"failed","reason":"code_refused"})") + "\n");
        }

        void aLoginThatDiesWithoutAWordFails()
        {
            QCOMPARE(Ask(socketPath, "connect\ncrash\n123456\n"),
                     std::string(R"({"result":"failed","reason":"failed"})") + "\n");
            QVERIFY(Ask(socketPath, "status\n").rfind(R"({"phase":"idle",)", 0) == 0);
        }

        // Stopping the daemon ends the login it runs, as systemd's stop must.
        void stoppingEndsTheTunnel()
        {
            const std::string mark = directory.filePath("stopped").toStdString();
            setenv(StoppedMarkEnv, mark.c_str(), 1);
            const std::string answer = Ask(socketPath, "connect\ngood\n123456\n");
            unsetenv(StoppedMarkEnv);
            QCOMPARE(answer, std::string("{\"result\":\"connected\"}\n"));

            // Stop() returns once the daemon has; the login must be gone by then.
            Stop();
            QVERIFY2(access(mark.c_str(), F_OK) == 0, "the daemon left its login running");
        }

        // `printf 'status\n' | socat - UNIX-CONNECT:...` closes its end for
        // writing as soon as stdin ends.
        void aHalfClosedClientIsAnswered()
        {
            QCOMPARE(Ask(socketPath, "status\n", AfterSending::CloseWriting),
                     std::string(R"({"phase":"idle","connected":false})") + "\n");
            QCOMPARE(Ask(socketPath, "connect\ngood\n123456\n", AfterSending::CloseWriting),
                     std::string("{\"result\":\"connected\"}\n"));
            QCOMPARE(Ask(socketPath, "disconnect\n", AfterSending::CloseWriting),
                     std::string("{\"result\":\"disconnected\"}\n"));
        }

        // Bytes that arrive after the request, while its login runs.
        void aWaitingClientDoesNotSpin()
        {
            const int fd = Dial(socketPath);
            if (fd < 0)
            {
                QFAIL("cannot reach the daemon");
            }
            const std::string request = "connect\nslow\n123456\n";
            QVERIFY(send(fd, request.data(), request.size(), MSG_NOSIGNAL) > 0);
            std::this_thread::sleep_for(std::chrono::milliseconds(100));

            const double before = ProcessSeconds();
            QCOMPARE(Exchange(fd, "status\n", AfterSending::KeepOpen),
                     std::string("{\"result\":\"connected\"}\n"));
            QVERIFY2(ProcessSeconds() - before < 0.3, "the daemon busy-looped during the login");
            QCOMPARE(Ask(socketPath, "disconnect\n"),
                     std::string("{\"result\":\"disconnected\"}\n"));
        }

        // A client that connects and says nothing would hold its descriptor
        // for ever; enough of them and the daemon cannot accept anyone.
        void aSilentClientIsAnsweredInvalid()
        {
            const int fd = Dial(socketPath);
            if (fd < 0)
            {
                QFAIL("cannot reach the daemon");
            }

            const auto before = std::chrono::steady_clock::now();
            std::string answer;
            char chunk[64];
            for (ssize_t got = recv(fd, chunk, sizeof(chunk), 0); got > 0;
                 got = recv(fd, chunk, sizeof(chunk), 0))
            {
                answer.append(chunk, static_cast<std::size_t>(got));
            }
            close(fd);

            QCOMPARE(answer, std::string("{\"result\":\"invalid\"}\n"));
            QVERIFY(std::chrono::steady_clock::now() - before < 3 * RequestTimeout);
        }

        void aSecondDaemonLeavesALiveSocketAlone()
        {
            ServeDaemon second(FakeConfig(socketPath));
            QCOMPARE(second.Run(), 1);
            QCOMPARE(Ask(socketPath, "status\n"),
                     std::string(R"({"phase":"idle","connected":false})") + "\n");
        }

        // Someone else's socket took the path: stopping must not delete it.
        void stoppingLeavesAnotherSocketAlone()
        {
            QCOMPARE(unlink(socketPath.c_str()), 0);
            const int other = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
            if (other < 0)
            {
                QFAIL("socket failed");
            }
            struct sockaddr_un address{};
            address.sun_family = AF_UNIX;
            std::strncpy(address.sun_path, socketPath.c_str(), sizeof(address.sun_path) - 1);
            QCOMPARE(
                bind(other, reinterpret_cast<const struct sockaddr *>(&address), sizeof(address)),
                0);

            Stop();
            const bool kept = access(socketPath.c_str(), F_OK) == 0;
            close(other);
            unlink(socketPath.c_str());
            QVERIFY(kept);
            Start();
        }

        // A daemon started with stdin closed: its login's first pipe gets fd 0.
        void loginsWorkWithStdinClosed()
        {
            const int fd = Dial(socketPath);
            if (fd < 0)
            {
                QFAIL("cannot reach the daemon");
            }
            // Until the daemon has accepted, so fd 0 is free for the pipe.
            std::this_thread::sleep_for(std::chrono::milliseconds(200));

            const int savedStdin = dup(STDIN_FILENO);
            if (savedStdin < 0)
            {
                QFAIL("dup failed");
            }
            close(STDIN_FILENO);
            const std::string answer =
                Exchange(fd, "connect\ngood\n123456\n", AfterSending::KeepOpen);
            dup2(savedStdin, STDIN_FILENO);
            close(savedStdin);

            QCOMPARE(answer, std::string("{\"result\":\"connected\"}\n"));
            QCOMPARE(Ask(socketPath, "disconnect\n"),
                     std::string("{\"result\":\"disconnected\"}\n"));
        }

    private:
        // The status once the login has exited, which it does on its own.
        std::string StatusOnceIdle()
        {
            QDeadlineTimer deadline(std::chrono::seconds(5));
            std::string status = Ask(socketPath, "status\n");
            while (status.rfind(R"({"phase":"idle")", 0) != 0 && !deadline.hasExpired())
            {
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
                status = Ask(socketPath, "status\n");
            }
            return status;
        }

        // Until it answers, which it does only once it catches SIGTERM.
        void Start()
        {
            daemon = std::make_unique<ServeDaemon>(FakeConfig(socketPath));
            runner = std::thread(
                [this]
                {
                    exitCode = daemon->Run();
                });
            QVERIFY(WaitForSocket(socketPath));
            QCOMPARE(Ask(socketPath, "status\n"),
                     std::string(R"({"phase":"idle","connected":false})") + "\n");
        }

        void Stop()
        {
            // A test that failed between its own Stop() and Start().
            if (!runner.joinable())
            {
                return;
            }
            kill(getpid(), SIGTERM);
            runner.join();
            QCOMPARE(exitCode, 0);
            daemon.reset();
        }

        QTemporaryDir directory;
        std::string socketPath;
        std::unique_ptr<ServeDaemon> daemon;
        std::thread runner;
        int exitCode = -1;
    };
} // namespace

int main(int argc, char **argv)
{
    if (argc > 1 && std::string(argv[1]) == FakeLogin)
    {
        return RunFakeLogin();
    }

    TestServeDaemon test;
    return QTest::qExec(&test, argc, argv);
}

#include "tst_serve_daemon.moc"
