#pragma once

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <climits>
#include <csignal>
#include <cstring>
#include <functional>
#include <iostream>
#include <list>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include "core/serve_protocol.hpp"
#include "platform/single_instance.hpp"

struct ServeConfig
{
    std::string socketPath;

    // The console client's arguments after the program name; the daemon adds
    // nothing, so what a login runs is visible in one place.
    std::vector<std::string> childArguments;

    // The --status object, or nothing when the state cannot be read.
    std::function<std::optional<std::string>()> status;

    // How long a client may take to send its whole request.
    std::chrono::milliseconds requestTimeout{5000};
};

// oneconnect --serve: answers the plain-line protocol in core/serve_protocol.hpp
// on a unix socket, and runs each login as a console client of its own:
//
//   client --connect--> daemon --fork/exec--> oneconnect --credentials-stdin
//                         |  password, code on the child's stdin, once
//                         |<- "connected" / "failed <reason>" on fd 3
//
// The child holds the instance lock, the session file and the tunnel exactly
// as when run by hand, and inherits the daemon's CAP_NET_ADMIN through exec.
// A crash in a login takes down that login, not the daemon.
//
// Single-threaded: one poll() over the socket, its clients, the child's
// event pipe and a self-pipe for SIGTERM.
class ServeDaemon
{
public:
    static constexpr int ChildEventsFd = 3;

    explicit ServeDaemon(ServeConfig serveConfig) : config(std::move(serveConfig)) {}

    ~ServeDaemon()
    {
        for (Client &client : clients)
        {
            close(client.fd);
        }

        CloseChildPipe();

        if (listenFd >= 0)
        {
            close(listenFd);
            UnlinkOwnSocket();
        }

        if (wakeFd == wakePipe[1])
        {
            wakeFd = -1;
        }
        for (int &fd : wakePipe)
        {
            if (fd >= 0)
            {
                close(fd);
                fd = -1;
            }
        }
    }

    ServeDaemon(const ServeDaemon &) = delete;
    ServeDaemon &operator=(const ServeDaemon &) = delete;

    int Run()
    {
        if (!Listen() || !CatchStopSignals())
        {
            return 1;
        }

        std::cerr << "serve: listening on " << config.socketPath << "\n";

        while (!stopping || child.pid > 0)
        {
            std::vector<struct pollfd> watched;
            watched.push_back({wakePipe[0], POLLIN, 0});
            const bool accepting = !stopping && Clock::now() >= acceptResumes;
            watched.push_back({accepting ? listenFd : -1, POLLIN, 0});
            watched.push_back({child.events, POLLIN, 0});
            // Once its request is in, a client is watched for a hang-up only:
            // POLLHUP comes without asking, and a half-close or a stray
            // byte must neither end the wait nor wake the loop.
            for (const Client &client : clients)
            {
                const short events = client.waiting == Waiting::Nothing ? POLLIN : 0;
                watched.push_back({client.fd, events, 0});
            }

            if (poll(watched.data(), watched.size(), PollTimeout()) < 0)
            {
                if (errno == EINTR)
                {
                    continue;
                }
                std::cerr << "serve: poll failed: " << std::strerror(errno) << "\n";
                return 1;
            }

            if (watched[0].revents != 0)
            {
                Stop();
            }

            if (watched[1].revents != 0)
            {
                Accept();
            }

            if (watched[2].revents != 0)
            {
                ReadChild();
            }

            std::size_t index = 3;
            for (Client &client : clients)
            {
                if (index < watched.size() && watched[index].fd == client.fd &&
                    watched[index].revents != 0)
                {
                    ReadClient(client, watched[index].revents);
                }
                ++index;
            }

            AnswerLateClients();
            clients.remove_if(
                [](const Client &client)
                {
                    return client.fd < 0;
                });
        }

        std::cerr << "serve: stopped\n";
        return 0;
    }

private:
    using Clock = std::chrono::steady_clock;

    // After accept4() runs out of descriptors: the listening socket stays
    // readable, so polling it at once would spin until a client leaves.
    static constexpr std::chrono::seconds AcceptPause{1};

    enum class Waiting
    {
        Nothing,
        Connect,
        Disconnect
    };

    struct Client
    {
        int fd = -1;
        std::string buffer;
        Waiting waiting = Waiting::Nothing;
        Clock::time_point requestDue;
    };

    struct Child
    {
        pid_t pid = -1;
        int events = -1;
        std::string pending;
        bool connected = false;
        bool disconnecting = false;
        LoginFailure failure = LoginFailure::Other;
        std::optional<SessionEnd> end;
    };

    bool Listen()
    {
        struct sockaddr_un address{};
        address.sun_family = AF_UNIX;
        if (config.socketPath.empty() || config.socketPath.size() >= sizeof(address.sun_path))
        {
            std::cerr << "serve: socket path is empty or too long: " << config.socketPath << "\n";
            return false;
        }
        std::copy(config.socketPath.begin(), config.socketPath.end(), address.sun_path);

        // A socket left by a daemon that was killed; anything else at the
        // path, a daemon still answering on it included, is not ours.
        struct stat existing{};
        if (lstat(config.socketPath.c_str(), &existing) == 0)
        {
            if (!S_ISSOCK(existing.st_mode))
            {
                std::cerr << "serve: " << config.socketPath << " exists and is not a socket\n";
                return false;
            }
            if (Answers(address))
            {
                std::cerr << "serve: another daemon is listening on " << config.socketPath << "\n";
                return false;
            }
            unlink(config.socketPath.c_str());
        }

        listenFd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        if (listenFd < 0)
        {
            std::cerr << "serve: socket: " << std::strerror(errno) << "\n";
            return false;
        }

        // Owner only: the peer check below is the real gate, this keeps
        // other users from even connecting.
        constexpr mode_t OwnerOnly = 0177;
        const mode_t previous = umask(OwnerOnly);
        const int bound =
            bind(listenFd, reinterpret_cast<const struct sockaddr *>(&address), sizeof(address));
        umask(previous);

        constexpr int Backlog = 8;
        struct stat own{};
        if (bound != 0 || listen(listenFd, Backlog) != 0 ||
            lstat(config.socketPath.c_str(), &own) != 0)
        {
            std::cerr << "serve: cannot listen on " << config.socketPath << ": "
                      << std::strerror(errno) << "\n";
            close(listenFd);
            listenFd = -1;
            return false;
        }
        ownSocket = {own.st_dev, own.st_ino};

        return true;
    }

    static bool Answers(const struct sockaddr_un &address)
    {
        const int probe = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (probe < 0)
        {
            return false;
        }
        const bool answered = connect(probe, reinterpret_cast<const struct sockaddr *>(&address),
                                      sizeof(address)) == 0;
        close(probe);
        return answered;
    }

    // Whoever replaced the socket at our path keeps it.
    void UnlinkOwnSocket() const
    {
        struct stat current{};
        if (lstat(config.socketPath.c_str(), &current) == 0 && current.st_dev == ownSocket.first &&
            current.st_ino == ownSocket.second)
        {
            unlink(config.socketPath.c_str());
        }
    }

    bool CatchStopSignals()
    {
        if (pipe2(wakePipe, O_CLOEXEC | O_NONBLOCK) != 0)
        {
            std::cerr << "serve: pipe: " << std::strerror(errno) << "\n";
            return false;
        }
        wakeFd = wakePipe[1];

        struct sigaction stop{};
        stop.sa_handler = WakeOnSignal;
        sigemptyset(&stop.sa_mask);
        sigaction(SIGTERM, &stop, nullptr);
        sigaction(SIGINT, &stop, nullptr);

        // A client that hangs up before its answer must not kill the daemon.
        struct sigaction ignore{};
        ignore.sa_handler = SIG_IGN;
        sigemptyset(&ignore.sa_mask);
        sigaction(SIGPIPE, &ignore, nullptr);
        return true;
    }

    // Async-signal-safe: only writes a byte to the self-pipe.
    static void WakeOnSignal(int)
    {
        const int saved = errno;
        if (wakeFd >= 0)
        {
            const char byte = 1;
            const ssize_t written = write(wakeFd, &byte, 1);
            static_cast<void>(written);
        }
        errno = saved;
    }

    // Stopping waits for the child: it removes the routes and DNS on its way
    // out, and systemd's own SIGTERM to the cgroup has reached it already.
    void Stop()
    {
        char drain[16];
        while (read(wakePipe[0], drain, sizeof(drain)) > 0)
        {
        }

        if (!stopping)
        {
            std::cerr << "serve: stopping\n";
        }
        stopping = true;

        if (child.pid > 0 && !child.disconnecting)
        {
            kill(child.pid, SIGTERM);
            child.disconnecting = true;
        }
    }

    // Until the first client's request is due, or the pause after running
    // out of descriptors ends; for ever when neither is pending.
    int PollTimeout() const
    {
        std::optional<Clock::time_point> next;
        if (acceptResumes > Clock::now())
        {
            next = acceptResumes;
        }
        for (const Client &client : clients)
        {
            if (client.waiting == Waiting::Nothing && (!next || client.requestDue < *next))
            {
                next = client.requestDue;
            }
        }
        if (!next)
        {
            return -1;
        }

        const auto left =
            std::chrono::duration_cast<std::chrono::milliseconds>(*next - Clock::now()).count();
        return static_cast<int>(std::clamp<long long>(left + 1, 0, INT_MAX));
    }

    void AnswerLateClients()
    {
        const Clock::time_point now = Clock::now();
        for (Client &client : clients)
        {
            if (client.fd >= 0 && client.waiting == Waiting::Nothing && now >= client.requestDue)
            {
                Answer(client, ServeProtocol::Reply(ServeResult::Invalid));
            }
        }
    }

    void Accept()
    {
        for (;;)
        {
            const int fd = accept4(listenFd, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK);
            if (fd < 0)
            {
                if (errno == EMFILE || errno == ENFILE)
                {
                    std::cerr << "serve: accept: " << std::strerror(errno) << "\n";
                    acceptResumes = Clock::now() + AcceptPause;
                }
                return;
            }

            struct ucred peer{};
            socklen_t length = sizeof(peer);
            if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &length) != 0 ||
                peer.uid != geteuid())
            {
                std::cerr << "serve: refused a client with uid " << peer.uid << "\n";
                close(fd);
                continue;
            }

            clients.push_back(
                Client{fd, {}, Waiting::Nothing, Clock::now() + config.requestTimeout});
        }
    }

    void ReadClient(Client &client, short revents)
    {
        if (client.waiting != Waiting::Nothing)
        {
            constexpr auto HungUp = static_cast<unsigned>(POLLHUP | POLLERR);
            if ((static_cast<unsigned>(revents) & HungUp) != 0)
            {
                Drop(client);
            }
            return;
        }

        // The end of its input ends nothing yet: `printf ... | socat` closes
        // its writing side right after the request and waits for the answer.
        bool inputEnded = false;
        char chunk[512];
        for (;;)
        {
            const ssize_t received = recv(client.fd, chunk, sizeof(chunk), 0);
            if (received > 0)
            {
                client.buffer.append(chunk, static_cast<std::size_t>(received));
                continue;
            }
            if (received == 0)
            {
                inputEnded = true;
                break;
            }
            if (errno != EAGAIN && errno != EWOULDBLOCK)
            {
                explicit_bzero(chunk, sizeof(chunk));
                Drop(client);
                return;
            }
            break;
        }
        explicit_bzero(chunk, sizeof(chunk));

        ServeRequest request;
        const ParseState state = ServeProtocol::Parse(client.buffer, request);

        if (state == ParseState::Invalid || (state == ParseState::Incomplete && inputEnded))
        {
            Answer(client, ServeProtocol::Reply(ServeResult::Invalid));
            return;
        }

        if (state == ParseState::Incomplete)
        {
            return;
        }

        Wipe(client.buffer);
        client.buffer.clear();
        Handle(client, request);
        Wipe(request.password);
        Wipe(request.oneTimeCode);
    }

    void Handle(Client &client, const ServeRequest &request)
    {
        switch (request.verb)
        {
        case ServeVerb::Status:
            AnswerStatus(client);
            return;

        case ServeVerb::Connect:
            if (stopping || child.pid > 0 || SingleInstanceLock::Query().state != LockState::Free)
            {
                Answer(client, ServeProtocol::Reply(ServeResult::Busy));
                return;
            }
            lastEnd.reset();
            if (!StartChild(request))
            {
                Answer(client, ServeProtocol::FailedReply(LoginFailure::Other));
                return;
            }
            client.waiting = Waiting::Connect;
            return;

        case ServeVerb::Disconnect:
            if (child.pid > 0)
            {
                if (!child.disconnecting)
                {
                    kill(child.pid, SIGTERM);
                    child.disconnecting = true;
                }
                client.waiting = Waiting::Disconnect;
                return;
            }
            // The GUI, or a client someone started by hand.
            Answer(client, ServeProtocol::Reply(SingleInstanceLock::Query().state == LockState::Free
                                                    ? ServeResult::NotConnected
                                                    : ServeResult::NotOurs));
            return;
        }
    }

    void AnswerStatus(Client &client)
    {
        const std::optional<std::string> status = config.status();
        if (!status)
        {
            Answer(client, ServeProtocol::Reply(ServeResult::Unavailable));
            return;
        }
        const std::optional<SessionEnd> ended =
            Phase() == ServePhase::Idle ? lastEnd : std::optional<SessionEnd>{};
        Answer(client, ServeProtocol::WithPhase(Phase(), ended, *status) + "\n");
    }

    ServePhase Phase() const
    {
        if (child.pid <= 0)
        {
            return ServePhase::Idle;
        }
        if (child.disconnecting)
        {
            return ServePhase::Disconnecting;
        }
        return child.connected ? ServePhase::Connected : ServePhase::Connecting;
    }

    bool StartChild(const ServeRequest &request)
    {
        int input[2] = {-1, -1};
        int events[2] = {-1, -1};
        if (pipe2(input, O_CLOEXEC) != 0 || pipe2(events, O_CLOEXEC) != 0)
        {
            std::cerr << "serve: pipe: " << std::strerror(errno) << "\n";
            CloseAll({input[0], input[1], events[0], events[1]});
            return false;
        }

        // Built before fork(): nothing allocates between fork() and exec().
        std::vector<char *> argv;
        std::string program = "oneconnect";
        argv.push_back(program.data());
        std::vector<std::string> arguments = config.childArguments;
        for (std::string &argument : arguments)
        {
            argv.push_back(argument.data());
        }
        argv.push_back(nullptr);

        const pid_t pid = fork();
        if (pid < 0)
        {
            std::cerr << "serve: fork: " << std::strerror(errno) << "\n";
            CloseAll({input[0], input[1], events[0], events[1]});
            return false;
        }

        if (pid == 0)
        {
            RunChild(input[0], events[1], argv.data());
        }

        close(input[0]);
        close(events[1]);
        fcntl(events[0], F_SETFL, O_NONBLOCK);

        child = Child{};
        child.pid = pid;
        child.events = events[0];

        // Under PIPE_BUF, so one write; a child that died early is seen as
        // the event pipe closing, not here.
        std::string credentials = request.password + "\n" + request.oneTimeCode + "\n";
        const ssize_t written = write(input[1], credentials.data(), credentials.size());
        static_cast<void>(written);
        Wipe(credentials);
        close(input[1]);

        std::cerr << "serve: login started, pid " << pid << "\n";
        return true;
    }

    [[noreturn]] static void RunChild(int input, int events, char **argv)
    {
        // Lifted clear of 0 and 3 first: a daemon started with stdin closed
        // gets fd 0 for a pipe, and placing one end must not close the other.
        // dup2() to a different number leaves the copy without FD_CLOEXEC.
        constexpr int Clear = 10;
        const int stdinCopy = fcntl(input, F_DUPFD_CLOEXEC, Clear);
        const int eventsCopy = fcntl(events, F_DUPFD_CLOEXEC, Clear);
        if (stdinCopy < 0 || eventsCopy < 0 || dup2(stdinCopy, STDIN_FILENO) < 0 ||
            dup2(eventsCopy, ChildEventsFd) < 0)
        {
            _exit(127);
        }

        // Dispositions the daemon set must not leak into the client.
        static_cast<void>(signal(SIGPIPE, SIG_DFL));
        static_cast<void>(signal(SIGTERM, SIG_DFL));
        static_cast<void>(signal(SIGINT, SIG_DFL));

        // The same binary, even if it was replaced on disk since.
        execv("/proc/self/exe", argv);
        _exit(127);
    }

    void ReadChild()
    {
        char chunk[256];
        for (;;)
        {
            const ssize_t received = read(child.events, chunk, sizeof(chunk));
            if (received > 0)
            {
                child.pending.append(chunk, static_cast<std::size_t>(received));
                continue;
            }
            if (received < 0 && errno == EINTR)
            {
                continue;
            }
            if (received < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            {
                break;
            }
            // A pipe of our own fails only if something is badly wrong; the
            // child is then waited for, which blocks until it exits.
            if (received < 0)
            {
                std::cerr << "serve: reading the login's events: " << std::strerror(errno) << "\n";
            }
            // End of file: the child is exiting.
            HandleChildLines();
            ChildExited();
            return;
        }

        HandleChildLines();
    }

    void HandleChildLines()
    {
        for (std::size_t end = child.pending.find('\n'); end != std::string::npos;
             end = child.pending.find('\n'))
        {
            const std::string line = child.pending.substr(0, end);
            child.pending.erase(0, end + 1);

            const std::optional<ChildEvent> event = ServeProtocol::ParseChildEvent(line);
            if (!event)
            {
                std::cerr << "serve: ignoring an unknown event from the client\n";
                continue;
            }

            if (event->kind == ChildEventKind::Connected)
            {
                child.connected = true;
                std::cerr << "serve: connected\n";
                AnswerWaiting(Waiting::Connect, ServeProtocol::Reply(ServeResult::Connected));
            }
            else if (event->kind == ChildEventKind::Ended)
            {
                child.end = event->end;
            }
            else
            {
                child.failure = event->failure;
            }
        }
    }

    void ChildExited()
    {
        int status = 0;
        while (waitpid(child.pid, &status, 0) < 0 && errno == EINTR)
        {
        }

        if (WIFEXITED(status))
        {
            std::cerr << "serve: client exited with status " << WEXITSTATUS(status) << "\n";
        }
        else if (WIFSIGNALED(status))
        {
            std::cerr << "serve: client killed by signal " << WTERMSIG(status) << "\n";
        }

        if (child.connected && !child.disconnecting && !stopping)
        {
            lastEnd = child.end.value_or(SessionEnd::Lost);
        }

        AnswerWaiting(Waiting::Connect, ServeProtocol::FailedReply(child.failure));
        AnswerWaiting(Waiting::Disconnect, ServeProtocol::Reply(ServeResult::Disconnected));

        CloseChildPipe();
        child = Child{};
    }

    void CloseChildPipe()
    {
        if (child.events >= 0)
        {
            close(child.events);
            child.events = -1;
        }
    }

    void AnswerWaiting(Waiting waiting, const std::string &reply)
    {
        for (Client &client : clients)
        {
            if (client.fd >= 0 && client.waiting == waiting)
            {
                Answer(client, reply);
            }
        }
    }

    // One answer per connection, then it is closed.
    static void Answer(Client &client, const std::string &reply)
    {
        const ssize_t sent = send(client.fd, reply.data(), reply.size(), MSG_NOSIGNAL);
        static_cast<void>(sent);
        Drop(client);
    }

    static void Drop(Client &client)
    {
        close(client.fd);
        client.fd = -1;
        Wipe(client.buffer);
        client.buffer.clear();
        client.waiting = Waiting::Nothing;
    }

    // Best effort: a password should not sit in a freed buffer.
    static void Wipe(std::string &secret)
    {
        std::fill(secret.begin(), secret.end(), '\0');
    }

    static void CloseAll(std::initializer_list<int> fds)
    {
        for (const int fd : fds)
        {
            if (fd >= 0)
            {
                close(fd);
            }
        }
    }

    ServeConfig config;
    int listenFd = -1;
    std::pair<dev_t, ino_t> ownSocket{0, 0};
    int wakePipe[2] = {-1, -1};
    std::list<Client> clients;
    Clock::time_point acceptResumes;
    Child child;
    std::optional<SessionEnd> lastEnd;
    bool stopping = false;

    // For the signal handler, which can reach nothing else.
    static inline volatile std::sig_atomic_t wakeFd = -1;
};
