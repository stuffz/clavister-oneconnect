#include "core/vpn_session.hpp"

#include <chrono>
#include <future>
#include <thread>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <QObject>
#include <QTest>

namespace
{
    class NoAnswers : public AuthPrompter
    {
    public:
        void ShowFormMessage(const std::string &, const std::string &, const std::string &) override
        {
        }

        std::optional<std::string> AskText(const std::string &, const std::string &, bool,
                                           const std::string &) override
        {
            return std::nullopt;
        }

        std::optional<std::string> AskChoice(const std::string &,
                                             const std::vector<AuthChoice> &) override
        {
            return std::nullopt;
        }
    };

    // Accepts TCP connections and never says a word, so a login against it
    // waits in the TLS handshake until it is cancelled. On port 443 of its
    // own loopback address: the gateway setting is a host name, no port.
    class SilentGateway
    {
    public:
        static constexpr const char *Host = "127.0.0.2";
        static constexpr int HttpsPort = 443;

        SilentGateway()
        {
            listener = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
            struct sockaddr_in address{};
            address.sin_family = AF_INET;
            address.sin_port = htons(HttpsPort);
            inet_pton(AF_INET, Host, &address.sin_addr);
            listening = listener >= 0 &&
                        bind(listener, reinterpret_cast<const struct sockaddr *>(&address),
                             sizeof(address)) == 0 &&
                        listen(listener, 1) == 0;
        }

        ~SilentGateway()
        {
            if (listener >= 0)
            {
                close(listener);
            }
        }

        SilentGateway(const SilentGateway &) = delete;
        SilentGateway &operator=(const SilentGateway &) = delete;

        bool Listening() const
        {
            return listening;
        }

    private:
        int listener = -1;
        bool listening = false;
    };

    class TestVpnSession : public QObject
    {
        Q_OBJECT

    private Q_SLOTS:
        // A signal that lands before Connect() has its command pipe, as a
        // disconnect right after a connect does, must still end the login.
        void aCancelBeforeConnectEndsTheLogin()
        {
            const SilentGateway gateway;
            if (!gateway.Listening())
            {
                QSKIP("cannot listen on port 443; run in the build container");
            }
            NoAnswers prompter;
            VpnSession session(prompter);

            SessionOptions options;
            options.gateway = SilentGateway::Host;
            options.vpncScript = "/bin/true";

            session.Cancel();
            std::packaged_task<bool()> login(
                [&session, &options]
                {
                    return session.Connect(options);
                });
            std::future<bool> connected = login.get_future();
            std::thread runner(std::move(login));

            if (connected.wait_for(std::chrono::seconds(10)) != std::future_status::ready)
            {
                // Still waiting on the silent gateway: the cancel was lost.
                // Nothing can stop the thread now, so leave the process.
                runner.detach();
                QFAIL("Connect() ignored a Cancel() that came before it");
            }

            runner.join();
            QVERIFY(!connected.get());
        }
    };
} // namespace

QTEST_GUILESS_MAIN(TestVpnSession)

#include "tst_vpn_session.moc"
