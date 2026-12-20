#include "core/vpn_session.hpp"

#include <chrono>
#include <future>
#include <thread>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <QCoreApplication>
#include <QDeadlineTimer>
#include <QFile>
#include <QHash>
#include <QHostAddress>
#include <QObject>
#include <QProcess>
#include <QSslCertificate>
#include <QSslConfiguration>
#include <QSslKey>
#include <QSslServer>
#include <QSslSocket>
#include <QTemporaryDir>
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

    // Fills every field it is asked for, as the piped credentials would.
    class FixedAnswers : public NoAnswers
    {
    public:
        std::optional<std::string> AskText(const std::string &, const std::string &name, bool,
                                           const std::string &) override
        {
            if (name == "username")
            {
                return "alice";
            }
            return name == "password" ? "secret" : "123456";
        }
    };

    constexpr const char *GatewayHost = "127.0.0.2";
    constexpr int HttpsPort = 443;

    // A gateway that checks each login form as it arrives: every POST gets
    // the next form, and the one after the last gets `finalStatus`. Its
    // certificate is made for 127.0.0.2 at start, so a login can trust it.
    class FormGateway
    {
    public:
        FormGateway(QStringList inputNames, QByteArray finalStatus)
            : names(std::move(inputNames)), status(std::move(finalStatus))
        {
            const QString key = directory.filePath("key.pem");
            certificatePath = directory.filePath("cert.pem");
            const int made = QProcess::execute(
                "openssl", {"req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                            "-nodes", "-keyout", key, "-out", certificatePath, "-days", "2",
                            "-subj", QString("/CN=") + GatewayHost, "-addext",
                            QString("subjectAltName=IP:") + GatewayHost});
            if (made != 0)
            {
                return;
            }

            QSslConfiguration configuration = QSslConfiguration::defaultConfiguration();
            configuration.setLocalCertificateChain(QSslCertificate::fromPath(certificatePath));
            QFile keyFile(key);
            if (!keyFile.open(QIODevice::ReadOnly))
            {
                return;
            }
            configuration.setPrivateKey(QSslKey(&keyFile, QSsl::Ec));
            server.setSslConfiguration(configuration);
            QObject::connect(&server, &QTcpServer::pendingConnectionAvailable,
                             [this]
                             {
                                 Accept();
                             });
            listening = server.listen(QHostAddress(GatewayHost), HttpsPort);
        }

        bool Listening() const
        {
            return listening;
        }

        std::string CertificatePath() const
        {
            return certificatePath.toStdString();
        }

    private:
        void Accept()
        {
            while (QTcpSocket *client = server.nextPendingConnection())
            {
                QObject::connect(client, &QIODevice::readyRead,
                                 [this, client]
                                 {
                                     Read(client);
                                 });
            }
        }

        // One request at a time per connection; openconnect keeps it alive.
        void Read(QTcpSocket *client)
        {
            QByteArray &pending = buffers[client];
            pending += client->readAll();
            const qsizetype headerEnd = pending.indexOf("\r\n\r\n");
            if (headerEnd < 0)
            {
                return;
            }

            qsizetype length = 0;
            for (const QByteArray &line : pending.left(headerEnd).split('\n'))
            {
                if (line.toLower().startsWith("content-length:"))
                {
                    length = line.mid(line.indexOf(':') + 1).trimmed().toLongLong();
                }
            }
            if (pending.size() < headerEnd + 4 + length)
            {
                return;
            }

            pending.remove(0, headerEnd + 4 + length);
            client->write(NextAnswer());
        }

        QByteArray NextAnswer()
        {
            if (answered == names.size())
            {
                return "HTTP/1.1 " + status + "\r\nContent-Length: 0\r\n\r\n";
            }

            const QString name = names[answered++];
            const QString type = name == "password" ? "password" : "text";
            const QByteArray body = QString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                                            "<config-auth client=\"vpn\" type=\"auth-request\">"
                                            "<auth id=\"main\"><form>"
                                            "<input type=\"%1\" name=\"%2\" label=\"%2:\"/>"
                                            "</form></auth></config-auth>")
                                        .arg(type, name)
                                        .toUtf8();
            return "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: " +
                   QByteArray::number(body.size()) + "\r\n\r\n" + body;
        }

        QTemporaryDir directory;
        QString certificatePath;
        QSslServer server;
        QHash<QTcpSocket *, QByteArray> buffers;
        QStringList names;
        QByteArray status;
        qsizetype answered = 0;
        bool listening = false;
    };

    // Runs a login against `gateway` while this thread serves it, and hands
    // back how the session judged its failure.
    std::optional<LoginVerdict> FailedLoginVerdict(const FormGateway &gateway)
    {
        FixedAnswers prompter;
        VpnSession session(prompter);
        SessionOptions options;
        options.gateway = GatewayHost;
        options.caFile = gateway.CertificatePath();
        options.vpncScript = "/bin/true";

        std::future<bool> connected = std::async(std::launch::async,
                                                 [&session, &options]
                                                 {
                                                     return session.Connect(options);
                                                 });
        QDeadlineTimer deadline(std::chrono::seconds(10));
        while (connected.wait_for(std::chrono::seconds(0)) != std::future_status::ready &&
               !deadline.hasExpired())
        {
            QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
        }
        if (connected.wait_for(std::chrono::seconds(0)) != std::future_status::ready)
        {
            session.Cancel();
            connected.wait();
            return std::nullopt;
        }

        if (connected.get())
        {
            return std::nullopt;
        }
        return session.Verdict();
    }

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
            QCOMPARE(session.Verdict(), LoginVerdict::NotRefused);
        }

        // A gateway that refuses the password answers 401 right after its
        // form, before any code is asked for.
        void a401AfterThePasswordIsARefusal()
        {
            const FormGateway gateway({"username", "password"}, "401 Unauthorized");
            if (!gateway.Listening())
            {
                QSKIP("cannot listen on port 443; run in the build container");
            }

            const std::optional<LoginVerdict> verdict = FailedLoginVerdict(gateway);
            QVERIFY(verdict.has_value());
            QCOMPARE(verdict.value_or(LoginVerdict::NotRefused), LoginVerdict::Refused);
        }

        void a401AfterTheCodeIsARefusal()
        {
            const FormGateway gateway({"username", "password", "otp"}, "401 Unauthorized");
            if (!gateway.Listening())
            {
                QSKIP("cannot listen on port 443; run in the build container");
            }

            const std::optional<LoginVerdict> verdict = FailedLoginVerdict(gateway);
            QVERIFY(verdict.has_value());
            QCOMPARE(verdict.value_or(LoginVerdict::NotRefused), LoginVerdict::Refused);
        }

        // Only a refusal says the credentials were wrong: a gateway that
        // breaks says nothing about them.
        void aServerErrorIsNotARefusal()
        {
            const FormGateway gateway({"username", "password"}, "500 Internal Server Error");
            if (!gateway.Listening())
            {
                QSKIP("cannot listen on port 443; run in the build container");
            }

            const std::optional<LoginVerdict> verdict = FailedLoginVerdict(gateway);
            QVERIFY(verdict.has_value());
            QCOMPARE(verdict.value_or(LoginVerdict::Refused), LoginVerdict::NotRefused);
        }
    };
} // namespace

QTEST_GUILESS_MAIN(TestVpnSession)

#include "tst_vpn_session.moc"
