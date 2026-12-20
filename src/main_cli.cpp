#include <cerrno>
#include <chrono>
#include <climits>
#include <condition_variable>
#include <csignal>
#include <cstring>
#include <ctime>
#include <exception>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <signal.h>
#include <sys/prctl.h>
#include <unistd.h>

#include "core/duration.hpp"
#include "core/logger.hpp"
#include "core/login_failure.hpp"
#include "core/profile_store.hpp"
#include "core/route_reconciler.hpp"
#include "core/serve_protocol.hpp"
#include "core/vpn_session.hpp"
#include "platform/live_session.hpp"
#include "platform/paths.hpp"
#include "platform/privilege.hpp"
#include "platform/serve_daemon.hpp"
#include "platform/session_state.hpp"
#include "platform/single_instance.hpp"
#include "ui/console_prompter.hpp"
#include "ui/piped_prompter.hpp"
#include "ui/status_report.hpp"
#include "ui/tunnel_report.hpp"

#ifndef BUILD_DATE
#define BUILD_DATE "unknown"
#endif

#ifndef GIT_HASH
#define GIT_HASH "unknown"
#endif

using std::string;

namespace
{
    // The signal handler may only touch this through the async-signal-safe
    // Cancel().
    VpnSession *activeSession = nullptr;
    volatile std::sig_atomic_t ttlReached = 0;

    // Clears activeSession on every return, before the session it points at
    // is destroyed.
    class SessionRegistration
    {
    public:
        explicit SessionRegistration(VpnSession &session)
        {
            activeSession = &session;
        }

        ~SessionRegistration()
        {
            activeSession = nullptr;
        }

        SessionRegistration(const SessionRegistration &) = delete;
        SessionRegistration &operator=(const SessionRegistration &) = delete;
    };

    void HandleTtl(int)
    {
        ttlReached = 1;
        if (activeSession != nullptr)
        {
            activeSession->Cancel();
        }
    }

    void HandleSignal(int)
    {
        if (activeSession != nullptr)
        {
            activeSession->Cancel();
        }
    }

    // Caught rather than ignored: a supervisor that closes our stderr must not
    // kill us before vpnc-script has removed the routes and DNS, and unlike
    // SIG_IGN a handler is reset to the default when vpnc-script is executed.
    void HandleBrokenPipe(int) {}

    enum class LogDetail
    {
        Normal,
        Debug,
        Trace
    };

    // Whether a command-line option changed a connection setting.
    bool OverridesProfile(const SessionOptions &options)
    {
        const SessionOptions defaults;
        return options.gateway != defaults.gateway || options.protocol != defaults.protocol ||
               options.caFile != defaults.caFile ||
               options.interfaceName != defaults.interfaceName ||
               options.vpncScript != defaults.vpncScript ||
               options.dtlsAttemptPeriod != defaults.dtlsAttemptPeriod ||
               options.ignorePushedDns != defaults.ignorePushedDns ||
               options.userAgent != defaults.userAgent || options.reportedOs != defaults.reportedOs;
    }

    // The DTLS watchdog and the path MTU correction run only when the
    // mainloop refreshes its stats, which it does on request; the GUI asks
    // on a timer, and so does this. Joined before the session is destroyed.
    class RefreshTicker
    {
    public:
        explicit RefreshTicker(VpnSession &session)
            : thread(
                  [this, &session]
                  {
                      Tick(session);
                  })
        {
        }

        ~RefreshTicker()
        {
            {
                const std::lock_guard<std::mutex> lock(mutex);
                stopped = true;
            }
            wake.notify_one();
            thread.join();
        }

        RefreshTicker(const RefreshTicker &) = delete;
        RefreshTicker &operator=(const RefreshTicker &) = delete;

    private:
        // The GUI's interval (src/ui/qt/vpn_controller.hpp).
        static constexpr std::chrono::seconds Interval{2};

        void Tick(VpnSession &session)
        {
            std::unique_lock<std::mutex> lock(mutex);
            while (!wake.wait_for(lock, Interval,
                                  [this]
                                  {
                                      return stopped;
                                  }))
            {
                session.RequestRefresh();
            }
        }

        std::mutex mutex;
        std::condition_variable wake;
        bool stopped = false;
        std::thread thread;
    };

    // --events-fd: one line per outcome for --serve, which started us.
    void ReportEvent(int fd, const std::string &event)
    {
        if (fd < 0)
        {
            return;
        }
        const std::string line = event + "\n";
        const ssize_t written = write(fd, line.data(), line.size());
        static_cast<void>(written);
    }

    void PrintUsage()
    {
        std::cout
            << "oneconnect -- a Clavister OneConnect / AnyConnect VPN client\n\n"
            << "Usage:\n"
            << "  oneconnect --gateway HOST [options]\n"
            << "  oneconnect --profile NAME [options]\n\n"
            << "Connections are shared with the GUI, in\n"
            << "~/.config/clavister-oneconnect/connections.yaml\n\n"
            << "Options:\n"
            << "  -P, --profile NAME     Use a saved connection\n"
            << "  -l, --list             List saved connections and exit\n"
            << "      --status           Print the connection state as one JSON object and\n"
            << "                         exit. Needs no privileges and no credentials.\n"
            << "      --disconnect       Disconnect the running console client and wait until\n"
            << "                         it has cleaned up. Needs root. Leaves the GUI and a\n"
            << "                         client still logging in alone.\n"
            << "  -g, --gateway HOST     Gateway FQDN. Use the name, never an IP:\n"
            << "                         Clavister rejects IP-addressed tunnel requests\n"
            << "                         when its Host Name restriction is set.\n"
            << "  -p, --protocol NAME    anyconnect (default), nc, gp, pulse, f5, fortinet, array\n"
            << "  -c, --cafile PATH      Extra CA certificate to trust\n"
            << "  -i, --interface NAME   Tunnel interface name (default: kernel picks)\n"
            << "  -s, --script PATH      vpnc-script (default: found automatically)\n"
            << "      --no-dtls          Skip the DTLS/UDP attempt\n"
            << "      --no-dns           Leave the system resolver alone. Use when the\n"
            << "                         gateway pushes a public resolver that displaces\n"
            << "                         your own without resolving anything internal.\n"
            << "      --user-agent STR   Override the User-Agent. The default announces an\n"
            << "                         AnyConnect-compatible client; gateways that do not\n"
            << "                         recognise one serve a portal page instead of the\n"
            << "                         XML auth form.\n"
            << "      --os NAME          Reported client OS: linux, linux-64 (default), win,\n"
            << "                         mac-intel, android, apple-ios\n"
            << "      --credentials-stdin\n"
            << "                         Read the password, then the one-time code, as the\n"
            << "                         first two lines on stdin, for a service with no\n"
            << "                         terminal. Needs a profile with a username. Each is\n"
            << "                         sent once; nothing is saved and the keychain is not\n"
            << "                         used.\n"
            << "      --ttl DURATION     Disconnect DURATION after connecting: 12h, 30m, 45s\n"
            << "                         or plain seconds. Counts time suspended. Exits 0\n"
            << "                         when it fires.\n"
            << "  -d, --debug            Verbose openconnect progress output\n"
            << "      --trace            Dump raw HTTP too. Credentials are scrubbed\n"
            << "                         on a best-effort basis -- read before sharing.\n"
            << "      --connections PATH Read saved connections from PATH instead of the\n"
            << "                         file above; --serve passes it on\n"
            << "      --serve SOCKET     Run as a daemon answering on the unix socket\n"
            << "                         SOCKET; each connect logs --profile in with\n"
            << "                         --credentials-stdin and --ttl. See\n"
            << "                         src/core/serve_protocol.hpp for the protocol\n"
            << "      --events-fd N      Write connected or failed <reason> to fd N\n"
            << "                         (used by --serve)\n"
            << "  -v, --version          Print version and exit\n"
            << "  -h, --help             This text\n";
    }

    void PrintVersion()
    {
        std::cout << "oneconnect " << GIT_HASH << " (built " << BUILD_DATE << ")\n";
    }

    bool NeedsValue(int argc, int index)
    {
        return index + 1 < argc;
    }

    std::optional<std::string> StatusJson()
    {
        const LockHolder holder = SingleInstanceLock::Query();
        if (holder.state == LockState::QueryFailed)
        {
            std::cerr << "error: could not ask the instance lock: " << std::strerror(holder.error)
                      << "\n";
            return std::nullopt;
        }

        const char *path = SessionStateFile::DefaultPath;
        const std::optional<SessionState> state = SessionStateFile::Load(path);

        // Reporting "not connected" for a file we cannot read would hide a
        // tunnel that is up.
        if (!state && access(path, F_OK) == 0)
        {
            std::cerr << "error: could not read " << path << "\n";
            return std::nullopt;
        }

        return StatusReport::Json(state, holder, std::time(nullptr));
    }

    int PrintStatus()
    {
        const std::optional<std::string> json = StatusJson();
        if (!json)
        {
            return 1;
        }

        std::cout << *json << "\n";
        return 0;
    }

    // What --serve runs for each connect: the same binary, logging the
    // profile in from stdin and reporting on ServeDaemon::ChildEventsFd.
    std::vector<std::string> LoginArguments(const string &connectionsPath, const string &profile,
                                            const std::optional<std::chrono::seconds> &ttl,
                                            LogDetail detail)
    {
        std::vector<std::string> arguments;
        if (!connectionsPath.empty())
        {
            arguments.insert(arguments.end(), {"--connections", connectionsPath});
        }
        arguments.insert(arguments.end(),
                         {"--profile", profile, "--credentials-stdin", "--events-fd",
                          std::to_string(ServeDaemon::ChildEventsFd)});
        if (ttl)
        {
            arguments.insert(arguments.end(), {"--ttl", std::to_string(ttl->count())});
        }
        if (detail == LogDetail::Debug)
        {
            arguments.emplace_back("--debug");
        }
        if (detail == LogDetail::Trace)
        {
            arguments.emplace_back("--trace");
        }
        return arguments;
    }

    int DisconnectClient()
    {
        // Long enough for the BYE to the gateway and vpnc-script's cleanup.
        constexpr std::chrono::seconds CleanupWait(10);
        constexpr std::chrono::milliseconds PollInterval(100);

        const LockHolder holder = SingleInstanceLock::Query();
        if (holder.state == LockState::QueryFailed)
        {
            std::cerr << "error: could not ask the instance lock: " << std::strerror(holder.error)
                      << "\n";
            return 1;
        }

        if (holder.state == LockState::Free)
        {
            std::cerr << "error: not connected\n";
            return 1;
        }

        const std::optional<pid_t> target =
            DisconnectTarget(SessionStateFile::Load(SessionStateFile::DefaultPath), holder);
        if (!target)
        {
            std::cerr << "error: the lock is held by "
                      << (holder.pid == 0 ? std::string("an unknown process")
                                          : "pid " + std::to_string(holder.pid))
                      << ", which is not a connected console client: the GUI, or a client\n"
                      << "       still logging in or disconnecting\n";
            return 1;
        }

        if (kill(*target, SIGTERM) != 0)
        {
            const int error = errno;
            std::cerr << "error: could not signal pid " << *target << ": " << std::strerror(error)
                      << (error == EPERM ? " (run it with sudo)" : "") << "\n";
            return 1;
        }

        const auto deadline = std::chrono::steady_clock::now() + CleanupWait;
        while (SingleInstanceLock::Query().state != LockState::Free)
        {
            if (std::chrono::steady_clock::now() >= deadline)
            {
                std::cerr << "error: pid " << *target << " still holds the lock after "
                          << CleanupWait.count() << "s\n";
                return 1;
            }
            std::this_thread::sleep_for(PollInterval);
        }

        std::cerr << "disconnected\n";
        return 0;
    }

    // What every login re-executes, as /proc/self/exe names it.
    string OwnBinary()
    {
        char path[PATH_MAX];
        const ssize_t length = readlink("/proc/self/exe", path, sizeof(path) - 1);
        return length > 0 ? string(path, static_cast<std::size_t>(length)) : string();
    }

    // The first file --serve depends on that its own user could change, if any.
    // Every login re-reads them, so each must stay as checked.
    std::optional<string> FirstUserControlled(const ConnectionProfile &profile,
                                              const string &connectionsPath)
    {
        std::vector<string> paths = {OwnBinary(), connectionsPath,
                                     profile.vpncScript.empty() ? VpncScript::Find()
                                                                : profile.vpncScript};
        if (!profile.caFile.empty())
        {
            paths.push_back(profile.caFile);
        }

        for (const string &path : paths)
        {
            if (!Privilege::RootControlled(path))
            {
                return path.empty() ? string("(not found)") : path;
            }
        }
        return std::nullopt;
    }

    // Runs --serve after checking what every login will need, so a bad
    // profile fails at start, not on the first connect.
    int Serve(const string &socketPath, ProfileStore &store, const string &connectionsPath,
              const string &profileName, const std::optional<std::chrono::seconds> &ttl,
              LogDetail detail)
    {
        const ConnectionProfile *profile = profileName.empty() ? nullptr : store.Find(profileName);
        if (profile == nullptr || profile->username.empty() || profile->interfaceName.empty())
        {
            std::cerr << "error: --serve needs --profile naming a saved connection with a\n"
                         "       username and a fixed interface (the polkit rule that lets\n"
                         "       vpnc-script set DNS matches the interface by name)\n";
            return 2;
        }

        if (!Privilege::HasNetworkAdmin())
        {
            std::cerr << "error: insufficient privileges\n" << Privilege::Explanation() << "\n";
            return 1;
        }

        // Without root, the daemon's own user must not be able to choose what
        // runs with its capability or which gateway it trusts: the binary,
        // the connections file, and the vpnc-script and CA file it names.
        if (geteuid() != 0)
        {
            if (connectionsPath.empty())
            {
                std::cerr << "error: --serve without root needs --connections\n";
                return 2;
            }

            const std::optional<string> exposed = FirstUserControlled(*profile, connectionsPath);
            if (exposed)
            {
                std::cerr << "error: --serve without root needs '" << *exposed
                          << "' owned by root\n"
                             "       and writable by no one else, all the way up to /\n";
                return 2;
            }
        }

        // Its user may signal it, so it must not dump core: a dump would hold
        // the credentials of a login in progress.
        prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);

        ServeConfig config;
        config.socketPath = socketPath;
        config.childArguments = LoginArguments(connectionsPath, profileName, ttl, detail);
        const ServedProfile served{profile->name, profile->gateway, profile->username};
        config.status = [served]() -> std::optional<std::string>
        {
            const std::optional<std::string> json = StatusJson();
            if (!json)
            {
                return std::nullopt;
            }
            return StatusReport::WithServing(served, *json);
        };

        ServeDaemon daemon(std::move(config));
        return daemon.Run();
    }

    // An open descriptor, marked close-on-exec so vpnc-script does not get it.
    int ParseFd(const string &text)
    {
        if (text.empty() || text.find_first_not_of("0123456789") != string::npos || text.size() > 4)
        {
            return -1;
        }

        const int fd = std::stoi(text);
        const int flags = fcntl(fd, F_GETFD);
        if (flags < 0 ||
            fcntl(fd, F_SETFD, static_cast<int>(static_cast<unsigned>(flags) | FD_CLOEXEC)) != 0)
        {
            return -1;
        }
        return fd;
    }

    // An absolute wall-clock timer rather than alarm(): alarm() stops counting
    // while the machine is suspended, and the expiry in --status is wall
    // clock.
    bool ArmTtlTimer(std::time_t expires)
    {
        struct sigevent event{};
        event.sigev_notify = SIGEV_SIGNAL;
        event.sigev_signo = SIGALRM;

        timer_t timer{};
        if (timer_create(CLOCK_REALTIME, &event, &timer) != 0)
        {
            return false;
        }

        struct itimerspec when{};
        when.it_value.tv_sec = expires;
        return timer_settime(timer, TIMER_ABSTIME, &when, nullptr) == 0;
    }
} // namespace

int main(int argc, char **argv)
{
    try
    {
        SessionOptions options;
        bool debug = false;
        bool trace = false;
        string profileName;
        bool listProfiles = false;
        bool showStatus = false;
        bool disconnect = false;
        bool credentialsFromStdin = false;
        std::optional<std::chrono::seconds> ttl;
        string connectionsPath;
        string serveSocket;
        int eventsFd = -1;

        for (int i = 1; i < argc; ++i)
        {
            const string arg = argv[i];

            if (arg == "-h" || arg == "--help")
            {
                PrintUsage();
                return 0;
            }
            if (arg == "-v" || arg == "--version")
            {
                PrintVersion();
                return 0;
            }
            if (arg == "-l" || arg == "--list")
            {
                listProfiles = true;
            }
            else if (arg == "--status")
            {
                showStatus = true;
            }
            else if (arg == "--disconnect")
            {
                disconnect = true;
            }
            else if ((arg == "-P" || arg == "--profile") && NeedsValue(argc, i))
            {
                profileName = argv[++i];
            }
            else if ((arg == "-g" || arg == "--gateway") && NeedsValue(argc, i))
            {
                options.gateway = argv[++i];
            }
            else if ((arg == "-p" || arg == "--protocol") && NeedsValue(argc, i))
            {
                options.protocol = argv[++i];
            }
            else if ((arg == "-c" || arg == "--cafile") && NeedsValue(argc, i))
            {
                options.caFile = argv[++i];
            }
            else if ((arg == "-i" || arg == "--interface") && NeedsValue(argc, i))
            {
                options.interfaceName = argv[++i];
            }
            else if ((arg == "-s" || arg == "--script") && NeedsValue(argc, i))
            {
                options.vpncScript = argv[++i];
            }
            else if (arg == "--no-dtls")
            {
                options.dtlsAttemptPeriod = 0;
            }
            else if (arg == "--no-dns")
            {
                options.ignorePushedDns = true;
            }
            else if (arg == "--user-agent" && NeedsValue(argc, i))
            {
                options.userAgent = argv[++i];
            }
            else if (arg == "--os" && NeedsValue(argc, i))
            {
                options.reportedOs = argv[++i];
            }
            else if (arg == "--credentials-stdin")
            {
                credentialsFromStdin = true;
            }
            else if (arg == "--ttl" && NeedsValue(argc, i))
            {
                ttl = ParseDuration(argv[++i]);
                if (!ttl)
                {
                    std::cerr << "error: --ttl takes 12h, 30m, 45s or plain seconds, not '"
                              << argv[i] << "'\n";
                    return 2;
                }
            }
            else if (arg == "--connections" && NeedsValue(argc, i))
            {
                connectionsPath = argv[++i];
            }
            else if (arg == "--serve" && NeedsValue(argc, i))
            {
                serveSocket = argv[++i];
            }
            else if (arg == "--events-fd" && NeedsValue(argc, i))
            {
                eventsFd = ParseFd(argv[++i]);
                if (eventsFd < 0)
                {
                    std::cerr << "error: --events-fd takes an open file descriptor, not '"
                              << argv[i] << "'\n";
                    return 2;
                }
            }
            else if (arg == "-d" || arg == "--debug")
            {
                debug = true;
                options.logLevel = PRG_DEBUG;
            }
            else if (arg == "--trace")
            {
                debug = true;
                trace = true;
                options.logLevel = PRG_TRACE;
            }
            else
            {
                std::cerr << "unknown or incomplete argument: " << arg << "\n\n";
                PrintUsage();
                return 2;
            }
        }

        const string storePath =
            connectionsPath.empty() ? Paths::ConnectionsFile() : connectionsPath;
        ProfileStore store;
        if (!store.Load(storePath))
        {
            std::cerr << "warning: could not read " << storePath << ": " << store.LastError()
                      << "\n";
        }

        if (!serveSocket.empty())
        {
            if (credentialsFromStdin || showStatus || disconnect || listProfiles || eventsFd >= 0)
            {
                std::cerr << "error: --serve does not combine with --credentials-stdin, --status,\n"
                             "       --disconnect, --list or --events-fd\n";
                return 2;
            }
            // Each login takes the profile as it is; an override would be dropped.
            if (OverridesProfile(options))
            {
                std::cerr << "error: --serve takes connection settings from the profile only\n";
                return 2;
            }
            const LogDetail detail =
                trace ? LogDetail::Trace : (debug ? LogDetail::Debug : LogDetail::Normal);
            return Serve(serveSocket, store, connectionsPath, profileName, ttl, detail);
        }

        if (showStatus)
        {
            return PrintStatus();
        }

        if (disconnect)
        {
            return DisconnectClient();
        }

        if (listProfiles)
        {
            if (store.Profiles().empty())
            {
                std::cout << "no saved connections in " << storePath << "\n";
                return 0;
            }

            for (const ConnectionProfile &profile : store.Profiles())
            {
                std::cout << "  " << profile.name << "\t" << profile.gateway
                          << (profile.autoConnect ? "\t[autoconnect]" : "") << "\n";
            }
            return 0;
        }

        // A named profile supplies the defaults; explicit arguments override it.
        if (!profileName.empty())
        {
            const ConnectionProfile *profile = store.Find(profileName);
            if (profile == nullptr)
            {
                std::cerr << "error: no connection called '" << profileName << "'\n"
                          << "       --list shows what is saved\n";
                return 2;
            }

            SessionOptions fromProfile = profile->ToSessionOptions();

            if (!options.gateway.empty())
            {
                fromProfile.gateway = options.gateway;
            }
            fromProfile.logLevel = options.logLevel;

            options = fromProfile;
        }

        if (options.gateway.empty())
        {
            std::cerr << "error: no gateway given\n\n"
                      << "Use one of:\n"
                      << "  oneconnect --gateway vpn.example.com\n"
                      << "  oneconnect --profile <name>          (--list to see them)\n\n"
                      << "Connections are stored in " << storePath << "\n"
                      << "and shared with the GUI.\n";
            return 2;
        }

        std::unique_ptr<AuthPrompter> prompter;
        const PipedPrompter *piped = nullptr;

        if (credentialsFromStdin)
        {
            if (options.username.empty())
            {
                std::cerr << "error: --credentials-stdin needs a profile with a username\n";
                return 2;
            }

            if (isatty(STDIN_FILENO) != 0)
            {
                std::cerr << "error: --credentials-stdin reads from a pipe, and stdin is a "
                             "terminal\n";
                return 2;
            }

            // The same uid may signal us; a core dump would hold the password.
            prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
            std::optional<PipedCredentials> credentials = PipedPrompter::Read(std::cin);
            if (!credentials)
            {
                std::cerr << "error: --credentials-stdin expects two non-empty lines: the "
                             "password, then the one-time code\n";
                return 2;
            }

            options.rememberPassword = false;
            options.secretAccount.clear();
            auto pipedPrompter = std::make_unique<PipedPrompter>(std::move(*credentials));
            piped = pipedPrompter.get();
            prompter = std::move(pipedPrompter);
        }
        else
        {
            prompter = std::make_unique<ConsolePrompter>();
        }

        const std::string logPath = Paths::LogFile();
        Logger::Instance().SetLogFile(logPath);
        Paths::ReturnOwnership(logPath);
        Logger::Instance().SetDebugMode(debug);

        LOG_INFO("---- oneconnect " GIT_HASH " starting ----");
        LOG_INFO(profileName.empty() ? "ad-hoc connection (no profile)"
                                     : "profile=" + profileName + " from " + storePath);
        LOG_INFO("gateway=" + options.gateway + " protocol=" + options.protocol +
                 " loglevel=" + std::to_string(options.logLevel));
        if (credentialsFromStdin)
        {
            LOG_INFO("credentials from stdin; keychain not used");
        }

        if (trace)
        {
            std::cerr << "warning: --trace dumps raw HTTP. Credentials are scrubbed on a\n"
                      << "         best-effort basis; read " << logPath << " before sharing it.\n";
        }

        if (!Privilege::HasNetworkAdmin())
        {
            std::cerr << "error: insufficient privileges\n" << Privilege::Explanation() << "\n";
            return 1;
        }

        SingleInstanceLock instanceLock;
        const SingleInstanceLock::Result lockResult = instanceLock.Acquire();

        if (lockResult == SingleInstanceLock::Result::AlreadyRunning)
        {
            std::cerr << "error: " << instanceLock.HolderDescription() << " is already connected.\n"
                      << "       Only one tunnel at a time -- the console client and the GUI\n"
                      << "       share this lock.\n";
            LOG_ERROR("Refusing to start: " + instanceLock.HolderDescription() + " holds the lock");
            return 1;
        }

        const bool lockAcquired = lockResult == SingleInstanceLock::Result::Acquired;
        if (lockAcquired)
        {
            instanceLock.StartAnswering();
        }

        VpnSession session(*prompter);
        const SessionRegistration registered(session);

        static_cast<void>(std::signal(SIGINT, HandleSignal));
        static_cast<void>(std::signal(SIGTERM, HandleSignal));
        static_cast<void>(std::signal(SIGHUP, HandleSignal));
        static_cast<void>(std::signal(SIGALRM, HandleTtl));
        static_cast<void>(std::signal(SIGPIPE, HandleBrokenPipe));

        std::cerr << "connecting to " << options.gateway << " ...\n";

        if (!session.Connect(options))
        {
            ReportEvent(eventsFd, ServeProtocol::FailedEvent(ClassifyLoginFailure(
                                      session.Verdict(),
                                      piped != nullptr ? piped->Used() : CredentialUse{})));
            std::cerr << "\nconnection failed.\n"
                      << "  log:   " << logPath << "\n"
                      << "  retry: --debug for the openconnect exchange, --trace for raw HTTP\n";
            LOG_ERROR("Connection failed");
            return 1;
        }

        const RouteReport routes =
            RouteReconciler::Reconcile(session.Info(), session.InterfaceName());
        TunnelReport::Print(session.Info(), routes, session.InterfaceName());

        LOG_INFO("tunnel up on " + session.InterfaceName() + " addr=" + session.Info().address +
                 " mtu=" + std::to_string(session.Info().mtu) +
                 (session.Info().IsSplitTunnel() ? " split-tunnel" : " full-tunnel") +
                 (session.Info().dtlsCipher.empty() ? " dtls=none"
                                                    : " dtls=" + session.Info().dtlsCipher));
        LOG_INFO("routes: " + std::to_string(routes.CountOf(RouteState::Applied)) + " applied, " +
                 std::to_string(routes.CountOf(RouteState::Missing)) + " missing, " +
                 std::to_string(routes.CountOf(RouteState::Unexpected)) + " unexpected");

        for (const ReconciledRoute &route : routes.routes)
        {
            if (route.state != RouteState::Applied)
            {
                LOG_INFO(std::string("  route ") + route.StateName() + ": " + route.cidr);
            }
        }

        SessionState state;
        state.pid = getpid();
        state.profile = profileName;
        state.gateway = options.gateway;
        state.interfaceName = session.InterfaceName();
        state.connected = std::time(nullptr);

        if (ttl)
        {
            state.expires = state.connected + static_cast<std::time_t>(ttl->count());
            if (!ArmTtlTimer(state.expires))
            {
                LOG_ERROR(std::string("Could not arm the --ttl timer: ") + std::strerror(errno));
                return 1;
            }
            LOG_INFO("disconnecting after --ttl " + std::to_string(ttl->count()) + "s");
        }

        // Without the file, --status cannot see the tunnel and a service could
        // neither show it nor know to end it. Without the lock it could not
        // trust the file anyway, and a second unlocked client would share it.
        SessionStateFile stateFile(SessionStateFile::DefaultPath);
        if (lockAcquired && !stateFile.Write(state))
        {
            LOG_ERROR("Could not write the session file: " + stateFile.LastError());
            return 1;
        }

        ReportEvent(eventsFd, ServeProtocol::ConnectedEvent());
        std::cerr << "tunnel is up -- press Ctrl-C to disconnect\n";

        int result = 0;
        {
            const RefreshTicker ticker(session);
            result = session.RunMainLoop();
        }

        if (ttlReached != 0 && result == -EINTR)
        {
            LOG_INFO("disconnected: --ttl reached");
            std::cerr << "\ndisconnected: --ttl reached\n";
            ReportEvent(eventsFd, ServeProtocol::EndedEvent(SessionEnd::Ttl));
            return 0;
        }

        if (result == -EPERM)
        {
            LOG_INFO("disconnected: the gateway ended the session");
            std::cerr << "\ndisconnected: the gateway ended the session\n";
            ReportEvent(eventsFd, ServeProtocol::EndedEvent(SessionEnd::Gateway));
            return 1;
        }

        std::cerr << "\ndisconnected\n";
        return result == 0 ? 0 : 1;
    }
    catch (const std::exception &ex)
    {
        LOG_ERROR(string("Unhandled exception: ") + ex.what());
        std::cerr << "Unhandled exception: " << ex.what() << "\n";
        return 1;
    }
    catch (...)
    {
        LOG_ERROR("Unhandled unknown exception");
        std::cerr << "Unhandled unknown exception\n";
        return 1;
    }
}
