#pragma once

#include <cerrno>
#include <csignal>
#include <cstring>
#include <stdexcept>
#include <string>
#include <system_error>

#include <poll.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include "core/logger.hpp"

enum class LockState
{
    Free,
    Held,
    QueryFailed
};

// pid is 0 when the holder is unknown: the lock is held but its listen
// backlog is full, so the kernel refused the connection that would name it.
// That happens while a holder is not answering, such as a console client
// from before StartAnswering() existed.
struct LockHolder
{
    LockState state = LockState::Free;
    pid_t pid = 0;
    int error = 0;
    uid_t uid = static_cast<uid_t>(-1);
};

// One tunnel at a time, across the console client and the GUI. An abstract
// unix socket rather than a lock file because the two binaries run as
// different users, abstract names have no owner or permissions, and the
// kernel releases the name however the process dies. The holder also listens,
// so a second instance can ask which pid is in the way.
class SingleInstanceLock
{
public:
    enum class Result
    {
        Acquired,
        AlreadyRunning,
        Unavailable
    };

    static constexpr const char *DefaultName = "clavister-oneconnect";

    SingleInstanceLock() = default;

    ~SingleInstanceLock()
    {
        Release();
    }

    SingleInstanceLock(const SingleInstanceLock &) = delete;
    SingleInstanceLock &operator=(const SingleInstanceLock &) = delete;

    Result Acquire(const std::string &name = DefaultName)
    {
        fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        if (fd < 0)
        {
            LOG_ERROR(std::string("Could not create the instance socket: ") + std::strerror(errno));
            // Fail open: refusing to start because the guard is unavailable is
            // a worse outcome than running without it.
            return Result::Unavailable;
        }

        struct sockaddr_un address{};
        const socklen_t length = FillAddress(address, name);

        if (bind(fd, reinterpret_cast<struct sockaddr *>(&address), length) == 0)
        {
            listen(fd, 4);
            return Result::Acquired;
        }

        const int error = errno;

        if (error == EADDRINUSE)
        {
            holder = AskHolder(name);
            Release();
            return Result::AlreadyRunning;
        }

        LOG_ERROR(std::string("Could not bind the instance socket: ") + std::strerror(error));
        Release();
        return Result::Unavailable;
    }

    // Who holds the lock, from the kernel's record of the process that called
    // listen(): needs no answer from the holder. connect() waits for room in
    // the listen backlog for up to the send timeout, long enough for an
    // answering holder to drain it, short enough for one that never does.
    static LockHolder Query(const std::string &name = DefaultName)
    {
        constexpr struct timeval BacklogWait = {1, 0};

        const int probe = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (probe < 0 ||
            setsockopt(probe, SOL_SOCKET, SO_SNDTIMEO, &BacklogWait, sizeof(BacklogWait)) != 0)
        {
            const int error = errno;
            if (probe >= 0)
            {
                close(probe);
            }
            return LockHolder{LockState::QueryFailed, 0, error};
        }

        struct sockaddr_un address{};
        const socklen_t length = FillAddress(address, name);
        LockHolder holder;

        if (connect(probe, reinterpret_cast<struct sockaddr *>(&address), length) == 0)
        {
            struct ucred peer{};
            socklen_t peerLength = sizeof(peer);

            if (getsockopt(probe, SOL_SOCKET, SO_PEERCRED, &peer, &peerLength) == 0)
            {
                holder = LockHolder{LockState::Held, peer.pid, 0, peer.uid};
            }
            else
            {
                holder = LockHolder{LockState::QueryFailed, 0, errno};
            }
        }
        else if (errno == EAGAIN)
        {
            holder.state = LockState::Held;
        }
        else if (errno != ECONNREFUSED)
        {
            holder = LockHolder{LockState::QueryFailed, 0, errno};
        }

        close(probe);
        return holder;
    }

    // The console client spends its session inside openconnect's mainloop and
    // never polls this socket; peers nobody accepts fill the listen backlog,
    // after which connect() blocks. A child process answers them instead. It
    // is forked while the client is still single-threaded, shares the socket,
    // answers with the owner's pid, and cannot starve the owner's mainloop the
    // way a signal handler kept busy by a local user could.
    void StartAnswering()
    {
        if (fd < 0)
        {
            throw std::logic_error("StartAnswering() needs the lock");
        }

        const pid_t owner = getpid();
        const pid_t child = fork();

        if (child < 0)
        {
            throw std::system_error(errno, std::generic_category(), "fork");
        }

        if (child == 0)
        {
            AnswerForOwner(owner);
        }

        answerer = child;
    }

    // Answers a waiting second instance with our pid; does nothing when nobody
    // is asking.
    void ServePending()
    {
        if (fd < 0)
        {
            return;
        }

        while (true)
        {
            const int peer = accept(fd, nullptr, nullptr);
            if (peer < 0)
            {
                return;
            }

            AnswerPeer(peer, getpid());
        }
    }

    const std::string &HolderPid() const
    {
        return holder;
    }

    std::string HolderDescription() const
    {
        return holder.empty() ? std::string("another instance")
                              : "another instance (pid " + holder + ")";
    }

private:
    // Runs in the answerer child until the owner releases the lock or dies.
    [[noreturn]] void AnswerForOwner(pid_t owner) const
    {
        static_cast<void>(prctl(PR_SET_PDEATHSIG, SIGKILL));
        if (getppid() != owner)
        {
            _exit(0);
        }

        // Ctrl-C reaches the whole process group; the owner decides when this
        // ends.
        static_cast<void>(std::signal(SIGINT, SIG_IGN));
        static_cast<void>(std::signal(SIGHUP, SIG_IGN));

        struct pollfd waiting{};
        waiting.fd = fd;
        waiting.events = POLLIN;

        while (true)
        {
            if (poll(&waiting, 1, -1) < 0 && errno != EINTR)
            {
                _exit(1);
            }

            for (int peer = accept(fd, nullptr, nullptr); peer >= 0;
                 peer = accept(fd, nullptr, nullptr))
            {
                AnswerPeer(peer, owner);
            }
        }
    }

    // MSG_NOSIGNAL: Query() hangs up without reading, and SIGPIPE's default
    // action would kill the holder.
    static void AnswerPeer(int peer, pid_t owner)
    {
        const std::string reply = std::to_string(owner) + "\n";
        const ssize_t sent = send(peer, reply.data(), reply.size(), MSG_NOSIGNAL);
        static_cast<void>(sent);
        close(peer);
    }

    static socklen_t FillAddress(struct sockaddr_un &address, const std::string &name)
    {
        address.sun_family = AF_UNIX;
        address.sun_path[0] = '\0'; // abstract namespace
        std::strncpy(address.sun_path + 1, name.c_str(), sizeof(address.sun_path) - 2);

        return static_cast<socklen_t>(offsetof(struct sockaddr_un, sun_path) + 1 + name.size());
    }

    static std::string AskHolder(const std::string &name)
    {
        const int probe = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (probe < 0)
        {
            return {};
        }

        struct sockaddr_un address{};
        const socklen_t length = FillAddress(address, name);

        std::string pid;

        if (connect(probe, reinterpret_cast<struct sockaddr *>(&address), length) == 0)
        {
            char buffer[32] = {};
            const ssize_t count = read(probe, buffer, sizeof(buffer) - 1);
            if (count > 0)
            {
                pid.assign(buffer, static_cast<size_t>(count));
                while (!pid.empty() && (pid.back() == '\n' || pid.back() == '\r'))
                {
                    pid.pop_back();
                }
            }
        }

        close(probe);
        return pid;
    }

    void Release()
    {
        // First: its copy of the socket keeps the name taken.
        if (answerer > 0)
        {
            static_cast<void>(kill(answerer, SIGKILL));
            static_cast<void>(waitpid(answerer, nullptr, 0));
            answerer = -1;
        }

        if (fd >= 0)
        {
            close(fd);
            fd = -1;
        }
    }

    int fd = -1;
    pid_t answerer = -1;
    std::string holder;
};
