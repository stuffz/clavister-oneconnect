#pragma once

#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstring>
#include <ctime>
#include <map>
#include <optional>
#include <sstream>
#include <string>
#include <utility>

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

// What --status reports while the console client is connected: key=value
// lines, times in Unix seconds, expires=0 when there is no --ttl.
struct SessionState
{
    pid_t pid = 0;
    std::string profile;
    std::string gateway;
    std::string interfaceName;
    std::time_t connected = 0;
    std::time_t expires = 0;

    std::string Format() const
    {
        return "pid=" + std::to_string(pid) + "\n" + "profile=" + OneLine(profile) + "\n" +
               "gateway=" + OneLine(gateway) + "\n" + "interface=" + OneLine(interfaceName) + "\n" +
               "connected=" + std::to_string(connected) + "\n" +
               "expires=" + std::to_string(expires) + "\n";
    }

    static std::optional<SessionState> Parse(const std::string &text)
    {
        std::map<std::string, std::string> values;
        std::istringstream lines(text);

        for (std::string line; std::getline(lines, line);)
        {
            const size_t separator = line.find('=');
            if (separator != std::string::npos)
            {
                values[line.substr(0, separator)] = line.substr(separator + 1);
            }
        }

        const auto pid = Number(values, "pid");
        const auto connected = Number(values, "connected");
        const auto expires = Number(values, "expires");

        if (!pid || !connected || !expires || values.count("profile") == 0 ||
            values.count("gateway") == 0 || values.count("interface") == 0)
        {
            return std::nullopt;
        }

        SessionState state;
        state.pid = static_cast<pid_t>(*pid);
        state.profile = values["profile"];
        state.gateway = values["gateway"];
        state.interfaceName = values["interface"];
        state.connected = static_cast<std::time_t>(*connected);
        state.expires = static_cast<std::time_t>(*expires);
        return state;
    }

private:
    static std::string OneLine(std::string value)
    {
        value.erase(std::remove_if(value.begin(), value.end(),
                                   [](char c)
                                   {
                                       return c == '\n' || c == '\r';
                                   }),
                    value.end());
        return value;
    }

    static std::optional<long long> Number(const std::map<std::string, std::string> &values,
                                           const std::string &key)
    {
        const auto found = values.find(key);
        if (found == values.end() || found->second.empty())
        {
            return std::nullopt;
        }

        long long value = 0;
        for (const char digit : found->second)
        {
            if (digit < '0' || digit > '9' || value > (LLONG_MAX - 9) / 10)
            {
                return std::nullopt;
            }
            value = (value * 10) + (digit - '0');
        }

        return value;
    }
};

// Removes the file it wrote when it goes out of scope. A client killed
// without cleanup leaves the file behind; --status trusts it only while the
// single-instance lock is held by the pid it names.
class SessionStateFile
{
public:
    // On tmpfs, so a reboot clears what a killed client left. Root's, except
    // under --serve, where it belongs to the daemon's user.
    static constexpr const char *DefaultPath = "/run/clavister-oneconnect/session";

    explicit SessionStateFile(std::string statePath) : path(std::move(statePath)) {}

    ~SessionStateFile()
    {
        if (written)
        {
            static_cast<void>(unlink(path.c_str()));
        }
    }

    SessionStateFile(const SessionStateFile &) = delete;
    SessionStateFile &operator=(const SessionStateFile &) = delete;

    // Root's --status reads a directory that may be the --serve user's, so
    // neither a link nor a FIFO there may steer or stall the read.
    static std::optional<SessionState> Load(const std::string &statePath)
    {
        const int fd = open(statePath.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0)
        {
            return std::nullopt;
        }

        const std::optional<std::string> content = ReadRegularFile(fd);
        close(fd);
        if (!content)
        {
            return std::nullopt;
        }
        return SessionState::Parse(*content);
    }

    bool Write(const SessionState &state)
    {
        constexpr mode_t DirectoryMode = 0755;
        constexpr mode_t FileMode = 0644;

        // chmod as well: mkdir applies the umask sudo passes on, and a 0700
        // directory would hide the file from every unprivileged --status.
        const std::string directory = path.substr(0, path.rfind('/'));
        if ((mkdir(directory.c_str(), DirectoryMode) != 0 && errno != EEXIST) ||
            chmod(directory.c_str(), DirectoryMode) != 0)
        {
            return Fail("could not create " + directory);
        }

        // O_EXCL creates the file or fails, and never follows a link: under
        // --serve the directory is that user's, who may have left one here.
        const std::string temporary = path + ".tmp";
        static_cast<void>(unlink(temporary.c_str()));
        const int fd = open(temporary.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, FileMode);
        if (fd < 0)
        {
            return Fail("could not create " + temporary);
        }

        const bool complete = WriteAll(fd, state.Format()) && fchmod(fd, FileMode) == 0;

        if (close(fd) != 0 || !complete)
        {
            Fail("could not write " + temporary);
            static_cast<void>(unlink(temporary.c_str()));
            return false;
        }

        if (rename(temporary.c_str(), path.c_str()) != 0)
        {
            Fail("could not rename " + temporary + " to " + path);
            static_cast<void>(unlink(temporary.c_str()));
            return false;
        }

        written = true;
        return true;
    }

    const std::string &LastError() const
    {
        return lastError;
    }

private:
    // Far above the six short lines Format() writes.
    static constexpr std::size_t MaxFileSize = 4096;

    static std::optional<std::string> ReadRegularFile(int fd)
    {
        struct stat info{};
        if (fstat(fd, &info) != 0 || !S_ISREG(info.st_mode))
        {
            return std::nullopt;
        }

        std::string content;
        char chunk[512];
        for (;;)
        {
            const ssize_t count = read(fd, chunk, sizeof(chunk));
            if (count < 0 && errno == EINTR)
            {
                continue;
            }
            if (count < 0)
            {
                return std::nullopt;
            }
            if (count == 0)
            {
                return content;
            }
            content.append(chunk, static_cast<std::size_t>(count));
            if (content.size() > MaxFileSize)
            {
                return std::nullopt;
            }
        }
    }

    static bool WriteAll(int fd, const std::string &content)
    {
        size_t done = 0;

        while (done < content.size())
        {
            const ssize_t count = write(fd, content.data() + done, content.size() - done);
            if (count < 0 && errno == EINTR)
            {
                continue;
            }
            if (count <= 0)
            {
                return false;
            }
            done += static_cast<size_t>(count);
        }

        return true;
    }

    bool Fail(const std::string &what)
    {
        lastError = what + ": " + std::strerror(errno);
        return false;
    }

    std::string path;
    std::string lastError;
    bool written = false;
};
