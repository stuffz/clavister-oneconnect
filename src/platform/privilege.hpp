#pragma once

#include <climits>
#include <cstdlib>
#include <string>
#include <vector>

#include <linux/capability.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <unistd.h>

// The console client runs as root or with an ambient CAP_NET_ADMIN (--serve
// under systemd); the GUI delegates tun setup to oneconnect-helper and stays
// unprivileged, since a root process cannot reach the session bus for the
// tray icon or the keychain. See docs/PRIVILEGE.md.
class Privilege
{
public:
    // Ambient, not merely effective: vpnc-script and `ip` need the capability
    // after exec, which a file capability (setcap) does not pass on.
    static bool HasNetworkAdmin()
    {
        return geteuid() == 0 ||
               prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, CAP_NET_ADMIN, 0, 0) == 1;
    }

    // Whether only root can change what is at `path`: the lookup is walked
    // one name at a time, links included, and every directory it passes
    // through and the file at its end must be root's and writable by no one
    // else. A link is as safe as the directory it sits in, so resolving
    // first and checking the result would miss a link the user can repoint.
    // What the capability-holding daemon runs or reads must pass.
    static bool RootControlled(const std::string &path)
    {
        if (path.empty() || path.front() != '/' || !OwnedByRootAlone("/"))
        {
            return false;
        }

        std::vector<std::string> pending = NamesReversed(path);
        std::string current = "/";
        int linksFollowed = 0;
        while (!pending.empty())
        {
            const std::string name = pending.back();
            pending.pop_back();
            if (name == ".")
            {
                continue;
            }
            if (name == "..")
            {
                current = Parent(current);
                continue;
            }

            std::string next = current;
            if (next != "/")
            {
                next += '/';
            }
            next += name;
            struct stat info{};
            if (lstat(next.c_str(), &info) != 0)
            {
                return false;
            }

            if (!S_ISLNK(info.st_mode))
            {
                if (!OwnedByRootAlone(next))
                {
                    return false;
                }
                current = next;
                continue;
            }

            const std::string target = LinkTarget(next);
            if (++linksFollowed > MaxLinksFollowed || target.empty())
            {
                return false;
            }
            const std::vector<std::string> names = NamesReversed(target);
            pending.insert(pending.end(), names.begin(), names.end());
            if (target.front() == '/')
            {
                current = "/";
            }
        }
        return true;
    }

    // In search order; the build directory last, so a freshly compiled tree
    // works without installing.
    static const std::vector<std::string> &Candidates()
    {
        static const std::vector<std::string> paths = {
            "/usr/local/lib/oneconnect/oneconnect-helper",
            "/usr/lib/oneconnect/oneconnect-helper",
            "/usr/local/bin/oneconnect-helper",
            "/usr/bin/oneconnect-helper",
            "build/release/oneconnect-helper",
        };
        return paths;
    }

    static std::string HelperPath()
    {
        for (const std::string &candidate : Candidates())
        {
            if (access(candidate.c_str(), X_OK) == 0)
            {
                return candidate;
            }
        }
        return {};
    }

    static std::string SearchedPaths()
    {
        std::string out;
        for (const std::string &candidate : Candidates())
        {
            out += "  " + candidate + "\n";
        }
        return out;
    }

    static std::string Explanation()
    {
        return "Creating the tun device and installing routes requires root or CAP_NET_ADMIN.\n"
               "Re-run with sudo, or run it from a systemd unit with\n"
               "AmbientCapabilities=CAP_NET_ADMIN (see resources/linux/oneconnect.service).";
    }

private:
    // The kernel's own limit on links in one lookup (MAXSYMLINKS).
    static constexpr int MaxLinksFollowed = 40;

    static bool OwnedByRootAlone(const std::string &path)
    {
        struct stat info{};
        return stat(path.c_str(), &info) == 0 && info.st_uid == 0 &&
               (info.st_mode & static_cast<mode_t>(S_IWGRP | S_IWOTH)) == 0;
    }

    // The path's names, last first, so the next one is at the back.
    static std::vector<std::string> NamesReversed(const std::string &path)
    {
        std::vector<std::string> names;
        std::size_t start = 0;
        while (start < path.size())
        {
            std::size_t end = path.find('/', start);
            if (end == std::string::npos)
            {
                end = path.size();
            }
            if (end > start)
            {
                names.push_back(path.substr(start, end - start));
            }
            start = end + 1;
        }
        return {names.rbegin(), names.rend()};
    }

    static std::string Parent(const std::string &directory)
    {
        const std::size_t slash = directory.rfind('/');
        return slash == 0 || slash == std::string::npos ? "/" : directory.substr(0, slash);
    }

    static std::string LinkTarget(const std::string &link)
    {
        char target[PATH_MAX];
        const ssize_t length = readlink(link.c_str(), target, sizeof(target) - 1);
        if (length <= 0)
        {
            return {};
        }
        return {target, static_cast<std::size_t>(length)};
    }
};
