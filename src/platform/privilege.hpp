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

    // Whether only root can change what is at `path`: the file and every
    // directory above it, after resolving links, are root's and writable by
    // no one else. What the capability-holding daemon runs must be.
    static bool RootControlled(const std::string &path)
    {
        char resolved[PATH_MAX];
        if (realpath(path.c_str(), resolved) == nullptr)
        {
            return false;
        }

        for (std::string current = resolved;;)
        {
            struct stat info{};
            if (stat(current.c_str(), &info) != 0 || info.st_uid != 0 ||
                (info.st_mode & static_cast<mode_t>(S_IWGRP | S_IWOTH)) != 0)
            {
                return false;
            }
            if (current == "/")
            {
                return true;
            }
            const std::size_t slash = current.rfind('/');
            current = slash == 0 ? "/" : current.substr(0, slash);
        }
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
};
