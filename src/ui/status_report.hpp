#pragma once

#include <algorithm>
#include <cstdio>
#include <ctime>
#include <optional>
#include <string>

#include "platform/live_session.hpp"
#include "platform/session_state.hpp"
#include "platform/single_instance.hpp"

// --status: one JSON object with the same keys every time, null where a
// value does not apply, so a reader decodes it into one fixed shape.
// What --serve logs in to on a connect.
struct ServedProfile
{
    std::string profile;
    std::string gateway;
    std::string user;
};

class StatusReport
{
public:
    // The --status object with "serving" first.
    static std::string WithServing(const ServedProfile &served, const std::string &statusJson)
    {
        const std::string head = "{\"serving\":{\"profile\":" + QuoteOrNull(served.profile) +
                                 ",\"gateway\":" + QuoteOrNull(served.gateway) +
                                 ",\"user\":" + QuoteOrNull(served.user) + "}";
        const std::string rest = statusJson.substr(1);
        return rest == "}" ? head + rest : head + "," + rest;
    }

    static std::string Json(const std::optional<SessionState> &state, const LockHolder &holder,
                            std::time_t now)
    {
        const bool held = holder.state == LockState::Held;
        const std::optional<SessionState> live = LiveSession(state, holder);
        const std::string pid = held && holder.pid != 0 ? std::to_string(holder.pid) : Null;

        std::string json = std::string("{\"connected\":") + (live ? "true" : "false") +
                           ",\"lock_held\":" + (held ? "true" : "false") + ",\"pid\":" + pid;

        if (!live)
        {
            return json + R"(,"profile":null,"gateway":null,"interface":null,)"
                          R"("connected_at":null,"expires_at":null,"seconds_left":null})";
        }

        const bool expires = live->expires != 0;
        const std::string secondsLeft =
            expires ? std::to_string(std::max<std::time_t>(0, live->expires - now)) : Null;

        return json + ",\"profile\":" + QuoteOrNull(live->profile) +
               ",\"gateway\":" + QuoteOrNull(live->gateway) +
               ",\"interface\":" + QuoteOrNull(live->interfaceName) +
               ",\"connected_at\":" + std::to_string(live->connected) +
               ",\"expires_at\":" + (expires ? std::to_string(live->expires) : Null) +
               ",\"seconds_left\":" + secondsLeft + "}";
    }

private:
    static constexpr const char *Null = "null";

    // An ad-hoc connection has no profile name.
    static std::string QuoteOrNull(const std::string &value)
    {
        constexpr unsigned char FirstPrintable = 0x20;

        if (value.empty())
        {
            return Null;
        }

        std::string out = "\"";

        for (const char c : value)
        {
            if (c == '"' || c == '\\')
            {
                out += '\\';
                out += c;
            }
            else if (static_cast<unsigned char>(c) < FirstPrintable)
            {
                char escaped[sizeof("\\u0000")] = {};
                static_cast<void>(std::snprintf(escaped, sizeof(escaped), "\\u%04x", c));
                out += escaped;
            }
            else
            {
                out += c;
            }
        }

        return out + "\"";
    }
};
