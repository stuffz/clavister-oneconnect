#pragma once

#include <string>

// How a session that was up ended without anyone asking it to.
enum class SessionEnd
{
    Gateway,
    Ttl,
    Lost
};

// openconnect 9.12 gives up on its own only when the reconnect's CONNECT gets
// a 401. A gateway that ends idle sessions answers 403 instead, which
// openconnect retries until its reconnect timeout runs out, though the cookie
// is just as dead. The status line comes from the gateway, so gettext leaves
// it alone whatever the words around it say.
inline bool IsResumeRefusal(const std::string &errorMessage)
{
    return errorMessage.find("HTTP/1.1 403 ") != std::string::npos;
}
