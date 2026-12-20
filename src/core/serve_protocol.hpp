#pragma once

#include <cstddef>
#include <optional>
#include <string>

#include "core/login_failure.hpp"

// --serve speaks plain lines on its unix socket, so a client needs no JSON
// encoder to send a password and the daemon needs no JSON parser to read one:
//
//   status\n                         -> {"phase":"...", "serving":{"profile","gateway",
//                                       "user"}, <the --status object>} or
//                                       {"result":"unavailable"}
//   connect\n<password>\n<code>\n    -> {"result":"connected"} once the tunnel is up,
//                                       {"result":"failed","reason":"..."} or
//                                       {"result":"busy"}
//   disconnect\n                     -> {"result":"disconnected"} once it is down,
//                                       {"result":"not_connected"} or
//                                       {"result":"not_ours"}
//   anything else, a request too long -> {"result":"invalid"}
//   or none within the time allowed
//
// "failed" also covers a login that could not be started (pipe or fork).
// One request per connection; each answer is one JSON line. The console
// client the daemon starts reports back on --events-fd with "connected" or
// "failed <reason>".

enum class ServeVerb
{
    Status,
    Connect,
    Disconnect
};

struct ServeRequest
{
    ServeVerb verb = ServeVerb::Status;
    std::string password;
    std::string oneTimeCode;
};

enum class ParseState
{
    Incomplete,
    Complete,
    Invalid
};

enum class ChildEventKind
{
    Connected,
    Failed
};

struct ChildEvent
{
    ChildEventKind kind = ChildEventKind::Failed;
    LoginFailure failure = LoginFailure::Other;
};

enum class ServePhase
{
    Idle,
    Connecting,
    Connected,
    Disconnecting
};

enum class ServeResult
{
    Connected,
    Busy,
    Disconnected,
    NotConnected,
    NotOurs,
    Unavailable,
    Invalid
};

class ServeProtocol
{
public:
    // A password, a code and a verb fit many times over.
    static constexpr std::size_t MaxRequestBytes = 4096;

    static ParseState Parse(const std::string &buffer, ServeRequest &request)
    {
        if (buffer.size() > MaxRequestBytes)
        {
            return ParseState::Invalid;
        }

        std::size_t position = 0;
        std::string verb;
        if (!NextLine(buffer, position, verb))
        {
            return ParseState::Incomplete;
        }

        if (verb == "status" || verb == "disconnect")
        {
            request.verb = verb == "status" ? ServeVerb::Status : ServeVerb::Disconnect;
            return ParseState::Complete;
        }

        if (verb != "connect")
        {
            return ParseState::Invalid;
        }

        std::string password;
        std::string code;
        if (!NextLine(buffer, position, password) || !NextLine(buffer, position, code))
        {
            return ParseState::Incomplete;
        }

        if (password.empty() || code.empty())
        {
            return ParseState::Invalid;
        }

        request.verb = ServeVerb::Connect;
        request.password.swap(password);
        request.oneTimeCode.swap(code);
        return ParseState::Complete;
    }

    static std::string ConnectedEvent()
    {
        return "connected";
    }

    static std::string FailedEvent(LoginFailure failure)
    {
        return std::string("failed ") + FailureName(failure);
    }

    static std::optional<ChildEvent> ParseChildEvent(const std::string &line)
    {
        if (line == ConnectedEvent())
        {
            return ChildEvent{ChildEventKind::Connected, LoginFailure::Other};
        }

        for (const LoginFailure failure :
             {LoginFailure::PasswordRefused, LoginFailure::CodeRefused, LoginFailure::Other})
        {
            if (line == FailedEvent(failure))
            {
                return ChildEvent{ChildEventKind::Failed, failure};
            }
        }

        return std::nullopt;
    }

    // The --status object, its keys unchanged, with the daemon's phase in
    // front: a client reads one shape whether it asks the daemon or the CLI.
    static std::string WithPhase(ServePhase phase, const std::string &statusJson)
    {
        const std::string head = std::string("{\"phase\":\"") + PhaseName(phase) + "\"";
        const std::string rest = statusJson.substr(1);
        return rest == "}" ? head + rest : head + "," + rest;
    }

    static std::string Reply(ServeResult result)
    {
        return std::string("{\"result\":\"") + ResultName(result) + "\"}\n";
    }

    static std::string FailedReply(LoginFailure failure)
    {
        return std::string("{\"result\":\"failed\",\"reason\":\"") + FailureName(failure) + "\"}\n";
    }

private:
    // One line ending in \n, with a trailing \r dropped.
    static bool NextLine(const std::string &buffer, std::size_t &position, std::string &line)
    {
        const std::size_t end = buffer.find('\n', position);
        if (end == std::string::npos)
        {
            return false;
        }

        line = buffer.substr(position, end - position);
        if (!line.empty() && line.back() == '\r')
        {
            line.pop_back();
        }

        position = end + 1;
        return true;
    }

    static const char *FailureName(LoginFailure failure)
    {
        switch (failure)
        {
        case LoginFailure::PasswordRefused:
            return "password_refused";
        case LoginFailure::CodeRefused:
            return "code_refused";
        case LoginFailure::Other:
            break;
        }
        return "failed";
    }

    static const char *PhaseName(ServePhase phase)
    {
        switch (phase)
        {
        case ServePhase::Idle:
            return "idle";
        case ServePhase::Connecting:
            return "connecting";
        case ServePhase::Connected:
            return "connected";
        case ServePhase::Disconnecting:
            break;
        }
        return "disconnecting";
    }

    static const char *ResultName(ServeResult result)
    {
        switch (result)
        {
        case ServeResult::Connected:
            return "connected";
        case ServeResult::Busy:
            return "busy";
        case ServeResult::Disconnected:
            return "disconnected";
        case ServeResult::NotConnected:
            return "not_connected";
        case ServeResult::NotOurs:
            return "not_ours";
        case ServeResult::Unavailable:
            return "unavailable";
        case ServeResult::Invalid:
            break;
        }
        return "invalid";
    }
};
