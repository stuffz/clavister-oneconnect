#pragma once

#include <istream>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "core/auth_prompter.hpp"
#include "core/logger.hpp"
#include "core/login_failure.hpp"
#include "core/second_factor.hpp"
#include "ui/console_prompter.hpp"

struct PipedCredentials
{
    std::string password;
    std::string oneTimeCode;
};

// --credentials-stdin: answers the login from two lines read up front, for a
// service that has no terminal. Each credential is sent once; a gateway that
// asks again rejected it, and resending a rejected password risks a lockout.
// Anything it cannot answer fails the login instead of waiting for input.
class PipedPrompter : public AuthPrompter
{
public:
    explicit PipedPrompter(PipedCredentials piped) : credentials(std::move(piped)) {}

    // Only the gateway's messages go through the console; nothing here may
    // read stdin.
    void ShowFormMessage(const std::string &banner, const std::string &message,
                         const std::string &error) override
    {
        console.ShowFormMessage(banner, message, error);
    }

    // The password, then the one-time code. Reads exactly those two lines:
    // waiting for end of input would hang a writer that keeps the pipe open.
    static std::optional<PipedCredentials> Read(std::istream &input)
    {
        PipedCredentials read;

        if (!std::getline(input, read.password) || !std::getline(input, read.oneTimeCode))
        {
            return std::nullopt;
        }

        StripCarriageReturn(read.password);
        StripCarriageReturn(read.oneTimeCode);

        if (read.password.empty() || read.oneTimeCode.empty())
        {
            return std::nullopt;
        }

        return read;
    }

    std::optional<std::string> AskText(const std::string &label, const std::string &name,
                                       bool secret, const std::string &initial) override
    {
        // The username field, suggested from the profile.
        if (!secret && !initial.empty())
        {
            return initial;
        }

        if (LooksLikeSecondFactor(name) || LooksLikeSecondFactor(label))
        {
            return Take(credentials.oneTimeCode, "one-time code");
        }

        if (secret)
        {
            return Take(credentials.password, "password");
        }

        LOG_ERROR("The gateway asked for '" + label +
                  "', which --credentials-stdin cannot answer. Connect interactively, or save "
                  "the username in the profile.");
        return std::nullopt;
    }

    std::optional<std::string> AskChoice(const std::string &label,
                                         const std::vector<AuthChoice> &choices) override
    {
        if (choices.size() == 1)
        {
            return choices.front().name;
        }

        LOG_ERROR("The gateway asked to choose '" + label +
                  "', which --credentials-stdin cannot answer. Connect interactively.");
        return std::nullopt;
    }

    // Read() refuses empty lines, so a credential that is now empty was sent.
    CredentialUse Used() const
    {
        return CredentialUse{credentials.password.empty(), credentials.oneTimeCode.empty()};
    }

private:
    static std::optional<std::string> Take(std::string &value, const std::string &what)
    {
        if (value.empty())
        {
            LOG_ERROR("The gateway asked for the " + what +
                      " again, so it rejected the one sent. Not resending it.");
            return std::nullopt;
        }

        std::string taken;
        taken.swap(value);
        return taken;
    }

    static void StripCarriageReturn(std::string &line)
    {
        if (!line.empty() && line.back() == '\r')
        {
            line.pop_back();
        }
    }

    PipedCredentials credentials;
    ConsolePrompter console;
};
