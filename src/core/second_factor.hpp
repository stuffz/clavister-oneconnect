#pragma once

#include <cctype>
#include <string>

// True for a field name or label that asks for a one-time code rather than
// the login password.
inline bool LooksLikeSecondFactor(std::string text)
{
    for (char &c : text)
    {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }

    for (const char *needle :
         {"otp", "token", "challenge", "secondary", "second", "one-time", "onetime", "verification",
          "authenticator", "passcode", "pin", "code", "response"})
    {
        if (text.find(needle) != std::string::npos)
        {
            return true;
        }
    }

    return false;
}
