#pragma once

enum class LoginFailure
{
    PasswordRefused,
    CodeRefused,
    Other
};

// Whether the gateway answered the login with 401 or 403, which openconnect
// reports as -EPERM. Not a cancel, a network error or a failed tunnel.
enum class LoginVerdict
{
    Refused,
    NotRefused
};

// Which of the piped credentials the gateway asked for.
struct CredentialUse
{
    bool passwordSent = false;
    bool codeSent = false;
};

// A gateway that checks each form as it arrives asks for the code only once
// the password passed (docs/CLAVISTER.md), so a code that was asked for means
// the refusal was the code's.
inline LoginFailure ClassifyLoginFailure(LoginVerdict verdict, CredentialUse use)
{
    if (verdict == LoginVerdict::NotRefused)
    {
        return LoginFailure::Other;
    }

    if (use.codeSent)
    {
        return LoginFailure::CodeRefused;
    }

    return use.passwordSent ? LoginFailure::PasswordRefused : LoginFailure::Other;
}
