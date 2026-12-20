#include "ui/piped_prompter.hpp"

#include <initializer_list>
#include <sstream>
#include <streambuf>

#include <QObject>
#include <QTest>

namespace
{
    constexpr const char *Password = "correct horse";
    constexpr const char *OneTimeCode = "123456";

    std::string Lines(std::initializer_list<const char *> lines)
    {
        std::string text;
        for (const char *line : lines)
        {
            text += line;
            text += '\n';
        }
        return text;
    }

    PipedPrompter MakePrompter()
    {
        return PipedPrompter(PipedCredentials{Password, OneTimeCode});
    }

    std::optional<PipedCredentials> ReadFrom(const std::string &text)
    {
        std::istringstream input(text);
        return PipedPrompter::Read(input);
    }

    // A pipe the writer keeps open: asking it for more than was written
    // would block forever.
    class OpenPipe : public std::streambuf
    {
    public:
        explicit OpenPipe(std::string written) : text(std::move(written))
        {
            setg(text.data(), text.data(), text.data() + text.size());
        }

        bool AskedForMore() const
        {
            return askedForMore;
        }

    protected:
        int_type underflow() override
        {
            askedForMore = true;
            return traits_type::eof();
        }

    private:
        std::string text;
        bool askedForMore = false;
    };

    class TestPipedPrompter : public QObject
    {
        Q_OBJECT

    private Q_SLOTS:
        void readsPasswordThenCode();
        void readsWithoutTrailingNewline();
        void stopsAfterTwoLines();
        void stripsCarriageReturns();
        void refusesMissingCode();
        void refusesEmptyLines();
        void answersUsernameFromProfile();
        void answersPasswordField();
        void answersCodeSentAsText();
        void answersCodeByName();
        void answersCodeSentAsPassword();
        void sendsPasswordOnlyOnce();
        void sendsCodeOnlyOnce();
        void reportsWhatWasSent();
        void refusesFieldItCannotAnswer();
        void takesTheOnlyChoice();
        void refusesRealChoice();
    };

    void TestPipedPrompter::readsPasswordThenCode()
    {
        const PipedCredentials credentials =
            ReadFrom(Lines({Password, OneTimeCode})).value_or(PipedCredentials{});

        QCOMPARE(credentials.password, std::string(Password));
        QCOMPARE(credentials.oneTimeCode, std::string(OneTimeCode));
    }

    void TestPipedPrompter::readsWithoutTrailingNewline()
    {
        std::string text = Lines({Password});
        text += OneTimeCode;
        const PipedCredentials credentials = ReadFrom(text).value_or(PipedCredentials{});

        QCOMPARE(credentials.oneTimeCode, std::string(OneTimeCode));
    }

    void TestPipedPrompter::stopsAfterTwoLines()
    {
        OpenPipe pipe(Lines({Password, OneTimeCode}));
        std::istream input(&pipe);

        QVERIFY(PipedPrompter::Read(input).has_value());
        QVERIFY(!pipe.AskedForMore());
    }

    // A stray \r would be sent as part of the password and count toward a
    // lockout.
    void TestPipedPrompter::stripsCarriageReturns()
    {
        const PipedCredentials credentials =
            ReadFrom(std::string(Password) + "\r\n" + OneTimeCode + "\r\n")
                .value_or(PipedCredentials{});

        QCOMPARE(credentials.password, std::string(Password));
        QCOMPARE(credentials.oneTimeCode, std::string(OneTimeCode));
    }

    void TestPipedPrompter::refusesMissingCode()
    {
        QVERIFY(!ReadFrom(Lines({Password})).has_value());
        QVERIFY(!ReadFrom("").has_value());
    }

    void TestPipedPrompter::refusesEmptyLines()
    {
        QVERIFY(!ReadFrom(Lines({"", OneTimeCode})).has_value());
        QVERIFY(!ReadFrom(Lines({Password, ""})).has_value());
        QVERIFY(!ReadFrom(Lines({Password, "\r"})).has_value());
    }

    // The username field carries the profile's username as its suggestion.
    void TestPipedPrompter::answersUsernameFromProfile()
    {
        PipedPrompter prompter = MakePrompter();
        QCOMPARE(prompter.AskText("Username:", "username", false, "alice"),
                 std::optional<std::string>("alice"));
    }

    void TestPipedPrompter::answersPasswordField()
    {
        PipedPrompter prompter = MakePrompter();
        QCOMPARE(prompter.AskText("Password:", "password", true, ""),
                 std::optional<std::string>(Password));
    }

    // Clavister's third form: name 'otp', label 'OTP:', OC_FORM_OPT_TEXT.
    void TestPipedPrompter::answersCodeSentAsText()
    {
        PipedPrompter prompter = MakePrompter();
        QCOMPARE(prompter.AskText("OTP:", "otp", false, ""),
                 std::optional<std::string>(OneTimeCode));
    }

    // Labels are localised by the gateway; names are not.
    void TestPipedPrompter::answersCodeByName()
    {
        PipedPrompter prompter = MakePrompter();
        QCOMPARE(prompter.AskText("Engångskod:", "otp", false, ""),
                 std::optional<std::string>(OneTimeCode));
    }

    void TestPipedPrompter::answersCodeSentAsPassword()
    {
        PipedPrompter prompter = MakePrompter();
        QCOMPARE(prompter.AskText("Passcode:", "passcode", true, ""),
                 std::optional<std::string>(OneTimeCode));
    }

    // A gateway that asks again rejected it; resending risks a lockout.
    void TestPipedPrompter::sendsPasswordOnlyOnce()
    {
        PipedPrompter prompter = MakePrompter();
        QVERIFY(prompter.AskText("Password:", "password", true, "").has_value());
        QVERIFY(!prompter.AskText("Password:", "password", true, "").has_value());
    }

    void TestPipedPrompter::sendsCodeOnlyOnce()
    {
        PipedPrompter prompter = MakePrompter();
        QVERIFY(prompter.AskText("OTP:", "otp", false, "").has_value());
        QVERIFY(!prompter.AskText("OTP:", "otp", false, "").has_value());
    }

    // --serve tells a refused password from a refused code by what the
    // gateway asked for.
    void TestPipedPrompter::reportsWhatWasSent()
    {
        PipedPrompter prompter = MakePrompter();
        QVERIFY(!prompter.Used().passwordSent);
        QVERIFY(!prompter.Used().codeSent);

        QVERIFY(prompter.AskText("Username:", "username", false, "alice").has_value());
        QVERIFY(!prompter.Used().passwordSent);

        QVERIFY(prompter.AskText("Password:", "password", true, "").has_value());
        QVERIFY(prompter.Used().passwordSent);
        QVERIFY(!prompter.Used().codeSent);

        QVERIFY(prompter.AskText("OTP:", "otp", false, "").has_value());
        QVERIFY(prompter.Used().codeSent);
    }

    void TestPipedPrompter::refusesFieldItCannotAnswer()
    {
        PipedPrompter prompter = MakePrompter();
        QVERIFY(!prompter.AskText("Username:", "username", false, "").has_value());
        QVERIFY(!prompter.AskText("Domain:", "domain", false, "").has_value());
    }

    void TestPipedPrompter::takesTheOnlyChoice()
    {
        PipedPrompter prompter = MakePrompter();
        QCOMPARE(prompter.AskChoice("Group", {{"staff", "Staff"}}),
                 std::optional<std::string>("staff"));
    }

    void TestPipedPrompter::refusesRealChoice()
    {
        PipedPrompter prompter = MakePrompter();
        QVERIFY(!prompter.AskChoice("Group", {{"staff", "Staff"}, {"admin", "Admin"}}).has_value());
    }
} // namespace

QTEST_GUILESS_MAIN(TestPipedPrompter)
#include "tst_piped_prompter.moc"
