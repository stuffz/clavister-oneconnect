#include "core/serve_protocol.hpp"

#include <string>

#include <QObject>
#include <QTest>

namespace
{
    class TestServeProtocol : public QObject
    {
        Q_OBJECT

    private Q_SLOTS:
        void statusIsOneLine()
        {
            ServeRequest request;
            QCOMPARE(ServeProtocol::Parse("status\n", request), ParseState::Complete);
            QCOMPARE(request.verb, ServeVerb::Status);
        }

        void disconnectIsOneLine()
        {
            ServeRequest request;
            QCOMPARE(ServeProtocol::Parse("disconnect\r\n", request), ParseState::Complete);
            QCOMPARE(request.verb, ServeVerb::Disconnect);
        }

        void connectCarriesPasswordThenCode()
        {
            ServeRequest request;
            QCOMPARE(ServeProtocol::Parse("connect\ncorrect horse\n123456\n", request),
                     ParseState::Complete);
            QCOMPARE(request.verb, ServeVerb::Connect);
            QCOMPARE(request.password, std::string("correct horse"));
            QCOMPARE(request.oneTimeCode, std::string("123456"));
        }

        void connectWaitsForBothLines()
        {
            ServeRequest request;
            QCOMPARE(ServeProtocol::Parse("connect\n", request), ParseState::Incomplete);
            QCOMPARE(ServeProtocol::Parse("connect\ncorrect horse\n", request),
                     ParseState::Incomplete);
            QCOMPARE(ServeProtocol::Parse("connect\ncorrect horse\n1234", request),
                     ParseState::Incomplete);
        }

        void aLineWithoutItsNewlineIsNotARequestYet()
        {
            ServeRequest request;
            QCOMPARE(ServeProtocol::Parse("stat", request), ParseState::Incomplete);
            QCOMPARE(ServeProtocol::Parse("", request), ParseState::Incomplete);
        }

        void anEmptyCredentialIsInvalid()
        {
            ServeRequest request;
            QCOMPARE(ServeProtocol::Parse("connect\n\n123456\n", request), ParseState::Invalid);
            QCOMPARE(ServeProtocol::Parse("connect\ncorrect horse\n\r\n", request),
                     ParseState::Invalid);
        }

        void anUnknownVerbIsInvalid()
        {
            ServeRequest request;
            QCOMPARE(ServeProtocol::Parse("reboot\n", request), ParseState::Invalid);
            QCOMPARE(ServeProtocol::Parse("Status\n", request), ParseState::Invalid);
        }

        // A client that never sends a newline must not grow the buffer forever.
        void anOverlongRequestIsInvalid()
        {
            ServeRequest request;
            const std::string flood(ServeProtocol::MaxRequestBytes + 1, 'a');
            QCOMPARE(ServeProtocol::Parse(flood, request), ParseState::Invalid);
        }

        void childEventsParse()
        {
            const auto connected = ServeProtocol::ParseChildEvent("connected");
            QVERIFY(connected.has_value());
            QCOMPARE(connected.value_or(ChildEvent{}).kind, ChildEventKind::Connected);

            const auto refused = ServeProtocol::ParseChildEvent("failed password_refused");
            QVERIFY(refused.has_value());
            QCOMPARE(refused.value_or(ChildEvent{}).kind, ChildEventKind::Failed);
            QCOMPARE(refused.value_or(ChildEvent{}).failure, LoginFailure::PasswordRefused);

            const auto code = ServeProtocol::ParseChildEvent("failed code_refused");
            QVERIFY(code.has_value());
            QCOMPARE(code.value_or(ChildEvent{}).failure, LoginFailure::CodeRefused);

            QVERIFY(!ServeProtocol::ParseChildEvent("failed").has_value());
            QVERIFY(!ServeProtocol::ParseChildEvent("failed nonsense").has_value());
            QVERIFY(!ServeProtocol::ParseChildEvent("hello").has_value());
        }

        void childEventsRoundTrip()
        {
            for (const LoginFailure failure :
                 {LoginFailure::PasswordRefused, LoginFailure::CodeRefused, LoginFailure::Other})
            {
                const auto parsed =
                    ServeProtocol::ParseChildEvent(ServeProtocol::FailedEvent(failure));
                QVERIFY(parsed.has_value());
                QCOMPARE(parsed.value_or(ChildEvent{}).failure, failure);
            }

            QCOMPARE(ServeProtocol::ParseChildEvent(ServeProtocol::ConnectedEvent())
                         .value_or(ChildEvent{})
                         .kind,
                     ChildEventKind::Connected);
        }

        // A gateway that checks each form asks for the code only once the
        // password passed, so a refusal after the code was asked for is the code's.
        void aRefusalIsClassifiedByWhatWasAskedFor()
        {
            QCOMPARE(ClassifyLoginFailure(LoginVerdict::Refused, CredentialUse{false, false}),
                     LoginFailure::Other);
            QCOMPARE(ClassifyLoginFailure(LoginVerdict::Refused, CredentialUse{true, false}),
                     LoginFailure::PasswordRefused);
            QCOMPARE(ClassifyLoginFailure(LoginVerdict::Refused, CredentialUse{true, true}),
                     LoginFailure::CodeRefused);
        }

        // A cancel, a network error or a failed tunnel says nothing about the
        // credentials, whichever were sent.
        void onlyARefusalBlamesTheCredentials()
        {
            QCOMPARE(ClassifyLoginFailure(LoginVerdict::NotRefused, CredentialUse{true, false}),
                     LoginFailure::Other);
            QCOMPARE(ClassifyLoginFailure(LoginVerdict::NotRefused, CredentialUse{true, true}),
                     LoginFailure::Other);
        }

        void endedEventsRoundTrip()
        {
            for (const SessionEnd end : {SessionEnd::Gateway, SessionEnd::Ttl})
            {
                const auto parsed = ServeProtocol::ParseChildEvent(ServeProtocol::EndedEvent(end));
                QVERIFY(parsed.has_value());
                QCOMPARE(parsed.value_or(ChildEvent{}).kind, ChildEventKind::Ended);
                QCOMPARE(parsed.value_or(ChildEvent{}).end, end);
            }

            QCOMPARE(ServeProtocol::EndedEvent(SessionEnd::Gateway), std::string("ended gateway"));
            QCOMPARE(ServeProtocol::EndedEvent(SessionEnd::Ttl), std::string("ended ttl"));
        }

        // Only the daemon knows a client died without a word; a client never says it.
        void lostIsNotAChildEvent()
        {
            QVERIFY(!ServeProtocol::ParseChildEvent("ended lost").has_value());
            QVERIFY(!ServeProtocol::ParseChildEvent("ended").has_value());
            QVERIFY(!ServeProtocol::ParseChildEvent("ended nonsense").has_value());
        }

        void statusNamesHowTheLastSessionEnded()
        {
            QCOMPARE(ServeProtocol::WithPhase(ServePhase::Idle, SessionEnd::Gateway,
                                              R"({"connected":false})"),
                     std::string(R"({"phase":"idle","ended":"gateway","connected":false})"));
            QCOMPARE(ServeProtocol::WithPhase(ServePhase::Idle, SessionEnd::Ttl, "{}"),
                     std::string(R"({"phase":"idle","ended":"ttl"})"));
            QCOMPARE(ServeProtocol::WithPhase(ServePhase::Idle, SessionEnd::Lost, "{}"),
                     std::string(R"({"phase":"idle","ended":"lost"})"));
        }

        void statusGetsThePhaseFirst()
        {
            QCOMPARE(ServeProtocol::WithPhase(ServePhase::Connecting, R"({"connected":false})"),
                     std::string(R"({"phase":"connecting","connected":false})"));
            QCOMPARE(ServeProtocol::WithPhase(ServePhase::Idle, "{}"),
                     std::string(R"({"phase":"idle"})"));
        }

        void repliesAreJsonLines()
        {
            QCOMPARE(ServeProtocol::Reply(ServeResult::Connected),
                     std::string("{\"result\":\"connected\"}\n"));
            QCOMPARE(ServeProtocol::Reply(ServeResult::Unavailable),
                     std::string("{\"result\":\"unavailable\"}\n"));
            QCOMPARE(ServeProtocol::FailedReply(LoginFailure::CodeRefused),
                     std::string("{\"result\":\"failed\",\"reason\":\"code_refused\"}\n"));
        }
    };
} // namespace

QTEST_GUILESS_MAIN(TestServeProtocol)
#include "tst_serve_protocol.moc"
