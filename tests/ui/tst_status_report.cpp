#include "ui/status_report.hpp"

#include <QObject>
#include <QTest>

namespace
{
    constexpr pid_t ClientPid = 4242;
    constexpr pid_t OtherPid = 99;
    constexpr std::time_t Connected = 1765800000;
    constexpr std::time_t Expires = 1765843200;
    constexpr std::time_t Now = 1765800200;

    const char *const NotConnected =
        R"("profile":null,"gateway":null,"interface":null,)"
        R"("connected_at":null,"expires_at":null,"seconds_left":null})";

    SessionState SampleState()
    {
        SessionState state;
        state.pid = ClientPid;
        state.profile = "Work";
        state.gateway = "vpn.example.com";
        state.interfaceName = "tun0";
        state.connected = Connected;
        state.expires = Expires;
        return state;
    }

    LockHolder Free()
    {
        return LockHolder{LockState::Free, 0};
    }

    LockHolder HeldBy(pid_t pid)
    {
        return LockHolder{LockState::Held, pid};
    }

    class TestStatusReport : public QObject
    {
        Q_OBJECT

    private Q_SLOTS:
        void reportsNothingRunning();
        void ignoresAFileNobodyHolds();
        void reportsTheConnection();
        void reportsNoExpiryAsNull();
        void reportsAdHocProfileAsNull();
        void neverCountsBelowZero();
        void reportsAnotherHolder();
        void reportsAHolderWithoutPid();
        void escapesStrings();
        void namesTheServedProfileFirst();
    };

    void TestStatusReport::reportsNothingRunning()
    {
        QCOMPARE(StatusReport::Json(std::nullopt, Free(), Now),
                 std::string(R"({"connected":false,"lock_held":false,"pid":null,)") + NotConnected);
    }

    // A client killed with SIGKILL leaves its file; the lock went with it.
    void TestStatusReport::ignoresAFileNobodyHolds()
    {
        QCOMPARE(StatusReport::Json(SampleState(), Free(), Now),
                 std::string(R"({"connected":false,"lock_held":false,"pid":null,)") + NotConnected);
    }

    void TestStatusReport::reportsTheConnection()
    {
        QCOMPARE(StatusReport::Json(SampleState(), HeldBy(ClientPid), Now),
                 std::string(R"({"connected":true,"lock_held":true,"pid":4242,)"
                             R"("profile":"Work","gateway":"vpn.example.com",)"
                             R"("interface":"tun0","connected_at":1765800000,)"
                             R"("expires_at":1765843200,"seconds_left":43000})"));
    }

    void TestStatusReport::reportsNoExpiryAsNull()
    {
        SessionState state = SampleState();
        state.expires = 0;

        const std::string json = StatusReport::Json(state, HeldBy(ClientPid), Now);
        QVERIFY(json.find(R"("expires_at":null,"seconds_left":null})") != std::string::npos);
    }

    void TestStatusReport::reportsAdHocProfileAsNull()
    {
        SessionState state = SampleState();
        state.profile.clear();

        const std::string json = StatusReport::Json(state, HeldBy(ClientPid), Now);
        QVERIFY(json.find(R"("profile":null,)") != std::string::npos);
    }

    void TestStatusReport::neverCountsBelowZero()
    {
        const std::string json = StatusReport::Json(SampleState(), HeldBy(ClientPid), Expires + 5);
        QVERIFY(json.find(R"("seconds_left":0})") != std::string::npos);
    }

    // The GUI holds the same lock but writes no file.
    void TestStatusReport::reportsAnotherHolder()
    {
        const std::string expected =
            std::string(R"({"connected":false,"lock_held":true,"pid":99,)") + NotConnected;

        QCOMPARE(StatusReport::Json(SampleState(), HeldBy(OtherPid), Now), expected);
        QCOMPARE(StatusReport::Json(std::nullopt, HeldBy(OtherPid), Now), expected);
    }

    void TestStatusReport::reportsAHolderWithoutPid()
    {
        QCOMPARE(StatusReport::Json(SampleState(), HeldBy(0), Now),
                 std::string(R"({"connected":false,"lock_held":true,"pid":null,)") + NotConnected);
    }

    void TestStatusReport::escapesStrings()
    {
        SessionState state = SampleState();
        state.profile = "a\"b\\c\td";

        const std::string json = StatusReport::Json(state, HeldBy(ClientPid), Now);
        const std::string escaped = R"json("profile":"a\"b\\c\u0009d")json";
        QVERIFY(json.find(escaped) != std::string::npos);
    }

    // --serve's status says what a connect would log in to, connected or not,
    // so a client can show the user name a password manager matches on.
    void TestStatusReport::namesTheServedProfileFirst()
    {
        QCOMPARE(
            StatusReport::WithServing(ServedProfile{"Work", "vpn.example.com", "a\"b"},
                                      R"({"connected":false})"),
            std::string(
                R"json({"serving":{"profile":"Work","gateway":"vpn.example.com","user":"a\"b"},"connected":false})json"));
    }
} // namespace

QTEST_GUILESS_MAIN(TestStatusReport)
#include "tst_status_report.moc"
