#include "platform/live_session.hpp"

#include <QObject>
#include <QTest>

namespace
{
    constexpr pid_t ClientPid = 4242;
    constexpr pid_t OtherPid = 99;
    constexpr uid_t Root = 0;
    constexpr uid_t User = 1000;

    SessionState SampleState()
    {
        SessionState state;
        state.pid = ClientPid;
        state.profile = "Work";
        state.gateway = "vpn.example.com";
        state.interfaceName = "tun0";
        return state;
    }

    LockHolder HeldBy(pid_t pid, uid_t uid)
    {
        LockHolder holder;
        holder.state = LockState::Held;
        holder.pid = pid;
        holder.uid = uid;
        return holder;
    }

    class TestLiveSession : public QObject
    {
        Q_OBJECT

    private Q_SLOTS:
        void liveWhileTheLockNamesTheFile();
        void staleWhenNobodyHoldsTheLock();
        void staleWhenAnotherPidHoldsIt();
        void disconnectsTheConsoleClient();
        void leavesTheGuiAlone();
        void leavesALoginInProgressAlone();
        void leavesAnUnprivilegedPidMatchAlone();
        void hasNothingToDisconnectWhenFree();
    };

    void TestLiveSession::liveWhileTheLockNamesTheFile()
    {
        QVERIFY(LiveSession(SampleState(), HeldBy(ClientPid, Root)).has_value());
    }

    // A client killed with SIGKILL leaves its file; the lock went with it.
    void TestLiveSession::staleWhenNobodyHoldsTheLock()
    {
        QVERIFY(!LiveSession(SampleState(), LockHolder{}).has_value());
    }

    void TestLiveSession::staleWhenAnotherPidHoldsIt()
    {
        QVERIFY(!LiveSession(SampleState(), HeldBy(OtherPid, Root)).has_value());
        QVERIFY(!LiveSession(SampleState(), HeldBy(0, Root)).has_value());
    }

    void TestLiveSession::disconnectsTheConsoleClient()
    {
        QCOMPARE(DisconnectTarget(SampleState(), HeldBy(ClientPid, Root)),
                 std::optional<pid_t>(ClientPid));
    }

    // The GUI holds the same lock as your own user and writes no file.
    void TestLiveSession::leavesTheGuiAlone()
    {
        QVERIFY(!DisconnectTarget(std::nullopt, HeldBy(OtherPid, User)).has_value());
    }

    // A console client writes its file only once the tunnel is up.
    void TestLiveSession::leavesALoginInProgressAlone()
    {
        QVERIFY(!DisconnectTarget(std::nullopt, HeldBy(ClientPid, Root)).has_value());
    }

    // A stale file whose pid was reused by an unprivileged lock holder.
    void TestLiveSession::leavesAnUnprivilegedPidMatchAlone()
    {
        QVERIFY(!DisconnectTarget(SampleState(), HeldBy(ClientPid, User)).has_value());
    }

    void TestLiveSession::hasNothingToDisconnectWhenFree()
    {
        QVERIFY(!DisconnectTarget(std::nullopt, LockHolder{}).has_value());
    }
} // namespace

QTEST_GUILESS_MAIN(TestLiveSession)
#include "tst_live_session.moc"
