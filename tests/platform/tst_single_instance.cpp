#include "platform/single_instance.hpp"

#include <stdexcept>

#include <QObject>
#include <QTest>

#include <unistd.h>

namespace
{
    // A web UI polls --status every few seconds; more queries than the
    // listen backlog holds must all still name the holder.
    constexpr int QueryBurst = 20;

    std::string UniqueName(const char *test)
    {
        return std::string("clavister-oneconnect-test-") + test + "-" + std::to_string(getpid());
    }

    class TestSingleInstance : public QObject
    {
        Q_OBJECT

    private Q_SLOTS:
        void queryFindsNoHolderWhenFree();
        void queryNamesTheHolder();
        void staysAnswerableAfterManyQueries();
        void answersASecondInstance();
        void releasesWithTheAnswerer();
        void refusesToAnswerWithoutTheLock();
        void survivesAPeerThatLeft();
    };

    void TestSingleInstance::queryFindsNoHolderWhenFree()
    {
        const LockHolder holder = SingleInstanceLock::Query(UniqueName("free"));
        QVERIFY(holder.state == LockState::Free);
    }

    void TestSingleInstance::queryNamesTheHolder()
    {
        const std::string name = UniqueName("held");
        SingleInstanceLock lock;
        QVERIFY(lock.Acquire(name) == SingleInstanceLock::Result::Acquired);

        const LockHolder holder = SingleInstanceLock::Query(name);
        QVERIFY(holder.state == LockState::Held);
        QCOMPARE(holder.pid, getpid());
        QCOMPARE(holder.uid, getuid());
    }

    void TestSingleInstance::staysAnswerableAfterManyQueries()
    {
        const std::string name = UniqueName("burst");
        SingleInstanceLock lock;
        QVERIFY(lock.Acquire(name) == SingleInstanceLock::Result::Acquired);
        lock.StartAnswering();

        for (int query = 0; query < QueryBurst; ++query)
        {
            const LockHolder holder = SingleInstanceLock::Query(name);
            QVERIFY(holder.state == LockState::Held);
            QCOMPARE(holder.pid, getpid());
        }
    }

    // The answerer is another process, but it must name the lock's owner.
    void TestSingleInstance::answersASecondInstance()
    {
        const std::string name = UniqueName("second");
        SingleInstanceLock lock;
        QVERIFY(lock.Acquire(name) == SingleInstanceLock::Result::Acquired);
        lock.StartAnswering();

        SingleInstanceLock second;
        QVERIFY(second.Acquire(name) == SingleInstanceLock::Result::AlreadyRunning);
        QCOMPARE(second.HolderPid(), std::to_string(getpid()));
    }

    // The answerer holds a copy of the socket; the name stays taken until it
    // is gone.
    void TestSingleInstance::releasesWithTheAnswerer()
    {
        const std::string name = UniqueName("release");

        {
            SingleInstanceLock lock;
            QVERIFY(lock.Acquire(name) == SingleInstanceLock::Result::Acquired);
            lock.StartAnswering();
        }

        QVERIFY(SingleInstanceLock::Query(name).state == LockState::Free);
    }

    void TestSingleInstance::refusesToAnswerWithoutTheLock()
    {
        SingleInstanceLock lock;
        QVERIFY_THROWS_EXCEPTION(std::logic_error, lock.StartAnswering());
    }

    // Query() closes its socket without reading the answer. Writing to it
    // must not raise SIGPIPE, whose default action would kill the holder.
    void TestSingleInstance::survivesAPeerThatLeft()
    {
        const std::string name = UniqueName("left");
        SingleInstanceLock lock;
        QVERIFY(lock.Acquire(name) == SingleInstanceLock::Result::Acquired);

        QVERIFY(SingleInstanceLock::Query(name).state == LockState::Held);
        lock.ServePending();
    }
} // namespace

QTEST_GUILESS_MAIN(TestSingleInstance)
#include "tst_single_instance.moc"
