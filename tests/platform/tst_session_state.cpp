#include "platform/session_state.hpp"

#include <fstream>
#include <sstream>

#include <QObject>
#include <QTemporaryDir>
#include <QTest>

#include <sys/stat.h>
#include <unistd.h>

namespace
{
    SessionState SampleState()
    {
        SessionState state;
        state.pid = 4242;
        state.profile = "Work";
        state.gateway = "vpn.example.com";
        state.interfaceName = "tun0";
        state.connected = 1765800000;
        state.expires = 1765843200;
        return state;
    }

    std::string ReadFile(const std::string &path)
    {
        std::ifstream input(path);
        std::ostringstream content;
        content << input.rdbuf();
        return content.str();
    }

    bool Exists(const std::string &path)
    {
        struct stat info{};
        return lstat(path.c_str(), &info) == 0;
    }

    class TestSessionState : public QObject
    {
        Q_OBJECT

    private Q_SLOTS:
        void formatsOneKeyPerLine();
        void formatsNoExpiryAsZero();
        void dropsLineBreaksFromValues();
        void parsesWhatItFormats();
        void refusesIncompleteFile();
        void refusesNonNumericPid();
        void writesTheFile();
        void createsTheDirectory();
        void replacesAStaleFile();
        void followsNoLinkAtTheTemporaryFile();
        void removesTheFileWhenDone();
        void loadsNothingWhenMissing();
        void loadsNothingThroughALink();
        void loadsNothingFromAFifo();
    };

    void TestSessionState::formatsOneKeyPerLine()
    {
        QCOMPARE(SampleState().Format(), std::string("pid=4242\n"
                                                     "profile=Work\n"
                                                     "gateway=vpn.example.com\n"
                                                     "interface=tun0\n"
                                                     "connected=1765800000\n"
                                                     "expires=1765843200\n"));
    }

    void TestSessionState::formatsNoExpiryAsZero()
    {
        SessionState state = SampleState();
        state.expires = 0;
        QVERIFY(state.Format().find("\nexpires=0\n") != std::string::npos);
    }

    // The profile name comes from YAML and may hold anything.
    void TestSessionState::dropsLineBreaksFromValues()
    {
        SessionState state = SampleState();
        state.profile = "Work\nexpires=1\r";
        QVERIFY(state.Format().find("\nprofile=Workexpires=1\n") != std::string::npos);
    }

    void TestSessionState::parsesWhatItFormats()
    {
        const SessionState parsed =
            SessionState::Parse(SampleState().Format()).value_or(SessionState{});

        QCOMPARE(parsed.pid, SampleState().pid);
        QCOMPARE(parsed.profile, SampleState().profile);
        QCOMPARE(parsed.gateway, SampleState().gateway);
        QCOMPARE(parsed.interfaceName, SampleState().interfaceName);
        QCOMPARE(parsed.connected, SampleState().connected);
        QCOMPARE(parsed.expires, SampleState().expires);
    }

    void TestSessionState::refusesIncompleteFile()
    {
        QVERIFY(!SessionState::Parse("pid=4242\nprofile=Work\n").has_value());
        QVERIFY(!SessionState::Parse("").has_value());
    }

    void TestSessionState::refusesNonNumericPid()
    {
        std::string text = SampleState().Format();
        text.replace(0, std::string("pid=4242").size(), "pid=42x");
        QVERIFY(!SessionState::Parse(text).has_value());
    }

    void TestSessionState::writesTheFile()
    {
        QTemporaryDir dir;
        const std::string path = dir.filePath("session").toStdString();

        SessionStateFile file(path);
        QVERIFY2(file.Write(SampleState()), file.LastError().c_str());

        QCOMPARE(ReadFile(path), SampleState().Format());

        struct stat info{};
        QCOMPARE(stat(path.c_str(), &info), 0);
        QCOMPARE(info.st_mode & 0777U, 0644U);
    }

    // sudo passes on the caller's umask; a 0700 directory would hide the
    // file from every unprivileged --status.
    void TestSessionState::createsTheDirectory()
    {
        constexpr mode_t StrictUmask = 077;

        QTemporaryDir dir;
        const std::string directory = dir.filePath("run").toStdString();
        const std::string path = directory + "/session";

        const mode_t saved = umask(StrictUmask);
        SessionStateFile file(path);
        const bool written = file.Write(SampleState());
        umask(saved);

        QVERIFY2(written, file.LastError().c_str());
        QCOMPARE(ReadFile(path), SampleState().Format());

        struct stat info{};
        QCOMPARE(stat(directory.c_str(), &info), 0);
        QCOMPARE(info.st_mode & 0777U, 0755U);
    }

    void TestSessionState::replacesAStaleFile()
    {
        QTemporaryDir dir;
        const std::string path = dir.filePath("session").toStdString();
        std::ofstream(path) << "pid=1\n";

        SessionStateFile file(path);
        QVERIFY(file.Write(SampleState()));

        QCOMPARE(ReadFile(path), SampleState().Format());
    }

    // The directory may belong to the --serve user, and a link there must
    // not steer a later root write to some other file.
    void TestSessionState::followsNoLinkAtTheTemporaryFile()
    {
        QTemporaryDir dir;
        const std::string path = dir.filePath("session").toStdString();
        const std::string target = dir.filePath("target").toStdString();
        std::ofstream(target) << "untouched\n";
        QCOMPARE(symlink(target.c_str(), (path + ".tmp").c_str()), 0);

        SessionStateFile file(path);
        QVERIFY(file.Write(SampleState()));

        QCOMPARE(ReadFile(target), std::string("untouched\n"));
        QCOMPARE(ReadFile(path), SampleState().Format());
    }

    void TestSessionState::removesTheFileWhenDone()
    {
        QTemporaryDir dir;
        const std::string path = dir.filePath("session").toStdString();

        {
            SessionStateFile file(path);
            QVERIFY(file.Write(SampleState()));
            QVERIFY(Exists(path));
        }

        QVERIFY(!Exists(path));
        QVERIFY(!Exists(path + ".tmp"));
    }

    void TestSessionState::loadsNothingWhenMissing()
    {
        QTemporaryDir dir;
        QVERIFY(!SessionStateFile::Load(dir.filePath("session").toStdString()).has_value());
    }

    // Root's --status reads a directory that may be the --serve user's: a
    // link there must not point that read at another file.
    void TestSessionState::loadsNothingThroughALink()
    {
        QTemporaryDir dir;
        const std::string path = dir.filePath("session").toStdString();
        const std::string target = dir.filePath("elsewhere").toStdString();
        std::ofstream(target) << SampleState().Format();
        QCOMPARE(symlink(target.c_str(), path.c_str()), 0);

        QVERIFY(!SessionStateFile::Load(path).has_value());
    }

    // Opening a FIFO for reading waits for a writer, which never comes.
    void TestSessionState::loadsNothingFromAFifo()
    {
        QTemporaryDir dir;
        const std::string path = dir.filePath("session").toStdString();
        QCOMPARE(mkfifo(path.c_str(), 0600), 0);

        QVERIFY(!SessionStateFile::Load(path).has_value());
    }
} // namespace

QTEST_GUILESS_MAIN(TestSessionState)
#include "tst_session_state.moc"
