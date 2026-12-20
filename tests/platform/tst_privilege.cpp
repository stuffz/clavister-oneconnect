#include "platform/privilege.hpp"

#include <fstream>

#include <QObject>
#include <QTemporaryDir>
#include <QTest>

#include <unistd.h>

namespace
{
    // Root's in the build image, and reached through a root-owned link
    // (/bin -> usr/bin) on Arch.
    constexpr const char *RootFile = "/usr/bin/env";
    constexpr const char *RootFileThroughLink = "/bin/env";

    class TestPrivilege : public QObject
    {
        Q_OBJECT

    private Q_SLOTS:
        void initTestCase()
        {
            if (geteuid() == 0)
            {
                QSKIP("needs a non-root user, as the build container runs it");
            }
        }

        void acceptsAFileRootControls()
        {
            QVERIFY(Privilege::RootControlled(RootFile));
        }

        void followsLinksRootControls()
        {
            QVERIFY(Privilege::RootControlled(RootFileThroughLink));
        }

        void refusesAFileItsUserOwns()
        {
            const QTemporaryDir directory;
            const std::string path = directory.filePath("connections.yaml").toStdString();
            std::ofstream(path) << "version: 1\n";
            QVERIFY(!Privilege::RootControlled(path));
        }

        // The link resolves to a root file, but its user can point it
        // elsewhere after the check, and a login reads the path again.
        void refusesALinkItsUserCanRepoint()
        {
            const QTemporaryDir directory;
            const std::string link = directory.filePath("connections.yaml").toStdString();
            QCOMPARE(symlink(RootFile, link.c_str()), 0);
            QVERIFY(!Privilege::RootControlled(link));
        }

        void refusesARelativePath()
        {
            QVERIFY(!Privilege::RootControlled("usr/bin/env"));
        }

        void refusesAMissingFile()
        {
            QVERIFY(!Privilege::RootControlled("/usr/bin/no-such-file"));
        }

        void refusesAnEmptyPath()
        {
            QVERIFY(!Privilege::RootControlled(""));
        }

        void hasNoNetworkAdminWithoutAnAmbientCapability()
        {
            QVERIFY(!Privilege::HasNetworkAdmin());
        }
    };
} // namespace

QTEST_GUILESS_MAIN(TestPrivilege)

#include "tst_privilege.moc"
