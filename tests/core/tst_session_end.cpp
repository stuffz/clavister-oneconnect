#include "core/session_end.hpp"

#include <QObject>
#include <QTest>

namespace
{
    class TestSessionEnd : public QObject
    {
        Q_OBJECT

    private Q_SLOTS:
        void a403ToTheReconnectEndsTheSession()
        {
            QVERIFY(
                IsResumeRefusal("Got inappropriate HTTP CONNECT response: HTTP/1.1 403 Forbidden"));
        }

        // gettext translates openconnect's words, never the gateway's status line.
        void theStatusLineCountsNotTheWordsAroundIt()
        {
            QVERIFY(IsResumeRefusal("Respuesta HTTP CONNECT inapropiada: HTTP/1.1 403 Forbidden"));
        }

        void otherFailuresAreLeftToReconnect()
        {
            QVERIFY(!IsResumeRefusal(
                "Got inappropriate HTTP CONNECT response: HTTP/1.1 500 Internal Server Error"));
            QVERIFY(!IsResumeRefusal("VPN service unavailable; reason: <unknown>"));
            QVERIFY(!IsResumeRefusal(
                "Read error on SSL session: The TLS connection was non-properly terminated."));
            QVERIFY(!IsResumeRefusal("Failed to connect to host 192.0.2.1"));
        }
    };
} // namespace

QTEST_GUILESS_MAIN(TestSessionEnd)

#include "tst_session_end.moc"
