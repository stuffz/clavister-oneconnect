#include "core/duration.hpp"

#include <QObject>
#include <QTest>

namespace
{
    class TestDuration : public QObject
    {
        Q_OBJECT

    private Q_SLOTS:
        void readsHours();
        void readsMinutes();
        void readsSeconds();
        void readsBareSecondsWithoutUnit();
        void rejectsMalformedText();
        void rejectsZero();
        void rejectsHugeValues();
    };

    void TestDuration::readsHours()
    {
        QCOMPARE(ParseDuration("12h"), std::optional<std::chrono::seconds>(43200));
    }

    void TestDuration::readsMinutes()
    {
        QCOMPARE(ParseDuration("30m"), std::optional<std::chrono::seconds>(1800));
    }

    void TestDuration::readsSeconds()
    {
        QCOMPARE(ParseDuration("45s"), std::optional<std::chrono::seconds>(45));
    }

    void TestDuration::readsBareSecondsWithoutUnit()
    {
        QCOMPARE(ParseDuration("90"), std::optional<std::chrono::seconds>(90));
    }

    void TestDuration::rejectsMalformedText()
    {
        for (const char *text : {"", "h", "-1h", "12x", "1h30m", " 12h", "12h ", "1.5h"})
        {
            QVERIFY2(!ParseDuration(text).has_value(), text);
        }
    }

    void TestDuration::rejectsZero()
    {
        QVERIFY(!ParseDuration("0h").has_value());
    }

    void TestDuration::rejectsHugeValues()
    {
        QVERIFY(!ParseDuration("4294967296").has_value());
        QVERIFY(!ParseDuration("1193047h").has_value());
        QVERIFY(!ParseDuration("99999999999999999999999h").has_value());
        QCOMPARE(ParseDuration("4294967295"), std::optional<std::chrono::seconds>(4294967295));
    }
} // namespace

QTEST_GUILESS_MAIN(TestDuration)
#include "tst_duration.moc"
