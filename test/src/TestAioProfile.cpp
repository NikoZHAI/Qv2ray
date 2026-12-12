#define CATCH_CONFIG_MAIN
#include "catch.hpp"
#include "platforms/macos/QvAio.hpp"
#include "platforms/macos/QvMacProxyReadback.hpp"
#include <QFile>
#include <QTemporaryDir>

static void put(const QDir &dir, const QString &name, const QByteArray &bytes)
{
    QFile file(dir.filePath(name));
    REQUIRE(file.open(QIODevice::WriteOnly));
    REQUIRE(file.write(bytes) == bytes.size());
}

TEST_CASE("Copy legacy profiles without taking over proxy settings")
{
    QTemporaryDir source, snapshot;
    QDir old(source.path()), copied(snapshot.path());
    REQUIRE(old.mkdir("connections"));
    put(old, "Qv2ray.conf", R"({"autoStartBehavior":1})");
    put(old, "routes.json", R"({"test-route":{}})");
    put(old, "groups.json", R"({"g":{"connections":["n"],"isSubscription":true,"routeConfigId":"test-route"}})");
    put(old, "connections.json", R"({"n":{"displayName":"test"}})");
    put(old, "connections/n.qv2ray.json", R"({"outbounds":[]})");
    CopyAioNodes(old, copied);
    REQUIRE(copied.exists("connections/n.qv2ray.json"));
    REQUIRE(copied.exists("groups.json"));
    REQUIRE(copied.exists("routes.json"));
    REQUIRE_FALSE(copied.exists("Qv2ray.conf"));
    put(copied, "connections/n.qv2ray.json", "{}");
    QFile original(old.filePath("connections/n.qv2ray.json"));
    REQUIRE(original.open(QIODevice::ReadOnly));
    REQUIRE(original.readAll() == R"({"outbounds":[]})");
}

TEST_CASE("Reject missing nodes during staged import")
{
    QTemporaryDir source, snapshot;
    QDir old(source.path());
    put(old, "groups.json", R"({"g":{"connections":["missing"]}})");
    put(old, "connections.json", "{}");
    REQUIRE_THROWS_AS(CopyAioNodes(old, QDir(snapshot.path())), QString);
}

TEST_CASE("Handover verifies empty and nonempty proxy settings using a private preference file")
{
    QTemporaryDir fixture;
    REQUIRE(fixture.isValid());
    const QDir dir(fixture.path());
    const QByteArray service = "<key>Interface</key><dict><key>Type</key><string>Ethernet</string>"
                               "<key>DeviceName</key><string>en0</string><key>Hardware</key><string>Ethernet</string></dict>";
    const QByteArray active = "<key>HTTPEnable</key><integer>1</integer>";
    put(dir, "preferences.plist", "<plist version=\"1.0\"><dict><key>NetworkServices</key><dict>"
        "<key>empty</key><dict>" + service + "<key>Proxies</key><dict/></dict>"
        "<key>active</key><dict>" + service + "<key>Proxies</key><dict>" + active + "</dict></dict>"
        "<key>no-proxies</key><dict>" + service + "</dict></dict></dict></plist>");

    auto path = dir.filePath("preferences.plist").toCFString();
    auto prefs = SCPreferencesCreate(nullptr, CFSTR("AIO test"), path);
    CFRelease(path);
    REQUIRE(prefs);
    auto empty = CFDictionaryCreateMutable(nullptr, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    auto saved = SCNetworkServiceCopy(prefs, CFSTR("active"));
    REQUIRE(saved);
    auto protocol = SCNetworkServiceCopyProtocol(saved, kSCNetworkProtocolTypeProxies);
    REQUIRE(protocol);
    auto enabled = SCNetworkProtocolGetConfiguration(protocol);
    REQUIRE(enabled);
    using Qv2ray::components::proxy::MatchesSavedProxyConfiguration;
    REQUIRE(MatchesSavedProxyConfiguration(prefs, CFSTR("empty"), empty));
    REQUIRE(MatchesSavedProxyConfiguration(prefs, CFSTR("active"), enabled));
    REQUIRE_FALSE(MatchesSavedProxyConfiguration(prefs, CFSTR("empty"), enabled));
    REQUIRE_FALSE(MatchesSavedProxyConfiguration(prefs, CFSTR("active"), empty));
    REQUIRE_FALSE(MatchesSavedProxyConfiguration(prefs, CFSTR("no-proxies"), empty));
    REQUIRE_FALSE(MatchesSavedProxyConfiguration(prefs, CFSTR("missing"), empty));
    CFRelease(protocol);
    CFRelease(saved);
    CFRelease(empty);
    CFRelease(prefs);
}
