#define CATCH_CONFIG_MAIN
#include "catch.hpp"
#include "Common.hpp"
#include "core/connection/Generation.hpp"
#include "core/connection/SubscriptionValidation.hpp"
#include "core/kernel/V2RayKernelInteractions.hpp"

TEST_CASE("Generated Shadowsocks 2022 credentials meet each cipher's requirements")
{
    QvTestApplication app;
    const auto shortKey = QString::fromLatin1(QByteArray(16, 'a').toBase64());
    const auto longKey = QString::fromLatin1(QByteArray(32, 'b').toBase64());
    const auto aes128 = QStringLiteral("2022-blake3-aes-128-gcm");
    const auto aes256 = QStringLiteral("2022-blake3-aes-256-gcm");
    const auto chacha = QStringLiteral("2022-blake3-chacha20-poly1305");
    QJsonArray accepted;
    const auto check = [&](const QString &method, const QString &password, bool valid) {
        ShadowSocksServerObject server;
        server.address = "127.0.0.1";
        server.port = 8443;
        server.method = method;
        server.password = password;
        const auto outbound = GenerateOutboundEntry("test", "shadowsocks", GenerateShadowSocksOUT({ server }), {});
        CONFIGROOT profile;
        profile["outbounds"] = QJsonArray{ outbound };
        const auto diagnostic = ValidateSubscriptionNode(profile);
        REQUIRE(diagnostic.isEmpty() == valid);
        if (valid)
            accepted.append(outbound);
        else if (!password.isEmpty())
            REQUIRE_FALSE(diagnostic.contains(password));
    };
    check(aes128, shortKey, true);
    check(aes128, shortKey + ":" + shortKey, true);
    check(aes256, longKey, true);
    check(aes256, longKey + ":" + longKey, true);
    check(chacha, longKey, true);
    check(aes128, longKey, false);
    check(aes256, shortKey, false);
    check(aes256, longKey + ":", false);
    check(chacha, longKey + ":" + longKey, false);
    check(chacha, longKey.left(longKey.size() - 1), false);
    check("2022-blake3-unsupported", longKey, false);
    check("aes-256-gcm", "", false);

    const auto xray = qEnvironmentVariable("QV2RAY_TEST_XRAY");
    if (!xray.isEmpty())
    {
        GlobalConfig.kernelConfig.SetKernelPath(xray);
        GlobalConfig.kernelConfig.SetAssetsPath(QFileInfo(xray).absolutePath());
        const auto errors = kernel::V2RayKernelInstance::ValidateSubscriptionOutbounds(accepted);
        REQUIRE(errors.size() == accepted.size());
        for (const auto &error : errors)
            REQUIRE(error.isEmpty());
    }
}

TEST_CASE("Generated HTTP and SOCKS profiles distinguish anonymous and incomplete authentication")
{
    QvTestApplication app;
    for (const auto *protocol : { "http", "socks" })
    {
        auto check = [&](bool authenticated, const QString &user, const QString &pass) {
            const auto settings = GenerateHTTPSOCKSOut("127.0.0.1", 8080, authenticated, user, pass);
            CONFIGROOT profile;
            profile["outbounds"] = QJsonArray{ GenerateOutboundEntry("test", protocol, settings, {}) };
            return ValidateSubscriptionNode(profile).isEmpty();
        };
        REQUIRE(check(false, "", ""));
        REQUIRE(check(true, "local", "test"));
        REQUIRE_FALSE(check(true, "", "test"));
        REQUIRE_FALSE(check(true, "local", ""));
        REQUIRE_FALSE(check(true, "", ""));
    }
}
