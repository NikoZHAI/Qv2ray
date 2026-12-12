#define CATCH_CONFIG_RUNNER
#include "catch.hpp"
#include "base/models/QvSettingsObject.hpp"
#include "core/kernel/KernelProfile.hpp"

using Qv2ray::base::config::Qv2rayConfig_Kernel;
using namespace Qv2ray::core::kernel;

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    return Catch::Session().run(argc, argv);
}

TEST_CASE("AIO resolves empty and historical managed core settings from its own bundle")
{
    REQUIRE(IsQvAio());
    const auto assets = QDir::cleanPath(QCoreApplication::applicationDirPath() + "/../Resources/vcore");
    for (const QString &value : { QString(), QString(""), QString("  "), QString("@bundled") })
    {
        Qv2rayConfig_Kernel kernel;
        kernel.loadJson(QJsonObject{{"v2CorePath_macx", value}, {"v2AssetsPath_macx", value}});
        REQUIRE(kernel.KernelPath() == assets + "/xray");
        REQUIRE(kernel.AssetsPath() == assets);
    }

    Qv2rayConfig_Kernel kernel;
    kernel.loadJson(QJsonObject{});
    REQUIRE(kernel.KernelPath() == assets + "/xray");
    REQUIRE(kernel.AssetsPath() == assets);
    kernel.SetKernelPath("/opt/custom/v2ray");
    kernel.SetAssetsPath("/opt/custom/data");
    kernel.SetKernelPath("");
    REQUIRE(kernel.KernelPath() == assets + "/xray");
    REQUIRE(kernel.AssetsPath() == "/opt/custom/data");
    kernel.SetKernelPath("/opt/custom/v2ray");
    kernel.SetAssetsPath("");
    REQUIRE(kernel.KernelPath() == "/opt/custom/v2ray");
    Qv2rayConfig_Kernel restored;
    restored.loadJson(kernel.toJson());
    REQUIRE(restored.KernelPath() == "/opt/custom/v2ray");
    REQUIRE(restored.AssetsPath() == assets);
}

TEST_CASE("AIO restricts only the active stream features of a known core")
{
    const auto bundled = ConfiguredStreamSupport(Qv2rayConfig_Kernel{}.KernelPath());
    REQUIRE(bundled == StreamSupport::ModernXray);
    REQUIRE(ConfiguredStreamSupport("/opt/custom/xray") == StreamSupport::Unspecified);
    for (const auto network : { "tcp", "raw", "ws", "grpc", "kcp", "xhttp", "httpupgrade" })
        REQUIRE(StreamSettingsError(bundled, network, "tls").isEmpty());
    for (const auto network : { "http", "h2", "quic", "domainsocket", "ds" })
    {
        REQUIRE(StreamSettingsError(bundled, network).contains(network));
        REQUIRE(StreamSettingsError(StreamSupport::Unspecified, network).isEmpty());
        REQUIRE(StreamSettingsError(StreamSupport::LegacyV2Ray, network).isEmpty());
    }
    REQUIRE_FALSE(StreamSettingsError(StreamSupport::LegacyV2Ray, "grpc").isEmpty());
    REQUIRE_FALSE(StreamSettingsError(bundled, "tcp", "XTLS").isEmpty());
    REQUIRE(StreamSettingsError(bundled, "tcp", "tls", true).contains("allowInsecure"));
    REQUIRE(StreamSettingsError(bundled, "tcp", "none", true).isEmpty());
    REQUIRE(StreamSettingsError(bundled, "raw", "reality").isEmpty());
    const QJsonObject entry{ { "streamSettings", QJsonObject{ { "network", "http" } } } };
    for (const auto section : { "inbounds", "outbounds" })
    {
        const QJsonObject root{ { section, QJsonArray{ QJsonObject{}, entry } } };
        REQUIRE(ConfigStreamError(bundled, root).contains("http"));
        REQUIRE(ConfigStreamError(StreamSupport::Unspecified, root).isEmpty());
    }
}
