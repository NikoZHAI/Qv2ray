#define CATCH_CONFIG_RUNNER
#include "catch.hpp"
#include "base/models/QvSettingsObject.hpp"
#include "core/kernel/KernelProfile.hpp"
#include "components/geosite/QvGeositeReader.hpp"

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

TEST_CASE("Routing suggestions parse GeoIP and GeoSite separately and discard invalid caches")
{
    QTemporaryDir dir;
    REQUIRE(dir.isValid());
    const auto write = [](const QString &path, const QByteArray &bytes) {
        QFile file(path);
        REQUIRE(file.open(QIODevice::WriteOnly | QIODevice::Truncate));
        REQUIRE(file.write(bytes) == bytes.size());
    };
    const auto ip = dir.filePath("geoip.dat");
    const auto domain = dir.filePath("geosite.dat");
    // GeoIPList with a US CIDR (192.0.2.0/24), and a separate GeoSiteList.
    write(ip, QByteArray::fromHex("0a0e0a02555312080a04c00002001018"));
    write(domain, QByteArray::fromHex("0a040a02434e"));
    REQUIRE(ReadGeoIPFromFile(ip) == QStringList({ "us" }));
    REQUIRE(ReadGeoSiteFromFile(domain) == QStringList({ "cn" }));
    write(ip, QByteArray::fromHex("0a0e0a025553"));
    REQUIRE(ReadGeoIPFromFile(ip).isEmpty());
    write(ip, QByteArray::fromHex("0a040a024445"));
    REQUIRE(ReadGeoIPFromFile(ip) == QStringList({ "de" }));
    REQUIRE(QFile::remove(domain));
    REQUIRE(ReadGeoSiteFromFile(domain).isEmpty());

    const auto core = qEnvironmentVariable("QV2RAY_TEST_XRAY");
    if (!core.isEmpty())
    {
        const auto assets = QFileInfo(core).absoluteDir();
        REQUIRE(ReadGeoIPFromFile(assets.filePath("geoip.dat")).contains("cn"));
        REQUIRE(ReadGeoSiteFromFile(assets.filePath("geosite.dat")).contains("cn"));
    }
}
