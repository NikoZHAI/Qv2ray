#define CATCH_CONFIG_RUNNER
#include "catch.hpp"
#include "base/models/QvSettingsObject.hpp"

using Qv2ray::base::config::Qv2rayConfig_Kernel;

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
