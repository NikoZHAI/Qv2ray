#define CATCH_CONFIG_MAIN
#include "catch.hpp"
#include "Common.hpp"
#include "components/plugins/QvPluginHost.hpp"
#include "core/connection/Serialization.hpp"

#include <QTemporaryDir>

namespace
{
    const auto pluginDir = qEnvironmentVariable("QV2RAY_TEST_PLUGIN_DIR", QV_TEST_PLUGIN_DIR);
    const QByteArray sampleLink = "vless://81798b79-794e-45fa-abe0-1ae17012c2ec@192.0.2.1:443?security=tls#local";
    const QByteArray sip008 = R"({"version":1,"servers":[{"remarks":"local","server":"192.0.2.2","server_port":8443,
                                   "method":"aes-256-gcm","password":"local-test"}]})";
}

TEST_CASE("AIO loads both built-in plugins exclusively from the requested directory")
{
    QvTestApplication app;
    QTemporaryDir profile;
    REQUIRE(profile.isValid());
    app.ConfigPath = profile.path() + "/";
    app.StartupArguments.noPlugins = false;
    SECTION("a clean profile can decode both subscription formats")
    {
        QvPluginHost host(nullptr, { pluginDir });
        REQUIRE(host.UsablePlugins().contains("qvplugin_builtin_protocol"));
        REQUIRE(host.UsablePlugins().contains("builtin_subscription_support"));
        const auto plugin = host.GetPlugin("builtin_subscription_support");
        REQUIRE(plugin);
        REQUIRE(QFileInfo(plugin->libraryPath).canonicalPath() == QDir(pluginDir).canonicalPath());
        const auto adapter = plugin->pluginInterface->GetSubscriptionAdapter();
        REQUIRE(adapter);
        for (const auto &type : { QString("simple_base64"), QString("sip008") })
        {
            const auto decoder = adapter->GetSubscriptionDecoder(type);
            REQUIRE(decoder);
            const auto decoded = decoder->DecodeData(type == "sip008" ? sip008 : sampleLink.toBase64());
            REQUIRE(decoded.links.size() == 1);
            QString alias, error;
            const auto nodes = ConvertConfigFromString(decoded.links.first(), &alias, &error);
            REQUIRE(error.isEmpty());
            REQUIRE(nodes.size() == 1);
            REQUIRE(alias == "local");
            const auto protocol = QJsonIO::GetValue(nodes.first().second, "outbounds", 0, "protocol").toString();
            REQUIRE(protocol == (type == "sip008" ? "shadowsocks" : "vless"));
        }
    }
    SECTION("an explicit disable persists")
    {
        GlobalConfig.pluginConfig.pluginStates["builtin_subscription_support"] = false;
        QvPluginHost host(nullptr, { pluginDir });
        REQUIRE(host.AllPlugins().contains("builtin_subscription_support"));
        REQUIRE_FALSE(host.UsablePlugins().contains("builtin_subscription_support"));
    }
}
