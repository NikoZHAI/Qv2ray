#include "3rdparty/QJsonStruct/QJsonIO.hpp"
#include "Common.hpp"
#include "src/core/connection/Serialization.hpp"
#include <QProcess>
#define CATCH_CONFIG_MAIN
#include "catch.hpp"

SCENARIO("Test Parse VMess V2 url", "[ParseVMessV2]")
{
    QvTestApplication app;
    GIVEN("vmess+tcp")
    {
        QString _;
        const QString address = "42.255.255.254";
        const int alterId = 4;
        const QString uuid = "59f34e8c-f310-49b0-b240-11663e365601";
        const QString network = "tcp";
        const int port = 11451;
        const QString comment = "日本 VIP节点5 - 10Mbps带宽 苏州-日本 IPLC-CEN专线 游戏加速用 30倍流量比例 原生日本IP落地";

        WHEN("parse Qv2ray 2.5.0 generated uri")
        {
            const QString vmessString = "vmess://eyJhZGQiOiI0Mi4yNTUuMjU1LjI1NCIsImFpZCI6NCwiaWQiOiI1OWYzNGU4Yy1mMzEw"
                                        "LTQ5YjAtYjI0MC0xMTY2M2UzNjU2MDEiLCJuZXQiOiJ0Y3AiLCJwb3J0IjoxMTQ1MSwicHMiOiLm"
                                        "l6XmnKwgVklQ6IqC54K5NSAtIDEwTWJwc+W4puWuvSDoi4/lt54t5pel5pysIElQTEMtQ0VO5LiT"
                                        "57q/IOa4uOaIj+WKoOmAn+eUqCAzMOWAjea1gemHj+avlOS+iyDljp/nlJ/ml6XmnKxJUOiQveWc"
                                        "sCIsInRscyI6Im5vbmUiLCJ0eXBlIjoibm9uZSIsInYiOjJ9Cg==";

            QString commentParsed;
            const auto result = vmess::Deserialize(vmessString, &commentParsed, &_);
            INFO("Raw VMess: " << vmessString.toStdString());
            INFO("Parsed JSON: " << QJsonDocument(result).toJson().toStdString());

            const auto networkParsed = QJsonIO::GetValue(result, "outbounds", 0, "streamSettings", "network").toString();
            const auto addressParsed = QJsonIO::GetValue(result, "outbounds", 0, "settings", "vnext", 0, "address").toString();
            const auto portParsed = QJsonIO::GetValue(result, "outbounds", 0, "settings", "vnext", 0, "port").toInt();
            const auto idParsed = QJsonIO::GetValue(result, "outbounds", 0, "settings", "vnext", 0, "users", 0, "id").toString();
            const auto alterIdParsed = QJsonIO::GetValue(result, "outbounds", 0, "settings", "vnext", 0, "users", 0, "alterId").toInt();

            REQUIRE(commentParsed.toStdString() == comment.toStdString());
            REQUIRE(addressParsed.toStdString() == address.toStdString());
            REQUIRE(portParsed == port);
            REQUIRE(idParsed.toStdString() == uuid.toStdString());
            REQUIRE(alterIdParsed == alterId);
            REQUIRE(networkParsed.toStdString() == "");
        }
    }
}

SCENARIO("Test Parse VMess V1 url", "[ParseVMessV1]")
{
    QvTestApplication app;
    GIVEN("vmess+ws")
    {
        QString _;
        const QString address = "motherfucker.net";
        const int alterId = 0;
        const QString path = "/yaboviss";
        const QString network = "ws";
        const QString uuid = "40980939-f6bd-4b17-ad26-c2aed2f1b3fc";
        const QString comment = "good bye vmess v1";
        const int port = 8003;

        WHEN("parse all stringified vmess v1")
        {
            const QString vmessString = "vmess://eyJwcyI6Imdvb2QgYnllIHZtZXNzIHYxIiwiYWRkIjoibW90aGVyZnVja2VyLm5ldCIs"
                                        "InBvcnQiOiI4MDAzIiwiaWQiOiI0MDk4MDkzOS1mNmJkLTRiMTctYWQyNi1jMmFlZDJmMWIzZmMi"
                                        "LCJhaWQiOiIwIiwibmV0Ijoid3MiLCJ0eXBlIjoibm9uZSIsImhvc3QiOiIveWFib3Zpc3MiLCJ0"
                                        "bHMiOiIifQo=";

            QString commentParsed;
            const auto result = vmess::Deserialize(vmessString, &commentParsed, &_);
            INFO("Raw VMess: " << vmessString.toStdString());
            INFO("Parsed JSON: " << QJsonDocument(result).toJson().toStdString());

            const auto networkParsed = QJsonIO::GetValue(result, "outbounds", 0, "streamSettings", "network").toString();
            const auto addressParsed = QJsonIO::GetValue(result, "outbounds", 0, "settings", "vnext", 0, "address").toString();
            const auto portParsed = QJsonIO::GetValue(result, "outbounds", 0, "settings", "vnext", 0, "port").toInt();
            const auto idParsed = QJsonIO::GetValue(result, "outbounds", 0, "settings", "vnext", 0, "users", 0, "id").toString();
            const auto alterIdParsed = QJsonIO::GetValue(result, "outbounds", 0, "settings", "vnext", 0, "users", 0, "alterId").toInt();
            const auto typeParsed = QJsonIO::GetValue(result, "outbounds", 0, "streamSettings", "tcpSettings", "header", "type").toString();
            const auto tlsParsed = QJsonIO::GetValue(result, "outbounds", 0, "streamSettings", "security").toString();

            REQUIRE(commentParsed.toStdString() == comment.toStdString());
            REQUIRE(addressParsed.toStdString() == address.toStdString());
            REQUIRE(portParsed == port);
            REQUIRE(idParsed.toStdString() == uuid.toStdString());
            REQUIRE(alterIdParsed == alterId);
            REQUIRE(networkParsed.toStdString() == network.toStdString());
        }
    }
}

TEST_CASE("VMess share links preserve transport and TLS choices")
{
    QvTestApplication app;
    QString alias, error;
    const auto outStream = [](const CONFIGROOT &root) { return QJsonIO::GetValue(root, "outbounds", 0, "streamSettings").toObject(); };
    QJsonObject input{ { "v", 2 }, { "add", "192.0.2.1" }, { "port", 443 }, { "id", "81798b79-794e-45fa-abe0-1ae17012c2ec" },
                       { "net", "xhttp" }, { "tls", "tls" }, { "sni", "origin.example" }, { "host", "edge.example" }, { "fp", "chrome" },
                       { "path", "/test%2Fpath" }, { "mode", "packet-up" }, { "extra", QJsonObject{ { "noGRPCHeader", true } } },
                       { "alpn", "h2,http/1.1" }, { "scy", "auto" }, { "alterId", "0" } };
    const auto link = [&] { return "vmess://" + QString::fromLatin1(QJsonDocument(input).toJson(QJsonDocument::Compact).toBase64()); };
    const auto result = vmess::Deserialize(link(), &alias, &error);
    REQUIRE(error.isEmpty());
    const auto stream = outStream(result);
    REQUIRE(stream.value("network").toString() == "xhttp");
    const auto tls = stream.value("tlsSettings").toObject();
    REQUIRE(tls.value("serverName").toString() == "origin.example");
    REQUIRE(tls.value("fingerprint").toString() == "chrome");
    REQUIRE(tls.value("alpn").toArray().count() == 2);
    REQUIRE(stream.value("xhttpSettings").toObject().value("host").toString() == "edge.example");
    REQUIRE(stream.value("xhttpSettings").toObject().value("extra") == input.value("extra"));

    const auto server = VMessServerObject::fromJson(QJsonIO::GetValue(result, "outbounds", 0, "settings", "vnext", 0));
    const auto model = StreamSettingsObject::fromJson(stream);
    const auto encoded = vmess::Serialize(model, server, "test");
    const auto encodedNew = vmess_new::Serialize(model, server, "test");
    REQUIRE(outStream(vmess::Deserialize(encoded, &alias, &error)) == stream);
    REQUIRE(outStream(vmess_new::Deserialize(encodedNew, &alias, &error)) == stream);

    input["net"] = "raw";
    input["alterId"] = "4";
    const auto raw = vmess::Deserialize(link(), &alias, &error);
    REQUIRE(outStream(raw).value("network").toString() == "raw");
    REQUIRE(QJsonIO::GetValue(raw, "outbounds", 0, "settings", "vnext", 0, "users", 0, "alterId").toInt() == 4);
    input["net"] = "unknown";
    REQUIRE(ConvertConfigFromString(link(), &alias, &error).isEmpty());
    REQUIRE_FALSE(error.isEmpty());
    input["net"] = "tcp";
    input["tls"] = "unknown";
    REQUIRE(ConvertConfigFromString(link(), &alias, &error).isEmpty());
    REQUIRE_FALSE(error.isEmpty());
}

TEST_CASE("Both VMess link formats preserve the effective WebSocket Host, SNI and escaped path independently")
{
    QvTestApplication app;
    const auto source = QJsonDocument::fromJson(R"({
        "outbounds":[{"protocol":"vmess","settings":{"vnext":[{"address":"192.0.2.1","port":443,
            "users":[{"id":"81798b79-794e-45fa-abe0-1ae17012c2ec","security":"auto"}]}]},
            "streamSettings":{"network":"ws","security":"tls","tlsSettings":{"serverName":"origin.example"}}}]
    })").object();
    const QString path = "/a%2Fb?ed=512&name=x+y";
    for (bool legacy : { false, true })
    {
        GlobalConfig.uiConfig.useOldShareLinkFormat = legacy;
        for (const auto &key : { QString("direct"), QString("host"), QString("Host"), QString("hOsT"), QString("both") })
        {
            INFO("legacy = " << legacy << " field = " << key.toStdString());
            CONFIGROOT root(source);
            QJsonObject headers{ { "X-Keep", "original" } };
            QJsonObject ws{ { "path", path } };
            if (key == "direct" || key == "both")
                ws["host"] = "edge.example:8443";
            if (key != "direct")
                headers[key == "both" ? "Host" : key] = "edge.example:8443";
            ws["headers"] = headers;
            QJsonIO::SetValue(root, ws, "outbounds", 0, "streamSettings", "wsSettings");
            QString alias, error;
            const auto link = ConvertConfigToString("example", "test", root, true, &error);
            REQUIRE(error.isEmpty());
            REQUIRE(link.startsWith("vmess://"));
            const auto parsed = ConvertConfigFromString(link, &alias, &error);
            REQUIRE(error.isEmpty());
            REQUIRE(parsed.size() == 1);
            const auto stream = QJsonIO::GetValue(parsed.first().second, "outbounds", 0, "streamSettings").toObject();
            const auto saved = stream.value("wsSettings").toObject();
            REQUIRE(WebSocketHost::read(saved).value == "edge.example:8443");
            REQUIRE(saved.value("path").toString() == path);
            REQUIRE(stream.value("tlsSettings").toObject().value("serverName").toString() == "origin.example");
            auto outbound = root.value("outbounds").toArray().first().toObject();
            MergeWebSocketHosts(outbound);
            const auto merged = QJsonIO::GetValue(outbound, "streamSettings", "wsSettings").toObject();
            REQUIRE(WebSocketHost::read(merged).value == "edge.example:8443");
            REQUIRE(merged.value("headers").toObject().value("X-Keep").toString() == "original");
            if (key == "both")
                REQUIRE_FALSE(merged.value("headers").toObject().contains("Host"));
        }
        CONFIGROOT noSNI(source);
        QJsonIO::SetValue(noSNI, QString(), "outbounds", 0, "streamSettings", "tlsSettings", "serverName");
        QJsonIO::SetValue(noSNI, "edge.example:8443", "outbounds", 0, "streamSettings", "wsSettings", "host");
        QString name, noSniError;
        const auto savedLink = ConvertConfigToString("no-sni", "test", noSNI);
        if (legacy)
        {
            const auto payload = QJsonDocument::fromJson(QByteArray::fromBase64(savedLink.mid(8).toLatin1())).object();
            REQUIRE(payload.value("sni").isString());
            REQUIRE(payload.value("sni").toString().isEmpty());
        }
        const auto restored = ConvertConfigFromString(savedLink, &name, &noSniError);
        REQUIRE(restored.size() == 1);
        REQUIRE(QJsonIO::GetValue(restored.first().second, "outbounds", 0, "streamSettings", "tlsSettings", "serverName").toString().isEmpty());
        CONFIGROOT bad(source);
        const QJsonObject conflict{ { "host", "edge.example" }, { "headers", QJsonObject{ { "hOSt", "other.example" } } } };
        QJsonIO::SetValue(bad, conflict, "outbounds", 0, "streamSettings", "wsSettings");
        QString error;
        REQUIRE(ConvertConfigToString("example", "test", bad, true, &error).isEmpty());
        REQUIRE(error.contains("WebSocket Host"));
    }
}

TEST_CASE("Only legacy WebSocket TLS links with omitted SNI inherit a DNS Host")
{
    QvTestApplication app;
    QJsonObject input{ { "v", 2 }, { "add", "127.0.0.1" }, { "port", 443 }, { "id", "81798b79-794e-45fa-abe0-1ae17012c2ec" },
                       { "net", "ws" }, { "tls", "tls" }, { "path", "/example" }, { "scy", "auto" } };
    QJsonArray handshakes;
    const auto check = [&](const QString &host, const QString &expected, bool handshake = false) {
        INFO(host.toStdString());
        input["host"] = host;
        const auto link = "vmess://" + QString::fromLatin1(QJsonDocument(input).toJson(QJsonDocument::Compact).toBase64());
        QString name, error;
        const auto parsed = ConvertConfigFromString(link, &name, &error);
        REQUIRE(error.isEmpty());
        REQUIRE(parsed.size() == 1);
        auto outbound = parsed.first().second.value("outbounds").toArray().first().toObject();
        MergeWebSocketHosts(outbound);
        const auto stream = outbound.value("streamSettings").toObject();
        REQUIRE(WebSocketHost::read(stream.value("wsSettings").toObject()).value == host);
        REQUIRE(stream.value("tlsSettings").toObject().value("serverName").toString() == expected);
        REQUIRE_FALSE(stream.value("tlsSettings").toObject().value("allowInsecure").toBool());
        if (handshake)
            handshakes.append(QJsonObject{ { "outbound", outbound }, { "expected", expected } });
    };
    check("edge.example.test", "edge.example.test", true);
    check("edge.example.test:8443", "edge.example.test", true);
    check("192.0.2.1:443", "", true);
    for (const auto *host : { "", "127.0.0.1", "::1", "[2001:db8::1]:443", "999.999.999.999", "a..test", "a_.test",
                              "bad-.test", "-bad.test", "a.test:0", "a.test:65536", "a.test:+80", "a.test:1:2", "a.test:",
                              "u@a.test", "a.test/x", "a.test,b.test", "a.test?x", "a test", "https://a.test" })
        check(host, "");
    check(QString(64, 'a') + ".test", "");
    input["sni"] = "";
    check("edge.example.test:8443", "", true);
    input["sni"] = "origin.example.test";
    check("edge.example.test", "origin.example.test", true);
    input.remove("sni");
    input["tls"] = "none";
    check("edge.example.test", "");

    if (!qEnvironmentVariableIsEmpty("QV2RAY_TEST_XRAY"))
    {
        QProcess observer;
        observer.start("python3", { "-B", QV_TEST_SNI_HELPER, qEnvironmentVariable("QV2RAY_TEST_XRAY") });
        REQUIRE(observer.waitForStarted());
        observer.write(QJsonDocument(handshakes).toJson(QJsonDocument::Compact));
        observer.closeWriteChannel();
        REQUIRE(observer.waitForFinished(45000));
        INFO(observer.readAllStandardError().toStdString());
        REQUIRE(observer.exitStatus() == QProcess::NormalExit);
        REQUIRE(observer.exitCode() == 0);
    }
}
