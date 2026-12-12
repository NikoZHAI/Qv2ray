#include "3rdparty/QJsonStruct/QJsonIO.hpp"
#include "Common.hpp"
#include "src/core/connection/Serialization.hpp"
#include "src/core/connection/serialization/VlessLink.hpp"
#include <QProcess>
#define CATCH_CONFIG_MAIN
#include "catch.hpp"

TEST_CASE("Test VLESS URL Parsing")
{
    QvTestApplication app;
    QString alias;
    QString errMessage;

    SECTION("VLESSTCPXTLSSplice")
    {
        const static auto url = "vless://b0dd64e4-0fbd-4038-9139-d1f32a68a0dc@qv2ray.net:3279?security=xtls&flow=rprx-xtls-splice#VLESSTCPXTLSSplice";

        const auto result = vless::Deserialize(url, &alias, &errMessage);

        INFO("Parsed: " << QJsonDocument(result).toJson().toStdString());
        REQUIRE(errMessage.isEmpty());
        REQUIRE(alias.toStdString() == "VLESSTCPXTLSSplice");
    }

    SECTION("ALPN Parse Test")
    {
        const static auto url = "vless://24a613c1-de83-4c63-ba73-a9d08c88fec3@qv2ray.net:13432?security=xtls&alpn=h2%2Chttp%2F1.1";

        const auto result = vless::Deserialize(url, &alias, &errMessage);

        INFO("Parsed: " << QJsonDocument(result).toJson().toStdString());
        REQUIRE(errMessage.isEmpty());

        const auto alpnField = QJsonIO::GetValue(result, "outbounds", 0, "streamSettings", "xtlsSettings", "alpn");
        REQUIRE(alpnField.isArray());

        const auto alpnArray = alpnField.toArray();
        REQUIRE(!alpnArray.empty());
        REQUIRE(alpnArray.size() == 2);

        const auto firstALPN = alpnArray.first();
        REQUIRE(firstALPN.isString());

        const auto firstALPNString = firstALPN.toString();
        REQUIRE(firstALPNString.toStdString() == "h2");

        const auto lastALPN = alpnArray.last();
        REQUIRE(lastALPN.isString());

        const auto lastALPNString = lastALPN.toString();
        REQUIRE(lastALPNString.toStdString() == "http/1.1");
    }

    SECTION("gRPC Parse Test")
    {
        const static auto url = "vless://6d76fa31-8de2-40d4-8fee-6e61339c416f@qv2ray.net:123?type=grpc&security=tls&serviceName=FuckGFW&mode=multi";
        const auto result = vless::Deserialize(url, &alias, &errMessage);

        INFO("Parsed: " << QJsonDocument(result).toJson().toStdString());
        REQUIRE(errMessage.isEmpty());

        const auto grpcSettings = QJsonIO::GetValue(result, { "outbounds", 0, "streamSettings", "grpcSettings" });
        REQUIRE(grpcSettings.isObject());

        const auto grpcSettingsObj = grpcSettings.toObject();
        REQUIRE(grpcSettingsObj.contains("serviceName"));
        REQUIRE(grpcSettingsObj.contains("multiMode"));

        const auto serviceName = grpcSettingsObj["serviceName"];
        REQUIRE(serviceName.isString());

        const auto serviceNameString = serviceName.toString();
        REQUIRE(serviceNameString == "FuckGFW");

        const auto mode = grpcSettingsObj["multiMode"];
        REQUIRE(mode.isBool());

        const auto modeString = mode.toBool();
        REQUIRE(mode == true);
    }
}

TEST_CASE("VLESS imports preserve Xray transport, security and user fields across sharing")
{
    QvTestApplication app;
    const auto prefix = QStringLiteral("vless://81798b79-794e-45fa-abe0-1ae17012c2ec@[2001:db8::1]:443?");
    const auto key = QString(43, 'A');
    const auto reality = "security=reality&sni=example.com&fp=chrome&pbk=" + key + "&sid=1234&spx=%2Ftest%3Fx%3D1%26y%3D2";
    const QString aliasText = QString::fromUtf8("节点 #1 + %26");
    const auto roundTrip = [&](const QString &params) {
        QString alias, error;
        const auto result = vless::Deserialize(prefix + params + "#" + QUrl::toPercentEncoding(aliasText), &alias, &error);
        INFO(error.toStdString());
        REQUIRE(error.isEmpty());
        REQUIRE(alias == aliasText);
        const auto out = result.value("outbounds").toArray().first().toObject();
        const auto settings = out.value("settings").toObject();
        const auto stream = out.value("streamSettings").toObject();
        const auto link = vless::Serialize(settings, stream, alias);
        QString decodedAlias;
        const auto imported = vless::Deserialize(link, &decodedAlias, &error);
        REQUIRE(error.isEmpty());
        REQUIRE(decodedAlias == alias);
        REQUIRE(imported == result);
        const auto executable = qEnvironmentVariable("QV2RAY_TEST_XRAY");
        if (!executable.isEmpty())
        {
            QProcess process;
            process.start(executable, QStringList{ "run", "-test", "-c", "stdin:" });
            REQUIRE(process.waitForStarted(3000));
            process.write(QJsonDocument(imported).toJson());
            process.closeWriteChannel();
            REQUIRE(process.waitForFinished(5000));
            REQUIRE(process.exitStatus() == QProcess::NormalExit);
            REQUIRE(process.exitCode() == 0);
        }
        return out;
    };

    SECTION("REALITY with Vision")
    {
        const auto out = roundTrip("type=raw&flow=xtls-rprx-vision&" + reality);
        const auto stream = out.value("streamSettings").toObject();
        REQUIRE_FALSE(stream.contains("tlsSettings"));
        const auto tls = stream.value("realitySettings").toObject();
        REQUIRE(tls.value("serverName").toString() == "example.com");
        REQUIRE(tls.value("publicKey").toString() == key);
        REQUIRE(tls.value("shortId").toString() == "1234");
        REQUIRE(tls.value("fingerprint").toString() == "chrome");
        REQUIRE(tls.value("spiderX").toString() == "/test?x=1&y=2");
        REQUIRE(QJsonIO::GetValue(out, "settings", "vnext", 0, "users", 0, "flow").toString() == "xtls-rprx-vision");
    }

    SECTION("XHTTP path is decoded once and extra remains an object")
    {
        const auto out = roundTrip("type=xhttp&host=example.com&path=%2Fx%252Fy&mode=stream-one&extra=%7B%22noGRPCHeader%22%3Atrue%7D&" + reality);
        const auto http = QJsonIO::GetValue(out, "streamSettings", "xhttpSettings").toObject();
        REQUIRE(http.value("mode").toString() == "stream-one");
        REQUIRE(http.value("path").toString() == "/x%2Fy");
        REQUIRE(http.value("host").toString() == "example.com");
        REQUIRE(http.value("extra").toObject().value("noGRPCHeader").toBool());
    }

    SECTION("TLS Vision, gRPC, WebSocket and HTTPUpgrade")
    {
        const auto out = roundTrip("type=tcp&security=tls&fp=chrome&flow=xtls-rprx-vision&sni=example.com&alpn=h2%2Chttp%2F1.1");
        REQUIRE(QJsonIO::GetValue(out, "settings", "vnext", 0, "users", 0, "flow").toString() == "xtls-rprx-vision");
        REQUIRE(QJsonIO::GetValue(out, "streamSettings", "tlsSettings", "fingerprint").toString() == "chrome");
        roundTrip("type=grpc&security=tls&authority=example.com&serviceName=api%2Ftest&mode=multi");
        roundTrip("type=ws&security=tls&path=%2Fpath%3Fed%3D1024&host=example.com");
        roundTrip("type=httpupgrade&security=tls&path=%2Fpath&host=example.com");
    }

    SECTION("Invalid input never creates a partial profile or reveals its contents")
    {
        for (const QString &query : { QString("security=reality"), QString("security=reality&pbk=secret"), QString("security=reality&pbk=") + key + "&sid=123",
                                      QString("type=xhttp&mode=random"), QString("type=xhttp&extra=%5B%5D"),
                                      QString("type=xhttp&extra=secret"), QString("security=tls&allowInsecure=secret") })
        {
            QString alias, error;
            REQUIRE(vless::Deserialize(prefix + query, &alias, &error).isEmpty());
            REQUIRE_FALSE(error.isEmpty());
            REQUIRE_FALSE(error.contains("secret"));
            REQUIRE(ConvertConfigFromString(prefix + query, &alias, &error).isEmpty());
        }
    }
}

TEST_CASE("Structured edits only change fields represented by the editor")
{
    using namespace Qv2ray::base::objects;
    const auto json = [](const char *data) { return QJsonDocument::fromJson(data).object(); };
    SECTION("Preserve original stream defaults, opaque options and aliases")
    {
        const auto original = json(R"({
            "network":"xhttp","xhttpSettings":{"mode":"packet-up","host":"example.com","extra":{"headers":{"X-Test":"yes"}}},
            "security":"reality","realitySettings":{"serverName":"example.com","fingerprint":"chrome","shortId":"1122","future":11},
            "sockopt":{"mark":0,"domainStrategy":"UseIPv6","tcpKeepAliveIdle":33},"futureTransport":[1,2]
        })");
        auto model = StreamSettingsObject::fromJson(original);
        REQUIRE(model.toJson() == original);
        model.xhttpSettings["mode"] = "stream-one";
        model.realitySettings["shortId"] = "abcd";
        auto expected = original;
        QJsonIO::SetValue(expected, "stream-one", "xhttpSettings", "mode");
        QJsonIO::SetValue(expected, "abcd", "realitySettings", "shortId");
        REQUIRE(model.toJson() == expected);
        REQUIRE(StreamSettingsObject::fromJson(model.toJson()).toJson() == expected);
    }

    SECTION("A field reset to its default is removed without removing unknown siblings")
    {
        const auto original = json(R"({"network":"raw","rawSettings":{"header":{"type":"http"},"extra":1},
                                     "security":"tls","tlsSettings":{"allowInsecure":true,"verifyPeerCertByName":"example.com"}})");
        auto model = StreamSettingsObject::fromJson(original);
        REQUIRE(model.toJson() == original);
        model.tlsSettings.allowInsecure = false;
        model.tcpSettings.header.type = "none";
        const auto expected = json(R"({"network":"raw","rawSettings":{"extra":1},"security":"tls",
                                      "tlsSettings":{"verifyPeerCertByName":"example.com"}})");
        REQUIRE(model.toJson() == expected);
    }

    SECTION("First-user changes keep additional users, servers, explicit defaults and metadata")
    {
        const auto original = json(R"({"protocol":"vless","sendThrough":"192.0.2.8","other":true,
            "settings":{"vnext":[{"address":"example.net","port":443,"users":[{"id":"abc","email":"keep","level":5},{"id":"def"}]},
                                  {"address":"extra.net","port":443}]} })");
        const auto initial = json(R"({"protocol":"vless","tag":"","sendThrough":"0.0.0.0",
            "settings":{"vnext":[{"address":"example.net","port":443,"users":[{"id":"abc","encryption":"none"}]}]}})");
        REQUIRE(ApplyEditorChanges(original, initial, initial).toObject() == original);
        auto edited = initial;
        QJsonIO::SetValue(edited, 8443, "settings", "vnext", 0, "port");
        QJsonIO::SetValue(edited, "new", "settings", "vnext", 0, "users", 0, "id");
        auto expected = original;
        QJsonIO::SetValue(expected, 8443, "settings", "vnext", 0, "port");
        QJsonIO::SetValue(expected, "new", "settings", "vnext", 0, "users", 0, "id");
        REQUIRE(ApplyEditorChanges(original, initial, edited).toObject() == expected);
    }
}
