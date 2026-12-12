#pragma once
#include "src/base/models/WebSocketHost.hpp"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QUrl>
#include <QUrlQuery>

namespace Qv2ray::core::connection::serialization::vless
{
    // Used by the built-in protocol plugin and the URI round-trip tests.
    inline QString Serialize(const QJsonObject &settings, const QJsonObject &stream, const QString &alias)
    {
        const auto servers = settings.value("vnext").toArray();
        if (servers.size() != 1)
            return {};
        const auto server = servers.first().toObject();
        const auto users = server.value("users").toArray();
        if (users.size() != 1)
            return {};
        const auto user = users.first().toObject();
        QUrl url;
        url.setScheme("vless");
        url.setHost(server.value("address").toString());
        url.setPort(server.value("port").toInt());
        url.setUserName(user.value("id").toString(), QUrl::DecodedMode);
        url.setFragment(alias, QUrl::DecodedMode);
        QUrlQuery query;
        const auto add = [&](const QString &name, const QString &text) {
            query.addQueryItem(name, QString::fromLatin1(QUrl::toPercentEncoding(text)));
        };
        const auto copy = [&](const QJsonObject &object, const QString &key, const QString &name) {
            if (object.value(key).isString())
                add(name, object.value(key).toString());
        };
        const auto list = [](const QJsonValue &value) {
            QStringList result;
            for (const auto &item : value.toArray())
                result << item.toString();
            return result.join(',');
        };
        copy(user, "encryption", "encryption");
        copy(user, "flow", "flow");
        auto network = stream.value("network").toString("tcp");
        if (base::objects::IsWebSocket(network))
            network = "ws";
        if (network != "tcp")
            add("type", network);
        const auto key = network == "h2" ? QStringLiteral("http") : network;
        auto transport = stream.value(key + "Settings").toObject();
        if (network == "raw" && transport.isEmpty())
            transport = stream.value("tcpSettings").toObject();
        if (network == "kcp" || network == "quic" || network == "tcp" || network == "raw")
        {
            const auto header = transport.value("header").toObject();
            copy(header, "type", "headerType");
            const auto hosts = header.value("request").toObject().value("headers").toObject().value("Host");
            if (hosts.isArray())
                add("host", list(hosts));
            copy(transport, "seed", "seed");
            copy(transport, "security", "quicSecurity");
            copy(transport, "key", "key");
        }
        else if (network == "grpc")
        {
            copy(transport, "serviceName", "serviceName");
            copy(transport, "authority", "authority");
            if (transport.contains("multiMode"))
                add("mode", transport.value("multiMode").toBool() ? "multi" : "gun");
        }
        else if (network == "http" || network == "h2" || network == "ws" || network == "xhttp" || network == "splithttp" ||
                 network == "httpupgrade")
        {
            copy(transport, "path", "path");
            if (network == "ws")
            {
                const auto host = base::objects::WebSocketHost::read(transport);
                if (host.conflict)
                    return {};
                if (!host.value.isEmpty())
                    add("host", host.value);
            }
            else if (transport.value("host").isArray())
                add("host", list(transport.value("host")));
            else if (transport.contains("host"))
                copy(transport, "host", "host");
            copy(transport, "mode", "mode");
            if (transport.value("extra").isObject())
                add("extra", QString::fromUtf8(QJsonDocument(transport.value("extra").toObject()).toJson(QJsonDocument::Compact)));
        }

        const auto security = stream.value("security").toString("none");
        if (security != "none")
            add("security", security);
        const auto tls = stream.value(security == "reality" ? "realitySettings" : security == "xtls" ? "xtlsSettings" : "tlsSettings").toObject();
        copy(tls, "serverName", "sni");
        copy(tls, "fingerprint", "fp");
        if (tls.value("alpn").isArray())
            add("alpn", list(tls.value("alpn")));
        if (security == "reality")
        {
            copy(tls, tls.contains("password") ? "password" : "publicKey", "pbk");
            copy(tls, "shortId", "sid");
            copy(tls, "spiderX", "spx");
            copy(tls, "mldsa65Verify", "pqv");
        }
        else
        {
            copy(tls, "pinnedPeerCertSha256", "pcs");
            copy(tls, "verifyPeerCertByName", "vcn");
            if (tls.contains("allowInsecure"))
                add("allowInsecure", tls.value("allowInsecure").toBool() ? "1" : "0");
        }
        url.setQuery(query);
        return url.toString(QUrl::FullyEncoded);
    }
}
