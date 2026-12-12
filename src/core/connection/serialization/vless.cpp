#include "core/connection/Serialization.hpp"
#include "core/connection/StreamSettings.hpp"

#include <QJsonDocument>
#include <QUrlQuery>

namespace Qv2ray::core::connection::serialization::vless
{
    CONFIGROOT Deserialize(const QString &str, QString *alias, QString *errMessage)
    {
        errMessage->clear();
        const auto fail = [errMessage](const QString &error) {
            *errMessage = error;
            return CONFIGROOT{};
        };
        if (!str.startsWith("vless://"))
            return fail(QObject::tr("VLESS link should start with vless://"));
        const QUrl url(str);
        if (!url.isValid())
            return fail(QObject::tr("Invalid VLESS link."));
        if (url.host().isEmpty())
            return fail(QObject::tr("empty host"));
        if (url.port() <= 0)
            return fail(QObject::tr("missing port"));
        if (url.userName().isEmpty())
            return fail(QObject::tr("missing uuid"));

        // Decode each URI component exactly once, including encoded delimiters
        // in XHTTP extra, paths, gRPC service names and REALITY spiderX.
        const QUrlQuery query(url);
        const auto value = [&query](const QString &key, const QString &fallback = {}) {
            return query.hasQueryItem(key) ? query.queryItemValue(key, QUrl::FullyDecoded) : fallback;
        };
        const auto copy = [&](QJsonObject &object, const QString &param, const QString &key) {
            if (query.hasQueryItem(param))
                object.insert(key, value(param));
        };
        QJsonObject user{ { "id", url.userName(QUrl::FullyDecoded) }, { "encryption", value("encryption", "none") } };
        copy(user, "flow", "flow");
        const QJsonObject server{ { "address", url.host() }, { "port", url.port() }, { "users", QJsonArray{ user } } };
        QJsonObject stream;
        auto type = value("type", "tcp").toLower();
        if (IsWebSocket(type))
            type = "ws";
        if (type != "tcp")
            stream["network"] = type;

        QJsonObject transport;
        if (type == "kcp" || type == "quic" || type == "tcp" || type == "raw")
        {
            if (type == "kcp")
                copy(transport, "seed", "seed");
            if (type == "quic")
            {
                copy(transport, "quicSecurity", "security");
                copy(transport, "key", "key");
            }
            const auto headerType = value("headerType", "none");
            if (headerType != "none")
            {
                QJsonObject header{ { "type", headerType } };
                if (headerType == "http" && (type == "tcp" || type == "raw") && query.hasQueryItem("host"))
                    QJsonIO::SetValue(header, QJsonArray::fromStringList(value("host").split(",")), "request", "headers", "Host");
                transport["header"] = header;
            }
        }
        else if (type == "http" || type == "h2")
        {
            copy(transport, "path", "path");
            if (query.hasQueryItem("host"))
                transport["host"] = QJsonArray::fromStringList(value("host").split(","));
        }
        else if (type == "ws")
        {
            copy(transport, "path", "path");
            if (query.hasQueryItem("host"))
                transport["headers"] = QJsonObject{ { "Host", value("host") } };
        }
        else if (type == "xhttp" || type == "splithttp" || type == "httpupgrade")
        {
            copy(transport, "path", "path");
            copy(transport, "host", "host");
            if (type != "httpupgrade")
            {
                copy(transport, "mode", "mode");
                if (query.hasQueryItem("extra"))
                {
                    const auto extra = QJsonDocument::fromJson(value("extra").toUtf8());
                    if (!extra.isObject())
                        return fail(QObject::tr("XHTTP extra settings must be a JSON object."));
                    transport["extra"] = extra.object();
                }
            }
        }
        else if (type == "grpc")
        {
            copy(transport, "serviceName", "serviceName");
            copy(transport, "authority", "authority");
            if (query.hasQueryItem("mode"))
                transport["multiMode"] = value("mode") == "multi";
        }
        if (!transport.isEmpty())
        {
            const auto key = type == "h2" ? QStringLiteral("http") : type == "raw" ? QStringLiteral("tcp") : type;
            stream[key + "Settings"] = transport;
        }

        const auto security = value("security", "none").toLower();
        if (security != "none")
            stream["security"] = security;
        QJsonObject tls;
        copy(tls, "sni", "serverName");
        copy(tls, "fp", "fingerprint");
        if (!value("alpn").isEmpty())
            tls["alpn"] = QJsonArray::fromStringList(value("alpn").split(","));
        if (security == "reality")
        {
            copy(tls, "pbk", "publicKey");
            copy(tls, "sid", "shortId");
            copy(tls, "spx", "spiderX");
            copy(tls, "pqv", "mldsa65Verify");
            stream["realitySettings"] = tls;
        }
        else
        {
            if (query.hasQueryItem("allowInsecure"))
            {
                const auto flag = value("allowInsecure").toLower();
                if (flag != "0" && flag != "1" && flag != "true" && flag != "false")
                    return fail(QObject::tr("Invalid allowInsecure value in the VLESS link."));
                tls["allowInsecure"] = flag == "1" || flag == "true";
            }
            copy(tls, "pcs", "pinnedPeerCertSha256");
            copy(tls, "vcn", "verifyPeerCertByName");
            if (!tls.isEmpty())
                stream[security == "xtls" ? "xtlsSettings" : "tlsSettings"] = tls;
        }
        if (const auto error = ValidateClientStream(stream); !error.isEmpty())
            return fail(error);

        const auto remarks = url.fragment(QUrl::FullyDecoded);
        if (!remarks.isEmpty())
            *alias = remarks;
        const QJsonObject settings{ { "vnext", QJsonArray{ server } } };
        const QJsonObject outbound{ { "protocol", "vless" }, { "settings", settings }, { "streamSettings", stream } };
        CONFIGROOT root;
        root["outbounds"] = QJsonArray{ outbound };
        return root;
    }
}
