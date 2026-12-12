#include "SubscriptionValidation.hpp"

#include "StreamSettings.hpp"
#include "core/CoreUtils.hpp"

#include <QHostAddress>

namespace Qv2ray::core::connection
{
    namespace
    {
        bool validAddress(QString address)
        {
            if (address.startsWith('[') && address.endsWith(']'))
                address = address.mid(1, address.size() - 2);
            if (address.isEmpty() || address != address.trimmed() || address.contains(QChar::Null))
                return false;
            if (!QHostAddress(address).isNull())
                return true;
            const auto ace = QUrl::toAce(address);
            return !ace.isEmpty() && !ace.startsWith('.') && !ace.contains("..") && ace.size() <= 254;
        }

        QString checkShadowsocks(const QJsonObject &server)
        {
            const auto method = server.value("method").toString().toLower();
            const auto password = server.value("password").toString();
            if (method.isEmpty() || password.isEmpty())
                return QObject::tr("Missing or invalid Shadowsocks method or password.");
            if (!method.startsWith("2022-"))
                return {}; // the core checks the list of supported legacy methods
            const bool aes128 = method == "2022-blake3-aes-128-gcm";
            const bool chacha = method == "2022-blake3-chacha20-poly1305";
            if (!aes128 && !chacha && method != "2022-blake3-aes-256-gcm")
                return QObject::tr("Unsupported Shadowsocks 2022 method.");
            const auto keys = password.split(':');
            if (chacha && keys.size() != 1)
                return QObject::tr("This Shadowsocks 2022 method requires a single key.");
            for (const auto &key : keys)
            {
                const auto encoded = key.toLatin1();
                const auto bytes = QByteArray::fromBase64(encoded);
                if (bytes.size() != (aes128 ? 16 : 32) || bytes.toBase64() != encoded)
                    return QObject::tr("Invalid Shadowsocks 2022 key encoding or length.");
            }
            return {};
        }

        QString checkUser(const QString &protocol, const QJsonObject &user)
        {
            const auto id = user.value("id").toString();
            // Xray also accepts short custom IDs and maps them to UUIDs.
            static const QRegularExpression uuid(QStringLiteral("\\A(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})\\z"));
            if (id.trimmed().isEmpty() || id.contains(QChar::Null) || (!uuid.match(id).hasMatch() && id.toUtf8().size() > 30))
                return QObject::tr("Invalid VMess or VLESS user ID.");
            if (protocol == "vmess")
            {
                const auto aid = user.contains("alterId") ? user.value("alterId").toInt(-1) : 0;
                const auto cipher = user.value("security").toString("auto").toLower();
                if (aid < 0 || aid > 65535 || !QStringList{ "auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero" }.contains(cipher))
                    return QObject::tr("Invalid VMess cipher or alterId.");
            }
            else if (user.value("encryption").toString().isEmpty() || (user.contains("flow") && !user.value("flow").isString()))
                return QObject::tr("Invalid VLESS encryption or flow.");
            return {};
        }
    }

    bool UsesNativeProtocol(const QString &protocol)
    {
        return protocol == "vmess" || protocol == "vless" || protocol == "shadowsocks" || protocol == "socks" || protocol == "http";
    }

    QString ValidateSubscriptionNode(const CONFIGROOT &root)
    {
        const auto outbounds = root.value("outbounds").toArray();
        if (outbounds.isEmpty())
            return QObject::tr("Missing outbound configuration.");
        for (const auto &entry : outbounds)
        {
            const auto out = entry.toObject();
            const auto protocol = out.value("protocol").toString();
            if (protocol.isEmpty() || !out.value("settings").isObject() ||
                (out.contains("streamSettings") && !out.value("streamSettings").isObject()))
                return QObject::tr("Invalid outbound protocol or settings.");
            const auto stream = out.value("streamSettings").toObject();
            const bool vnext = protocol == "vmess" || protocol == "vless";
            const auto security = stream.value("security").toString().toLower();
            if (vnext &&
                !(security.isEmpty() || security == "none" || security == "tls" || security == "xtls" || security == "reality"))
                return QObject::tr("Unsupported transport security type.");
            if (const auto error = ValidateClientStream(stream); !error.isEmpty())
                return error;
            if (!UsesNativeProtocol(protocol))
            {
                // A third-party outbound needs a usable handler. Never guess
                // its schema or feed its credentials to another executable.
                bool supported = false;
                const auto endpoint = GetConnectionInfo(CONFIGROOT(QJsonObject{ { "outbounds", QJsonArray{ out } } }), &supported);
                if (!supported)
                    return QObject::tr("No enabled plugin can validate this outbound.");
                if (endpoint.port < 1 || endpoint.port > 65535 || !validAddress(endpoint.address))
                    return QObject::tr("Invalid server address or port.");
                continue;
            }
            const auto servers = out.value("settings").toObject().value(vnext ? "vnext" : "servers").toArray();
            if (servers.isEmpty())
                return QObject::tr("Missing proxy server.");
            for (const auto &item : servers)
            {
                const auto server = item.toObject();
                const int port = server.value("port").toInt();
                if (!validAddress(server.value("address").toString()) || port < 1 || port > 65535)
                    return QObject::tr("Invalid server address or port.");
                if (protocol == "shadowsocks")
                {
                    if (const auto error = checkShadowsocks(server); !error.isEmpty())
                        return error;
                    continue;
                }
                const auto users = server.value("users").toArray();
                if ((vnext && users.isEmpty()) || (server.contains("users") && !server.value("users").isArray()))
                    return QObject::tr("Invalid proxy user list.");
                for (const auto &value : users)
                {
                    const auto user = value.toObject();
                    if (vnext)
                    {
                        if (const auto error = checkUser(protocol, user); !error.isEmpty())
                            return error;
                        if (protocol == "vless" && user.value("flow").toString().startsWith("xtls-rprx-vision") &&
                            security != "tls" && security != "reality")
                            return QObject::tr("VLESS Vision requires TLS or REALITY.");
                    }
                    else if (user.value("user").toString().isEmpty() || user.value("pass").toString().isEmpty())
                        return QObject::tr("HTTP or SOCKS authentication requires both a username and a password.");
                }
            }
        }
        return {};
    }
}
