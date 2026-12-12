#include "core/CoreUtils.hpp"
#include "core/connection/Generation.hpp"
#include "core/connection/Serialization.hpp"
#include "core/connection/StreamSettings.hpp"
#include "utils/QvHelpers.hpp"

#include <QUrl>
#include <QUrlQuery>

namespace Qv2ray::core::connection
{
    namespace serialization::vmess_new
    {
        const static QStringList NetworkType{ "tcp", "raw", "http", "ws", "kcp", "quic", "grpc", "xhttp", "splithttp", "httpupgrade" };
        const static QStringList QuicSecurityTypes{ "none", "aes-128-gcm", "chacha20-poly1305" };
        const static QStringList QuicKcpHeaderTypes{ "none", "srtp", "utp", "wechat-video", "dtls", "wireguard" };

        CONFIGROOT Deserialize(const QString &vmessStr, QString *alias, QString *errMessage)
        {
            errMessage->clear();
            QUrl url{ vmessStr };
            QUrlQuery query{ url };
            //
#define default CONFIGROOT()
            if (!url.isValid())
            {
                *errMessage = QObject::tr("vmess:// url is invalid");
                return default;
            }

            // If previous alias is empty, just the PS is needed, else, append a "_"
            const auto name = url.fragment(QUrl::FullyDecoded).trimmed();
            *alias = alias->isEmpty() ? name : (*alias + "_" + name);

            VMessServerObject server;
            server.users << VMessServerObject::UserObject{};

            StreamSettingsObject stream;
            QString net;
            bool tls = false;
            // Check streamSettings
            {
                for (const auto &_protocol : url.userName().split("+"))
                {
                    if (_protocol == "tls" && !tls)
                        tls = true;
                    else if (net.isEmpty() && !_protocol.isEmpty() && _protocol != "tls")
                        net = _protocol;
                    else
                    {
                        *errMessage = QObject::tr("Unsupported VMess transport. Check the share link.");
                        return default;
                    }
                }
                if (IsWebSocket(net))
                    net = "ws";
                if (!NetworkType.contains(net))
                {
                    *errMessage = QObject::tr("Invalid streamSettings protocol: ") + net;
                    return default;
                }
                // L("net: " << net.toStdString());
                // L("tls: " << tls);
                stream.network = net;
                stream.security = tls ? "tls" : "";
            }
            // Host Port UUID AlterID
            {
                const auto host = url.host();
                int port = url.port();
                QString uuid;
                int aid;
                {
                    const auto pswd = url.password(QUrl::FullyDecoded);
                    const auto index = pswd.lastIndexOf("-");
                    bool validAid = true;
                    const bool hasSuffix = index >= 0 && QUuid(pswd).isNull();
                    uuid = hasSuffix ? pswd.left(index) : pswd;
                    aid = hasSuffix ? pswd.mid(index + 1).toInt(&validAid) : 0;
                    if (!validAid || aid < 0 || aid > 65535 || uuid.trimmed().isEmpty() || host.isEmpty() || port < 1)
                    {
                        *errMessage = QObject::tr("Invalid VMess user, address or port.");
                        return default;
                    }
                }
                server.address = host;
                server.port = port;
                server.users.first().id = uuid;
                server.users.first().alterId = aid;
                server.users.first().security = "auto";
            }

            const auto getQueryValue = [&query](const QString &key, const QString &defaultValue) {
                if (query.hasQueryItem(key))
                    return query.queryItemValue(key, QUrl::FullyDecoded);
                else
                    return defaultValue;
            };

            //
            // Begin transport settings parser
            {
                if (net == "tcp" || net == "raw")
                {
                    stream.tcpSettings.header.type = getQueryValue("type", "none");
                }
                else if (net == "http")
                {
                    stream.httpSettings.host.append(getQueryValue("host", ""));
                    stream.httpSettings.path = getQueryValue("path", "/");
                }
                else if (net == "ws")
                {
                    if (!getQueryValue("host", "").isEmpty())
                        stream.wsSettings.headers["Host"] = getQueryValue("host", "");
                    stream.wsSettings.path = getQueryValue("path", "/");
                }
                else if (net == "kcp")
                {
                    stream.kcpSettings.seed = getQueryValue("seed", "");
                    stream.kcpSettings.header.type = getQueryValue("type", "none");
                }
                else if (net == "quic")
                {
                    stream.quicSettings.security = getQueryValue("security", "none");
                    stream.quicSettings.key = getQueryValue("key", "");
                    stream.quicSettings.header.type = getQueryValue("type", "none");
                }
                else if (net == "grpc")
                {
                    stream.grpcSettings.serviceName = getQueryValue("serviceName", "");
                    stream.grpcSettings.multiMode = getQueryValue("mode", "") == "multi";
                }
                else if (net == "xhttp" || net == "splithttp" || net == "httpupgrade")
                {
                    auto &settings = net == "httpupgrade" ? stream.httpupgradeSettings : stream.xhttpSettings;
                    for (const auto param : { "host", "path", "mode" })
                        if (query.hasQueryItem(param))
                            settings[param] = getQueryValue(param, "");
                    if (query.hasQueryItem("extra"))
                    {
                        const auto document = QJsonDocument::fromJson(getQueryValue("extra", "").toUtf8());
                        if (!document.isObject())
                        {
                            *errMessage = QObject::tr("XHTTP extra settings must be a JSON object.");
                            return default;
                        }
                        settings["extra"] = document.object();
                    }
                }
                else
                {
                    *errMessage = QObject::tr("Unknown transport method: ") + net;
                    return default;
                }
            }
#undef default
            if (tls)
            {
                const auto insecure = getQueryValue("allowInsecure", "false").toLower();
                stream.tlsSettings.allowInsecure = insecure == "true" || insecure == "1" || insecure == "yes" || insecure == "on";
                stream.tlsSettings.serverName = getQueryValue("tlsServerName", getQueryValue("sni", ""));
                stream.tlsSettings.fingerprint = getQueryValue("fp", "");
                const auto alpn = getQueryValue("alpn", "");
                if (!alpn.isEmpty())
                    stream.tlsSettings.alpn = alpn.split(",");
            }
            if (const auto issue = ValidateClientStream(stream.toJson()); !issue.isEmpty())
            {
                *errMessage = issue;
                return CONFIGROOT{};
            }
            CONFIGROOT root;
            OUTBOUNDSETTING vConf;
            QJsonArray vnextArray;
            vnextArray.append(server.toJson());
            vConf["vnext"] = vnextArray;
            auto outbound = GenerateOutboundEntry(OUTBOUND_TAG_PROXY, "vmess", vConf, stream.toJson());
            //
            root["outbounds"] = QJsonArray{ outbound };
            return root;
        }

        const QString Serialize(const StreamSettingsObject &stream, const VMessServerObject &server, const QString &alias)
        {
            if (server.users.empty())
                return QObject::tr("(Empty Users)");
            // The userinfo format only defines a +tls flag. Keep the exact
            // security type and settings in the JSON form when it cannot fit.
            if (!stream.security.isEmpty() && stream.security != "none" && stream.security != "tls")
                return vmess::Serialize(stream, server, alias);
            QUrl url;
            QUrlQuery query;
            url.setFragment(alias, QUrl::DecodedMode);

            if (stream.network == "tcp" || stream.network == "raw")
            {
                if (!stream.tcpSettings.header.type.isEmpty() && stream.tcpSettings.header.type != "none")
                    query.addQueryItem("type", stream.tcpSettings.header.type);
            }
            else if (stream.network == "http")
            {
                if (!stream.httpSettings.host.isEmpty())
                    query.addQueryItem("host", stream.httpSettings.host.first());
                query.addQueryItem("path", stream.httpSettings.path.isEmpty() ? "/" : stream.httpSettings.path);
            }
            else if (IsWebSocket(stream.network))
            {
                const auto host = WebSocketHost::read(stream.wsSettings.toJson());
                if (host.conflict)
                    return {};
                if (!host.value.isEmpty())
                    query.addQueryItem("host", QUrl::toPercentEncoding(host.value));
                if (!stream.wsSettings.path.isEmpty() && stream.wsSettings.path != "/")
                    query.addQueryItem("path", QUrl::toPercentEncoding(stream.wsSettings.path));
            }
            else if (stream.network == "kcp")
            {
                if (!stream.kcpSettings.seed.isEmpty() && stream.kcpSettings.seed != "")
                    query.addQueryItem("seed", stream.kcpSettings.seed);
                if (!stream.kcpSettings.header.type.isEmpty() && stream.kcpSettings.header.type != "none")
                    query.addQueryItem("type", stream.kcpSettings.header.type);
            }
            else if (stream.network == "quic")
            {
                if (!stream.quicSettings.security.isEmpty() && stream.quicSettings.security != "none")
                    query.addQueryItem("security", stream.quicSettings.security);
                if (!stream.quicSettings.key.isEmpty())
                    query.addQueryItem("key", stream.quicSettings.key);
                if (!stream.quicSettings.header.type.isEmpty() && stream.quicSettings.header.type != "none")
                    query.addQueryItem("headers", stream.quicSettings.header.type);
            }
            else if (stream.network == "grpc")
            {
                if (!stream.grpcSettings.serviceName.isEmpty())
                    query.addQueryItem("serviceName", stream.grpcSettings.serviceName);
                if (stream.grpcSettings.multiMode)
                    query.addQueryItem("mode", "multi");
            }
            else if (stream.network == "xhttp" || stream.network == "splithttp" || stream.network == "httpupgrade")
            {
                const auto &settings = stream.network == "httpupgrade" ? stream.httpupgradeSettings : stream.xhttpSettings;
                for (const auto param : { "host", "path", "mode" })
                    if (settings.contains(param))
                        query.addQueryItem(param, QUrl::toPercentEncoding(settings.value(param).toString()));
                if (settings.contains("extra"))
                    query.addQueryItem("extra", QUrl::toPercentEncoding(QString::fromUtf8(
                        QJsonDocument(settings.value("extra").toObject()).toJson(QJsonDocument::Compact))));
            }
            else
            {
                return {};
            }
            auto protocol = IsWebSocket(stream.network) ? QStringLiteral("ws") : stream.network;
            if (stream.security == "tls")
            {
                protocol += "+tls";
                if (!stream.tlsSettings.serverName.isEmpty())
                    query.addQueryItem("tlsServerName", stream.tlsSettings.serverName);
                if (!stream.tlsSettings.fingerprint.isEmpty())
                    query.addQueryItem("fp", stream.tlsSettings.fingerprint);
                if (!stream.tlsSettings.alpn.isEmpty())
                    query.addQueryItem("alpn", stream.tlsSettings.alpn.join(","));
                if (stream.tlsSettings.allowInsecure)
                    query.addQueryItem("allowInsecure", "true");
            }
            url.setPath("/");
            url.setScheme("vmess");
            url.setPassword(server.users.first().id + "-" + QSTRN(server.users.first().alterId));
            url.setHost(server.address);
            url.setPort(server.port);
            url.setUserName(protocol);
            url.setQuery(query);
            return url.toString(QUrl::FullyEncoded);
        }
    } // namespace serialization::vmess_new
} // namespace Qv2ray::core::connection
