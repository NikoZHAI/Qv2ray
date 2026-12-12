#include "core/CoreUtils.hpp"
#include "core/connection/Generation.hpp"
#include "core/connection/Serialization.hpp"
#include "core/connection/StreamSettings.hpp"
#include "utils/QvHelpers.hpp"

#include <QHostAddress>

#define QV_MODULE_NAME "VMessImporter"

namespace Qv2ray::core::connection
{
    namespace serialization::vmess
    {
        // Old clients omitted SNI and used the WebSocket authority. Only a
        // single, well-formed DNS name is usable as a TLS server name.
        static QString legacyWebSocketServerName(QString host)
        {
            const auto colon = host.indexOf(':');
            if (colon >= 0)
            {
                const auto port = host.mid(colon + 1);
                static const QRegularExpression decimalPort(QStringLiteral("\\A[0-9]{1,5}\\z"));
                if (!decimalPort.match(port).hasMatch() || port.toUInt() == 0 || port.toUInt() > 65535)
                    return {};
                host.truncate(colon);
            }
            if (host.isEmpty() || host != host.trimmed() || host.contains(QChar::Null) || !QHostAddress(host).isNull())
                return {};
            auto ace = QUrl::toAce(host);
            if (ace.endsWith('.'))
                ace.chop(1);
            if (ace.isEmpty() || ace.size() > 253)
                return {};
            static const QRegularExpression label(QStringLiteral("\\A[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\\z"));
            const auto labels = ace.split('.');
            for (const auto &part : labels)
                if (!label.match(QString::fromLatin1(part)).hasMatch())
                    return {};
            static const QRegularExpression letter(QStringLiteral("[a-zA-Z]"));
            return letter.match(QString::fromLatin1(labels.last())).hasMatch() ? QString::fromLatin1(ace) : QString{};
        }

        // From https://github.com/2dust/v2rayN/wiki/分享链接格式说明(ver-2)
        const QString Serialize(const StreamSettingsObject &transfer, const VMessServerObject &server, const QString &alias)
        {
            if (server.users.isEmpty())
                return {};
            QJsonObject vmessUriRoot;
            // Constant
            vmessUriRoot["v"] = 2;
            vmessUriRoot["ps"] = alias;
            vmessUriRoot["add"] = server.address;
            vmessUriRoot["port"] = server.port;
            vmessUriRoot["id"] = server.users.front().id;
            vmessUriRoot["aid"] = server.users.front().alterId;
            const auto scy = server.users.front().security;
            vmessUriRoot["scy"] = (scy == "aes-128-gcm" || scy == "chacha20-poly1305" || scy == "none" || scy == "zero") ? scy : "auto";
            vmessUriRoot["net"] = transfer.network == "http" ? "h2" : transfer.network;
            vmessUriRoot["tls"] = transfer.security.isEmpty() ? QStringLiteral("none") : transfer.security;
            if (transfer.security == "tls")
            {
                // An explicit empty string opts out of legacy Host inference.
                vmessUriRoot["sni"] = transfer.tlsSettings.serverName.isEmpty() ? QStringLiteral("") : transfer.tlsSettings.serverName;
                if (!transfer.tlsSettings.fingerprint.isEmpty())
                    vmessUriRoot["fp"] = transfer.tlsSettings.fingerprint;
                if (!transfer.tlsSettings.alpn.isEmpty())
                    vmessUriRoot["alpn"] = transfer.tlsSettings.alpn.join(",");
                if (transfer.tlsSettings.allowInsecure)
                    vmessUriRoot["allowInsecure"] = true;
            }
            else if (transfer.security == "xtls")
            {
                vmessUriRoot["sni"] = transfer.xtlsSettings.serverName;
            }
            else if (transfer.security == "reality")
            {
                const auto &reality = transfer.realitySettings;
                vmessUriRoot["sni"] = reality.value("serverName");
                vmessUriRoot["fp"] = reality.value("fingerprint");
                vmessUriRoot["pbk"] = reality.value("password").toString(reality.value("publicKey").toString());
                vmessUriRoot["sid"] = reality.value("shortId");
                vmessUriRoot["spx"] = reality.value("spiderX");
            }

            if (transfer.network == "tcp" || transfer.network == "raw")
            {
                vmessUriRoot["type"] = transfer.tcpSettings.header.type;
            }
            else if (transfer.network == "kcp")
            {
                vmessUriRoot["type"] = transfer.kcpSettings.header.type;
            }
            else if (transfer.network == "quic")
            {
                vmessUriRoot["type"] = transfer.quicSettings.header.type;
                vmessUriRoot["host"] = transfer.quicSettings.security;
                vmessUriRoot["path"] = transfer.quicSettings.key;
            }
            else if (IsWebSocket(transfer.network))
            {
                const auto host = WebSocketHost::read(transfer.wsSettings.toJson());
                if (host.conflict)
                    return {};
                vmessUriRoot["net"] = "ws";
                vmessUriRoot["host"] = host.value;
                vmessUriRoot["path"] = transfer.wsSettings.path;
            }
            else if (transfer.network == "h2" || transfer.network == "http")
            {
                vmessUriRoot["host"] = transfer.httpSettings.host.join(",");
                vmessUriRoot["path"] = transfer.httpSettings.path;
            }
            else if (transfer.network == "grpc")
            {
                vmessUriRoot["path"] = transfer.grpcSettings.serviceName;
                if (transfer.grpcSettings.multiMode)
                    vmessUriRoot["mode"] = "multi";
            }
            else if (transfer.network == "xhttp" || transfer.network == "splithttp" || transfer.network == "httpupgrade")
            {
                const auto &settings = transfer.network == "httpupgrade" ? transfer.httpupgradeSettings : transfer.xhttpSettings;
                for (const auto field : { "host", "path", "mode", "extra" })
                    vmessUriRoot[field] = settings.value(field);
            }

            if (!vmessUriRoot.contains("type") || vmessUriRoot["type"].toString().isEmpty())
            {
                vmessUriRoot["type"] = "none";
            }

            //
            auto vmessPart = Base64Encode(JsonToString(vmessUriRoot, QJsonDocument::JsonFormat::Compact));
            return "vmess://" + vmessPart;
        }

        // This generates global config containing only one outbound....
        CONFIGROOT Deserialize(const QString &vmessStr, QString *alias, QString *errMessage)
        {
#define default CONFIGROOT()
            QString vmess = vmessStr;

            if (vmess.trimmed() != vmess)
            {
                LOG("VMess string has some prefix/postfix spaces, trimming.");
                vmess = vmessStr.trimmed();
            }

            // Reset errMessage
            *errMessage = "";

            if (!vmess.toLower().startsWith("vmess://"))
            {
                *errMessage = QObject::tr("VMess string should start with 'vmess://'");
                return default;
            }

            const auto b64Str = vmess.mid(8, vmess.length() - 8);
            if (b64Str.isEmpty())
            {
                *errMessage = QObject::tr("VMess string should be a valid base64 string");
                return default;
            }

            auto vmessString = SafeBase64Decode(b64Str);
            auto jsonErr = VerifyJsonString(vmessString);

            if (!jsonErr.isEmpty())
            {
                *errMessage = jsonErr;
                return default;
            }

            auto vmessConf = JsonFromString(vmessString);

            if (vmessConf.isEmpty())
            {
                *errMessage = QObject::tr("JSON should not be empty");
                return default;
            }

            // --------------------------------------------------------------------------------------
            CONFIGROOT root;
            QString ps, add, id, net, type, host, path, tls, scy, sni;
            int port, aid;
            //
            // __vmess_checker__func(key, values)
            //
            //   - Key     =    Key in JSON and the variable name.
            //   - Values  =    Candidate variable list, if not match, the first one is used as default.
            //
            //   - [[val.size() <= 1]] is used when only the default value exists.
            //
            //   - It can be empty, if so,           if the key is not in the JSON, or the value is empty,  report an error.
            //   - Else if it contains one thing.    if the key is not in the JSON, or the value is empty,  use that one.
            //   - Else if it contains many things,  when the key IS in the JSON but not within the THINGS, use the first in the THINGS
            //   - Else -------------------------------------------->>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>  use the JSON value
            //
#define __vmess_checker__func(key, values)                                                                                                           \
    {                                                                                                                                                \
        auto val = QStringList() values;                                                                                                             \
        if (vmessConf.contains(#key) && !vmessConf[#key].toVariant().toString().trimmed().isEmpty() &&                                               \
            (val.size() <= 1 || val.contains(vmessConf[#key].toVariant().toString())))                                                               \
        {                                                                                                                                            \
            key = vmessConf[#key].toVariant().toString();                                                                                            \
        }                                                                                                                                            \
        else if (!val.isEmpty())                                                                                                                     \
        {                                                                                                                                            \
            key = val.first();                                                                                                                       \
            DEBUG("Using key \"" #key "\" from the first candidate list: " + key);                                                                   \
        }                                                                                                                                            \
        else                                                                                                                                         \
        {                                                                                                                                            \
            *errMessage = QObject::tr(#key " does not exist.");                                                                                      \
            LOG("Cannot process \"" #key "\" since it's not included in the json object.");                                                          \
            LOG(" --> values: " + val.join(";"));                                                                                                    \
            LOG(" --> PS: " + ps);                                                                                                                   \
        }                                                                                                                                            \
    }

            // vmess v1 upgrader
            if (!vmessConf.contains("v"))
            {
                LOG("Detected deprecated vmess v1. Trying to upgrade...");
                if (const auto network = vmessConf["net"].toString(); network == "ws" || network == "h2")
                {
                    const QStringList hostComponents = vmessConf["host"].toString().replace(" ", "").split(";");
                    if (const auto nParts = hostComponents.length(); nParts == 1)
                        vmessConf["path"] = hostComponents[0], vmessConf["host"] = "";
                    else if (nParts == 2)
                        vmessConf["path"] = hostComponents[0], vmessConf["host"] = hostComponents[1];
                    else
                        vmessConf["path"] = "/", vmessConf["host"] = "";
                }
            }

            // Strict check of VMess protocol, to check if the specified value
            // is in the correct range.
            //
            // Get Alias (AKA ps) from address and port.
            {
                //
                //
                __vmess_checker__func(ps, << vmessConf["add"].toVariant().toString() + ":" + vmessConf["port"].toVariant().toString()); //
                __vmess_checker__func(add, nothing);                                                                                    //
                __vmess_checker__func(id, nothing);                                                                                     //
                __vmess_checker__func(scy, << "aes-128-gcm"                                                                             //
                                           << "chacha20-poly1305"                                                                       //
                                           << "auto"                                                                                    //
                                           << "none"                                                                                    //
                                           << "zero");                                                                                  //
                                                                                                                                        //
                __vmess_checker__func(type, << "none"                                                                                   //
                                            << "http"                                                                                   //
                                            << "srtp"                                                                                   //
                                            << "utp"                                                                                    //
                                            << "wechat-video");                                                                         //
                                                                                                                                        //
                // Unknown values must not turn a secured profile into plain TCP.
                net = vmessConf.value("net").toString().trimmed().toLower();
                if (IsWebSocket(net))
                    net = "ws";
                if (net.isEmpty())
                    net = "tcp";
                tls = vmessConf.value("tls").toString().trimmed().toLower();
                if (tls.isEmpty())
                    tls = "none";
                if ((vmessConf.contains("net") && !vmessConf.value("net").isString()) ||
                    !QStringList{ "tcp", "raw", "http", "h2", "ws", "kcp", "quic", "grpc", "xhttp", "splithttp", "httpupgrade" }.contains(net))
                {
                    *errMessage = QObject::tr("Unsupported VMess transport. Check the share link.");
                    return default;
                }
                if ((vmessConf.contains("tls") && !vmessConf.value("tls").isString()) ||
                    !QStringList{ "none", "tls", "xtls", "reality" }.contains(tls))
                {
                    *errMessage = QObject::tr("Unsupported VMess security type. Check the share link.");
                    return default;
                }
                sni = vmessConf.value("sni").toString();
                path = vmessConf.contains("path") ? vmessConf["path"].toVariant().toString() : (net == "quic" ? "" : "/");
                host = vmessConf.contains("host") ? vmessConf["host"].toVariant().toString() : (net == "quic" ? "none" : "");
            }

            // Respect connection type rather than obfs type
            if (QStringList{ "srtp", "utp", "wechat-video" }.contains(type)) //
            {                                                                //
                if (net != "quic" && net != "kcp")                           //
                {                                                            //
                    LOG("Reset obfs settings from " + type + " to none");    //
                    type = "none";                                           //
                }                                                            //
            }

            if (!vmessConf.value("id").isString() || id.trimmed().isEmpty() ||
                (vmessConf.contains("scy") && (!vmessConf.value("scy").isString() ||
                 (!vmessConf.value("scy").toString().isEmpty() && vmessConf.value("scy").toString() != scy))))
            {
                *errMessage = QObject::tr("Invalid VMess user ID or cipher.");
                return default;
            }
            bool validPort = false, validAid = true;
            port = vmessConf.value("port").toVariant().toString().toInt(&validPort);
            const auto alterId = vmessConf.value(vmessConf.contains("aid") ? "aid" : "alterId");
            aid = alterId.isUndefined() ? 0 : alterId.toVariant().toString().toInt(&validAid);
            if (!validPort || port < 1 || port > 65535 || !validAid || aid < 0 || aid > 65535)
            {
                *errMessage = QObject::tr("Invalid VMess port or alterId.");
                return default;
            }
            //
            // Apply the settings.
            // User
            VMessServerObject::UserObject user;
            user.id = id;
            user.alterId = aid;
            user.security = scy;
            //
            // Server
            VMessServerObject serv;
            serv.port = port;
            serv.address = add;
            serv.users.push_back(user);
            //
            //
            // Stream Settings
            StreamSettingsObject streaming;

            if (net == "tcp" || net == "raw")
            {
                streaming.tcpSettings.header.type = type;
            }
            else if (net == "http" || net == "h2")
            {
                // Fill hosts for HTTP
                for (const auto &_host : host.split(','))
                {
                    if (!_host.isEmpty())
                    {
                        streaming.httpSettings.host << _host.trimmed();
                    }
                }

                streaming.httpSettings.path = path;
            }
            else if (net == "ws")
            {
                if (!host.isEmpty())
                    streaming.wsSettings.headers["Host"] = host;
                streaming.wsSettings.path = path;
            }
            else if (net == "kcp")
            {
                streaming.kcpSettings.header.type = type;
            }
            else if (net == "quic")
            {
                streaming.quicSettings.security = host;
                streaming.quicSettings.header.type = type;
                streaming.quicSettings.key = path;
            }
            else if (net == "grpc")
            {
                streaming.grpcSettings.serviceName = path;
                streaming.grpcSettings.multiMode = vmessConf.value("mode") == "multi" || vmessConf.value("type") == "multi";
            }
            else if (net == "xhttp" || net == "splithttp" || net == "httpupgrade")
            {
                auto &settings = net == "httpupgrade" ? streaming.httpupgradeSettings : streaming.xhttpSettings;
                for (const auto field : { "host", "path", "mode", "extra" })
                    settings.insert(field, vmessConf.value(field));
                if (settings.value("extra").isString())
                {
                    const auto document = QJsonDocument::fromJson(settings.value("extra").toString().toUtf8());
                    if (!document.isObject())
                    {
                        *errMessage = QObject::tr("XHTTP extra settings must be a JSON object.");
                        return default;
                    }
                    settings["extra"] = document.object();
                }
            }

            streaming.security = tls;
            if (tls == "tls")
            {
                if (net == "ws" && !vmessConf.contains("sni") && vmessConf.value("host").isString())
                    sni = legacyWebSocketServerName(host);
                else if (net != "ws" && sni.isEmpty() && !host.isEmpty())
                    sni = host;
                streaming.tlsSettings.serverName = sni;
                streaming.tlsSettings.fingerprint = vmessConf.value("fp").toString();
                const auto alpn = vmessConf.value("alpn").toString();
                if (!alpn.isEmpty())
                    streaming.tlsSettings.alpn = alpn.split(",");
                const auto insecure = vmessConf.value("allowInsecure").toVariant().toString().toLower();
                streaming.tlsSettings.allowInsecure = insecure == "1" || insecure == "true";
            }
            else if (tls == "xtls")
                streaming.xtlsSettings.serverName = sni;
            else if (tls == "reality")
            {
                auto &settings = streaming.realitySettings;
                settings["serverName"] = sni;
                settings.insert("fingerprint", vmessConf.value("fp"));
                settings.insert("publicKey", vmessConf.value("pbk"));
                settings.insert("shortId", vmessConf.value("sid"));
                settings.insert("spiderX", vmessConf.value("spx"));
            }
            //
            // Network type
            // NOTE(DuckSoft): Damn vmess:// just don't write 'http' properly
            if (net == "h2")
                net = "http";
            streaming.network = net;
            if (const auto issue = ValidateClientStream(streaming.toJson()); !issue.isEmpty())
            {
                *errMessage = issue;
                return default;
            }
            //
            // VMess root config
            OUTBOUNDSETTING vConf;
            vConf["vnext"] = QJsonArray{ serv.toJson() };
            const auto outbound = GenerateOutboundEntry(OUTBOUND_TAG_PROXY, "vmess", vConf, streaming.toJson());
            root["outbounds"] = QJsonArray{ outbound };
            // If previous alias is empty, just the PS is needed, else, append a "_"
            *alias = alias->trimmed().isEmpty() ? ps : *alias + "_" + ps;
            return root;
#undef default
        }
    } // namespace serialization::vmess
} // namespace Qv2ray::core::connection
