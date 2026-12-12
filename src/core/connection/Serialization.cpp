#include "Serialization.hpp"

#include "Generation.hpp"
#include "core/handler/ConfigHandler.hpp"

namespace Qv2ray::core::connection
{
    namespace serialization
    {
        static QList<std::pair<QString, CONFIGROOT>> parseSingleLink(const QString &link, QString *aliasPrefix, QString *errMessage,
                                                                     QString *newGroup)
        {
            const auto TLSOptionsFilter = [](QJsonObject &conf) {
                const auto security = QJsonIO::GetValue(conf, "outbounds", 0, "streamSettings", "security").toString();
                if ((security == "tls" || security == "xtls") && GlobalConfig.advancedConfig.disableSystemRoot)
                    QJsonIO::SetValue(conf, true, { "outbounds", 0, "streamSettings", security + "Settings", "disableSystemRoot" });
            };

            QList<std::pair<QString, CONFIGROOT>> connectionConf;
            if (link.startsWith("vmess://") && link.contains("@"))
            {
                auto conf = vmess_new::Deserialize(link, aliasPrefix, errMessage);
                if (conf.isEmpty() || !errMessage->isEmpty())
                    return {};
                TLSOptionsFilter(conf);
                connectionConf << std::pair{ *aliasPrefix, conf };
            }
            else if (link.startsWith("vless://"))
            {
                auto conf = vless::Deserialize(link, aliasPrefix, errMessage);
                if (conf.isEmpty() || !errMessage->isEmpty())
                    return {};
                TLSOptionsFilter(conf);
                connectionConf << std::pair{ *aliasPrefix, conf };
            }
            else if (link.startsWith("vmess://"))
            {
                auto conf = vmess::Deserialize(link, aliasPrefix, errMessage);
                if (conf.isEmpty() || !errMessage->isEmpty())
                    return {};
                TLSOptionsFilter(conf);
                connectionConf << std::pair{ *aliasPrefix, conf };
            }
            else if (link.startsWith("ss://") && !link.contains("plugin="))
            {
                auto conf = ss::Deserialize(link, aliasPrefix, errMessage);
                if (conf.isEmpty() || !errMessage->isEmpty())
                    return {};
                connectionConf << std::pair{ *aliasPrefix, conf };
            }
            else
            {
                bool ok = false;
                const auto configs = PluginHost->TryDeserializeShareLink(link, aliasPrefix, errMessage, newGroup, ok);
                if (ok)
                {
                    errMessage->clear();
                    for (const auto &[_alias, _protocol, _outbound] : configs)
                    {
                        CONFIGROOT root;
                        auto outbound = GenerateOutboundEntry(OUTBOUND_TAG_PROXY, _protocol, OUTBOUNDSETTING(_outbound), {});
                        QJsonIO::SetValue(root, outbound, "outbounds", 0);
                        connectionConf << std::pair{ _alias, root };
                    }
                }
                else if (errMessage->isEmpty())
                {
                    *errMessage = QObject::tr("Unsupported share link format.");
                }
            }

            return connectionConf;
        }

        DecodedLink DecodeShareLink(const QString &link, QString &alias, QString &group)
        {
            if (link.startsWith("ssd://"))
                return ssd::Decode(link, group);
            DecodedLink result;
            QString error;
            const auto entries = parseSingleLink(link, &alias, &error, &group);
            for (const auto &[name, root] : entries)
                result.nodes.append({ name, root });
            if (!error.isEmpty() || entries.isEmpty())
                result.issues.append({ 0, error.isEmpty() ? QObject::tr("Unsupported share link format.") : error });
            return result;
        }

        QList<std::pair<QString, CONFIGROOT>> ConvertConfigFromString(const QString &link, QString *aliasPrefix, QString *errMessage,
                                                                      QString *newGroup)
        {
            QString fallbackGroup;
            const auto decoded = DecodeShareLink(link, *aliasPrefix, newGroup ? *newGroup : fallbackGroup);
            QList<std::pair<QString, CONFIGROOT>> nodes;
            for (const auto &entry : decoded.nodes)
                nodes.append({ entry.name, entry.root });
            QStringList issues;
            for (const auto &error : decoded.issues)
                issues << (error.item ? QObject::tr("SSD server %1: %2").arg(error.item).arg(error.reason) : error.reason);
            *errMessage = issues.join(NEWLINE);
            return nodes;
        }

        const QString ConvertConfigToString(const ConnectionGroupPair &identifier, bool isSip002, QString *error)
        {
            if (error)
                error->clear();
            auto alias = GetDisplayName(identifier.connectionId);
            if (IsComplexConfig(identifier.connectionId))
            {
                return QV2RAY_SERIALIZATION_COMPLEX_CONFIG_PLACEHOLDER;
            }
            auto server = ConnectionManager->GetConnectionRoot(identifier.connectionId);
            return ConvertConfigToString(alias, GetDisplayName(identifier.groupId), server, isSip002, error);
        }

        const QString ConvertConfigToString(const QString &alias, const QString &groupName, const CONFIGROOT &server, bool isSip002, QString *error)
        {
            if (error)
                error->clear();
            if (server.value("outbounds").toArray().isEmpty())
                return {};
            const auto outbound = OUTBOUND(server["outbounds"].toArray().first().toObject());
            const auto type = outbound["protocol"].toString();
            const auto settings = outbound["settings"].toObject();
            const auto streamSettings = outbound["streamSettings"].toObject();
            if (IsWebSocket(streamSettings.value("network").toString()) &&
                WebSocketHost::read(streamSettings.value("wsSettings").toObject()).conflict)
            {
                if (error)
                    *error = WebSocketHost::warning();
                return {};
            }

            QString sharelink;

            if (type.isEmpty())
            {
                return "";
            }

            if (type == "vmess")
            {
                const auto vmessServer = VMessServerObject::fromJson(settings["vnext"].toArray().first().toObject());
                const auto transport = StreamSettingsObject::fromJson(streamSettings);
                if (GlobalConfig.uiConfig.useOldShareLinkFormat)
                    sharelink = vmess::Serialize(transport, vmessServer, alias);
                else
                    sharelink = vmess_new::Serialize(transport, vmessServer, alias);
            }
            else if (type == "shadowsocks")
            {
                auto ssServer = ShadowSocksServerObject::fromJson(settings["servers"].toArray().first().toObject());
                sharelink = ss::Serialize(ssServer, alias, isSip002);
            }
            else
            {
                bool ok = false;
                sharelink = PluginHost->SerializeOutbound(type, settings, streamSettings, alias, groupName, &ok);
                Q_UNUSED(ok)
            }

            return sharelink;
        }

    } // namespace serialization
} // namespace Qv2ray::core::connection
