/**
 * A Naive SSD Decoder for Qv2ray
 *
 * @author DuckSoft <realducksoft@gmail.com>
 * @copyright Licensed under GPLv3.
 */
#include "core/connection/Generation.hpp"
#include "core/connection/Serialization.hpp"
#include "core/connection/SubscriptionValidation.hpp"

namespace Qv2ray::core::connection::serialization::ssd
{
    DecodedLink Decode(const QString &uri, QString &groupName)
    {
        DecodedLink result;
        const auto source = QJsonDocument::fromJson(SafeBase64Decode(uri.mid(6)).toUtf8()).object();
        const auto servers = source.value("servers").toArray();
        if (!uri.startsWith("ssd://") || !source.value("airport").isString() || servers.isEmpty())
        {
            result.issues.append({ 0, QObject::tr("Invalid or empty SSD subscription.") });
            return result;
        }
        groupName = source.value("airport").toString();
        for (int i = 0; i < servers.size(); ++i)
        {
            const int position = i + 1;
            if (!servers.at(i).isObject())
            {
                result.issues.append({ position, QObject::tr("Expected a server object.") });
                continue;
            }
            const auto server = servers.at(i).toObject();
            const auto option = [&](const QString &key) { return server.contains(key) ? server.value(key) : source.value(key); };
            ShadowSocksServerObject settings;
            settings.address = server.value("server").toString();
            settings.port = option("port").toInt();
            settings.method = option("encryption").toString();
            settings.password = option("password").toString();
            if (settings.method.compare("rc4-md5", Qt::CaseInsensitive) == 0)
            {
                result.issues.append({ position, QObject::tr("This SSD link uses unsupported RC4-MD5 encryption.") });
                continue;
            }
            CONFIGROOT root;
            root["outbounds"] = QJsonArray{ GenerateOutboundEntry(OUTBOUND_TAG_PROXY, "shadowsocks", GenerateShadowSocksOUT({ settings }), {}) };
            if (const auto error = ValidateSubscriptionNode(root); !error.isEmpty())
            {
                result.issues.append({ position, error });
                continue;
            }
            const auto defaultName = settings.address + ":" + QString::number(settings.port);
            const auto name = server.value("remarks").toString(defaultName);
            const double ratio = server.value("ratio").toDouble(1.0);
            result.nodes.append({ QV2RAY_SSD_DEFAULT_NAME_PATTERN.arg(groupName, name).arg(ratio), root, position });
        }
        return result;
    }
}
