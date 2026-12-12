#pragma once

#include <QJsonObject>
#include <QObject>
#include <QRegularExpression>

namespace Qv2ray::core::connection
{
    inline QString ValidateClientStream(const QJsonObject &stream)
    {
        if (stream.value("security") == "reality")
        {
            const auto reality = stream.value("realitySettings").toObject();
            const auto key = reality.value("password").toString(reality.value("publicKey").toString());
            static const QRegularExpression publicKey(QStringLiteral("\\A[A-Za-z0-9_-]{43}\\z"));
            static const QRegularExpression shortId(QStringLiteral("\\A(?:[0-9a-fA-F]{2}){0,8}\\z"));
            if (!publicKey.match(key).hasMatch())
                return QObject::tr("REALITY requires a 43-character Base64URL public key (pbk).");
            if (!shortId.match(reality.value("shortId").toString()).hasMatch())
                return QObject::tr("The REALITY short ID must be empty or contain up to 8 pairs of hexadecimal digits.");
        }
        const auto network = stream.value("network").toString();
        if (network == "xhttp" || network == "splithttp")
        {
            const auto settings = stream.value("xhttpSettings").toObject(stream.value("splithttpSettings").toObject());
            const auto mode = settings.value("mode").toString();
            if (!mode.isEmpty() && mode != "auto" && mode != "packet-up" && mode != "stream-up" && mode != "stream-one")
                return QObject::tr("Unsupported XHTTP mode. Use auto, packet-up, stream-up or stream-one.");
            if (settings.contains("extra") && !settings.value("extra").isObject())
                return QObject::tr("XHTTP extra settings must be a JSON object.");
        }
        return {};
    }
}
