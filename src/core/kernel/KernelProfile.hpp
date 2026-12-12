#pragma once

#include <QJsonObject>
#include <QString>

namespace Qv2ray::core::kernel
{
    // Only restrict features we know are incompatible. Unknown external cores
    // get their own configuration test, never the bundled core's restrictions.
    enum class StreamSupport
    {
        Unspecified,
        ModernXray,
        V2Ray427
    };

    StreamSupport ConfiguredStreamSupport(const QString &path);
    QString StreamSettingsError(StreamSupport support, const QString &network, const QString &security = {}, bool allowInsecure = false);
    QString ConfigStreamError(StreamSupport support, const QJsonObject &root);
}
