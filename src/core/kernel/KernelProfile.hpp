#pragma once

#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVersionNumber>
#include <optional>

namespace Qv2ray::core::kernel
{
    // Only restrict features we know are incompatible. Unknown external cores
    // get their own configuration test, never the bundled core's restrictions.
    enum class StreamSupport
    {
        Unspecified,
        ModernXray,
        V2Ray,
        LegacyV2Ray
    };

    struct KernelProfile
    {
        enum class Kind
        {
            Xray,
            V2Ray4,
            V2Ray5
        };

        Kind kind;
        QVersionNumber version;
        QString displayName() const;
        StreamSupport streamSupport() const;
        QStringList testArguments(const QString &path) const;
        QStringList runArguments(const QString &path) const;
        static std::optional<KernelProfile> parseVersion(const QByteArray &output);
    };

    struct KernelCheck
    {
        std::optional<KernelProfile> profile;
        QString error;
    };

    KernelCheck ProbeKernel(const QString &path);
    StreamSupport ConfiguredStreamSupport(const QString &path);
    QString StreamSettingsError(StreamSupport support, const QString &network, const QString &security = {}, bool allowInsecure = false);
    QString ConfigStreamError(StreamSupport support, const QJsonObject &root);
}
