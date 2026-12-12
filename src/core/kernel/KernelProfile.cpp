#include "KernelProfile.hpp"

#include "base/models/QvSettingsObject.hpp"

#include <QCoreApplication>
#include <QJsonArray>

namespace Qv2ray::core::kernel
{
    StreamSupport ConfiguredStreamSupport(const QString &path)
    {
#ifdef Q_OS_MACOS
        if (IsQvAio() && path == base::config::Qv2rayConfig_Kernel::BundledAssetsPath() + "/xray")
            return StreamSupport::ModernXray;
#else
        Q_UNUSED(path)
#endif
        return StreamSupport::Unspecified;
    }

    QString StreamSettingsError(StreamSupport support, const QString &network, const QString &security, bool allowInsecure)
    {
        const auto transport = network.toLower();
        if (support == StreamSupport::ModernXray)
        {
            if (transport == "http" || transport == "h2" || transport == "h3" || transport == "http2" || transport == "quic" ||
                transport == "domainsocket" || transport == "ds")
                return QCoreApplication::translate("KernelProfile", "This Xray version does not support the %1 transport. "
                                                                    "Use a matching server profile or select a compatible core.")
                    .arg(transport);
            if (security.compare("xtls", Qt::CaseInsensitive) == 0)
                return QCoreApplication::translate("KernelProfile", "This Xray version no longer supports legacy XTLS. "
                                                                    "Use a matching TLS or REALITY profile, or select a compatible core.");
            if (security.compare("tls", Qt::CaseInsensitive) == 0 && allowInsecure)
                return QCoreApplication::translate("KernelProfile", "This Xray version does not support allowInsecure. "
                                                                    "Enable certificate verification and check the server name.");
        }
        if (support == StreamSupport::V2Ray427 && (transport == "grpc" || transport == "raw" || transport == "xhttp" ||
                                                    transport == "splithttp" || transport == "httpupgrade"))
            return QCoreApplication::translate("KernelProfile", "V2Ray 4.27 does not support the %1 transport. Select a compatible core.")
                .arg(transport);
        return {};
    }

    QString ConfigStreamError(StreamSupport support, const QJsonObject &root)
    {
        for (const auto section : { "inbounds", "outbounds" })
        {
            for (const auto &entry : root.value(section).toArray())
            {
                const auto stream = entry.toObject().value("streamSettings").toObject();
                const auto issue = StreamSettingsError(support, stream.value("network").toString(), stream.value("security").toString(),
                                                       stream.value("tlsSettings").toObject().value("allowInsecure").toBool());
                if (!issue.isEmpty())
                    return issue;
            }
        }
        return {};
    }
}
