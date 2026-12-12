#include "KernelProfile.hpp"

#include "base/models/QvSettingsObject.hpp"

#include <QCoreApplication>
#include <QDateTime>
#include <QFileInfo>
#include <QJsonArray>
#include <QMutex>
#include <QProcess>
#include <QRegularExpression>

namespace Qv2ray::core::kernel
{
    namespace
    {
        // Editor hints only. Never choose launch arguments from a cached result.
        QMutex hintMutex;
        struct KernelHint
        {
            QString path;
            QDateTime modified;
            qint64 size;
            StreamSupport support;
        };
        KernelHint lastHint{};
    }

    QString KernelProfile::displayName() const
    {
        return (kind == Kind::Xray ? QStringLiteral("Xray ") : QStringLiteral("V2Ray ")) + version.toString();
    }

    StreamSupport KernelProfile::streamSupport() const
    {
        if (kind == Kind::Xray && version >= QVersionNumber(26, 11, 9))
            return StreamSupport::ModernXray;
        if (kind == Kind::V2Ray4 && version.minorVersion() <= 33)
            return StreamSupport::LegacyV2Ray;
        if (kind == Kind::V2Ray4 || kind == Kind::V2Ray5)
            return StreamSupport::V2Ray;
        return StreamSupport::Unspecified;
    }

    QStringList KernelProfile::testArguments(const QString &path) const
    {
        switch (kind)
        {
            case Kind::Xray: return { "run", "-test", "-c", path };
            case Kind::V2Ray4: return { "-test", "-config", path };
            case Kind::V2Ray5: return { "test", "-c", path };
        }
        return {};
    }

    QStringList KernelProfile::runArguments(const QString &path) const
    {
        switch (kind)
        {
            case Kind::Xray: return { "run", "-c", path };
            case Kind::V2Ray4: return { "--config", path };
            case Kind::V2Ray5: return { "run", "-config", path };
        }
        return {};
    }

    std::optional<KernelProfile> KernelProfile::parseVersion(const QByteArray &output)
    {
        // Accept a version banner, never a usage message mentioning an engine.
        static const QRegularExpression pattern(QStringLiteral(R"(^(Xray|V2Ray|V2Fly)\s+v?(\d+\.\d+(?:\.\d+)?)(?=[-+\s]|$))"),
                                                QRegularExpression::CaseInsensitiveOption);
        const auto match = pattern.match(QString::fromUtf8(output.left(1024)).trimmed());
        if (!match.hasMatch())
            return std::nullopt;
        const auto version = QVersionNumber::fromString(match.captured(2));
        if (match.captured(1).compare("Xray", Qt::CaseInsensitive) == 0)
            return KernelProfile{ Kind::Xray, version };
        if (version.majorVersion() == 4 || version.majorVersion() == 5)
            return KernelProfile{ version.majorVersion() == 4 ? Kind::V2Ray4 : Kind::V2Ray5, version };
        return std::nullopt;
    }

    KernelCheck ProbeKernel(const QString &path)
    {
        // With V2Ray 4, "version" can start a regular process reading stdin.
        // Try its flag first and close stdin on both dialects.
        for (const auto arg : { "--version", "version" })
        {
            QProcess process;
            process.setStandardInputFile(QProcess::nullDevice());
            process.start(path, QStringList{ arg });
            if (!process.waitForStarted(3000))
                return { {}, QCoreApplication::translate("KernelProfile", "Could not launch the core: %1").arg(process.errorString()) };
            if (!process.waitForFinished(3000))
            {
                process.kill();
                process.waitForFinished(1000);
                return { {}, QCoreApplication::translate("KernelProfile", "The core version check timed out.") };
            }
            if (process.exitStatus() != QProcess::NormalExit)
                return { {}, QCoreApplication::translate("KernelProfile", "The core crashed during its version check.") };
            const auto output = process.readAllStandardOutput();
            const auto profile = KernelProfile::parseVersion(output.isEmpty() ? process.readAllStandardError() : output);
            if (!profile)
                continue;
            if (process.exitCode() != 0)
                return { {}, QCoreApplication::translate("KernelProfile", "The core version check failed (exit code %1).").arg(process.exitCode()) };
            QMutexLocker lock(&hintMutex);
            const QFileInfo file(path);
            lastHint = { file.absoluteFilePath(), file.lastModified(), file.size(), profile->streamSupport() };
            return { profile, {} };
        }
        return { {}, QCoreApplication::translate("KernelProfile", "Could not identify the executable. Select Xray or V2Ray 4/5.") };
    }

    StreamSupport ConfiguredStreamSupport(const QString &path)
    {
#ifdef Q_OS_MACOS
        if (IsQvAio() && path == base::config::Qv2rayConfig_Kernel::BundledAssetsPath() + "/xray")
            return StreamSupport::ModernXray;
#endif
        QMutexLocker lock(&hintMutex);
        const QFileInfo file(path);
        if (file.absoluteFilePath() == lastHint.path && file.lastModified() == lastHint.modified && file.size() == lastHint.size)
            return lastHint.support;
        return StreamSupport::Unspecified;
    }

    QString StreamSettingsError(StreamSupport support, const QString &network, const QString &security, bool allowInsecure)
    {
        const auto transport = network.toLower();
        if (support == StreamSupport::V2Ray || support == StreamSupport::LegacyV2Ray)
        {
            if (security.compare("reality", Qt::CaseInsensitive) == 0)
                return QCoreApplication::translate("KernelProfile", "V2Ray may ignore REALITY and connect without encryption. "
                                                                    "Select Xray to use this profile.");
            if ((support == StreamSupport::LegacyV2Ray && transport == "grpc") || transport == "raw" || transport == "xhttp" ||
                transport == "splithttp" || transport == "httpupgrade")
                return QCoreApplication::translate("KernelProfile", "This V2Ray version does not support the %1 transport. Select a compatible core.")
                    .arg(transport);
        }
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
        return {};
    }

    QString ConfigStreamError(StreamSupport support, const QJsonObject &root)
    {
        for (const auto section : { "inbounds", "outbounds" })
        {
            for (const auto &entry : root.value(section).toArray())
            {
                const auto stream = entry.toObject().value("streamSettings").toObject();
                if (base::objects::IsWebSocket(stream.value("network").toString()) &&
                    base::objects::WebSocketHost::read(stream.value("wsSettings").toObject()).conflict)
                    return base::objects::WebSocketHost::warning();
                const auto issue = StreamSettingsError(support, stream.value("network").toString(), stream.value("security").toString(),
                                                       stream.value("tlsSettings").toObject().value("allowInsecure").toBool());
                if (!issue.isEmpty())
                    return issue;
                if (entry.toObject().value("protocol").toString() != "vless")
                    continue;
                const auto settings = entry.toObject().value("settings").toObject();
                for (const auto &server : settings.value("vnext").toArray())
                {
                    for (const auto &user : server.toObject().value("users").toArray())
                    {
                        const auto flow = user.toObject().value("flow").toString();
                        if (flow.isEmpty())
                            continue;
                        const bool vision = flow == "xtls-rprx-vision" || flow == "xtls-rprx-vision-udp443";
                        if (vision && (support == StreamSupport::V2Ray || support == StreamSupport::LegacyV2Ray))
                            return QCoreApplication::translate("KernelProfile", "Select Xray to use VLESS Vision.");
                        if (!vision && support == StreamSupport::ModernXray)
                            return QCoreApplication::translate("KernelProfile", "This Xray version does not support the selected VLESS flow. "
                                                                               "Check the server profile before changing it.");
                    }
                }
            }
        }
        return {};
    }
}
