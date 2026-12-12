#include "V2RayKernelInteractions.hpp"

#include "APIBackend.hpp"
#include "core/connection/ConnectionIO.hpp"
#include "utils/QvHelpers.hpp"

#include <QProcess>
#include <QtConcurrentRun>

#define QV2RAY_GENERATED_FILE_PATH (QV2RAY_GENERATED_DIR + "config.gen.json")
#define QV_MODULE_NAME "ProxyCore"

namespace Qv2ray::core::kernel
{
#if QV2RAY_FEATURE(kernel_check_permission)
    std::pair<bool, std::optional<QString>> V2RayKernelInstance::CheckAndSetCoreExecutableState(const QString &vCorePath)
    {
#ifdef Q_OS_UNIX
        // For Linux/macOS users: if they cannot execute the core,
        // then we shall grant the permission to execute it.
        QFile coreFile(vCorePath);
        if (!coreFile.permissions().testFlag(QFileDevice::ExeUser))
        {
#if QV2RAY_FEATURE(kernel_set_permission)
            DEBUG("Core file not executable. Trying to enable.");
            const auto result = coreFile.setPermissions(coreFile.permissions().setFlag(QFileDevice::ExeUser));
            if (!result)
            {
                DEBUG("Failed to enable executable permission.");
                const auto message = tr("Core file is lacking executable permission for the current user.") +
                                     tr("Qv2ray tried to set, but failed because permission denied.");
                return { false, message };
            }
            else
            {
                DEBUG("Core executable permission set.");
            }
#endif
            LOG("Core file not executable.");
            return { false, tr("Core file not executable.") };
        }
        else
        {
            DEBUG("Core file is executable.");
        }
        return { true, std::nullopt };
#else
        // For Windows and other users: just skip this check.
        DEBUG("Skipped check and set core executable state.");
        return { true, tr("Check is skipped") };
#endif
    }
#endif

    std::optional<QString> V2RayKernelInstance::CheckKernelFiles(const QString &corePath, const QString &assetsPath)
    {
        QFile coreFile(corePath);

        if (corePath.isEmpty() || !coreFile.exists())
            return tr("Proxy core executable not found.");

#if QV2RAY_FEATURE(kernel_check_filename)
        const QFileInfo selected(corePath);
        if (selected == QFileInfo(QCoreApplication::applicationFilePath()) || selected.baseName().compare("v2ctl", Qt::CaseInsensitive) == 0)
            return tr("Select the proxy core executable, not Qv2ray or v2ctl.");
#endif
        if (!QFileInfo(coreFile).isFile() || !coreFile.open(QFile::ReadOnly))
            return tr("Cannot open the proxy core. Select a readable executable file.");

        coreFile.close();

#if QV2RAY_FEATURE(kernel_check_abi)
        // Get Core ABI.
        const auto [abi, err] = kernel::abi::deduceKernelABI(corePath);
        if (err)
        {
            LOG("Core ABI deduction failed: " + *err);
            return *err;
        }
        LOG("Core ABI: " + kernel::abi::abiToString(*abi));

        // Get Compiled ABI
        auto compiledABI = kernel::abi::COMPILED_ABI_TYPE;
        LOG("Host ABI: " + kernel::abi::abiToString(compiledABI));

        // Check ABI Compatibility.
        switch (kernel::abi::checkCompatibility(compiledABI, *abi))
        {
            case kernel::abi::ABI_NOPE:
            {
                LOG("Host is incompatible with core");
                const auto msg = tr("The proxy core is incompatible with your platform.\r\n"
                                    "Expected core ABI is %1, but got actual %2.\r\n"
                                    "Maybe you have downloaded the wrong core?")
                                     .arg(kernel::abi::abiToString(compiledABI), kernel::abi::abiToString(*abi));
                return msg;
            }
            case kernel::abi::ABI_MAYBE:
            {
                LOG("WARNING: Host maybe incompatible with core");
                break;
            }
            case kernel::abi::ABI_PERFECT:
            {
                LOG("Host is compatible with core");
                break;
            }
        }
#endif

#if QV2RAY_FEATURE(kernel_check_permission)
        // Check executable permissions.
        const auto [isExecutableOk, strExecutableErr] = CheckAndSetCoreExecutableState(corePath);
        if (!isExecutableOk)
            return strExecutableErr.value_or("");
#endif
        //
        // Check file existance.
        // From: https://www.v2fly.org/chapter_02/env.html#asset-location
        const bool hasGeoIP = !assetsPath.isEmpty() && QFileInfo(QDir(assetsPath), "geoip.dat").isFile();
        const bool hasGeoSite = !assetsPath.isEmpty() && QFileInfo(QDir(assetsPath), "geosite.dat").isFile();

        if (!hasGeoIP && !hasGeoSite)
            return tr("The core assets directory must contain geoip.dat and geosite.dat.");

        if (!hasGeoIP)
            return tr("No geoip.dat in assets path.");

        if (!hasGeoSite)
            return tr("No geosite.dat in assets path.");

        return std::nullopt;
    }

    static QProcessEnvironment kernelEnvironment(const QString &assetsPath)
    {
        auto env = QProcessEnvironment::systemEnvironment();
        env.insert("v2ray.location.asset", assetsPath);
        env.insert("V2RAY_LOCATION_ASSET", assetsPath);
        env.insert("XRAY_LOCATION_ASSET", assetsPath);
        return env;
    }

    // Test native outbounds together. Only split a rejected batch, so a large
    // valid subscription incurs one configuration check, not one per node.
    static QVector<QString> checkOutbounds(const QJsonArray &outbounds, const QString &path, const QString &assets)
    {
        const auto check = ProbeKernel(path);
        QVector<QString> errors(outbounds.size());
        if (!check.profile)
            return errors.fill(QObject::tr("Could not identify the configured proxy core."));
        QJsonArray candidates;
        QVector<int> indexes;
        for (int i = 0; i < outbounds.size(); ++i)
        {
            auto out = outbounds.at(i).toObject();
            const auto issue = ConfigStreamError(check.profile->streamSupport(), QJsonObject{ { "outbounds", QJsonArray{ out } } });
            if (!issue.isEmpty())
            {
                errors[i] = issue;
                continue;
            }
            out["tag"] = "check-" + QString::number(i);
            candidates.append(out);
            indexes.append(i);
        }
        QElapsedTimer elapsed;
        elapsed.start();
        const auto budget = [&] { return int(qMax<qint64>(0, 8000 - elapsed.elapsed())); };
        auto arguments = check.profile->testArguments("stdin:");
        if (check.profile->kind == KernelProfile::Kind::V2Ray5)
            arguments << "-format" << "json";
        const auto environment = kernelEnvironment(assets);
        const auto run = [&](const auto &self, int first, int end) -> bool {
            if (first == end)
                return true;
            if (budget() <= 0)
                return false;
            QJsonArray batch;
            for (int i = first; i < end; ++i)
                batch.append(candidates.at(i));
            const auto bytes = QJsonDocument(QJsonObject{ { "outbounds", batch } }).toJson(QJsonDocument::Compact);
            QProcess process;
            process.setProcessEnvironment(environment);
            // Input stays in memory. Core diagnostics can echo credentials.
            process.setStandardOutputFile(QProcess::nullDevice());
            process.setStandardErrorFile(QProcess::nullDevice());
            process.start(path, arguments);
            if (!process.waitForStarted(budget()) || process.write(bytes) != bytes.size())
                return false;
            process.closeWriteChannel();
            if (!process.waitForFinished(budget()))
            {
                process.kill();
                process.waitForFinished(1000);
                return false;
            }
            if (process.exitStatus() != QProcess::NormalExit)
                return false;
            if (process.exitCode() == 0)
                return true;
            if (end - first == 1)
            {
                errors[indexes.at(first)] = QObject::tr("%1 rejected the outbound configuration.").arg(check.profile->displayName());
                return true;
            }
            const int middle = first + (end - first) / 2;
            return self(self, first, middle) && self(self, middle, end);
        };
        if (!run(run, 0, candidates.size()))
            errors.fill(QObject::tr("Core validation failed or timed out."));
        return errors;
    }

    QVector<QString> V2RayKernelInstance::ValidateSubscriptionOutbounds(const QJsonArray &outbounds)
    {
        if (outbounds.isEmpty())
            return {};
        const auto path = GlobalConfig.kernelConfig.KernelPath();
        const auto assets = GlobalConfig.kernelConfig.AssetsPath();
        if (const auto error = CheckKernelFiles(path, assets))
            return QVector<QString>(outbounds.size(), *error);
        QFutureWatcher<QVector<QString>> watcher;
        QEventLoop loop;
        QObject::connect(&watcher, &QFutureWatcher<QVector<QString>>::finished, &loop, &QEventLoop::quit);
        watcher.setFuture(QtConcurrent::run(checkOutbounds, outbounds, path, assets));
        if (!watcher.isFinished())
            loop.exec(QEventLoop::ExcludeUserInputEvents);
        if (path != GlobalConfig.kernelConfig.KernelPath() || assets != GlobalConfig.kernelConfig.AssetsPath())
            return QVector<QString>(outbounds.size(), tr("The proxy core changed during validation. Please retry."));
        return watcher.result();
    }

    KernelCheck V2RayKernelInstance::CheckConfiguration(const QString &path, const QString &corePath, const QString &assetsPath)
    {
        if (const auto error = CheckKernelFiles(corePath, assetsPath))
            return { {}, *error };
        const auto check = ProbeKernel(corePath);
        if (!check.profile)
            return check;

        // V2Ray 4 can accept a REALITY profile while ignoring its security
        // settings. Reject incompatible combinations even on a successful test.
        QFile file(path);
        if (!file.open(QFile::ReadOnly))
            return { {}, tr("Could not read the core configuration.") };
        const auto root = QJsonDocument::fromJson(file.readAll()).object();
        file.close();
        const auto issue = ConfigStreamError(check.profile->streamSupport(), root);
        if (!issue.isEmpty())
            return { {}, issue };

        QProcess process;
        process.setProcessEnvironment(kernelEnvironment(assetsPath));
        process.setStandardInputFile(QProcess::nullDevice());
        process.start(corePath, check.profile->testArguments(path));
        if (!process.waitForStarted(3000))
            return { {}, tr("Could not launch the core configuration check: %1").arg(process.errorString()) };
        if (!process.waitForFinished(10000))
        {
            process.kill();
            process.waitForFinished(1000);
            return { {}, tr("The core configuration check timed out.") };
        }
        if (process.exitStatus() != QProcess::NormalExit || process.exitCode() != 0)
        {
            // Do not display raw process output, which may contain credentials.
            return { {}, tr("%1 rejected the configuration (exit code %2).").arg(check.profile->displayName()).arg(process.exitCode()) };
        }
        return check;
    }

    std::optional<QString> V2RayKernelInstance::ValidateConfig(const QString &path)
    {
        const auto &kernel = GlobalConfig.kernelConfig;
        const auto check = CheckConfiguration(path, kernel.KernelPath(), kernel.AssetsPath());
        if (!check.profile)
            return check.error;
        return std::nullopt;
    }

    V2RayKernelInstance::V2RayKernelInstance(QObject *parent) : QObject(parent)
    {
        vProcess = new QProcess();
        connect(vProcess, &QProcess::readyReadStandardOutput, this,
                [&]() { emit OnProcessOutputReadyRead(vProcess->readAllStandardOutput().trimmed()); });
        connect(vProcess, &QProcess::stateChanged, [&](QProcess::ProcessState state) {
            DEBUG("Proxy core process status changed: " + QVariant::fromValue(state).toString());

            // If the core crashed AFTER we start it.
            if (kernelStarted && state == QProcess::NotRunning)
            {
                LOG("Proxy core crashed.");
                StopConnection();
                emit OnProcessErrored(tr("The proxy core stopped unexpectedly."));
            }
        });
        apiWorker = new APIWorker();
        qRegisterMetaType<StatisticsType>();
        qRegisterMetaType<QMap<StatisticsType, QvStatsSpeed>>();
        connect(apiWorker, &APIWorker::OnAPIErrored, this, &V2RayKernelInstance::OnProcessOutputReadyRead);
        connect(apiWorker, &APIWorker::onAPIDataReady, this, &V2RayKernelInstance::OnNewStatsDataArrived);
        kernelStarted = false;
    }

    std::optional<QString> V2RayKernelInstance::StartConnection(const CONFIGROOT &root)
    {
        if (kernelStarted)
        {
            LOG("Status is invalid, expect STOPPED when calling StartConnection");
            return tr("The proxy core is already running.");
        }

        const auto filePath = QV2RAY_GENERATED_FILE_PATH;
        if (!StringToFile(JsonToString(root), filePath))
            return tr("Could not write the generated core configuration.");

        const auto corePath = GlobalConfig.kernelConfig.KernelPath();
        const auto assetsPath = GlobalConfig.kernelConfig.AssetsPath();
        const auto check = CheckConfiguration(filePath, corePath, assetsPath);
        if (!check.profile)
            return tr("Could not start the proxy core: %1").arg(check.error);

        LOG("Starting " + check.profile->displayName());
        vProcess->setProcessEnvironment(kernelEnvironment(assetsPath));
        vProcess->start(corePath, check.profile->runArguments(filePath), QIODevice::ReadWrite | QIODevice::Text);
        if (!vProcess->waitForStarted(3000))
        {
            const auto error = vProcess->errorString();
            vProcess->kill();
            vProcess->waitForFinished();
            return tr("Could not start the core: %1").arg(error);
        }
        kernelStarted = true;

        QMap<bool, QMap<QString, QString>> tagProtocolMap;
        for (const auto isOutbound : { GlobalConfig.uiConfig.graphConfig.useOutboundStats, false })
        {
            for (const auto &item : root[isOutbound ? "outbounds" : "inbounds"].toArray())
            {
                const auto tag = item.toObject()["tag"].toString("");
                if (tag == API_TAG_INBOUND)
                    continue;
                if (tag.isEmpty())
                {
                    LOG("Ignored inbound with empty tag.");
                    continue;
                }
                tagProtocolMap[isOutbound][tag] = item.toObject()["protocol"].toString();
            }
        }

        apiEnabled = false;
        if (QvCoreApplication->StartupArguments.noAPI)
        {
            LOG("API has been disabled by the command line arguments");
        }
        else if (!GlobalConfig.kernelConfig.enableAPI)
        {
            LOG("API has been disabled by the global config option");
        }
        else if (tagProtocolMap.isEmpty())
        {
            LOG("RARE: API is disabled since no inbound tags configured. This is usually caused by a bad complex config.");
        }
        else
        {
            DEBUG("Starting API");
            apiWorker->StartAPI(tagProtocolMap);
            apiEnabled = true;
        }

        return std::nullopt;
    }

    bool V2RayKernelInstance::ProcessStopped() const
    {
        return vProcess->state() == QProcess::NotRunning;
    }

    void V2RayKernelInstance::StopConnection()
    {
        if (apiEnabled)
        {
            apiWorker->StopAPI();
            apiEnabled = false;
        }

        // Set this to false BEFORE close the Process, since we need this flag
        // to capture the real kernel CRASH
        kernelStarted = false;
        vProcess->close();
        // Block until the core exits
        // Should we use -1 instead of waiting for 30secs?
        vProcess->waitForFinished();
    }

    V2RayKernelInstance::~V2RayKernelInstance()
    {
        if (kernelStarted)
        {
            StopConnection();
        }

        delete apiWorker;
        delete vProcess;
    }

} // namespace Qv2ray::core::kernel
