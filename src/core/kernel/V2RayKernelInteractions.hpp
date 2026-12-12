#pragma once
#include "base/Qv2rayBase.hpp"
#include "core/kernel/KernelProfile.hpp"
#include "core/kernel/QvKernelABIChecker.hpp"

class QProcess;

namespace Qv2ray::core::kernel
{
    class APIWorker;
    class V2RayKernelInstance : public QObject
    {
        Q_OBJECT
      public:
        explicit V2RayKernelInstance(QObject *parent = nullptr);
        ~V2RayKernelInstance() override;
        //
        std::optional<QString> StartConnection(const CONFIGROOT &root);
        void StopConnection();
        bool ProcessStopped() const;
        bool IsKernelRunning() const
        {
            return kernelStarted;
        }
        //
        static std::optional<QString> ValidateConfig(const QString &path);
        static QVector<QString> ValidateSubscriptionOutbounds(const QJsonArray &outbounds);
        static std::optional<QString> CheckKernelFiles(const QString &corePath, const QString &assetsPath);
#if QV2RAY_FEATURE(kernel_check_permission)
        static std::pair<bool, std::optional<QString>> CheckAndSetCoreExecutableState(const QString &vCorePath);
#endif

      signals:
        void OnProcessErrored(const QString &errMessage);
        void OnProcessOutputReadyRead(const QString &output);
        void OnNewStatsDataArrived(const QMap<StatisticsType, QvStatsSpeed> &data);

      private:
        static KernelCheck CheckConfiguration(const QString &path, const QString &corePath, const QString &assetsPath);
        APIWorker *apiWorker;
        QProcess *vProcess;
        bool apiEnabled = false;
        bool kernelStarted = false;
    };
} // namespace Qv2ray::core::kernel

using namespace Qv2ray::core::kernel;
