#pragma once
#include "base/Qv2rayBase.hpp"

#include <QFutureWatcher>
#include <QTimer>
#include <memory>

namespace Qv2ray::core::kernel
{
    class APIWorker : public QObject
    {
        Q_OBJECT

      public:
        APIWorker();
        ~APIWorker() override;
        void StartAPI(const QMap<bool, QMap<QString, QString>> &tagProtocolPair);
        void StopAPI();

      signals:
        void onAPIDataReady(const QMap<StatisticsType, QvStatsSpeed> &data);
        void OnAPIErrored(const QString &err);

      private:
        struct Session;
        struct Sample
        {
            QMap<StatisticsType, QvStatsSpeed> data;
            int errorCode = 0;
        };
        void poll();
        void finishSample();

        QTimer timer;
        QFutureWatcher<Sample> watcher;
        std::shared_ptr<Session> active;
        std::shared_ptr<Session> pending;
        int consecutiveErrors = 0;
    };
} // namespace Qv2ray::core::kernel
