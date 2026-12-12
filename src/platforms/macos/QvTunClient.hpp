#pragma once

#include "base/models/QvConfigIdentifier.hpp"

#include <QJsonObject>
#include <QDateTime>
#include <QQueue>
#include <QObject>
#include <QTimer>

#include <functional>

class QLocalSocket;
class QNetworkReply;

namespace Qv2ray::platforms::macos
{
    class QvTunClient : public QObject
    {
        Q_OBJECT

      public:
        enum class State
        {
            Unavailable,
            Disabled,
            Enabling,
            AwaitingHandover,
            Connecting,
            Connected,
            Offline,
            Disabling,
            Unverified,
        };

        explicit QvTunClient(QObject *parent = nullptr);
        bool Enable(const base::ConnectionGroupPair &selection, const QJsonObject &profile, const std::function<QString()> &handover);
        bool Disable();
        bool Retry();
        void Refresh();
        void CheckHttps(const QUrl &url);
        bool CheckingHttps() const { return check != nullptr; }
        int HttpsMillis() const { return httpsMillis; }
        const QString &HttpsDetail() const { return httpsDetail; }
        bool IsRestoring() const { return disableRequested || pendingAction == "disable"; }
        bool IsTransitioning() const;
        const QString &Stage() const { return stage; }
        const QString &SessionId() const { return sessionId; }
        int RetrySeconds() const;
        QStringList Logs(bool debug) const;
        void ClearLogs();
        void Record(const QString &text, const QString &level = "info");
        bool ProtectionStatusExpected() const;
        bool IsBusy() const { return pending != nullptr || handingOver; }
        State GetState() const { return state; }
        const QString &Message() const { return message; }
        const base::ConnectionGroupPair &Selection() const { return selection; }
        bool HasSession() const;

      signals:
        void StatusChanged();
        void TrafficUpdated(quint64 upRate, quint64 downRate, quint64 upload, quint64 download);
        void TrafficUnavailable();
        void HistoricalPoint(long up, long down);
        void LogsChanged();
        void HttpsStarted(const base::ConnectionId &id);
        void HttpsFinished(const base::ConnectionId &id, int millis);
        void RequestFailed(const QString &message);

      private:
        bool Send(const QJsonObject &message, bool poll, std::function<void()> accepted = {});
        bool ConfirmHandover(const base::ConnectionGroupPair &requested, const std::function<QString()> &handover);
        void Finish(QLocalSocket *request, const QJsonObject &response);
        void CancelPoll();
        void ReportUnavailable(bool operationEnded = false, const QString &diagnostic = {});

        void ReadMonitor(const QJsonObject &monitor);
        void ResetProbe();
        void AppendLog(qint64 at, const QString &level, const QString &text);
        struct Entry
        {
            qint64 at;
            QString line;
            bool debug;
        };
        QQueue<Entry> logs;
        QString stream;
        quint64 lastEvent = 0;
        quint64 lastSample = 0;
        QString sessionId;
        QString stage;
        QString pendingAction;
        qint64 retryAt = 0;
        bool disableRequested = false;
        QNetworkReply *check = nullptr;
        int httpsMillis = -1;
        QString httpsDetail;
        QTimer pollTimer;
        QLocalSocket *pending = nullptr;
        QLocalSocket *probe = nullptr;
        bool handingOver = false;
        std::function<void()> onAccepted;
        bool hasSession = false;
        bool compatibleService = true;
        State state = State::Unavailable;
        QString message;
        QString operationId;
        base::ConnectionGroupPair selection;
    };
} // namespace Qv2ray::platforms::macos
