#pragma once

#include "base/models/QvConfigIdentifier.hpp"

#include <QJsonObject>
#include <QObject>
#include <QTimer>

#include <functional>

class QLocalSocket;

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
            Connecting,
            Connected,
            Offline,
            Disabling,
            Unverified,
        };

        explicit QvTunClient(QObject *parent = nullptr);
        bool Enable(const base::ConnectionGroupPair &selection, const QJsonObject &profile, const std::function<void()> &beforeEnable);
        bool Disable();
        bool ProtectionStatusExpected() const;
        bool IsBusy() const { return pending != nullptr; }
        State GetState() const { return state; }
        const QString &Message() const { return message; }
        const base::ConnectionGroupPair &Selection() const { return selection; }
        bool HasSession() const;

      signals:
        void StatusChanged();
        void RequestFailed(const QString &message);

      private:
        bool Send(const QJsonObject &message, bool poll, std::function<void()> accepted = {});
        void Finish(QLocalSocket *request, const QJsonObject &response);
        void CancelPoll();
        void ReportUnavailable(bool operationEnded = false);

        QTimer pollTimer;
        QLocalSocket *pending = nullptr;
        QLocalSocket *probe = nullptr;
        bool enabling = false;
        std::function<void()> onAccepted;
        bool hasSession = false;
        State state = State::Unavailable;
        QString message;
        base::ConnectionGroupPair selection;
    };
} // namespace Qv2ray::platforms::macos
