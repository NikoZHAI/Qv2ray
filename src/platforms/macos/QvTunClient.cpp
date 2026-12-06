#include "QvTunClient.hpp"

#include <QJsonDocument>
#include <QLocalSocket>

#include <utility>

#include <sys/stat.h>
#include <unistd.h>

namespace Qv2ray::platforms::macos
{
    namespace
    {
        constexpr char socketDirectory[] = "/var/run/qv2ray-tun";
        constexpr char socketPath[] = "/var/run/qv2ray-tun/control.sock";
        constexpr char protectionMarker[] = "/var/run/qv2ray-tun/protection-pending";
        constexpr auto maximumMessageSize = 64 * 1024;

        bool IsTrustedDirectory()
        {
            struct stat directory {};
            return lstat(socketDirectory, &directory) == 0 && S_ISDIR(directory.st_mode) && directory.st_uid == 0 &&
                   (directory.st_mode & (S_IWGRP | S_IWOTH)) == 0;
        }

        bool IsTrustedSocket()
        {
            struct stat socket {};
            return IsTrustedDirectory() &&
                   lstat(socketPath, &socket) == 0 && S_ISSOCK(socket.st_mode) && socket.st_uid == geteuid() &&
                   (socket.st_mode & (S_IRWXG | S_IRWXO)) == 0;
        }

        bool HasProtectionMarker()
        {
            struct stat marker {};
            return IsTrustedDirectory() && lstat(protectionMarker, &marker) == 0 &&
                   S_ISREG(marker.st_mode) && marker.st_uid == 0 && (marker.st_mode & (S_IRWXG | S_IRWXO)) == 0;
        }
    }

    QvTunClient::QvTunClient(QObject *parent) : QObject(parent)
    {
        connect(&pollTimer, &QTimer::timeout, this, [this] { Send({ { "action", "status" } }, true); });
        pollTimer.start(2000);
        QTimer::singleShot(0, this, [this] { Send({ { "action", "status" } }, true); });
    }

    bool QvTunClient::Enable(const base::ConnectionGroupPair &requested, const QJsonObject &profile,
                             const std::function<void()> &beforeEnable)
    {
        const QJsonObject enable{ { "action", "enable" }, { "selection", requested.toJson() }, { "profile", profile } };
        if (hasSession)
            return Send(enable, false);
        auto validate = enable;
        validate.insert("action", "validate");
        return Send(validate, false, [this, enable, beforeEnable] {
            beforeEnable();
            Send(enable, false);
        });
    }

    bool QvTunClient::Disable()
    {
        return Send({ { "action", "disable" } }, false);
    }

    bool QvTunClient::ProtectionStatusExpected() const
    {
        return IsTrustedSocket() || HasSession();
    }

    bool QvTunClient::HasSession() const
    {
        return hasSession || (state == State::Unavailable && HasProtectionMarker());
    }

    bool QvTunClient::Send(const QJsonObject &message, bool poll, std::function<void()> accepted)
    {
        if (poll && probe)
            return false;
        if (!poll && pending)
        {
            emit RequestFailed(tr("A TUN operation is already in progress."));
            return false;
        }
        if (!IsTrustedSocket())
        {
            ReportUnavailable();
            if (!poll)
                emit RequestFailed(tr("The trusted macOS TUN service is unavailable."));
            return false;
        }

        auto request = message;
        request.insert("version", 1);
        const auto data = QJsonDocument(request).toJson(QJsonDocument::Compact) + '\n';
        if (data.size() > maximumMessageSize)
        {
            emit RequestFailed(tr("The selected TUN configuration is too large."));
            return false;
        }
        auto *socket = new QLocalSocket(this);
        if (poll)
            probe = socket;
        else
        {
            CancelPoll();
            pending = socket;
            enabling = message.value("action").toString() == "enable";
            onAccepted = std::move(accepted);
        }
        socket->setReadBufferSize(maximumMessageSize);
        connect(socket, &QLocalSocket::connected, this, [this, socket, data] {
            if (socket == pending && enabling)
                hasSession = true;
            socket->write(data);
        });
        connect(socket, &QLocalSocket::readyRead, this, [this, socket] {
            if (socket->canReadLine())
                Finish(socket, QJsonDocument::fromJson(socket->readLine()).object());
            else if (socket->bytesAvailable() >= maximumMessageSize)
                Finish(socket, {});
        });
        connect(socket, &QLocalSocket::disconnected, this, [this, socket] {
            const auto response = socket->canReadLine() ? QJsonDocument::fromJson(socket->readLine()).object() : QJsonObject{};
            Finish(socket, response);
        });
        QTimer::singleShot(poll ? 2000 : 30000, socket, [this, socket] { Finish(socket, {}); });
        socket->connectToServer(QString::fromLatin1(socketPath));
        if (!poll)
            emit StatusChanged();
        return true;
    }

    void QvTunClient::CancelPoll()
    {
        if (probe)
        {
            auto *socket = std::exchange(probe, nullptr);
            socket->abort();
            socket->deleteLater();
        }
    }

    void QvTunClient::ReportUnavailable(bool operationEnded)
    {
        const bool marked = HasProtectionMarker();
        const bool changed = state != State::Unavailable || hasSession != marked || operationEnded;
        state = State::Unavailable;
        hasSession = marked;
        message.clear();
        if (changed)
            emit StatusChanged();
    }

    void QvTunClient::Finish(QLocalSocket *socket, const QJsonObject &response)
    {
        const bool polling = socket == probe;
        if (!polling && socket != pending)
            return;
        std::function<void()> accepted;
        if (polling)
            probe = nullptr;
        else
        {
            pending = nullptr;
            enabling = false;
            accepted = std::exchange(onAccepted, {});
            CancelPoll();
        }
        socket->abort();
        socket->deleteLater();

        static const QHash<QString, State> states{
            { "disabled", State::Disabled },
            { "enabling", State::Enabling },
            { "protected-connecting", State::Connecting },
            { "connected", State::Connected },
            { "protected-offline", State::Offline },
            { "disabling", State::Disabling },
            { "protection-unverified", State::Unverified },
        };
        const auto status = response.value("status").toObject();
        const auto replyState = states.value(status.value("state").toString(), State::Unavailable);
        if (response.value("version").toInt() != 1 || replyState == State::Unavailable)
        {
            if (polling && pending)
                return;
            ReportUnavailable(!polling);
            if (!polling)
                emit RequestFailed(tr("The macOS TUN service did not confirm the operation."));
            return;
        }

        const base::ConnectionGroupPair actual{
            base::ConnectionId{ status.value("connectionId").toString("null") },
            base::GroupId{ status.value("groupId").toString("null") },
        };
        const auto detail = status.value("message").toString();
        const bool changed = state != replyState || actual != selection || detail != message || !polling;
        state = replyState;
        selection = actual;
        message = detail;
        hasSession = state != State::Disabled || (polling && enabling && hasSession);
        if (changed)
            emit StatusChanged();
        const auto error = response.value("error").toString();
        if (!error.isEmpty())
            emit RequestFailed(error);
        else if (accepted)
            accepted();
    }
} // namespace Qv2ray::platforms::macos
