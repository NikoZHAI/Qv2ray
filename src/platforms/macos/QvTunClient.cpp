#include "QvTunClient.hpp"
#include "QvAio.hpp"
#include "base/models/WebSocketHost.hpp"
#include <QFile>
#include <QCoreApplication>
#include <sys/sysctl.h>

#include <QJsonDocument>
#include <QJsonArray>
#include <QElapsedTimer>
#include <QNetworkAccessManager>
#include <QNetworkProxy>
#include <QNetworkReply>
#include <QLocalSocket>
#include <QScopedValueRollback>

#include <utility>

#include <sys/stat.h>
#include <unistd.h>

namespace Qv2ray::platforms::macos
{
    namespace
    {
        const char *socketDirectory() { return IsQvAio() ? "/var/run/qv2ray-aio-tun" : "/var/run/qv2ray-tun"; }
        const char *socketPath() { return IsQvAio() ? "/var/run/qv2ray-aio-tun/control.sock" : "/var/run/qv2ray-tun/control.sock"; }
        const char *protectionMarker() { return IsQvAio() ? "/var/run/qv2ray-aio-tun/protection-pending" : "/var/run/qv2ray-tun/protection-pending"; }
        constexpr int protocolVersion = 2;
        constexpr auto maximumMessageSize = 64 * 1024;

        QString profileMessage(const QString &message)
        {
            if (message == "Conflicting WebSocket Host values. Keep only one Host in the node settings.")
                return base::objects::WebSocketHost::warning();
            // The daemon sends fixed, credential-free validation messages.
            // Preserve diagnostics from other service versions verbatim.
            static const char *const known[] = {
                QT_TRANSLATE_NOOP("TunProfile", "TUN requires a supported simple VMess profile"),
                QT_TRANSLATE_NOOP("TunProfile", "TUN requires one VMess outbound"),
                QT_TRANSLATE_NOOP("TunProfile", "TUN requires the global forward proxy to be disabled for the selected VMess connection"),
                QT_TRANSLATE_NOOP("TunProfile", "Invalid global forward proxy flag in the selected VMess connection"),
                QT_TRANSLATE_NOOP("TunProfile", "TUN requires mux to be disabled for the selected VMess connection"),
                QT_TRANSLATE_NOOP("TunProfile", "TUN requires the default outbound bind address (sendThrough) for this connection"),
                QT_TRANSLATE_NOOP("TunProfile", "TUN requires one VMess server and one user"),
                QT_TRANSLATE_NOOP("TunProfile", "TUN requires a VMess AEAD user with a UUID"),
                QT_TRANSLATE_NOOP("TunProfile", "TUN supports VMess over TCP, WebSocket or gRPC"),
                QT_TRANSLATE_NOOP("TunProfile", "TUN supports VMess with standard TLS or without transport encryption"),
                QT_TRANSLATE_NOOP("TunProfile", "Custom TLS trust settings are unsupported for TUN"),
                QT_TRANSLATE_NOOP("TunProfile", "Unsupported TLS fingerprint for TUN"),
            };
            for (const auto *text : known)
                if (message == QLatin1String(text))
                    return QCoreApplication::translate("TunProfile", text);
            return message;
        }

        QString installMessage()
        {
            QFile receipt("/Library/PrivilegedHelperTools/org.qv2ray.aio/install.json");
            if (!receipt.open(QIODevice::ReadOnly))
                return QObject::tr("TUN 未安装，请运行 AIO 安装包。");
            const auto state = QJsonDocument::fromJson(receipt.readAll()).object();
            if (!state.value("problem").toString().isEmpty())
                return state.value("problem").toString();
            char boot[80] = {};
            size_t size = sizeof(boot);
            if (sysctlbyname("kern.bootsessionuuid", boot, &size, nullptr, 0) == 0 &&
                state.value("pendingBoot").toString().compare(QString::fromLatin1(boot), Qt::CaseInsensitive) == 0)
                return QObject::tr("TUN 待首次重启，普通代理可用。");
            return QObject::tr("TUN 服务不可用，请打开 AIO 维护工具。");
        }

        bool IsTrustedDirectory()
        {
            struct stat directory {};
            return lstat(socketDirectory(), &directory) == 0 && S_ISDIR(directory.st_mode) && directory.st_uid == 0 &&
                   (directory.st_mode & (S_IWGRP | S_IWOTH)) == 0;
        }

        bool IsTrustedSocket()
        {
            struct stat socket {};
            return IsTrustedDirectory() &&
                   lstat(socketPath(), &socket) == 0 && S_ISSOCK(socket.st_mode) && socket.st_uid == geteuid() &&
                   (socket.st_mode & (S_IRWXG | S_IRWXO)) == 0;
        }

        bool HasProtectionMarker()
        {
            struct stat marker {};
            return IsTrustedDirectory() && lstat(protectionMarker(), &marker) == 0 &&
                   S_ISREG(marker.st_mode) && marker.st_uid == 0 && (marker.st_mode & (S_IRWXG | S_IRWXO)) == 0;
        }
    }

    QvTunClient::QvTunClient(QObject *parent) : QObject(parent)
    {
        connect(&pollTimer, &QTimer::timeout, this, &QvTunClient::Refresh);
        pollTimer.start(1000);
        QTimer::singleShot(0, this, &QvTunClient::Refresh);
    }

    void QvTunClient::Refresh()
    {
        QJsonObject request{ { "action", "status" } };
        if (!stream.isEmpty())
        {
            request.insert("stream", stream);
            request.insert("after", static_cast<qint64>(lastEvent));
            if (!sessionId.isEmpty())
            {
                request.insert("sessionId", sessionId);
                request.insert("afterSample", static_cast<qint64>(lastSample));
            }
        }
        Send(request, true);
    }

    bool QvTunClient::Retry()
    {
        if (state != State::Offline || IsRestoring() || IsBusy() || !compatibleService)
            return false;
        return Send({ { "action", "retry" }, { "selection", selection.toJson() } }, false);
    }

    bool QvTunClient::IsTransitioning() const
    {
        return IsBusy() || state == State::Enabling || state == State::Connecting || state == State::Disabling;
    }

    int QvTunClient::RetrySeconds() const
    {
        return static_cast<int>(qMax<qint64>(0, retryAt - QDateTime::currentMSecsSinceEpoch() + 999) / 1000);
    }

    bool QvTunClient::Enable(const base::ConnectionGroupPair &requested, const QJsonObject &profile,
                             const std::function<QString()> &handover)
    {
        if (IsBusy())
        {
            emit RequestFailed(tr("A TUN operation is already in progress."));
            return false;
        }
        if (!compatibleService)
        {
            emit RequestFailed(message);
            return false;
        }
        if (state == State::AwaitingHandover)
            return ConfirmHandover(requested, handover);
        if (!operationId.isEmpty())
        {
            emit RequestFailed(tr("Wait for the TUN service to verify protection before continuing the handover."));
            return false;
        }
        if (state == State::Unavailable || (state == State::Disabled && !message.isEmpty()))
        {
            emit RequestFailed(message.isEmpty() ? tr("Wait for the macOS TUN service to report its status.") : message);
            return false;
        }
        QJsonObject request{ { "action", hasSession ? "enable" : "prepare-enable" },
                             { "selection", requested.toJson() }, { "profile", profile } };
        if (hasSession)
            return Send(request, false);
        return Send(request, false, [this, requested, handover] { ConfirmHandover(requested, handover); });
    }

    bool QvTunClient::ConfirmHandover(const base::ConnectionGroupPair &requested, const std::function<QString()> &handover)
    {
        if (state != State::AwaitingHandover || operationId.isEmpty() || selection != requested)
        {
            emit RequestFailed(tr("The selected connection does not match the protected TUN handover."));
            return false;
        }
        const auto confirmedId = operationId;
        QString error;
        {
            QScopedValueRollback<bool> busy(handingOver, true);
            stage = tr("正在恢复系统代理并停止普通核心");
            emit StatusChanged();
            error = handover();
            stage.clear();
        }
        if (!error.isEmpty())
        {
            emit StatusChanged();
            emit RequestFailed(error + tr(" 网络保护仍开启，请重试交接或断开并解除保护。"));
            return false;
        }
        return Send({ { "action", "confirm-enable" }, { "selection", requested.toJson() }, { "operationId", confirmedId } }, false);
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
        if (poll && (probe || handingOver))
            return false;
        if (!poll && IsBusy())
        {
            emit RequestFailed(tr("A TUN operation is already in progress."));
            return false;
        }
        if (!IsTrustedSocket())
        {
            if (poll && pending)
                return false;
            ReportUnavailable();
            if (!poll)
                emit RequestFailed(tr("The trusted macOS TUN service is unavailable."));
            return false;
        }

        auto request = message;
        request.insert("version", protocolVersion);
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
            pendingAction = message.value("action").toString();
            if (pendingAction == "disable" || pendingAction == "enable")
                ResetProbe();
            onAccepted = std::move(accepted);
        }
        socket->setReadBufferSize(maximumMessageSize);
        connect(socket, &QLocalSocket::connected, this, [this, socket, data] {
            socket->write(data);
        });
        connect(socket, &QLocalSocket::readyRead, this, [this, socket] {
            if (socket->canReadLine())
                Finish(socket, QJsonDocument::fromJson(socket->readLine()).object());
            else if (socket->bytesAvailable() >= maximumMessageSize)
                Finish(socket, {});
        });
#if QT_VERSION >= QT_VERSION_CHECK(5, 15, 0)
        connect(socket, &QLocalSocket::errorOccurred, this, [this, socket](QLocalSocket::LocalSocketError error) {
            if (error != QLocalSocket::PeerClosedError)
                Finish(socket, {});
        });
#endif
        connect(socket, &QLocalSocket::disconnected, this, [this, socket] {
            const auto response = socket->canReadLine() ? QJsonDocument::fromJson(socket->readLine()).object() : QJsonObject{};
            Finish(socket, response);
        });
        QTimer::singleShot(poll ? 2500 : 40000, socket, [this, socket] { Finish(socket, {}); });
        socket->connectToServer(QString::fromLatin1(socketPath()));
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

    void QvTunClient::ReportUnavailable(bool operationEnded, const QString &diagnostic)
    {
        const bool marked = HasProtectionMarker();
        ResetProbe();
        sessionId.clear();
        lastSample = 0;
        stage.clear();
        retryAt = 0;
        disableRequested = false;
        const auto reason = diagnostic.isEmpty() && IsQvAio() ? installMessage() : diagnostic;
        const bool changed = message != reason || state != State::Unavailable || hasSession != marked || operationEnded;
        if (state != State::Unavailable && (marked || hasSession))
            Record(tr("后台连接中断，正在重新查询保护状态。"), "warning");
        state = State::Unavailable;
        hasSession = marked;
        message = reason;
        operationId.clear();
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
            pendingAction.clear();
            accepted = std::exchange(onAccepted, {});
            CancelPoll();
        }
        socket->abort();
        socket->deleteLater();

        static const QHash<QString, State> states{
            { "disabled", State::Disabled },
            { "enabling", State::Enabling },
            { "protected-awaiting-handover", State::AwaitingHandover },
            { "protected-connecting", State::Connecting },
            { "connected", State::Connected },
            { "protected-offline", State::Offline },
            { "disabling", State::Disabling },
            { "protection-unverified", State::Unverified },
        };
        const auto status = response.value("status").toObject();
        const auto replyState = states.value(status.value("state").toString(), State::Unavailable);
        if (response.value("version").toInt() != protocolVersion || replyState == State::Unavailable)
        {
            if (polling && pending)
                return;
            const bool wrongVersion = response.contains("version") && response.value("version").toInt() != protocolVersion;
            ReportUnavailable(!polling, wrongVersion ? tr("TUN 控制协议版本不匹配，请运行安装包修复。") : QString{});
            if (!polling)
                emit RequestFailed(tr("The macOS TUN service did not confirm the operation."));
            return;
        }

        const base::ConnectionGroupPair actual{
            base::ConnectionId{ status.value("connectionId").toString("null") },
            base::GroupId{ status.value("groupId").toString("null") },
        };
        auto detail = profileMessage(status.value("message").toString());
        if (IsQvAio())
        {
            QFile version(QCoreApplication::applicationDirPath() + "/../Resources/aio-build");
            version.open(QIODevice::ReadOnly);
            compatibleService = version.isOpen() && !response.value("build").toString().isEmpty() &&
                                QString::fromUtf8(version.readAll()).trimmed() == response.value("build").toString();
            if (!compatibleService)
                detail = tr("TUN 服务与应用版本不匹配，请运行安装包修复。");
            else if (!response.value("readiness").toString().isEmpty())
                detail = response.value("readiness").toString();
        }
        const auto operation = status.value("operationId").toString();
        const auto newStage = status.value("stage").toString();
        const auto newSession = status.value("sessionId").toString();
        const auto newRetry = status.value("retryAt").toVariant().toLongLong();
        const bool restoring = status.value("disableRequested").toBool();
        const bool changed = state != replyState || actual != selection || detail != message || operation != operationId ||
                             newSession != sessionId || stage != newStage || newRetry || retryAt || restoring != disableRequested || !polling;
        if (newSession != sessionId || selection != actual || replyState != State::Connected)
        {
            ResetProbe();
            lastSample = 0;
        }
        stage = newStage;
        sessionId = newSession;
        retryAt = newRetry;
        disableRequested = restoring;
        state = replyState;
        selection = actual;
        message = detail;
        operationId = operation;
        hasSession = state != State::Disabled;
        if (changed)
            emit StatusChanged();
        if (polling && compatibleService && response.contains("monitor"))
            ReadMonitor(response.value("monitor").toObject());
        const auto error = profileMessage(response.value("error").toString());
        if (!error.isEmpty() && !polling)
        {
            // A rejected preflight can keep the previous node online.
            // Keep that failure visible even when its HTTPS check succeeds.
            emit RequestFailed(error);
        }
        else if (accepted)
            accepted();
        if (!polling && !pending)
            QTimer::singleShot(0, this, &QvTunClient::Refresh);
    }

    void QvTunClient::AppendLog(qint64 at, const QString &level, const QString &text)
    {
        const auto time = QDateTime::fromMSecsSinceEpoch(at).toString("HH:mm:ss");
        // Local HTTPS results can arrive before the corresponding service
        // events have been polled. Keep replay and local entries chronological.
        int position = logs.size();
        while (position > 0 && logs.at(position - 1).at > at)
            --position;
        logs.insert(position, { at, time + "  " + level.toUpper() + "  " + text, level == "debug" });
        while (logs.size() > 500)
            logs.dequeue();
    }

    void QvTunClient::Record(const QString &text, const QString &level)
    {
        AppendLog(QDateTime::currentMSecsSinceEpoch(), level, text);
        emit LogsChanged();
    }

    void QvTunClient::ClearLogs()
    {
        logs.clear();
        emit LogsChanged();
    }

    QStringList QvTunClient::Logs(bool debug) const
    {
        QStringList lines;
        for (const auto &entry : logs)
            if (debug || !entry.debug)
                lines.append(entry.line);
        return lines;
    }

    void QvTunClient::ReadMonitor(const QJsonObject &monitor)
    {
        const auto nextStream = monitor.value("stream").toString();
        if (stream != nextStream)
        {
            stream = nextStream;
            lastEvent = 0;
        }
        const auto before = lastEvent;
        for (auto value : monitor.value("events").toArray())
        {
            const auto event = value.toObject();
            const auto seq = event.value("seq").toVariant().toULongLong();
            if (seq <= lastEvent)
                continue;
            lastEvent = seq;
            auto text = event.value("text").toString();
            if (event.contains("ms"))
                text += tr("（%1 ms）").arg(event.value("ms").toVariant().toLongLong());
            AppendLog(event.value("at").toVariant().toLongLong(), event.value("level").toString(), text);
        }
        if (lastEvent != before)
            emit LogsChanged();
        if (monitor.value("more").toBool() && lastEvent != before)
            QTimer::singleShot(0, this, &QvTunClient::Refresh);

        if (state != State::Connected)
            return;
        for (auto value : monitor.value("recent").toArray())
        {
            const auto point = value.toObject();
            const auto seq = point.value("seq").toVariant().toULongLong();
            if (seq <= lastSample)
                continue;
            lastSample = seq;
            emit HistoricalPoint(point.value("upRate").toVariant().toLongLong(), point.value("downRate").toVariant().toLongLong());
        }
        const auto counters = monitor.value("traffic").toObject();
        const auto count = [&](const char *key) { return counters.value(key).toVariant().toULongLong(); };
        const auto sample = count("seq");
        if (!sample)
        {
            lastSample = 0;
            emit TrafficUnavailable();
        }
        else if (sample != lastSample)
        {
            lastSample = sample;
            emit TrafficUpdated(count("upRate"), count("downRate"), count("upload"), count("download"));
        }
    }

    void QvTunClient::ResetProbe()
    {
        httpsMillis = -1;
        httpsDetail.clear();
        if (auto *old = std::exchange(check, nullptr))
            old->abort();
    }

    void QvTunClient::CheckHttps(const QUrl &url)
    {
        if (state != State::Connected || IsBusy() || check)
            return;
        // One manager per test prevents pooled sockets from crossing a node
        // switch. Never send the URL or credentials to the privileged daemon.
        auto *network = new QNetworkAccessManager(this);
        network->setProxy(QNetworkProxy::NoProxy);
        QNetworkRequest request(url);
        request.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
        request.setAttribute(QNetworkRequest::CacheLoadControlAttribute, QNetworkRequest::AlwaysNetwork);
        QElapsedTimer elapsed;
        elapsed.start();
        check = network->head(request);
        const auto generation = sessionId;
        auto *reply = check;
        connect(reply, &QNetworkReply::finished, this, [this, reply, network, generation, elapsed] {
            network->deleteLater();
            if (reply != check || state != State::Connected || sessionId != generation)
                return;
            check = nullptr;
            const auto code = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
            httpsMillis = -1;
            if (code >= 200 && code < 400)
            {
                httpsMillis = qMax(1, static_cast<int>(elapsed.elapsed()));
                httpsDetail = tr("HTTPS 检查通过，%1 ms").arg(httpsMillis);
            }
            else if (code)
                httpsDetail = tr("检测站点返回 HTTP %1").arg(code);
            else if (reply->error() == QNetworkReply::OperationCanceledError || reply->error() == QNetworkReply::TimeoutError)
                httpsDetail = tr("HTTPS 检查超时");
            else if (reply->error() == QNetworkReply::HostNotFoundError)
                httpsDetail = tr("检测站点 DNS 解析失败");
            else if (reply->error() == QNetworkReply::SslHandshakeFailedError)
                httpsDetail = tr("检测站点 TLS 握手失败");
            else
                httpsDetail = tr("HTTPS 检查失败（%1）").arg(int(reply->error()));
            Record(httpsDetail, httpsMillis >= 0 ? "info" : "warning");
            emit HttpsFinished(selection.connectionId, httpsMillis);
            emit StatusChanged();
        });
        QTimer::singleShot(8000, reply, [reply] { if (reply->isRunning()) reply->abort(); });
        Record(tr("通过当前隧道发起 HTTPS 检查。"), "debug");
        emit HttpsStarted(selection.connectionId);
        emit StatusChanged();
    }
} // namespace Qv2ray::platforms::macos
