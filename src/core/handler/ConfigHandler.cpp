#include "ConfigHandler.hpp"
#include "SubscriptionFiles.hpp"

#include "components/plugins/QvPluginHost.hpp"
#include "components/proxy/QvProxyConfigurator.hpp"
#include "core/connection/Serialization.hpp"
#include "core/handler/RouteHandler.hpp"
#include "core/settings/SettingsBackend.hpp"
#include "utils/QvHelpers.hpp"

#define QV_MODULE_NAME "ConfigHandler"

namespace Qv2ray::core::handler
{
    QvConfigHandler::QvConfigHandler(QObject *parent) : QObject(parent)
    {
        DEBUG("ConnectionHandler Constructor.");
        const auto connectionJson = JsonFromString(StringFromFile(QV2RAY_CONFIG_DIR + "connections.json"));
        const auto groupJson = JsonFromString(StringFromFile(QV2RAY_CONFIG_DIR + "groups.json"));
        //
        for (const auto &connectionId : connectionJson.keys())
        {
            connections.insert(ConnectionId{ connectionId }, ConnectionObject::fromJson(connectionJson.value(connectionId).toObject()));
        }
        //
        for (const auto &groupId : groupJson.keys())
        {
            auto groupObject = GroupObject::fromJson(groupJson.value(groupId).toObject());
            if (groupObject.displayName.isEmpty())
            {
                groupObject.displayName = tr("Group: %1").arg(GenerateRandomString(5));
            }
            groups.insert(GroupId{ groupId }, groupObject);
            for (const auto &connId : groupObject.connections)
            {
                connections[connId].__qvConnectionRefCount++;
            }
        }
        //
        // Force default group name.
        if (!groups.contains(DefaultGroupId))
        {
            groups.insert(DefaultGroupId, {});
            groups[DefaultGroupId].displayName = tr("Default Group");
            groups[DefaultGroupId].isSubscription = false;
        }
        //
        // Older batch imports could leave complete profiles without either
        // index after a restart. Reattach those files without rewriting them.
        bool recovered = false;
        const QDir folder(QV2RAY_CONNECTIONS_DIR);
        const QString suffix = QV2RAY_CONFIG_FILE_EXTENSION;
        for (const auto &file : folder.entryList({ "*" + suffix }, QDir::Files | QDir::NoSymLinks))
        {
            const ConnectionId id(file.left(file.size() - suffix.size()));
            auto root = JsonFromString(StringFromFile(folder.filePath(file)));
            if (root.isEmpty())
                continue;
            connectionRootCache[id] = CONFIGROOT(root);
            if (connections[id].displayName.isEmpty() && !connectionJson.contains(id.toString()))
            {
                connections[id].displayName = tr("Recovered connection %1").arg(id.toString());
                recovered = true;
            }
            if (connections[id].__qvConnectionRefCount == 0)
            {
                groups[DefaultGroupId].connections.append(id);
                connections[id].__qvConnectionRefCount++;
                recovered = true;
            }
        }
        if (recovered)
            SaveConnectionConfig();

        kernelHandler = new KernelInstanceHandler(this);
        connect(kernelHandler, &KernelInstanceHandler::OnCrashed, this, &QvConfigHandler::p_OnKernelCrashed);
        connect(kernelHandler, &KernelInstanceHandler::OnStatsDataAvailable, this, &QvConfigHandler::p_OnStatsDataArrived);
        connect(kernelHandler, &KernelInstanceHandler::OnKernelLogAvailable, this, &QvConfigHandler::OnKernelLogAvailable);
        connect(kernelHandler, &KernelInstanceHandler::OnConnected, this, [this](const ConnectionGroupPair &id) {
            rememberConnection(id, LastConnectionMode::Ordinary);
            emit OnConnected(id);
        });
        connect(kernelHandler, &KernelInstanceHandler::OnDisconnected, this, &QvConfigHandler::OnDisconnected);
#ifdef Q_OS_MACOS
        tunClient = new platforms::macos::QvTunClient(this);
        using Client = platforms::macos::QvTunClient;
        reconnectWait.setSingleShot(true);
        connect(&reconnectWait, &QTimer::timeout, this, [] {
            QvMessageBoxWarn(nullptr, tr("Cannot reconnect"), tr("The TUN service did not report its status in time. Reconnect was cancelled."));
        });
        connect(tunClient, &Client::RequestFailed, this, [](const QString &message) {
            if (!IsQvAio())
                QvMessageBoxWarn(nullptr, tr("TUN operation failed"), message);
        });
        connect(tunClient, &Client::TrafficUpdated, this, [this](quint64 up, quint64 down, quint64 sent, quint64 received) {
            if (!IsValidId(tunConnected))
                return;
            const QvStatsSpeedData sample{ { static_cast<qvspeed>(up), static_cast<qvspeed>(down) }, { sent, received } };
            emit OnStatsAvailable(tunConnected, { { CurrentStatAPIType, sample } });
        });
        connect(tunClient, &Client::HttpsStarted, this, &QvConfigHandler::OnLatencyTestStarted);
        connect(tunClient, &Client::HttpsFinished, this, [this](const ConnectionId &id, int millis) {
            if (IsValidId(id) && id == tunConnected.connectionId)
            {
                connections[id].latency = millis < 0 ? LATENCY_TEST_VALUE_ERROR : millis;
                emit OnLatencyTestFinished(id, connections[id].latency);
            }
        });
        connect(tunClient, &platforms::macos::QvTunClient::StatusChanged, this, [this] {
            const auto previous = tunConnected;
            tunConnected = tunClient->GetState() == platforms::macos::QvTunClient::State::Connected ? tunClient->Selection() : ConnectionGroupPair{};
            const bool newSession = lastTunSession != tunClient->SessionId();
            lastTunSession = tunClient->SessionId();
            if (previous != tunConnected || newSession)
            {
                if (IsValidId(previous))
                {
                    emit OnLatencyTestFinished(previous.connectionId, GetConnectionLatency(previous.connectionId));
                    emit OnDisconnected(previous);
                }
                if (IsValidId(tunConnected))
                {
                    rememberConnection(tunConnected, LastConnectionMode::Tun);
                    emit OnConnected(tunConnected);
                }
            }
            if (!tunClient->IsBusy() && !tunClient->CheckingHttps() && tunClient->HttpsDetail().isEmpty() && IsValidId(tunConnected))
                QTimer::singleShot(0, this, &QvConfigHandler::CheckTunnelLatency);
            emit OnTunStatusChanged();
            if (reconnectWait.isActive() && tunClient->GetState() != Client::State::Unavailable)
            {
                reconnectWait.stop();
                ReconnectLastConnection();
            }
        });
#endif
        //
        pingHelper = new LatencyTestHost(5, this);
        connect(pingHelper, &LatencyTestHost::OnLatencyTestCompleted, this, &QvConfigHandler::p_OnLatencyDataArrived);
        //
        // Save per 1 hour.
        saveTimerId = startTimer(1 * 60 * 60 * 1000);
        // Do not ping all...
        pingConnectionTimerId = startTimer(60 * 1000);
    }

    void QvConfigHandler::SaveConnectionConfig()
    {
        if (!StringToFile(subscription::serializeIndex(connections), QV2RAY_CONFIG_DIR + "connections.json") ||
            !StringToFile(subscription::serializeIndex(groups), QV2RAY_CONFIG_DIR + "groups.json"))
            QvMessageBoxWarn(nullptr, tr("Cannot save connections"), tr("Could not write the connection index in %1.").arg(QV2RAY_CONFIG_DIR));
    }

    void QvConfigHandler::timerEvent(QTimerEvent *event)
    {
        if (event->timerId() == saveTimerId)
        {
            SaveConnectionConfig();
        }
        else if (event->timerId() == pingAllTimerId)
        {
            StartLatencyTest();
        }
        else if (event->timerId() == pingConnectionTimerId)
        {
            auto id = CurrentConnection();
            if (!id.isEmpty() && GlobalConfig.advancedConfig.testLatencyPeriodically)
            {
                StartLatencyTest(id.connectionId, GlobalConfig.networkConfig.latencyTestingMethod);
            }
        }
    }

    void QvConfigHandler::StartLatencyTest()
    {
#ifdef Q_OS_MACOS
        if (tunClient->HasSession())
        {
            CheckTunnelLatency();
            return;
        }
#endif
        for (const auto &connection : connections.keys())
        {
            emit OnLatencyTestStarted(connection);
        }
        pingHelper->TestLatency(connections.keys(), GlobalConfig.networkConfig.latencyTestingMethod);
    }

    void QvConfigHandler::StartLatencyTest(const GroupId &id)
    {
#ifdef Q_OS_MACOS
        if (tunClient->HasSession())
        {
            if (id == tunConnected.groupId)
                CheckTunnelLatency();
            return;
        }
#endif
        for (const auto &connection : groups[id].connections)
        {
            emit OnLatencyTestStarted(connection);
        }
        pingHelper->TestLatency(groups[id].connections, GlobalConfig.networkConfig.latencyTestingMethod);
    }

    void QvConfigHandler::StartLatencyTest(const ConnectionId &id, Qv2rayLatencyTestingMethod method)
    {
#ifdef Q_OS_MACOS
        if (tunClient->HasSession())
        {
            if (id == tunConnected.connectionId)
                CheckTunnelLatency();
            return;
        }
#endif
        emit OnLatencyTestStarted(id);
        pingHelper->TestLatency(id, method);
    }

    const QList<GroupId> QvConfigHandler::Subscriptions() const
    {
        QList<GroupId> subsList;

        for (auto it = groups.cbegin(); it != groups.cend(); ++it)
            if (it->isSubscription)
                subsList.append(it.key());

        return subsList;
    }

    void QvConfigHandler::ClearGroupUsage(const GroupId &id)
    {
        for (const auto &conn : groups[id].connections)
        {
            ClearConnectionUsage({ conn, id });
        }
    }
    void QvConfigHandler::ClearConnectionUsage(const ConnectionGroupPair &id)
    {
        CheckValidId(id.connectionId, nothing);
        connections[id.connectionId].stats.Clear();
        emit OnStatsAvailable(id, {});
        PluginHost->SendEvent({ GetDisplayName(id.connectionId), 0, 0, 0, 0 });
        return;
    }

    const QList<GroupId> QvConfigHandler::GetConnectionContainedIn(const ConnectionId &connId) const
    {
        CheckValidId(connId, {});
        QList<GroupId> grps;
        for (auto it = groups.cbegin(); it != groups.cend(); ++it)
            if (it->connections.contains(connId))
                grps.append(it.key());
        return grps;
    }

    const std::optional<QString> QvConfigHandler::RenameConnection(const ConnectionId &id, const QString &newName)
    {
        CheckValidId(id, {});
        emit OnConnectionRenamed(id, connections[id].displayName, newName);
        PluginHost->SendEvent({ Events::ConnectionEntry::Renamed, newName, connections[id].displayName });
        connections[id].displayName = newName;
        SaveConnectionConfig();
        return {};
    }

    bool QvConfigHandler::RemoveConnectionFromGroup(const ConnectionId &id, const GroupId &gid)
    {
        CheckValidId(id, false);
        if (!groups.contains(gid) || !groups[gid].connections.contains(id))
            return false;
        LOG("Removing connection : " + id.toString());
        if (connections[id].__qvConnectionRefCount <= groups[gid].connections.count(id))
        {
            QFile file(QV2RAY_CONNECTIONS_DIR + id.toString() + QV2RAY_CONFIG_FILE_EXTENSION);
            if (file.exists() && !file.remove())
            {
                QvMessageBoxWarn(nullptr, tr("Cannot remove connection"), tr("Could not remove %1. The node was kept.").arg(file.fileName()));
                return false;
            }
        }
        connections[id].__qvConnectionRefCount -= groups[gid].connections.removeAll(id);
        groups[gid].subscriptionBindings.remove(id.toString());
        forgetConnection({ id, gid });

        if (GlobalConfig.autoStartId == ConnectionGroupPair{ id, gid })
        {
            GlobalConfig.autoStartId.clear();
        }

        // Emit everything first then clear the connection map.
        PluginHost->SendEvent({ Events::ConnectionEntry::RemovedFromGroup, GetDisplayName(id), "" });
        emit OnConnectionRemovedFromGroup({ id, gid });

        if (connections[id].__qvConnectionRefCount <= 0)
        {
            LOG("Fully removing a connection from cache.");
            connectionRootCache.remove(id);
            connections.remove(id);
        }
        SaveConnectionConfig();
        return true;
    }

    bool QvConfigHandler::LinkConnectionWithGroup(const ConnectionId &id, const GroupId &newGroupId)
    {
        CheckValidId(id, false);
        if (groups[newGroupId].connections.contains(id))
        {
            LOG("Connection not linked since " + id.toString() + " is already in the group " + newGroupId.toString());
            return false;
        }
        groups[newGroupId].connections.append(id);
        connections[id].__qvConnectionRefCount++;
        PluginHost->SendEvent({ Events::ConnectionEntry::LinkedWithGroup, connections[id].displayName, "" });
        emit OnConnectionLinkedWithGroup({ id, newGroupId });
        SaveConnectionConfig();
        return true;
    }

    bool QvConfigHandler::MoveConnectionFromToGroup(const ConnectionId &id, const GroupId &sourceGid, const GroupId &targetGid)
    {
        CheckValidId(id, false);
        CheckValidId(targetGid, false);
        CheckValidId(sourceGid, false);
        //
        if (!groups[sourceGid].connections.contains(id))
        {
            LOG("Trying to move a connection away from a group it does not belong to.");
            return false;
        }
        if (groups[targetGid].connections.contains(id))
        {
            LOG("The connection: " + id.toString() + " has already been in the target group: " + targetGid.toString());
            const auto removedCount = groups[sourceGid].connections.removeAll(id);
            connections[id].__qvConnectionRefCount -= removedCount;
        }
        else
        {
            // If the target group does not contain this connection.
            const auto removedCount = groups[sourceGid].connections.removeAll(id);
            connections[id].__qvConnectionRefCount -= removedCount;
            //
            groups[targetGid].connections.append(id);
            connections[id].__qvConnectionRefCount++;
        }

        groups[sourceGid].subscriptionBindings.remove(id.toString());
        forgetConnection({ id, sourceGid });
        emit OnConnectionRemovedFromGroup({ id, sourceGid });
        emit OnConnectionLinkedWithGroup({ id, targetGid });
        SaveConnectionConfig();
        return true;
    }

    const std::optional<QString> QvConfigHandler::DeleteGroup(const GroupId &id)
    {
        CheckValidId(id, tr("Group does not exist"));
        // Copy construct
        auto list = groups[id].connections;
        for (const auto &conn : list)
        {
            MoveConnectionFromToGroup(conn, id, DefaultGroupId);
        }

        PluginHost->SendEvent({ Events::ConnectionEntry::FullyRemoved, groups[id].displayName, "" });

        groups.remove(id);
        SaveConnectionConfig();
        emit OnGroupDeleted(id, list);
        if (id == DefaultGroupId)
        {
            groups[id].displayName = tr("Default Group");
        }
        return {};
    }

    bool QvConfigHandler::StartConnection(const ConnectionGroupPair &identifier)
    {
        CheckValidId(identifier, false);
#ifdef Q_OS_MACOS
        reconnectWait.stop();
        if (tunClient->IsTransitioning() || tunClient->IsRestoring())
            return false;
        if (tunModeSelected || tunClient->HasSession())
        {
            if (tunConnected == identifier)
                return true;
            if (tunClient->GetState() == platforms::macos::QvTunClient::State::Offline && identifier == tunClient->Selection())
                return tunClient->Retry();
            return EnableTun(identifier);
        }
#endif
        return startOrdinaryConnection(identifier);
    }

    bool QvConfigHandler::StartAutomaticConnection(const ConnectionGroupPair &identifier)
    {
#ifdef Q_OS_MACOS
        if (reconnectWait.isActive() || !canReconnect(identifier))
            return false;
#endif
        return startOrdinaryConnection(identifier);
    }

    bool QvConfigHandler::startOrdinaryConnection(const ConnectionGroupPair &identifier)
    {
        CheckValidId(identifier, false);
#ifdef Q_OS_MACOS
        if (tunClient->GetState() == platforms::macos::QvTunClient::State::Unavailable && tunClient->ProtectionStatusExpected())
        {
            QvMessageBoxWarn(nullptr, tr("TUN status unavailable"), tr("Wait for the macOS TUN service to report its status before connecting."));
            return false;
        }
        if (tunClient->HasSession() || tunClient->IsTransitioning() || tunClient->IsRestoring())
            return false;
        if (QCoreApplication::applicationName() == "qv2ray-aio" && kernelHandler->CurrentConnection().isEmpty() &&
            GlobalConfig.inboundConfig.systemProxySettings.setSystemProxy && !components::proxy::RestoreMacSystemProxy(true).isEmpty())
        {
            QvMessageBoxWarn(nullptr, tr("Qv2ray AIO"), tr("系统代理仍由其他应用接管或无法核验。请关闭它后重新连接。"));
            return false;
        }
#endif
        CONFIGROOT root = GetConnectionRoot(identifier.connectionId);
        const auto fullConfig = RouteManager->GenerateFinalConfig(root, groups[identifier.groupId].routeConfigId);
        //
        auto errMsg = kernelHandler->StartConnection(identifier, fullConfig);
        if (errMsg)
        {
            QvMessageBoxWarn(nullptr, tr("Failed to start connection"), *errMsg);
            return false;
        }

        return true;
    }

    bool QvConfigHandler::canReconnect(const ConnectionGroupPair &id) const
    {
        if (!IsValidId(id) || !groups[id.groupId].connections.contains(id.connectionId) ||
            GetConnectionRoot(id.connectionId).value("outbounds").toArray().isEmpty())
            return false;
        const QFileInfo file(QV2RAY_CONNECTIONS_DIR + id.connectionId.toString() + QV2RAY_CONFIG_FILE_EXTENSION);
        return file.isFile() && file.isReadable();
    }

    void QvConfigHandler::rememberConnection(const ConnectionGroupPair &id, LastConnectionMode mode)
    {
        if (!canReconnect(id))
            return;
        connections[id.connectionId].lastConnected = system_clock::to_time_t(system_clock::now());
        if (GlobalConfig.lastConnectedId == id && GlobalConfig.lastConnectedMode == mode)
            return;
        GlobalConfig.lastConnectedId = id;
        GlobalConfig.lastConnectedMode = mode;
        if (!SaveGlobalSettings())
            QvMessageBoxWarn(nullptr, tr("Cannot save settings"), tr("Could not save the last connection and its mode."));
    }

    void QvConfigHandler::forgetConnection(const ConnectionGroupPair &id)
    {
        if (GlobalConfig.lastConnectedId != id)
            return;
        GlobalConfig.lastConnectedId.clear();
        GlobalConfig.lastConnectedMode = LastConnectionMode::Unknown;
        if (!SaveGlobalSettings())
            QvMessageBoxWarn(nullptr, tr("Cannot save settings"), tr("Could not clear the last connection."));
    }

#ifdef Q_OS_MACOS
    // Explicit requests can restore an idle session. Edits and signal-triggered
    // restarts must only reapply a running connection, even with TUN selected.
    bool QvConfigHandler::ReconnectLastConnection()
    {
        using State = platforms::macos::QvTunClient::State;
        const auto reject = [](const QString &reason) {
            QvMessageBoxWarn(nullptr, tr("Cannot reconnect"), reason);
            return false;
        };
        const auto view = ConnectionState();
        if (reconnectWait.isActive() || tunClient->IsTransitioning() || view.restoring)
            return reject(tr("A connection change or network recovery is in progress. Wait for it to finish."));
        if (view.state == State::Unavailable && tunClient->ProtectionStatusExpected())
        {
            // On cold launch the daemon may already own the connection.
            reconnectWait.start(4000);
            tunClient->Refresh();
            return true;
        }

        auto target = view.reconnectTarget();
        auto mode = view.hasSession ? LastConnectionMode::Tun : LastConnectionMode::Ordinary;
        if (target.isEmpty())
        {
            if (view.hasSession)
                return reject(tr("Resolve the protected TUN session before reconnecting."));
            target = GlobalConfig.lastConnectedId;
            mode = GlobalConfig.lastConnectedMode;
        }
        if (!canReconnect(target))
            return reject(tr("The last node is unavailable in its original group. Select a node and connect manually."));
        if (mode == LastConnectionMode::Ordinary)
            return startOrdinaryConnection(target);
        if (mode != LastConnectionMode::Tun)
            return reject(tr("The last connection mode is unknown. Connect manually once before using --reconnect."));
        if (!view.hasSession && !view.ready)
            return reject(tr("The TUN service is not ready. Check its status before reconnecting."));
        return EnableTun(target);
    }
#endif

    void QvConfigHandler::RestartConnection()
    {
#ifdef Q_OS_MACOS
        const auto view = ConnectionState();
        const auto target = view.reconnectTarget();
        if (target.isEmpty() || !IsValidId(target))
            return;
        if (view.hasSession)
        {
            EnableTun(target);
            return;
        }
        // KernelInstanceHandler stops the previous core when starting its replacement.
        startOrdinaryConnection(target);
#else
        StopLocalConnection();
        startOrdinaryConnection(GlobalConfig.lastConnectedId);
#endif
    }

    void QvConfigHandler::StopConnection()
    {
#ifdef Q_OS_MACOS
        reconnectWait.stop();
        if (tunClient->HasSession() || tunClient->IsBusy())
        {
            tunClient->Disable();
            return;
        }
#endif
        StopLocalConnection();
    }

    void QvConfigHandler::StopLocalConnection()
    {
        kernelHandler->StopConnection();
    }

#ifdef Q_OS_MACOS
    void QvConfigHandler::CheckTunnelLatency()
    {
        if (!IsValidId(tunConnected))
            return;
        QUrl url(GlobalConfig.networkConfig.latencyRealPingTestURL);
        if (!url.isValid() || url.host().isEmpty() || url.scheme() != "https" || !url.userInfo().isEmpty())
            url = QUrl("https://example.com/");
        tunClient->CheckHttps(url);
    }

    void QvConfigHandler::SetTunModeSelected(bool selected)
    {
        if (tunClient->HasSession() || tunClient->IsTransitioning() || selected == tunModeSelected)
            return;
        reconnectWait.stop();
        tunModeSelected = selected;
        emit OnTunStatusChanged();
    }

    platforms::macos::ConnectionState QvConfigHandler::ConnectionState() const
    {
        return { tunClient->GetState(), kernelHandler->CurrentConnection(), tunClient->Selection(),
                 tunModeSelected, tunClient->HasSession(), tunClient->IsBusy(), tunClient->IsRestoring(),
                 tunClient->GetState() == platforms::macos::QvTunClient::State::Disabled && tunClient->Message().isEmpty() };
    }

    void QvConfigHandler::TriggerConnectionAction(const ConnectionGroupPair &target)
    {
        using Action = platforms::macos::ConnectionAction;
        switch (ConnectionState().action(target))
        {
            case Action::SwitchNode:
            case Action::Connect:
            case Action::SwitchToTun: StartConnection(target); break;
            case Action::Disconnect:
            case Action::Release: StopConnection(); break;
            case Action::Retry: tunClient->Retry(); break;
            case Action::Refresh: tunClient->Refresh(); break;
            case Action::Resume:
                if (IsValidId(tunClient->Selection()))
                    EnableTun(tunClient->Selection());
                else
                    emit tunClient->RequestFailed(tr("原节点已被移除，请先解除网络保护。"));
                break;
            case Action::Unavailable:
            case Action::Busy: break;
        }
    }

    bool QvConfigHandler::EnableTun(const ConnectionGroupPair &identifier)
    {
        reconnectWait.stop();
        CheckValidId(identifier, false);
        if (!tunClient->HasSession() && IsQvAio() && components::proxy::HasOtherMacSystemProxy())
        {
            emit tunClient->RequestFailed(tr("其他应用正在使用系统代理。请关闭该代理后重试 TUN。"));
            return false;
        }
        return tunClient->Enable(identifier, GetConnectionRoot(identifier.connectionId), [this] {
            const auto error = components::proxy::RestoreMacSystemProxy(true);
            if (!error.isEmpty())
                return error;
            StopLocalConnection();
            return kernelHandler->OrdinaryCoreStopped() ? QString{} : tr("普通代理核心尚未退出。");
        });
    }
#endif

    void QvConfigHandler::p_OnKernelCrashed(const ConnectionGroupPair &id, const QString &errMessage)
    {
        LOG("Kernel crashed: " + errMessage);
        emit OnDisconnected(id);
        PluginHost->SendEvent({ GetDisplayName(id.connectionId), QMap<QString, int>{}, Events::Connectivity::Disconnected });
        emit OnKernelCrashed(id, errMessage);
    }

    QvConfigHandler::~QvConfigHandler()
    {
        LOG("Triggering save settings from destructor");
        delete kernelHandler;
        SaveConnectionConfig();
    }

    const CONFIGROOT QvConfigHandler::GetConnectionRoot(const ConnectionId &id) const
    {
        CheckValidId(id, CONFIGROOT());
        return connectionRootCache.value(id);
    }

    void QvConfigHandler::p_OnLatencyDataArrived(const ConnectionId &id, const LatencyTestResult &result)
    {
        CheckValidId(id, nothing);
#ifdef Q_OS_MACOS
        // A queued direct TCP ping must not overwrite the tunnel HTTPS result.
        if (tunClient->HasSession() && id == tunConnected.connectionId)
            return;
#endif
        connections[id].latency = result.avg;
        emit OnLatencyTestFinished(id, result.avg);
    }

    bool QvConfigHandler::UpdateConnection(const ConnectionId &id, const CONFIGROOT &root, bool skipRestart)
    {
        CheckValidId(id, false);
        //
        auto path = QV2RAY_CONNECTIONS_DIR + id.toString() + QV2RAY_CONFIG_FILE_EXTENSION;
        auto content = JsonToString(root);
        if (!StringToFile(content, path))
        {
            QvMessageBoxWarn(nullptr, tr("Cannot save connection"), tr("Could not write %1.").arg(path));
            return false;
        }
        //
        connectionRootCache[id] = root;
        //
        emit OnConnectionModified(id);
        PluginHost->SendEvent({ Events::ConnectionEntry::Edited, connections[id].displayName, "" });
        if (!skipRestart && kernelHandler->CurrentConnection().connectionId == id)
        {
            RestartConnection();
        }
        return true;
    }

    const GroupId QvConfigHandler::CreateGroup(const QString &displayName, bool isSubscription)
    {
        GroupId id(GenerateRandomString());
        groups[id].displayName = displayName;
        groups[id].isSubscription = isSubscription;
        groups[id].creationDate = system_clock::to_time_t(system_clock::now());
        PluginHost->SendEvent({ Events::ConnectionEntry::Created, displayName, "" });
        emit OnGroupCreated(id, displayName);
        SaveConnectionConfig();
        return id;
    }

    const GroupRoutingId QvConfigHandler::GetGroupRoutingId(const GroupId &id)
    {
        if (groups[id].routeConfigId == NullRoutingId)
        {
            groups[id].routeConfigId = GroupRoutingId{ GenerateRandomString() };
        }
        return groups[id].routeConfigId;
    }

    const std::optional<QString> QvConfigHandler::RenameGroup(const GroupId &id, const QString &newName)
    {
        CheckValidId(id, tr("Group does not exist"));
        OnGroupRenamed(id, groups[id].displayName, newName);
        PluginHost->SendEvent({ Events::ConnectionEntry::Renamed, newName, groups[id].displayName });
        groups[id].displayName = newName;
        return {};
    }

    bool QvConfigHandler::SetSubscriptionData(const GroupId &id, std::optional<bool> isSubscription, const std::optional<QString> &address,
                                              std::optional<float> updateInterval)
    {
        CheckValidId(id, false);

        if ((address && *address != groups[id].subscriptionOption.address) || (isSubscription && !*isSubscription))
            groups[id].subscriptionBindings.clear();
        if (isSubscription.has_value())
            groups[id].isSubscription = *isSubscription;

        if (address.has_value())
            groups[id].subscriptionOption.address = *address;

        if (updateInterval.has_value())
            groups[id].subscriptionOption.updateInterval = *updateInterval;

        return true;
    }

    bool QvConfigHandler::SetSubscriptionType(const GroupId &id, const QString &type)
    {
        CheckValidId(id, false);
        if (groups[id].subscriptionOption.type != type)
            groups[id].subscriptionBindings.clear();
        groups[id].subscriptionOption.type = type;
        return true;
    }

    bool QvConfigHandler::SetSubscriptionIncludeKeywords(const GroupId &id, const QStringList &keywords)
    {
        CheckValidId(id, false);
        groups[id].subscriptionOption.IncludeKeywords.clear();

        for (const auto &keyword : keywords)
        {
            if (!keyword.trimmed().isEmpty())
            {
                groups[id].subscriptionOption.IncludeKeywords.push_back(keyword);
            }
        }
        return true;
    }

    bool QvConfigHandler::SetSubscriptionIncludeRelation(const GroupId &id, SubscriptionFilterRelation relation)
    {
        CheckValidId(id, false);
        groups[id].subscriptionOption.IncludeRelation = relation;
        return true;
    }

    bool QvConfigHandler::SetSubscriptionExcludeKeywords(const GroupId &id, const QStringList &keywords)
    {
        CheckValidId(id, false);
        groups[id].subscriptionOption.ExcludeKeywords.clear();
        for (const auto &keyword : keywords)
        {
            if (!keyword.trimmed().isEmpty())
            {
                groups[id].subscriptionOption.ExcludeKeywords.push_back(keyword);
            }
        }
        return true;
    }

    bool QvConfigHandler::SetSubscriptionExcludeRelation(const GroupId &id, SubscriptionFilterRelation relation)
    {
        CheckValidId(id, false);
        groups[id].subscriptionOption.ExcludeRelation = relation;
        return true;
    }

    void QvConfigHandler::p_OnStatsDataArrived(const ConnectionGroupPair &id, const QMap<StatisticsType, QvStatsSpeed> &data)
    {
#ifdef Q_OS_MACOS
        if (tunClient->HasSession())
            return;
#endif
        if (id.isEmpty())
            return;

        const auto &cid = id.connectionId;
        QMap<StatisticsType, QvStatsSpeedData> result;
        for (const auto t : data.keys())
        {
            const auto &stat = data[t];
            connections[cid].stats[t].upLinkData += stat.first;
            connections[cid].stats[t].downLinkData += stat.second;
            result[t] = { stat, connections[cid].stats[t].toData() };
        }

        emit OnStatsAvailable(id, result);
        PluginHost->SendEvent({ GetDisplayName(cid),                     //
                                result[CurrentStatAPIType].first.first,  //
                                result[CurrentStatAPIType].first.second, //
                                result[CurrentStatAPIType].second.first, //
                                result[CurrentStatAPIType].second.second });
    }
    const ConnectionGroupPair QvConfigHandler::CreateConnection(const CONFIGROOT &root, const QString &displayName, const GroupId &groupId,
                                                                bool skipSaveConfig)
    {
        LOG("Creating new connection: " + displayName);
        ConnectionId newId(GenerateUuid());
        groups[groupId].connections << newId;
        connections[newId].creationDate = system_clock::to_time_t(system_clock::now());
        connections[newId].displayName = displayName;
        connections[newId].__qvConnectionRefCount = 1;
        emit OnConnectionCreated({ newId, groupId }, displayName);
        PluginHost->SendEvent({ Events::ConnectionEntry::Created, displayName, "" });
        if (!UpdateConnection(newId, root))
        {
            RemoveConnectionFromGroup(newId, groupId);
            return {};
        }
        if (!skipSaveConfig)
        {
            SaveConnectionConfig();
        }
        return { newId, groupId };
    }

} // namespace Qv2ray::core::handler

#undef CheckIdExistance
#undef CheckGroupExistanceEx
#undef CheckGroupExistance
#undef CheckConnectionExistanceEx
#undef CheckConnectionExistance
