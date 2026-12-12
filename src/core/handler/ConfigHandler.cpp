#include "ConfigHandler.hpp"

#include "components/plugins/QvPluginHost.hpp"
#include "components/proxy/QvProxyConfigurator.hpp"
#include "core/connection/Serialization.hpp"
#include "core/handler/RouteHandler.hpp"
#include "core/settings/SettingsBackend.hpp"
#include "utils/HTTPRequestHelper.hpp"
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
        connect(kernelHandler, &KernelInstanceHandler::OnConnected, this, &QvConfigHandler::OnConnected);
        connect(kernelHandler, &KernelInstanceHandler::OnDisconnected, this, &QvConfigHandler::OnDisconnected);
#ifdef Q_OS_MACOS
        tunClient = new platforms::macos::QvTunClient(this);
        using Client = platforms::macos::QvTunClient;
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
                    GlobalConfig.lastConnectedId = tunConnected;
                    emit OnConnected(tunConnected);
                }
            }
            if (!tunClient->IsBusy() && !tunClient->CheckingHttps() && tunClient->HttpsDetail().isEmpty() && IsValidId(tunConnected))
                QTimer::singleShot(0, this, &QvConfigHandler::CheckTunnelLatency);
            emit OnTunStatusChanged();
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
        QJsonObject connectionsObject;
        for (const auto &key : connections.keys())
        {
            connectionsObject[key.toString()] = connections[key].toJson();
        }

        //
        QJsonObject groupObject;
        for (const auto &key : groups.keys())
        {
            groupObject[key.toString()] = groups[key].toJson();
        }
        if (!StringToFile(JsonToString(connectionsObject), QV2RAY_CONFIG_DIR + "connections.json") ||
            !StringToFile(JsonToString(groupObject), QV2RAY_CONFIG_DIR + "groups.json"))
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

        for (const auto &group : groups)
        {
            if (group.isSubscription)
            {
                subsList.push_back(groups.key(group));
            }
        }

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
        for (const auto &group : groups)
        {
            if (group.connections.contains(connId))
                grps.push_back(groups.key(group));
        }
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
        LOG("Removing connection : " + id.toString());
        if (groups[gid].connections.contains(id))
        {
            auto removedEntries = groups[gid].connections.removeAll(id);
            if (removedEntries > 1)
            {
                LOG("Found same connection occured multiple times in a group.");
            }
            // Decrease reference count.
            connections[id].__qvConnectionRefCount -= removedEntries;
        }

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
            //
            QFile connectionFile(QV2RAY_CONNECTIONS_DIR + id.toString() + QV2RAY_CONFIG_FILE_EXTENSION);
            if (connectionFile.exists())
            {
                if (!connectionFile.remove())
                    LOG("Failed to remove connection config file");
            }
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
        connections[identifier.connectionId].lastConnected = system_clock::to_time_t(system_clock::now());
        //
        CONFIGROOT root = GetConnectionRoot(identifier.connectionId);
        const auto fullConfig = RouteManager->GenerateFinalConfig(root, groups[identifier.groupId].routeConfigId);
        //
        auto errMsg = kernelHandler->StartConnection(identifier, fullConfig);
        if (errMsg)
        {
            QvMessageBoxWarn(nullptr, tr("Failed to start connection"), *errMsg);
            return false;
        }

        GlobalConfig.lastConnectedId = identifier;
        return true;
    }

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

    void QvConfigHandler::UpdateSubscriptionAsync(const GroupId &id)
    {
        CheckValidId(id, nothing);
        if (!groups[id].isSubscription)
            return;
        NetworkRequestHelper::AsyncHttpGet(groups[id].subscriptionOption.address, [=](const QByteArray &d) {
            p_CHUpdateSubscription(id, d);
            emit OnSubscriptionAsyncUpdateFinished(id);
        });
    }

    bool QvConfigHandler::UpdateSubscription(const GroupId &id)
    {
        if (!groups[id].isSubscription)
            return false;
        const auto data = NetworkRequestHelper::HttpGet(groups[id].subscriptionOption.address);
        return p_CHUpdateSubscription(id, data);
    }

    bool QvConfigHandler::p_CHUpdateSubscription(const GroupId &id, const QByteArray &data)
    {
        CheckValidId(id, false);
        //
        // ====================================================================================== Begin reading subscription
        std::shared_ptr<SubscriptionDecoder> decoder;

        {
            const auto type = groups[id].subscriptionOption.type;
            for (const auto &plugin : PluginHost->UsablePlugins())
            {
                const auto pluginInfo = PluginHost->GetPlugin(plugin);
                if (pluginInfo->hasComponent(COMPONENT_SUBSCRIPTION_ADAPTER))
                {
                    const auto adapterInterface = pluginInfo->pluginInterface->GetSubscriptionAdapter();
                    for (const auto &[t, _] : adapterInterface->SupportedSubscriptionTypes())
                    {
                        if (t == type)
                            decoder = adapterInterface->GetSubscriptionDecoder(t);
                    }
                }
            }

            if (decoder == nullptr)
            {
                QvMessageBoxWarn(nullptr, tr("Cannot Update Subscription"),
                                 tr("Unknown subscription type: %1").arg(type) + NEWLINE + tr("A subscription plugin is missing?"));
                return false;
            }
        }

        const auto groupName = groups[id].displayName;
        const auto result = decoder->DecodeData(data);
        QList<std::pair<QString, CONFIGROOT>> _newConnections;

        for (const auto &[name, json] : result.connections)
        {
            _newConnections.append({ name, CONFIGROOT(json) });
        }
        for (const auto &link : result.links)
        {
            // Assign a group name, to pass the name check.
            QString _alias;
            QString errMessage;
            QString __groupName = groupName;
            const auto connectionConfigMap = ConvertConfigFromString(link.trimmed(), &_alias, &errMessage, &__groupName);
            if (!errMessage.isEmpty())
                LOG("Error: ", errMessage);
            _newConnections << connectionConfigMap;
        }

        if (_newConnections.count() < 5)
        {
            LOG("Found a subscription with less than 5 connections.");
            if (QvMessageBoxAsk(
                    nullptr, tr("Update Subscription"),
                    tr("%n entrie(s) have been found from the subscription source, do you want to continue?", "", _newConnections.count())) != Yes)
                return false;
        }
        //
        // ====================================================================================== Begin Connection Data Storage
        // Anyway, we try our best to preserve the connection id.
        QMultiMap<QString, ConnectionId> nameMap;
        QMultiMap<std::tuple<QString, QString, int>, ConnectionId> typeMap;
        {
            // Store connection type metadata into map.
            for (const auto &conn : groups[id].connections)
            {
                nameMap.insert(GetDisplayName(conn), conn);
                const auto &&[protocol, host, port] = GetConnectionInfo(conn);
                if (port != 0)
                {
                    typeMap.insert({ protocol, host, port }, conn);
                }
            }
        }
        // ====================================================================================== End Connection Data Storage
        //
        bool hasErrorOccured = false;
        // Copy construct here.
        auto originalConnectionIdList = groups[id].connections;
        groups[id].connections.clear();
        //
        decltype(_newConnections) filteredConnections;
        //
        for (const auto &config : _newConnections)
        {
            // filter connections
            const bool isIncludeOperationAND = groups[id].subscriptionOption.IncludeRelation == RELATION_AND;
            const bool isExcludeOperationOR = groups[id].subscriptionOption.ExcludeRelation == RELATION_OR;
            //
            // Initial includeConfig value
            bool includeconfig = isIncludeOperationAND;
            {
                bool hasIncludeItemMatched = false;
                for (const auto &key : groups[id].subscriptionOption.IncludeKeywords)
                {
                    if (!key.trimmed().isEmpty())
                    {
                        hasIncludeItemMatched = true;
                        // WARN: MAGIC, DO NOT TOUCH
                        if (!isIncludeOperationAND == config.first.contains(key.trimmed()))
                        {
                            includeconfig = !isIncludeOperationAND;
                            break;
                        }
                    }
                }
                // If includekeywords is empty then include all configs.
                if (!hasIncludeItemMatched)
                    includeconfig = true;
            }
            if (includeconfig)
            {
                bool hasExcludeItemMatched = false;
                includeconfig = isExcludeOperationOR;
                for (const auto &key : groups[id].subscriptionOption.ExcludeKeywords)
                {
                    if (!key.trimmed().isEmpty())
                    {
                        hasExcludeItemMatched = true;
                        // WARN: MAGIC, DO NOT TOUCH
                        if (isExcludeOperationOR == config.first.contains(key.trimmed()))
                        {
                            includeconfig = !isExcludeOperationOR;
                            break;
                        }
                    }
                }
                // If excludekeywords is empty then don't exclude any configs.
                if (!hasExcludeItemMatched)
                    includeconfig = true;
            }

            if (includeconfig)
            {
                filteredConnections << config;
            }
        }

        LOG("Filtered out less than 5 connections.");
        const auto useFilteredConnections =
            filteredConnections.count() > 5 ||
            QvMessageBoxAsk(nullptr, tr("Update Subscription"),
                            tr("%1 out of %n entrie(s) have been filtered out, do you want to continue?", "", _newConnections.count())
                                    .arg(filteredConnections.count()) +
                                NEWLINE + GetDisplayName(id)) == Yes;

        for (const auto &config : useFilteredConnections ? filteredConnections : _newConnections)
        {
            const auto &_alias = config.first;
            // Should not have complex connection we assume.
            bool canGetOutboundData = false;
            const auto &&[protocol, host, port] = GetConnectionInfo(config.second, &canGetOutboundData);
            const auto outboundData = std::make_tuple(protocol, host, port);
            //
            // ====================================================================================== Begin guessing new ConnectionId
            if (nameMap.contains(_alias))
            {
                // Just go and save the connection...
                LOG("Reused connection id from name: " + _alias);
                const auto _conn = nameMap.take(_alias);
                groups[id].connections << _conn;
                UpdateConnection(_conn, config.second, true);
                // Remove Connection Id from the list.
                originalConnectionIdList.removeAll(_conn);
                typeMap.remove(typeMap.key(_conn));
            }
            else if (canGetOutboundData && typeMap.contains(outboundData))
            {
                LOG("Reused connection id from protocol/host/port pair for connection: " + _alias);
                const auto _conn = typeMap.take(outboundData);
                groups[id].connections << _conn;
                // Update Connection Properties
                UpdateConnection(_conn, config.second, true);
                RenameConnection(_conn, _alias);
                // Remove Connection Id from the list.
                originalConnectionIdList.removeAll(_conn);
                nameMap.remove(nameMap.key(_conn));
            }
            else
            {
                // New connection id is required since nothing matched found...
                LOG("Generated new connection id for connection: " + _alias);
                CreateConnection(config.second, _alias, id, true);
            }
            // ====================================================================================== End guessing new ConnectionId
        }

        // Check if anything left behind (not being updated or changed significantly)
        if (!originalConnectionIdList.isEmpty())
        {
            bool needContinue = QvMessageBoxAsk(nullptr, //
                                                tr("Update Subscription"),
                                                tr("There're %n connection(s) in the group that do not belong the current subscription (any more).",
                                                   "", originalConnectionIdList.count()) +
                                                    NEWLINE + GetDisplayName(id) + NEWLINE + tr("Would you like to remove them?")) == Yes;
            if (needContinue)
            {
                LOG("Removed old connections not have been matched.");
                for (const auto &conn : originalConnectionIdList)
                {
                    LOG("Removing connections not in the new subscription: " + conn.toString());
                    RemoveConnectionFromGroup(conn, id);
                }
            }
        }

        // Update the time
        groups[id].lastUpdatedDate = system_clock::to_time_t(system_clock::now());
        SaveConnectionConfig();
        return hasErrorOccured;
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
