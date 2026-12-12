#include "ConfigHandler.hpp"

#include "SubscriptionFiles.hpp"
#include "components/plugins/QvPluginHost.hpp"
#include "core/connection/Serialization.hpp"
#include "utils/HTTPRequestHelper.hpp"

#include <algorithm>
#include <tuple>

namespace Qv2ray::core::handler
{
    namespace
    {
        using Status = SubscriptionUpdateResult::Status;
        using Endpoint = std::tuple<QString, QString, int>;

        struct Node
        {
            QString name;
            CONFIGROOT root;
            Endpoint endpoint;
            ConnectionId id;
        };

        Endpoint endpointOf(const CONFIGROOT &root)
        {
            const auto info = GetConnectionInfo(root);
            return { info.protocol, info.address, info.port };
        }

        bool matches(const QString &name, const QList<QString> &keywords, SubscriptionFilterRelation relation)
        {
            const auto contains = [&](const QString &key) { return name.contains(key.trimmed()); };
            return relation == RELATION_AND ? std::all_of(keywords.cbegin(), keywords.cend(), contains)
                                            : std::any_of(keywords.cbegin(), keywords.cend(), contains);
        }

        bool included(const QString &name, const SubscriptionConfigObject &options)
        {
            return (options.IncludeKeywords.isEmpty() || matches(name, options.IncludeKeywords, options.IncludeRelation)) &&
                   (options.ExcludeKeywords.isEmpty() || !matches(name, options.ExcludeKeywords, options.ExcludeRelation));
        }

        // A plugin returning an incomplete node must not authorize deletion
        // of other entries. Validate the basic shape before reading metadata.
        bool validNode(const CONFIGROOT &root)
        {
            const auto outbounds = root.value("outbounds").toArray();
            if (outbounds.isEmpty())
                return false;
            const auto out = outbounds.first().toObject();
            const auto protocol = out.value("protocol").toString();
            const auto settings = out.value("settings").toObject();
            const bool vnext = protocol == "vmess" || protocol == "vless";
            if (!vnext && protocol != "shadowsocks" && protocol != "socks" && protocol != "http")
                return !protocol.isEmpty();
            const auto servers = settings.value(vnext ? "vnext" : "servers").toArray();
            if (servers.isEmpty())
                return false;
            const auto server = servers.first().toObject();
            const int port = server.value("port").toInt();
            if (server.value("address").toString().trimmed().isEmpty() || port < 1 || port > 65535)
                return false;
            if (vnext)
            {
                const auto users = server.value("users").toArray();
                return !users.isEmpty() && !users.first().toObject().value("id").toString().trimmed().isEmpty();
            }
            return protocol != "shadowsocks" || !server.value("method").toString().isEmpty();
        }

        std::shared_ptr<SubscriptionDecoder> decoderFor(const QString &type)
        {
            for (const auto &name : PluginHost->UsablePlugins())
            {
                const auto plugin = PluginHost->GetPlugin(name);
                if (!plugin->hasComponent(COMPONENT_SUBSCRIPTION_ADAPTER))
                    continue;
                const auto adapter = plugin->pluginInterface->GetSubscriptionAdapter();
                if (!adapter)
                    continue;
                for (const auto &supported : adapter->SupportedSubscriptionTypes())
                    if (supported.protocol == type)
                        return adapter->GetSubscriptionDecoder(type);
            }
            return {};
        }

        QString nodePath(const ConnectionId &id)
        {
            return QStringLiteral("connections/") + id.toString() + QV2RAY_CONFIG_FILE_EXTENSION;
        }
    }

    QString SubscriptionUpdateResult::summary() const
    {
        if (status == Status::Failed)
            return QvConfigHandler::tr("Subscription update failed. %1").arg(reason);
        if (status == Status::Cancelled)
            return QvConfigHandler::tr("Subscription update cancelled. %1").arg(reason).trimmed();
        const auto title = status == Status::Updated ? QvConfigHandler::tr("Subscription updated.") : QvConfigHandler::tr("Partial update.");
        auto text = title + " " + QvConfigHandler::tr("Added %1, updated %2, removed %3, kept %4, failed %5.")
                                     .arg(added).arg(updated).arg(removed).arg(retained).arg(failed);
        if (inUse)
            text += " " + QvConfigHandler::tr("Kept %1 in-use nodes. Review them after disconnecting.").arg(inUse);
        if (!reason.isEmpty())
            text += " " + reason;
        return text;
    }

    void QvConfigHandler::UpdateSubscriptionAsync(const GroupId &id)
    {
        if (!groups.value(id).isSubscription)
            return;
        if (updatingSubscriptions.contains(id))
        {
            emit OnSubscriptionAsyncUpdateFinished(id, { Status::Cancelled, tr("This subscription is already updating.") });
            return;
        }
        updatingSubscriptions.insert(id);
        const auto options = groups.value(id).subscriptionOption;
        NetworkRequestHelper::AsyncHttpGet(options.address, this, [this, id, options](const HttpResponse &response) {
            const auto result = applySubscription(id, options, response);
            updatingSubscriptions.remove(id);
            emit OnSubscriptionAsyncUpdateFinished(id, result);
        });
    }

    SubscriptionUpdateResult QvConfigHandler::UpdateSubscription(const GroupId &id)
    {
        if (!groups.value(id).isSubscription)
            return { Status::Cancelled, tr("This group is no longer a subscription.") };
        if (updatingSubscriptions.contains(id))
            return { Status::Cancelled, tr("This subscription is already updating.") };
        updatingSubscriptions.insert(id);
        const auto options = groups.value(id).subscriptionOption;
        const auto result = applySubscription(id, options, NetworkRequestHelper::HttpGet(options.address));
        updatingSubscriptions.remove(id);
        return result;
    }

    SubscriptionUpdateResult QvConfigHandler::applySubscription(const GroupId &id, const SubscriptionConfigObject &options,
                                                               const HttpResponse &response)
    {
        const auto isCurrent = [&] {
            const auto it = groups.constFind(id);
            return it != groups.constEnd() && it->isSubscription && it->subscriptionOption == options;
        };
        const SubscriptionUpdateResult stale{ Status::Cancelled, tr("The subscription changed during the update. Please retry.") };
        if (!isCurrent())
            return stale;
        if (!response.error.isEmpty())
            return { Status::Failed, response.error };
        if (response.data.trimmed().isEmpty())
            return { Status::Failed, tr("The subscription was empty. Your nodes were kept.") };
        const auto decoder = decoderFor(options.type);
        if (!decoder)
            return { Status::Failed, tr("No enabled plugin supports this subscription type.") };

        SubscriptionUpdateResult result;
        const auto groupName = groups.value(id).displayName;
        const auto decoded = decoder->DecodeData(response.data);
        QList<Node> incoming;
        int excluded = 0;
        auto add = [&](QString name, const CONFIGROOT &root) {
            if (!validNode(root))
            {
                ++result.failed;
                return;
            }
            const auto endpoint = endpointOf(root);
            if (name.trimmed().isEmpty())
                name = std::get<1>(endpoint) + ":" + QString::number(std::get<2>(endpoint));
            if (included(name, options))
                incoming.append({ name, root, endpoint, NullConnectionId });
            else
                ++excluded;
        };
        for (const auto &[name, json] : decoded.connections)
            add(name, CONFIGROOT(json));
        for (const auto &link : decoded.links)
        {
            if (link.trimmed().isEmpty())
                continue;
            QString alias, error, group = groupName;
            const auto entries = ConvertConfigFromString(link.trimmed(), &alias, &error, &group);
            if (entries.isEmpty() || !error.isEmpty())
            {
                ++result.failed;
                continue;
            }
            for (const auto &[name, root] : entries)
                add(name, root);
        }

        if (incoming.isEmpty())
        {
            result.reason = excluded && !result.failed ? tr("All nodes were filtered out. Your nodes were kept.")
                                                       : tr("No valid nodes were decoded. Your nodes were kept.");
            return result;
        }
        if (incoming.size() < 5 &&
            QvMessageBoxAsk(nullptr, tr("Update Subscription"),
                            tr("Apply %1 valid nodes to %2?").arg(incoming.size()).arg(groupName)) != Yes)
            return { Status::Cancelled, {} };
        if (!isCurrent())
            return stale;

        // Reserve exact matches first. Two nodes can share a display name or
        // a server, and no existing ID may be assigned to two incoming rows.
        const auto originalIds = groups.value(id).connections;
        QMultiMap<std::pair<QString, Endpoint>, ConnectionId> exact;
        QMultiMap<QString, ConnectionId> names;
        QMultiMap<Endpoint, ConnectionId> endpoints;
        QSet<ConnectionId> unmatched;
        for (const auto &cid : originalIds)
        {
            if (unmatched.contains(cid))
                continue;
            unmatched.insert(cid);
            const auto name = connections.value(cid).displayName;
            const auto endpoint = endpointOf(connectionRootCache.value(cid));
            exact.insert({ name, endpoint }, cid);
            names.insert(name, cid);
            if (std::get<2>(endpoint) > 0)
                endpoints.insert(endpoint, cid);
        }
        const auto match = [&](Node &node, const auto &candidates) {
            if (node.id != NullConnectionId)
                return;
            for (const auto &candidate : candidates)
            {
                if (unmatched.remove(candidate))
                {
                    node.id = candidate;
                    return;
                }
            }
        };
        for (auto &node : incoming)
            match(node, exact.values({ node.name, node.endpoint }));
        for (auto &node : incoming)
            match(node, names.values(node.name));
        if (!result.failed)
            for (auto &node : incoming)
                if (endpoints.count(node.endpoint) == 1)
                    match(node, endpoints.values(node.endpoint));

        const auto inUse = [&](const ConnectionId &cid) {
#ifdef Q_OS_MACOS
            return ConnectionState().keepDuringSubscriptionUpdate(cid);
#else
            return kernelHandler->CurrentConnection().connectionId == cid;
#endif
        };

        QSet<ConnectionId> removable;
        if (!result.failed)
            for (const auto &cid : unmatched)
                if (!inUse(cid))
                    removable.insert(cid);
        if (!removable.isEmpty() &&
            QvMessageBoxAsk(nullptr, tr("Update Subscription"),
                            tr("Remove %1 nodes no longer listed in %2? Choosing No keeps them in this group.")
                                .arg(removable.size()).arg(groupName)) != Yes)
            removable.clear();
        // Dialogs run nested event loops. Recheck the group and active session
        // before staging anything, including newly received traffic totals.
        if (!isCurrent() || groups.value(id).connections != originalIds)
            return stale;

        auto nextGroups = groups;
        auto nextConnections = connections;
        auto nextRoots = connectionRootCache;
        auto &group = nextGroups[id];
        QList<ConnectionId> members, created, edited, removed;
        subscription::Changes files;
        for (auto &node : incoming)
        {
            if (node.id == NullConnectionId)
            {
                node.id = ConnectionId(GenerateUuid());
                auto &metadata = nextConnections[node.id];
                metadata.importSource = IMPORT_SOURCE_SUBSCRIPTION;
                created.append(node.id);
            }
            else if (connections.value(node.id).displayName != node.name || connectionRootCache.value(node.id) != node.root)
                edited.append(node.id);
            members.append(node.id);
            nextConnections[node.id].displayName = node.name;
            if (connectionRootCache.value(node.id) != node.root)
            {
                nextRoots[node.id] = node.root;
                files.insert(nodePath(node.id), JsonToString(node.root));
            }
        }

        for (const auto &cid : originalIds)
        {
            if (!unmatched.remove(cid))
                continue;
            const auto active = inUse(cid);
            if (!removable.contains(cid) || active)
            {
                members.append(cid);
                ++result.retained;
                if (active)
                    ++result.inUse;
            }
            else
                removed.append(cid);
        }
        group.connections = members;
        group.lastUpdatedDate = system_clock::to_time_t(system_clock::now());
        // Reconcile membership once, including duplicate references in legacy
        // indexes. Removing a link must not delete a node used by another group.
        for (const auto &cid : originalIds)
            --nextConnections[cid].__qvConnectionRefCount;
        for (const auto &cid : members)
            ++nextConnections[cid].__qvConnectionRefCount;
        for (const auto &cid : removed)
        {
            if (nextConnections.value(cid).__qvConnectionRefCount > 0)
                continue;
            files.insert(nodePath(cid), std::nullopt);
            nextRoots.remove(cid);
            nextConnections.remove(cid);
        }
        files.insert("connections.json", subscription::serializeIndex(nextConnections));
        files.insert("groups.json", subscription::serializeIndex(nextGroups));
        if (!subscription::commit(QDir(QV2RAY_CONFIG_DIR), files))
            return { Status::Failed, tr("Could not save subscription files. Check the profile directory and retry.") };

        // Publish the complete, persisted state before notifying any widget.
        groups.swap(nextGroups);
        connections.swap(nextConnections);
        connectionRootCache.swap(nextRoots);
        for (const auto &cid : removed)
        {
            const ConnectionGroupPair pair{ cid, id };
            if (GlobalConfig.autoStartId == pair)
                GlobalConfig.autoStartId.clear();
            if (GlobalConfig.lastConnectedId == pair)
                GlobalConfig.lastConnectedId.clear();
            PluginHost->SendEvent({ Events::ConnectionEntry::RemovedFromGroup, nextConnections.value(cid).displayName, "" });
            emit OnConnectionRemovedFromGroup(pair);
        }
        for (const auto &cid : created)
        {
            const auto name = connections.value(cid).displayName;
            emit OnConnectionCreated({ cid, id }, name);
            PluginHost->SendEvent({ Events::ConnectionEntry::Created, name, "" });
        }
        for (const auto &cid : edited)
        {
            const auto name = connections.value(cid).displayName;
            const auto oldName = nextConnections.value(cid).displayName;
            if (name != oldName)
            {
                emit OnConnectionRenamed(cid, oldName, name);
                PluginHost->SendEvent({ Events::ConnectionEntry::Renamed, name, oldName });
            }
            emit OnConnectionModified(cid);
            PluginHost->SendEvent({ Events::ConnectionEntry::Edited, name, "" });
        }
        result.status = result.failed ? Status::Partial : Status::Updated;
        result.added = created.size();
        result.updated = edited.size();
        result.removed = removed.size();
        if (result.failed)
            result.reason = tr("Some entries were invalid or unsupported. No old nodes were removed.");
        return result;
    }
} // namespace Qv2ray::core::handler
