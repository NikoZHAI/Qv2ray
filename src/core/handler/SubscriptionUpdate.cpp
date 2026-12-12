#include "ConfigHandler.hpp"

#include "SubscriptionFiles.hpp"
#include "SubscriptionIdentity.hpp"
#include "plugins/common/SubscriptionRecords.hpp"
#include "components/plugins/QvPluginHost.hpp"
#include "core/connection/Serialization.hpp"
#include "core/connection/SubscriptionValidation.hpp"
#include "core/kernel/V2RayKernelInteractions.hpp"
#include "utils/HTTPRequestHelper.hpp"

#include <algorithm>
#include <QPluginLoader>

namespace Qv2ray::core::handler
{
    namespace
    {
        using Status = SubscriptionUpdateResult::Status;
        using subscription::Node;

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

        void checkCore(QList<Node> &nodes, SubscriptionUpdateResult &result)
        {
            QJsonArray outbounds;
            QVector<int> owners;
            for (int i = 0; i < nodes.size(); ++i)
            {
                for (const auto &out : nodes.at(i).root.value("outbounds").toArray())
                {
                    if (!connection::UsesNativeProtocol(out.toObject().value("protocol").toString()))
                        continue;
                    owners.append(i);
                    outbounds.append(out);
                }
            }
            const auto errors = kernel::V2RayKernelInstance::ValidateSubscriptionOutbounds(outbounds);
            QMap<int, QString> rejected;
            for (int i = 0; i < errors.size(); ++i)
                if (!errors.at(i).isEmpty() && !rejected.contains(owners.at(i)))
                    rejected[owners.at(i)] = errors.at(i);
            for (auto it = rejected.cbegin(); it != rejected.cend(); ++it)
                result.reject(nodes.at(it.key()).position, it.value(), nodes.at(it.key()).item);
            for (auto it = rejected.cend(); it != rejected.cbegin();)
                nodes.removeAt((--it).key());
        }

        std::shared_ptr<SubscriptionDecoder> decoderFor(const QString &type, SubscriptionRecordProvider **provider)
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
                    {
                        *provider = qobject_cast<SubscriptionRecordProvider *>(plugin->pluginLoader->instance());
                        return adapter->GetSubscriptionDecoder(type);
                    }
            }
            return {};
        }

        QString nodePath(const ConnectionId &id)
        {
            return QStringLiteral("connections/") + id.toString() + QV2RAY_CONFIG_FILE_EXTENSION;
        }
    }

    void SubscriptionUpdateResult::reject(int position, const QString &message, int item)
    {
        ++failed;
        const auto label = item ? QString("%1.%2").arg(position).arg(item) : QString::number(position);
        issues.append(QvConfigHandler::tr("Entry %1: %2").arg(label, message));
    }

    QString SubscriptionUpdateResult::summary() const
    {
        const auto details = issues.isEmpty() ? QString{} : NEWLINE + issues.mid(0, 3).join(NEWLINE);
        if (status == Status::Failed)
        {
            auto text = QvConfigHandler::tr("Subscription update failed. %1").arg(reason);
            if (failed)
                text += " " + QvConfigHandler::tr("Failed entries: %1.").arg(failed);
            return text + details;
        }
        if (status == Status::Cancelled)
            return QvConfigHandler::tr("Subscription update cancelled. %1").arg(reason).trimmed();
        const auto title = status == Status::Updated ? QvConfigHandler::tr("Subscription updated.") : QvConfigHandler::tr("Partial update.");
        auto text = title + " " + QvConfigHandler::tr("Added %1, updated %2, removed %3, kept %4, failed %5.")
                                     .arg(added).arg(updated).arg(removed).arg(retained).arg(failed);
        if (pendingReconnect)
            text += " " + QvConfigHandler::tr("Saved changes to %1 active nodes. They take effect on reconnect.").arg(pendingReconnect);
        if (conflicts)
            text += " " + QvConfigHandler::tr("Skipped %1 entries with ambiguous identities.").arg(conflicts);
        if (inUse)
            text += " " + QvConfigHandler::tr("Kept %1 in-use nodes. Review them after disconnecting.").arg(inUse);
        if (!reason.isEmpty())
            text += " " + reason;
        return text + details;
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
        SubscriptionRecordProvider *provider = nullptr;
        const auto decoder = decoderFor(options.type, &provider);
        if (!decoder)
            return { Status::Failed, tr("No enabled plugin supports this subscription type.") };

        SubscriptionUpdateResult result;
        const auto groupName = groups.value(id).displayName;
        SubscriptionDecoder::SubscriptionDecodeResult decoded;
        QList<SubscriptionRecord> links;
        if (provider)
            links = provider->DecodeRecords(options.type, response.data);
        else
        {
            decoded = decoder->DecodeData(response.data);
            int index = 0;
            for (const auto &link : decoded.links)
                links.append({ link, {}, ++index });
        }
        QHash<QString, int> sourceCounts;
        for (const auto &record : links)
            if (!record.sourceId.isEmpty())
                ++sourceCounts[record.sourceId];
        QList<Node> incoming;
        int excluded = 0;
        auto add = [&](QString name, const CONFIGROOT &root, const QString &source, int position, int item = 0) {
            if (const auto issue = connection::ValidateSubscriptionNode(root); !issue.isEmpty())
            {
                result.reject(position, issue, item);
                return;
            }
            if (name.trimmed().isEmpty())
            {
                const auto endpoint = GetConnectionInfo(root);
                name = endpoint.address + ":" + QString::number(endpoint.port);
            }
            if (included(name, options))
                incoming.append({ name, root, subscription::sourceKey(options, source), NullConnectionId, position, item });
            else
                ++excluded;
        };
        int position = 0;
        for (const auto &[name, json] : decoded.connections)
            add(name, CONFIGROOT(json), {}, ++position);
        for (const auto &record : links)
        {
            if (record.problem == SubscriptionRecord::Problem::ProviderId || sourceCounts.value(record.sourceId) > 1)
            {
                result.reject(record.position, tr("Invalid or duplicate provider ID."));
                ++result.conflicts;
                continue;
            }
            if (record.problem != SubscriptionRecord::Problem::None)
            {
                result.reject(record.position, record.problem == SubscriptionRecord::Problem::Credentials
                                                   ? QObject::tr("Missing or invalid Shadowsocks method or password.")
                                                   : QObject::tr("Invalid server address or port."));
                continue;
            }
            const auto &link = record.link;
            if (link.trimmed().isEmpty())
                continue;
            QString alias, group = groupName;
            const auto entries = DecodeShareLink(link.trimmed(), alias, group);
            // Errors from arbitrary link plugins may include private input.
            for (const auto &issue : entries.issues)
                result.reject(record.position, issue.item ? issue.reason : tr("Invalid or unsupported share link."), issue.item);
            for (const auto &entry : entries.nodes)
                add(entry.name, entry.root, record.sourceId, record.position, entry.item);
        }

        checkCore(incoming, result);
        if (!isCurrent())
            return stale;
        const auto original = groups.value(id);
        const auto originalIds = original.connections;
        QSet<ConnectionId> seen;
        QList<Node> existing;
        for (const auto &cid : originalIds)
        {
            if (!seen.contains(cid))
                existing.append({ connections.value(cid).displayName, connectionRootCache.value(cid),
                                  original.subscriptionBindings.value(cid.toString()), cid });
            seen.insert(cid);
        }
        QSet<QString> declaredSources;
        for (auto it = sourceCounts.cbegin(); it != sourceCounts.cend(); ++it)
            declaredSources.insert(subscription::sourceKey(options, it.key()));
        auto unmatched = subscription::matchNodes(existing, incoming, declaredSources);
        for (auto it = incoming.begin(); it != incoming.end();)
        {
            if (!it->ambiguous)
            {
                ++it;
                continue;
            }
            ++result.conflicts;
            result.reject(it->position, tr("Cannot uniquely identify this account."), it->item);
            it = incoming.erase(it);
        }
        if (incoming.isEmpty())
        {
            result.reason = result.conflicts ? tr("Ambiguous subscription identities. Your nodes were kept.") :
                            excluded && !result.failed ? tr("All nodes were filtered out. Your nodes were kept.")
                                                       : tr("No valid nodes were decoded. Your nodes were kept.");
            return result;
        }
        if (incoming.size() < 5 &&
            QvMessageBoxAsk(nullptr, tr("Update Subscription"),
                            tr("Apply %1 valid nodes to %2?").arg(incoming.size()).arg(groupName)) != Yes)
            return { Status::Cancelled, {} };
        if (!isCurrent())
            return stale;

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
        if (!isCurrent() || groups.value(id).connections != originalIds ||
            groups.value(id).subscriptionBindings != original.subscriptionBindings)
            return stale;
        for (const auto &old : existing)
            if (connections.value(old.id).displayName != old.name || connectionRootCache.value(old.id) != old.root)
                return stale;

        auto nextGroups = groups;
        auto nextConnections = connections;
        auto nextRoots = connectionRootCache;
        auto &group = nextGroups[id];
        group.subscriptionBindings.clear();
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
            if (!node.source.isEmpty())
                group.subscriptionBindings.insert(node.id.toString(), node.source);
            nextConnections[node.id].displayName = node.name;
            if (connectionRootCache.value(node.id) != node.root)
            {
                if (connections.contains(node.id) && inUse(node.id))
                    ++result.pendingReconnect;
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
                if (result.failed && original.subscriptionBindings.contains(cid.toString()))
                    group.subscriptionBindings.insert(cid.toString(), original.subscriptionBindings.value(cid.toString()));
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
            forgetConnection(pair);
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
