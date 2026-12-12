#include "SubscriptionIdentity.hpp"

namespace Qv2ray::core::handler::subscription
{
    namespace
    {
        QByteArray digest(const QJsonDocument &doc)
        {
            return QCryptographicHash::hash(doc.toJson(QJsonDocument::Compact), QCryptographicHash::Sha256);
        }

        // These account and configuration keys only live for one refresh.
        // Do not persist or log them, including in the subscription index.
        struct Identity
        {
            QByteArray config, account;
            QString protocol, host;
            int port = 0;

            explicit Identity(const CONFIGROOT &root) : config(digest(QJsonDocument(root)))
            {
                const auto outs = root.value("outbounds").toArray();
                if (outs.size() != 1)
                    return;
                const auto out = outs.first().toObject();
                protocol = out.value("protocol").toString().toLower();
                const auto settings = out.value("settings").toObject();
                const bool vnext = protocol == "vmess" || protocol == "vless";
                const auto servers = settings.value(vnext ? "vnext" : "servers").toArray();
                if (servers.size() != 1)
                    return;
                const auto server = servers.first().toObject();
                host = server.value("address").toString().toLower();
                port = server.value("port").toInt();
                const auto users = server.value("users").toArray();
                QJsonArray auth{ protocol };
                if (vnext && users.size() == 1)
                {
                    auto id = users.first().toObject().value("id").toString();
                    if (id.isEmpty())
                        return;
                    const QUuid uuid(id);
                    auth.append(uuid.isNull() ? id : uuid.toString());
                }
                else if (protocol == "shadowsocks" && !server.value("password").toString().isEmpty())
                {
                    auth.append(server.value("method").toString().toLower());
                    auth.append(server.value("password"));
                }
                else if ((protocol == "http" || protocol == "socks") && users.size() == 1)
                {
                    const auto user = users.first().toObject();
                    if (user.value("user").toString().isEmpty())
                        return;
                    auth.append(user.value("user"));
                    auth.append(user.value("pass"));
                }
                else
                    return; // anonymous, complex and unknown nodes require an exact configuration
                account = digest(QJsonDocument(auth));
            }
        };

        bool compatibleSources(const Node &old, const Node &next)
        {
            return old.source.isEmpty() || next.source.isEmpty() || old.source == next.source;
        }
    }

    QString sourceKey(const SubscriptionConfigObject &options, const QString &providerId)
    {
        if (providerId.isEmpty())
            return {};
        return QString::fromLatin1(digest(QJsonDocument(QJsonArray{ options.address, options.type, providerId })).toHex());
    }

    QSet<ConnectionId> matchNodes(const QList<Node> &existing, QList<Node> &incoming, const QSet<QString> &declaredSources)
    {
        QSet<ConnectionId> unmatched;
        QVector<Identity> oldKeys, newKeys;
        QHash<QString, QList<int>> sources;
        QHash<QString, int> sourceCounts;
        QHash<QByteArray, int> oldAccounts, newAccounts;
        for (int i = 0; i < existing.size(); ++i)
        {
            const auto &node = existing.at(i);
            oldKeys.append(Identity(node.root));
            unmatched.insert(node.id);
            ++oldAccounts[oldKeys.last().account];
            if (!node.source.isEmpty())
                sources[node.source].append(i);
        }
        for (const auto &node : incoming)
        {
            newKeys.append(Identity(node.root));
            ++newAccounts[newKeys.last().account];
            if (!node.source.isEmpty())
                ++sourceCounts[node.source];
        }
        const auto assign = [&](int old, int next) {
            incoming[next].id = existing.at(old).id;
            unmatched.remove(incoming.at(next).id);
        };

        // Only a continuous provider ID may authorize a credential rotation.
        for (int i = 0; i < incoming.size(); ++i)
        {
            auto &node = incoming[i];
            if (node.source.isEmpty())
                continue;
            const auto matches = sources.value(node.source);
            if (sourceCounts.value(node.source) != 1 || matches.size() > 1 ||
                (!matches.isEmpty() && oldKeys.at(matches.first()).protocol != newKeys.at(i).protocol))
                node.ambiguous = true;
            else if (!matches.isEmpty())
                assign(matches.first(), i);
        }

        // Match in descending order of evidence. A match based on credentials
        // alone must be unique in both directions, even if the list is reordered.
        const auto pass = [&](const auto &key, bool identical = false) {
            QHash<QByteArray, QList<int>> oldByKey, newByKey;
            // A rejected, duplicate or filtered record still claims its own
            // provider ID. A different row must never inherit that binding by
            // falling back to a shared password or an identical configuration.
            for (int i = 0; i < existing.size(); ++i)
                if (unmatched.contains(existing.at(i).id) && !declaredSources.contains(existing.at(i).source))
                    oldByKey[key(existing.at(i), oldKeys.at(i))].append(i);
            for (int i = 0; i < incoming.size(); ++i)
                if (incoming.at(i).id == NullConnectionId && !incoming.at(i).ambiguous)
                    newByKey[key(incoming.at(i), newKeys.at(i))].append(i);
            for (auto it = newByKey.cbegin(); it != newByKey.cend(); ++it)
            {
                if (it.key().isEmpty())
                    continue;
                const auto old = oldByKey.value(it.key());
                const auto &next = it.value();
                if (old.isEmpty())
                    continue;
                if (old.size() == 1 && next.size() == 1)
                {
                    if (compatibleSources(existing.at(old.first()), incoming.at(next.first())))
                        assign(old.first(), next.first());
                }
                else if (identical)
                {
                    // Indistinguishable, unbound duplicates retain the original
                    // ordering instead of alternating IDs on every refresh.
                    int index = 0;
                    for (int n : next)
                    {
                        if (!incoming.at(n).source.isEmpty())
                            continue;
                        while (index < old.size() && !existing.at(old.at(index)).source.isEmpty())
                            ++index;
                        if (index == old.size())
                            break;
                        assign(old.at(index++), n);
                    }
                }
            }
        };

        pass([](const Node &node, const Identity &key) { return key.config + node.name.toUtf8(); }, true);
        pass([](const Node &, const Identity &key) { return key.config; });
        const auto byAccount = [&](bool name, bool endpoint) {
            pass([&](const Node &node, const Identity &key) {
                if (key.account.isEmpty() || (!name && !endpoint &&
                    (oldAccounts.value(key.account) != 1 || newAccounts.value(key.account) != 1)))
                    return QByteArray{};
                QJsonArray discriminator;
                if (name)
                    discriminator.append(node.name);
                if (endpoint)
                {
                    discriminator.append(key.host);
                    discriminator.append(key.port);
                }
                return key.account + QJsonDocument(discriminator).toJson(QJsonDocument::Compact);
            });
        };
        byAccount(true, true);
        byAccount(true, false);
        byAccount(false, true);
        byAccount(false, false);

        QMultiHash<QByteArray, int> remaining;
        for (int i = 0; i < existing.size(); ++i)
            if (unmatched.contains(existing.at(i).id))
                remaining.insert(oldKeys.at(i).account.isEmpty() ? oldKeys.at(i).config : oldKeys.at(i).account, i);
        for (int i = 0; i < incoming.size(); ++i)
        {
            auto &node = incoming[i];
            if (node.id != NullConnectionId || node.ambiguous)
                continue;
            const auto &key = newKeys.at(i);
            for (int old : remaining.values(key.account.isEmpty() ? key.config : key.account))
                if (compatibleSources(existing.at(old), node))
                {
                    node.ambiguous = true;
                    break;
                }
        }
        return unmatched;
    }
}
