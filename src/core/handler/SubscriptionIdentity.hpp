#pragma once

#include "base/Qv2rayBase.hpp"

namespace Qv2ray::core::handler::subscription
{
    struct Node
    {
        QString name;
        CONFIGROOT root;
        QString source;
        ConnectionId id = NullConnectionId;
        int position = 0;
        int item = 0;
        bool ambiguous = false;
    };

    QString sourceKey(const SubscriptionConfigObject &options, const QString &providerId);
    // Assign each old ID at most once. Unmatched incoming nodes are new unless
    // marked ambiguous, in which case the caller must keep the old records.
    QSet<ConnectionId> matchNodes(const QList<Node> &existing, QList<Node> &incoming, const QSet<QString> &declaredSources);
}
