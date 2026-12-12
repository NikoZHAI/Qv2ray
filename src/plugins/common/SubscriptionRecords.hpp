#pragma once

#include <QList>
#include <QString>
#include <QtPlugin>

namespace Qv2rayPlugin
{
    // Optional extension. The v3 SubscriptionDecoder's vtable and result layout
    // stay unchanged so existing plugins still work.
    struct SubscriptionRecord
    {
        enum class Problem { None, ProviderId, Server, Credentials };
        QString link;
        QString sourceId;
        int position = 0;
        Problem problem = Problem::None;
    };

    class SubscriptionRecordProvider
    {
      public:
        virtual ~SubscriptionRecordProvider() = default;
        virtual QList<SubscriptionRecord> DecodeRecords(const QString &type, const QByteArray &data) const = 0;
    };
}

Q_DECLARE_INTERFACE(Qv2rayPlugin::SubscriptionRecordProvider, "org.qv2ray.SubscriptionRecordProvider/1.0")
