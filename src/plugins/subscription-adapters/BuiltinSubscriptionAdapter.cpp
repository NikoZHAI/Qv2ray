#include "BuiltinSubscriptionAdapter.hpp"

#include "core/SubscriptionAdapter.hpp"

bool InternalSubscriptionSupportPlugin::InitializePlugin(const QString &, const QJsonObject &settings)
{
    this->settings = settings;
    subscriptionAdapter = std::make_shared<BuiltinSubscriptionAdapterInterface>();
    return true;
}

QList<SubscriptionRecord> InternalSubscriptionSupportPlugin::DecodeRecords(const QString &type, const QByteArray &data) const
{
    if (type == "sip008")
        return SIP008Decoder::Records(data);
    QList<SubscriptionRecord> result;
    if (const auto decoder = subscriptionAdapter->GetSubscriptionDecoder(type))
    {
        const auto decoded = decoder->DecodeData(data);
        int index = 0;
        for (const auto &link : decoded.links)
            result.append({ link, {}, ++index });
    }
    return result;
}
