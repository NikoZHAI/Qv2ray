#include "SubscriptionAdapter.hpp"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonValue>
#include <QUrl>
#include <QUrlQuery>
#include <cmath>

QString SafeBase64Decode(QString string)
{
    QByteArray ba = string.replace(QChar('-'), QChar('+')).replace(QChar('_'), QChar('/')).toUtf8();
    return QByteArray::fromBase64(ba, QByteArray::Base64Option::OmitTrailingEquals);
}

QString SafeBase64Encode(const QString &string)
{
    QString base64 = string.toUtf8().toBase64();
    return base64.replace(QChar('+'), QChar('-')).replace(QChar('/'), QChar('_'));
}

// Simple Base64 Decoder
SubscriptionDecoder::SubscriptionDecodeResult SimpleBase64Decoder::DecodeData(const QByteArray &data) const
{
    auto source = QString::fromUtf8(data).trimmed();
    const auto resultList = source.contains("://") ? source : SafeBase64Decode(source);
    //
    SubscriptionDecodeResult result;
    result.links = SplitLines(resultList);
    return result;
}

// SIP008 Decoder
SubscriptionDecoder::SubscriptionDecodeResult SIP008Decoder::DecodeData(const QByteArray &data) const
{
    SubscriptionDecodeResult result;
    for (const auto &entry : Records(data))
        if (!entry.invalid)
            result.links << entry.link;
    return result;
}

QList<SubscriptionRecord> SIP008Decoder::Records(const QByteArray &data)
{
    const auto servers = QJsonDocument::fromJson(data).object().value("servers").toArray();
    QList<SubscriptionRecord> result;
    int position = 0;
#define GetVal(x) const auto x = serverObj[#x].toString()
    for (const auto &servVal : servers)
    {
        const auto serverObj = servVal.toObject();
        GetVal(server);
        GetVal(password);
        GetVal(method);
        GetVal(plugin);
        GetVal(plugin_opts);
        GetVal(remarks);
        SubscriptionRecord entry;
        entry.position = ++position;
        const auto id = serverObj.value("id");
        if (id.isString())
            entry.sourceId = id.toString().trimmed();
        else if (id.isDouble() && std::abs(id.toDouble()) <= 9007199254740991.0 && std::trunc(id.toDouble()) == id.toDouble())
            entry.sourceId = QString::number(static_cast<qint64>(id.toDouble()));
        else if (!id.isUndefined() && !id.isNull())
            entry.invalid = true;
        const auto server_port = serverObj["server_port"].toInt();
        bool isSIP003 = !plugin.isEmpty();
        const auto userInfo = SafeBase64Encode(method + ":" + password);
        //
        QUrl link;
        link.setScheme("ss");
        link.setUserInfo(userInfo);
        link.setHost(server);
        link.setPort(server_port);
        link.setFragment(remarks);
        if (isSIP003)
        {
            QUrlQuery q;
            q.addQueryItem("plugin", QUrl::toPercentEncoding(plugin + ";" + plugin_opts));
            link.setQuery(q);
        }
        entry.link = link.toString(QUrl::FullyEncoded);
        result.append(entry);
    }
#undef GetVal
    return result;
}
