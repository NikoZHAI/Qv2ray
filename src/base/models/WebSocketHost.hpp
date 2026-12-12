#pragma once

#include <QJsonObject>
#include <QObject>

namespace Qv2ray::base::objects
{
    inline bool IsWebSocket(const QString &network)
    {
        return network.compare("ws", Qt::CaseInsensitive) == 0 || network.compare("websocket", Qt::CaseInsensitive) == 0;
    }

    // Xray uses wsSettings.host, older profiles use a case-insensitive Host
    // header. Neither is inferred from the TLS server name.
    struct WebSocketHost
    {
        QString value;
        bool conflict = false;

        static bool isHeader(const QString &key) { return key.compare("Host", Qt::CaseInsensitive) == 0; }

        void add(const QString &candidate)
        {
            if (candidate.isEmpty())
                return;
            if (!value.isEmpty() && value != candidate)
                conflict = true;
            else
                value = candidate;
        }

        static WebSocketHost read(const QJsonObject &settings)
        {
            WebSocketHost result;
            result.add(settings.value("host").toString());
            const auto headers = settings.value("headers").toObject();
            for (auto it = headers.begin(); it != headers.end(); ++it)
                if (isHeader(it.key()))
                    result.add(it.value().toString());
            return result;
        }

        static QString warning()
        {
            return QObject::tr("Conflicting WebSocket Host values. Keep only one Host in the node settings.");
        }
    };

    inline void MergeWebSocketHosts(QJsonObject &entry)
    {
        auto stream = entry.value("streamSettings").toObject();
        if (!IsWebSocket(stream.value("network").toString()))
            return;
        auto ws = stream.value("wsSettings").toObject();
        const auto resolved = WebSocketHost::read(ws);
        if (resolved.conflict || resolved.value.isEmpty())
            return;
        auto headers = ws.value("headers").toObject();
        bool kept = !ws.value("host").toString().isEmpty();
        for (const auto &name : headers.keys())
        {
            if (!WebSocketHost::isHeader(name))
                continue;
            if (kept || headers.value(name).toString().isEmpty())
                headers.remove(name);
            else
                kept = true;
        }
        if (headers == ws.value("headers").toObject())
            return;
        if (headers.isEmpty())
            ws.remove("headers");
        else
            ws["headers"] = headers;
        stream["wsSettings"] = ws;
        entry["streamSettings"] = stream;
    }
}
