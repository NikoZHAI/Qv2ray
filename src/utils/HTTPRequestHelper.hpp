#pragma once

#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QObject>
#include <functional>

namespace Qv2ray::common::network
{
    struct HttpResponse
    {
        QByteArray data;
        QString error;
    };

    class NetworkRequestHelper : QObject
    {
        Q_OBJECT
        explicit NetworkRequestHelper(QObject *parent) : QObject(parent){};
        ~NetworkRequestHelper(){};

      public:
        static void AsyncHttpGet(const QUrl &url, QObject *context, std::function<void(const HttpResponse &)> callback);
        static HttpResponse HttpGet(const QUrl &url);

      private:
        static void setAccessManagerAttributes(QNetworkRequest &request, QNetworkAccessManager &accessManager);
        static void setHeader(QNetworkRequest &request, const QByteArray &key, const QByteArray &value);
    };
} // namespace Qv2ray::common::network

using namespace Qv2ray::common::network;
