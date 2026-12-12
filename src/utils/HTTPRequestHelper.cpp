#include "HTTPRequestHelper.hpp"

#include "base/Qv2rayBase.hpp"

#include <QByteArray>
#include <QNetworkProxy>
#include <QTimer>

#define QV_MODULE_NAME "NetworkCore"

namespace Qv2ray::common::network
{
    void NetworkRequestHelper::setHeader(QNetworkRequest &request, const QByteArray &key, const QByteArray &value)
    {
        DEBUG("Adding HTTP request header: " + key + ":" + value);
        request.setRawHeader(key, value);
    }

    void NetworkRequestHelper::setAccessManagerAttributes(QNetworkRequest &request, QNetworkAccessManager &accessManager)
    {
        switch (GlobalConfig.networkConfig.proxyType)
        {
            case Qv2rayConfig_Network::QVPROXY_NONE:
            {
                DEBUG("Get without proxy.");
                accessManager.setProxy(QNetworkProxy(QNetworkProxy::ProxyType::NoProxy));
                break;
            }
            case Qv2rayConfig_Network::QVPROXY_SYSTEM:
            {
                accessManager.setProxy(QNetworkProxyFactory::systemProxyForQuery().first());
                break;
            }
            case Qv2rayConfig_Network::QVPROXY_CUSTOM:
            {
                QNetworkProxy p{
                    GlobalConfig.networkConfig.type == "http" ? QNetworkProxy::HttpProxy : QNetworkProxy::Socks5Proxy, //
                    GlobalConfig.networkConfig.address,                                                                //
                    quint16(GlobalConfig.networkConfig.port)                                                           //
                };
                accessManager.setProxy(p);
                break;
            }
            default: Q_UNREACHABLE();
        }

        if (accessManager.proxy().type() == QNetworkProxy::Socks5Proxy)
        {
            DEBUG("Adding HostNameLookupCapability to proxy.");
            accessManager.proxy().setCapabilities(accessManager.proxy().capabilities() | QNetworkProxy::HostNameLookupCapability);
        }

        request.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::NoLessSafeRedirectPolicy);

#if QT_VERSION >= QT_VERSION_CHECK(5, 15, 0)
        // request.setAttribute(QNetworkRequest::Http2AllowedAttribute, true);
#else
        // request.setAttribute(QNetworkRequest::HTTP2AllowedAttribute, true);
#endif

        auto ua = GlobalConfig.networkConfig.userAgent;
        ua.replace("$VERSION", QV2RAY_VERSION_STRING);
        request.setHeader(QNetworkRequest::KnownHeaders::UserAgentHeader, ua);
    }

    HttpResponse NetworkRequestHelper::HttpGet(const QUrl &url)
    {
        HttpResponse response;
        QEventLoop loop;
        AsyncHttpGet(url, &loop, [&](const HttpResponse &reply) {
            response = reply;
            loop.quit();
        });
        loop.exec();
        return response;
    }

    void NetworkRequestHelper::AsyncHttpGet(const QUrl &url, QObject *context, std::function<void(const HttpResponse &)> callback)
    {
        QNetworkRequest request(url);
        auto *manager = new QNetworkAccessManager(context);
        setAccessManagerAttributes(request, *manager);
        auto *reply = manager->get(request);
        QTimer::singleShot(30000, reply, [reply] {
            if (reply->isRunning())
                reply->abort();
        });
        QObject::connect(reply, &QNetworkReply::finished, context, [manager, reply, callback = std::move(callback)] {
            // Never interpret a partial transfer or an error page as the whole subscription.
            HttpResponse response;
            const int code = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
            if (code && (code < 200 || code >= 300 || code == 206))
                response.error = tr("Subscription download failed (HTTP %1).").arg(code);
            else if (reply->error() != QNetworkReply::NoError)
                response.error = tr("Subscription download failed (network error %1).").arg(int(reply->error()));
            else
                response.data = reply->readAll();
            manager->deleteLater();
            callback(response);
        });
    }
} // namespace Qv2ray::common::network
