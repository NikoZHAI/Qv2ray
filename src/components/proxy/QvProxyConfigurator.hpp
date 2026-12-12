#pragma once
#include <QHostAddress>
#include <QObject>
#include <QString>
//
namespace Qv2ray::components::proxy
{
    bool ClearSystemProxy();
    bool SetSystemProxy(const QString &address, int http_port, int socks_port);
#ifdef Q_OS_MACOS
    bool SetMacSystemProxy(const QString &address, int httpPort, int socksPort);
    bool HasOtherMacSystemProxy();
    QString RestoreMacSystemProxy(bool requireInactive);
#endif
} // namespace Qv2ray::components::proxy

using namespace Qv2ray::components;
using namespace Qv2ray::components::proxy;
