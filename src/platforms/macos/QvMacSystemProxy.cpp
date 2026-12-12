#include "QvAio.hpp"
#include "QvMacProxyReadback.hpp"
#include "components/proxy/QvProxyConfigurator.hpp"

#include "base/Qv2rayBase.hpp"

#include <QFile>
#include <QSaveFile>
#include <QThread>

#include <Security/Authorization.h>
#include <SystemConfiguration/SystemConfiguration.h>

#include <memory>

namespace Qv2ray::components::proxy
{
    namespace
    {
        struct ReleaseCF
        {
            void operator()(CFTypeRef value) const { CFRelease(value); }
        };

        template<typename T>
        using ScopedCF = std::unique_ptr<std::remove_pointer_t<T>, ReleaseCF>;

        struct ProxyFields
        {
            CFStringRef enabled;
            CFStringRef host;
            CFStringRef port;
        };

        const ProxyFields proxyFields[]{
            { kSCPropNetProxiesHTTPEnable, kSCPropNetProxiesHTTPProxy, kSCPropNetProxiesHTTPPort },
            { kSCPropNetProxiesHTTPSEnable, kSCPropNetProxiesHTTPSProxy, kSCPropNetProxiesHTTPSPort },
            { kSCPropNetProxiesSOCKSEnable, kSCPropNetProxiesSOCKSProxy, kSCPropNetProxiesSOCKSPort },
        };

        struct NetworkPreferences
        {
            AuthorizationRef authorization = nullptr;
            ScopedCF<SCPreferencesRef> prefs;

            NetworkPreferences()
            {
                if (AuthorizationCreate(nullptr, nullptr, kAuthorizationFlagDefaults, &authorization) == errAuthorizationSuccess)
                    prefs.reset(SCPreferencesCreateWithAuthorization(nullptr, CFSTR("Qv2ray"), nullptr, authorization));
                if (prefs && !SCPreferencesLock(prefs.get(), false))
                    prefs.reset();
            }

            ~NetworkPreferences()
            {
                if (prefs)
                    SCPreferencesUnlock(prefs.get());
                prefs.reset();
                if (authorization)
                    AuthorizationFree(authorization, kAuthorizationFlagDefaults);
            }
        };

        ScopedCF<CFMutableDictionaryRef> Dictionary(CFDictionaryRef source = nullptr)
        {
            return ScopedCF<CFMutableDictionaryRef>(
                source ? CFDictionaryCreateMutableCopy(nullptr, 0, source) :
                         CFDictionaryCreateMutable(nullptr, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks));
        }

        CFDictionaryRef AsDictionary(CFTypeRef value)
        {
            return value && CFGetTypeID(value) == CFDictionaryGetTypeID() ? static_cast<CFDictionaryRef>(value) : nullptr;
        }

        void CopyFields(CFDictionaryRef from, CFMutableDictionaryRef to, const ProxyFields &proxy)
        {
            for (auto key : { proxy.enabled, proxy.host, proxy.port })
            {
                auto value = from ? CFDictionaryGetValue(from, key) : nullptr;
                if (value)
                    CFDictionarySetValue(to, key, value);
                else
                    CFDictionaryRemoveValue(to, key);
            }
        }

        bool FieldsMatch(CFDictionaryRef current, CFDictionaryRef expected, const ProxyFields &proxy)
        {
            for (auto key : { proxy.enabled, proxy.host, proxy.port })
            {
                const auto lhs = CFDictionaryGetValue(current, key);
                const auto rhs = CFDictionaryGetValue(expected, key);
                if (lhs != rhs && (!lhs || !rhs || !CFEqual(lhs, rhs)))
                    return false;
            }
            return true;
        }

        ScopedCF<CFNumberRef> Number(int value)
        {
            return ScopedCF<CFNumberRef>(CFNumberCreate(nullptr, kCFNumberIntType, &value));
        }

        QString OwnershipPath()
        {
            return QV2RAY_CONFIG_DIR + "macos-system-proxy.plist";
        }

        bool SaveOwnership(CFDictionaryRef record)
        {
            ScopedCF<CFDataRef> data(CFPropertyListCreateData(nullptr, record, kCFPropertyListBinaryFormat_v1_0, 0, nullptr));
            QSaveFile file(OwnershipPath());
            return data && file.open(QIODevice::WriteOnly) &&
                   file.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner) &&
                   file.write(reinterpret_cast<const char *>(CFDataGetBytePtr(data.get())), CFDataGetLength(data.get())) ==
                       CFDataGetLength(data.get()) && file.commit();
        }

        bool HasEnabledProxy(CFTypeRef value)
        {
            if (auto dict = AsDictionary(value))
            {
                for (auto key : { kSCPropNetProxiesHTTPEnable, kSCPropNetProxiesHTTPSEnable, kSCPropNetProxiesSOCKSEnable,
                                  kSCPropNetProxiesProxyAutoConfigEnable, kSCPropNetProxiesProxyAutoDiscoveryEnable,
                                  kSCPropNetProxiesFTPEnable, kSCPropNetProxiesGopherEnable, kSCPropNetProxiesRTSPEnable })
                {
                    auto enabled = CFDictionaryGetValue(dict, key);
                    if (!enabled)
                        continue;
                    if (CFGetTypeID(enabled) == CFBooleanGetTypeID() && CFBooleanGetValue(static_cast<CFBooleanRef>(enabled)))
                        return true;
                    int number = 0;
                    if (CFGetTypeID(enabled) == CFNumberGetTypeID() &&
                        CFNumberGetValue(static_cast<CFNumberRef>(enabled), kCFNumberIntType, &number) && number != 0)
                        return true;
                }
                QVector<const void *> values(CFDictionaryGetCount(dict));
                CFDictionaryGetKeysAndValues(dict, nullptr, values.data());
                for (auto child : values)
                {
                    if (HasEnabledProxy(child))
                        return true;
                }
            }
            else if (value && CFGetTypeID(value) == CFArrayGetTypeID())
            {
                auto array = static_cast<CFArrayRef>(value);
                for (CFIndex i = 0; i < CFArrayGetCount(array); ++i)
                {
                    if (HasEnabledProxy(CFArrayGetValueAtIndex(array, i)))
                        return true;
                }
            }
            return false;
        }

        QString VerifyNoActiveProxy()
        {
            bool couldRead = false;
            for (int attempt = 0; attempt < 15; ++attempt)
            {
                ScopedCF<CFDictionaryRef> active(SCDynamicStoreCopyProxies(nullptr));
                couldRead = bool(active);
                if (active && !HasEnabledProxy(active.get()))
                    return {};
                QThread::msleep(100);
            }
            return couldRead ? QObject::tr("macOS 仍报告有系统代理或自动代理处于启用状态。")
                             : QObject::tr("无法读取 macOS 当前生效的系统代理。");
        }

        QString UpdateOwnedProxies(CFDictionaryRef record)
        {
            NetworkPreferences prefs;
            if (!prefs.prefs)
                return QObject::tr("无法授权或锁定 macOS 网络偏好设置。");
            ScopedCF<CFArrayRef> services(SCNetworkServiceCopyAll(prefs.prefs.get()));
            if (!services)
                return QObject::tr("无法读取 macOS 网络服务列表。");

            auto expected = Dictionary();
            for (CFIndex i = 0; i < CFArrayGetCount(services.get()); ++i)
            {
                auto service = static_cast<SCNetworkServiceRef>(CFArrayGetValueAtIndex(services.get(), i));
                const auto id = SCNetworkServiceGetServiceID(service);
                auto entry = AsDictionary(CFDictionaryGetValue(record, id));
                if (!entry)
                    continue;
                auto original = AsDictionary(CFDictionaryGetValue(entry, CFSTR("original")));
                auto written = AsDictionary(CFDictionaryGetValue(entry, CFSTR("written")));
                if (!original || !written)
                    return QObject::tr("AIO 保存的代理恢复记录不完整。");
                ScopedCF<SCNetworkProtocolRef> protocol(SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeProxies));
                const auto current = protocol ? SCNetworkProtocolGetConfiguration(protocol.get()) : nullptr;
                if (!current)
                    continue;

                auto restored = Dictionary(current);
                for (const auto &proxy : proxyFields)
                {
                    if (CFDictionaryContainsKey(written, proxy.enabled) && FieldsMatch(current, written, proxy))
                        CopyFields(original, restored.get(), proxy);
                }
                if (!CFEqual(current, restored.get()))
                {
                    if (!SCNetworkProtocolSetConfiguration(protocol.get(), restored.get()))
                        return QObject::tr("无法为该网络服务恢复代理设置。");
                    CFDictionarySetValue(expected.get(), id, restored.get());
                }
            }
            if (!SCPreferencesCommitChanges(prefs.prefs.get()))
                return QObject::tr("macOS 未能保存恢复后的系统代理设置。");
            if (!SCPreferencesApplyChanges(prefs.prefs.get()))
                return QObject::tr("macOS 未能应用恢复后的系统代理设置。");

            // Reopen the stored configuration and check the actual values.
            ScopedCF<SCPreferencesRef> readback(SCPreferencesCreate(nullptr, CFSTR("Qv2ray"), nullptr));
            if (!readback)
                return QObject::tr("无法重新读取已保存的网络偏好设置。");
            for (CFIndex i = 0; i < CFArrayGetCount(services.get()); ++i)
            {
                auto service = static_cast<SCNetworkServiceRef>(CFArrayGetValueAtIndex(services.get(), i));
                const auto id = SCNetworkServiceGetServiceID(service);
                const auto desired = CFDictionaryGetValue(expected.get(), id);
                if (!desired)
                    continue;
                if (!MatchesSavedProxyConfiguration(readback.get(), id, AsDictionary(desired)))
                    return QObject::tr("网络服务 %1 的代理设置读回后与恢复目标不一致。")
                        .arg(QString::fromCFString(SCNetworkServiceGetName(service)));
            }
            return {};
        }
    }

    bool MatchesSavedProxyConfiguration(SCPreferencesRef preferences, CFStringRef serviceId, CFDictionaryRef expected)
    {
        ScopedCF<SCNetworkServiceRef> service(SCNetworkServiceCopy(preferences, serviceId));
        ScopedCF<SCNetworkProtocolRef> protocol(service ? SCNetworkServiceCopyProtocol(service.get(), kSCNetworkProtocolTypeProxies) : nullptr);
        if (!protocol || !expected)
            return false;
        if (auto actual = SCNetworkProtocolGetConfiguration(protocol.get()))
            return CFEqual(actual, expected);

        // SystemConfiguration exposes a stored empty Proxies dictionary as NULL.
        // Verify the raw preference so a missing or unreadable record still fails.
        if (CFDictionaryGetCount(expected) != 0)
            return false;
        auto services = AsDictionary(SCPreferencesGetValue(preferences, kSCPrefNetworkServices));
        auto saved = services ? AsDictionary(CFDictionaryGetValue(services, serviceId)) : nullptr;
        auto stored = saved ? AsDictionary(CFDictionaryGetValue(saved, kSCEntNetProxies)) : nullptr;
        return stored && CFDictionaryGetCount(stored) == 0;
    }

    bool HasOtherMacSystemProxy()
    {
        // Avoid arming PF only to discover that another application owns
        // the active proxy. The full, verified handover still runs under PF.
        if (QFile::exists(OwnershipPath()))
            return false;
        ScopedCF<CFDictionaryRef> active(SCDynamicStoreCopyProxies(nullptr));
        return active && HasEnabledProxy(active.get());
    }

    QString RestoreMacSystemProxy(bool requireInactive)
    {
        QFile file(OwnershipPath());
        if (file.exists())
        {
            if (!file.open(QIODevice::ReadOnly) || file.size() <= 0 || file.size() > 1024 * 1024)
                return QObject::tr("无法读取 AIO 的系统代理恢复记录。");
            const auto bytes = file.readAll();
            file.close();
            ScopedCF<CFDataRef> data(CFDataCreate(nullptr, reinterpret_cast<const UInt8 *>(bytes.constData()), bytes.size()));
            ScopedCF<CFPropertyListRef> value(CFPropertyListCreateWithData(nullptr, data.get(), kCFPropertyListImmutable, nullptr, nullptr));
            auto record = AsDictionary(value.get());
            if (!record)
                return QObject::tr("AIO 的系统代理恢复记录格式无效。");
            const auto error = UpdateOwnedProxies(record);
            if (!error.isEmpty())
                return error;
            if (!file.remove())
                return QObject::tr("无法清理已完成的系统代理恢复记录。");
        }
        return requireInactive ? VerifyNoActiveProxy() : QString{};
    }

    bool SetMacSystemProxy(const QString &address, int httpPort, int socksPort)
    {
        if (!RestoreMacSystemProxy(IsQvAio()).isEmpty())
            return false;
        NetworkPreferences prefs;
        if (!prefs.prefs)
            return false;
        ScopedCF<SCNetworkSetRef> currentSet(SCNetworkSetCopyCurrent(prefs.prefs.get()));
        ScopedCF<CFArrayRef> services(currentSet ? SCNetworkSetCopyServices(currentSet.get()) : nullptr);
        if (!services)
            return false;

        auto record = Dictionary();
        auto enabled = Number(1);
        ScopedCF<CFStringRef> host(address.toCFString());
        const int ports[]{ httpPort, httpPort, socksPort };
        for (CFIndex i = 0; i < CFArrayGetCount(services.get()); ++i)
        {
            auto service = static_cast<SCNetworkServiceRef>(CFArrayGetValueAtIndex(services.get(), i));
            if (!SCNetworkServiceGetEnabled(service))
                continue;
            ScopedCF<SCNetworkProtocolRef> protocol(SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeProxies));
            if (!protocol || !SCNetworkProtocolGetEnabled(protocol.get()))
                continue;
            const auto current = SCNetworkProtocolGetConfiguration(protocol.get());
            auto original = Dictionary();
            auto written = Dictionary();
            auto updated = Dictionary(current);
            for (size_t j = 0; j < std::size(proxyFields); ++j)
            {
                if (ports[j] <= 0 || ports[j] >= 65536)
                    continue;
                const auto &proxy = proxyFields[j];
                auto port = Number(ports[j]);
                CFDictionarySetValue(written.get(), proxy.enabled, enabled.get());
                CFDictionarySetValue(written.get(), proxy.host, host.get());
                CFDictionarySetValue(written.get(), proxy.port, port.get());
                CopyFields(current, original.get(), proxy);
                CopyFields(written.get(), updated.get(), proxy);
            }
            if (current && CFEqual(current, updated.get()))
                continue;
            if (!SCNetworkProtocolSetConfiguration(protocol.get(), updated.get()))
                return false;

            auto entry = Dictionary();
            CFDictionarySetValue(entry.get(), CFSTR("original"), original.get());
            CFDictionarySetValue(entry.get(), CFSTR("written"), written.get());
            CFDictionarySetValue(record.get(), SCNetworkServiceGetServiceID(service), entry.get());
        }
        if (CFDictionaryGetCount(record.get()) == 0)
            return true;

        // Write the rollback record before committing any system preference.
        return SaveOwnership(record.get()) && SCPreferencesCommitChanges(prefs.prefs.get()) && SCPreferencesApplyChanges(prefs.prefs.get());
    }
}
