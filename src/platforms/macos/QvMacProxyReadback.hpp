#pragma once
#include <SystemConfiguration/SystemConfiguration.h>

namespace Qv2ray::components::proxy
{
    bool MatchesSavedProxyConfiguration(SCPreferencesRef preferences, CFStringRef serviceId, CFDictionaryRef expected);
}
