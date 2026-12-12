#pragma once

#include "base/Qv2rayBase.hpp"

namespace Qv2ray::core::connection
{
    // Return a credential-free diagnostic. Only native outbound profiles are
    // candidates for an additional dry run by the selected proxy core.
    QString ValidateSubscriptionNode(const CONFIGROOT &root);
    bool UsesNativeProtocol(const QString &protocol);
}
