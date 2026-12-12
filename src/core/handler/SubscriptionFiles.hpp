#pragma once

#include "utils/QvHelpers.hpp"

#include <QMap>
#include <optional>

namespace Qv2ray::core::handler::subscription
{
    template<typename Index>
    QString serializeIndex(const Index &index)
    {
        QJsonObject object;
        for (auto it = index.constBegin(); it != index.constEnd(); ++it)
            object.insert(it.key().toString(), it.value().toJson());
        return JsonToString(object);
    }

    // Relative profile paths. A missing value means remove the file.
    using Changes = QMap<QString, std::optional<QString>>;
    bool commit(const QDir &profile, const Changes &changes);
    bool recover(const QDir &profile);
}
