#pragma once

#include <QJsonArray>
#include <QJsonObject>

namespace Qv2ray::base::objects
{
    // The structured editors expose a subset of the original JSON and omit
    // default values. Apply only changes relative to the form as first loaded.
    inline QJsonValue ApplyEditorChanges(const QJsonValue &original, const QJsonValue &before, const QJsonValue &after)
    {
        if (before == after)
            return original;
        if ((before.isObject() || before.isUndefined()) && (after.isObject() || after.isUndefined()))
        {
            const auto oldFields = before.toObject();
            const auto newFields = after.toObject();
            auto result = original.toObject();
            for (auto it = oldFields.begin(); it != oldFields.end(); ++it)
            {
                if (!newFields.contains(it.key()))
                    result.insert(it.key(), ApplyEditorChanges(result.value(it.key()), it.value(), QJsonValue::Undefined));
            }
            for (auto it = newFields.begin(); it != newFields.end(); ++it)
            {
                if (oldFields.value(it.key()) != it.value())
                    result.insert(it.key(), ApplyEditorChanges(result.value(it.key()), oldFields.value(it.key()), it.value()));
            }
            if (after.isUndefined() && result.isEmpty())
                return QJsonValue::Undefined;
            return result;
        }
        if (before.isArray() && after.isArray() && original.isArray())
        {
            const auto oldItems = before.toArray();
            const auto newItems = after.toArray();
            auto result = original.toArray();
            // The VMess/VLESS editor can expose just the first server or user.
            // A structural array edit (add/remove) replaces the array as a unit.
            if (oldItems.size() == newItems.size() && result.size() >= oldItems.size())
            {
                for (int i = 0; i < oldItems.size(); ++i)
                    result[i] = ApplyEditorChanges(result.at(i), oldItems.at(i), newItems.at(i));
                return result;
            }
        }
        return after;
    }
}
