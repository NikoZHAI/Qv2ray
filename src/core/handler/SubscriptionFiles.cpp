#include "SubscriptionFiles.hpp"

#include <QSaveFile>

namespace Qv2ray::core::handler::subscription
{
    namespace
    {
        const auto journal = QStringLiteral(".subscription-rollback.json");

        bool allowed(const QDir &profile, const QString &path)
        {
            static const QRegularExpression node(QStringLiteral(R"(\Aconnections/[^/\\:\x00]+\.qv2ray\.json\z)"));
            if (path != "connections.json" && path != "groups.json" && !node.match(path).hasMatch())
                return false;
            const QFileInfo file(profile.filePath(path));
            return !file.isSymLink() && !QFileInfo(file.absolutePath()).isSymLink() &&
                   (!file.exists() || (file.isFile() && file.isWritable()));
        }

        bool writeFile(const QString &path, const QByteArray &bytes)
        {
            QSaveFile file(path);
            return file.open(QIODevice::WriteOnly) && file.setPermissions(QFile::ReadOwner | QFile::WriteOwner) &&
                   file.write(bytes) == bytes.size() && file.commit();
        }

        bool restore(const QDir &profile, const QJsonObject &originals)
        {
            for (auto it = originals.begin(); it != originals.end(); ++it)
            {
                if (!allowed(profile, it.key()) || (!it.value().isNull() && !it.value().isString()))
                    return false;
                const auto path = profile.filePath(it.key());
                if (it.value().isNull())
                {
                    if (QFile::exists(path) && !QFile::remove(path))
                        return false;
                }
                else
                {
                    const auto encoded = it.value().toString().toLatin1();
                    const auto data = QByteArray::fromBase64(encoded);
                    if (data.toBase64() != encoded)
                        return false;
                    QFile current(path);
                    if (current.open(QIODevice::ReadOnly) && current.readAll() == data)
                        continue;
                    current.close();
                    if (!writeFile(path, data))
                        return false;
                }
            }
            return QFile::remove(profile.filePath(journal));
        }
    }

    bool recover(const QDir &profile)
    {
        const auto path = profile.filePath(journal);
        if (!QFile::exists(path))
            return true;
        QFile file(path);
        if (QFileInfo(file).isSymLink() || !file.open(QIODevice::ReadOnly))
            return false;
        const auto originals = QJsonDocument::fromJson(file.readAll()).object();
        file.close();
        return !originals.isEmpty() && restore(profile, originals);
    }

    bool commit(const QDir &profile, const Changes &changes)
    {
        // The two indexes and node files form a single update. Save the old
        // bytes before any replacements so a crash cannot turn a half-written
        // batch into recovered nodes in the default group at next launch.
        const auto path = profile.filePath(journal);
        if (changes.isEmpty() || QFile::exists(path) || !profile.mkpath("connections"))
            return false;
        QJsonObject originals;
        for (auto it = changes.cbegin(); it != changes.cend(); ++it)
        {
            if (!allowed(profile, it.key()))
                return false;
            QFile old(profile.filePath(it.key()));
            if (!old.exists())
                originals.insert(it.key(), QJsonValue::Null);
            else
            {
                if (!old.open(QIODevice::ReadOnly))
                    return false;
                originals.insert(it.key(), QString::fromLatin1(old.readAll().toBase64()));
                if (old.error() != QFile::NoError)
                    return false;
            }
        }
        if (!writeFile(path, QJsonDocument(originals).toJson(QJsonDocument::Compact)))
            return false;
        for (auto it = changes.cbegin(); it != changes.cend(); ++it)
        {
            const auto file = profile.filePath(it.key());
            const bool ok = it.value() ? writeFile(file, it.value()->toUtf8()) : (!QFile::exists(file) || QFile::remove(file));
            if (!ok)
            {
                restore(profile, originals);
                return false;
            }
        }
        if (QFile::remove(path))
            return true;
        restore(profile, originals);
        return false;
    }
}
