#include "QvGeositeReader.hpp"

#ifndef ANDROID
#pragma push_macro("LOG")
#undef LOG
#include "v2ray_geosite.pb.h"
#pragma pop_macro("LOG")
#endif

#define QV_MODULE_NAME "GeositeReader"

namespace Qv2ray::components::geosite
{
#ifndef ANDROID
    template<typename GeoList>
    static QStringList readCodes(const QString &path)
    {
        struct CachedCodes
        {
            QDateTime changed;
            qint64 size;
            QStringList codes;
        };
        static QMap<QString, CachedCodes> cache;
        const QFileInfo info(path);
        if (!info.isFile() || !info.isReadable() || info.size() == 0)
        {
            cache.remove(path);
            return {};
        }
        const auto found = cache.constFind(path);
        if (found != cache.constEnd() && found->changed == info.metadataChangeTime() && found->size == info.size())
            return found->codes;

        cache.remove(path);
        QFile file(path);
        if (!file.open(QIODevice::ReadOnly))
            return {};
        const auto content = file.readAll();
        GeoList data;
        if (file.error() != QFile::NoError || !data.ParseFromArray(content.constData(), content.size()))
        {
            LOG("Could not read routing data from " + path);
            return {};
        }
        QStringList result;
        for (const auto &entry : data.entry())
        {
            if (!entry.country_code().empty())
                result << QString::fromStdString(entry.country_code()).toLower();
        }
        result.sort();
        cache.insert(path, { info.metadataChangeTime(), info.size(), result });
        return result;
    }
#endif

    QStringList ReadGeoSiteFromFile(const QString &filepath)
    {
#ifndef ANDROID
        return readCodes<v2ray::core::app::router::GeoSiteList>(filepath);
#else
        Q_UNUSED(filepath)
        return {};
#endif
    }

    QStringList ReadGeoIPFromFile(const QString &filepath)
    {
#ifndef ANDROID
        return readCodes<v2ray::core::app::router::GeoIPList>(filepath);
#else
        Q_UNUSED(filepath)
        return {};
#endif
    }
} // namespace Qv2ray::components::geosite
