#include "QvAio.hpp"
#include <CoreFoundation/CoreFoundation.h>
#include "base/Qv2rayBase.hpp"
#include <QFileDialog>
#include <QMessageBox>
#include <QPushButton>
#include <QTemporaryDir>

// Stage the whole profile next to its final destination. Opening or cancelling
// the importer never runs old settings migrations against the original files.
static QJsonObject readObject(const QString &fileName)
{
    QFile file(fileName);
    if (!file.open(QIODevice::ReadOnly))
        throw QObject::tr("Cannot read %1").arg(fileName);
    const auto doc = QJsonDocument::fromJson(file.readAll());
    if (!doc.isObject())
        throw QObject::tr("Invalid JSON in %1").arg(fileName);
    return doc.object();
}

static void storeObject(const QString &name, const QJsonObject &value)
{
    QFile file(name);
    const auto data = QJsonDocument(value).toJson();
    if (!file.open(QIODevice::WriteOnly | QIODevice::NewOnly) ||
        !file.setPermissions(QFile::ReadOwner | QFile::WriteOwner) || file.write(data) != data.size() || !file.flush())
        throw QObject::tr("Cannot write %1").arg(name);
}

void CopyAioNodes(const QDir &old, const QDir &dest)
{
    const auto sourceGroups = readObject(old.filePath("groups.json"));
    auto groups = sourceGroups;
    const auto nodes = readObject(old.filePath("connections.json"));
    const auto routes = old.exists("routes.json") ? readObject(old.filePath("routes.json")) : QJsonObject{};
    for (auto it = sourceGroups.begin(); it != sourceGroups.end(); ++it)
    {
        auto group = it.value().toObject();
        const auto label = group.value("displayName").toString().isEmpty() ? it.key() : group.value("displayName").toString();
        const auto members = group.value("connections");
        if (!it.value().isObject() || (!members.isUndefined() && !members.isArray()))
            throw QObject::tr("Invalid connection list in group %1.").arg(label);
        // GroupObject omits defaults. Only an absent key denotes an empty list.
        if (members.isUndefined())
        {
            group.insert("connections", QJsonArray{});
            groups.insert(it.key(), group);
        }
        for (const auto &member : members.toArray())
        {
            if (!member.isString() || member.toString().isEmpty())
                throw QObject::tr("Invalid connection identifier in group %1.").arg(label);
            if (!nodes.value(member.toString()).isObject())
                throw QObject::tr("Group %1 references missing node %2.").arg(label, member.toString());
        }
        const auto routeValue = group.value("routeConfigId");
        if (!routeValue.isUndefined() && !routeValue.isString())
            throw QObject::tr("Invalid route identifier in group %1.").arg(label);
        const auto route = routeValue.toString();
        if (!route.isEmpty() && route != "null" && !routes.value(route).isObject())
            throw QObject::tr("Group %1 references missing route %2.").arg(label, route);
    }
    if (!dest.mkdir("connections"))
        throw QObject::tr("Cannot create the connections directory.");
    for (auto it = nodes.begin(); it != nodes.end(); ++it)
    {
        if (!it.value().isObject() || it.key().isEmpty() || it.key().contains('/') || it.key().contains(QChar::Null))
            throw QObject::tr("Invalid connection entry %1.").arg(it.key());
        const auto path = "connections/" + it.key() + ".qv2ray.json";
        storeObject(dest.filePath(path), readObject(old.filePath(path)));
    }
    storeObject(dest.filePath("groups.json"), groups);
    storeObject(dest.filePath("connections.json"), nodes);
    storeObject(dest.filePath("routes.json"), routes);
}

bool PrepareAioProfile(const QString &base)
{
    QDir parent(base);
    if (parent.exists("profile"))
        return QFileInfo(parent.filePath("profile")).isDir();
    if (!parent.mkpath("."))
        return false;
    QTemporaryDir staged(parent.filePath(".import-XXXXXX"));
    if (!staged.isValid())
        return false;
    QMessageBox choice;
    choice.setWindowTitle("Qv2ray AIO");
    choice.setText(QObject::tr("首次打开 Qv2ray AIO。请选择如何创建独立配置。"));
    auto copy = choice.addButton(QObject::tr("复制旧版节点与订阅"), QMessageBox::ActionRole);
    auto fresh = choice.addButton(QObject::tr("全新开始"), QMessageBox::AcceptRole);
    choice.addButton(QMessageBox::Cancel);
    choice.exec();
    if (choice.clickedButton() == copy)
    {
        QString root = QDir::homePath() + "/.qv2ray";
        for (const auto &candidate : {QDir::homePath() + "/Library/Preferences/qv2ray", root,
                                      QString("/Applications/qv2ray.app/Contents/MacOS/config")})
            if (QFileInfo::exists(candidate + "/groups.json")) { root = candidate; break; }
        root = QFileDialog::getExistingDirectory(nullptr, QObject::tr("选择旧版 Qv2ray 配置目录"), root);
        if (root.isEmpty())
            return false;
        try { CopyAioNodes(QDir(root), QDir(staged.path())); }
        catch (const QString &error) { QMessageBox::warning(nullptr, "Qv2ray AIO", error); return false; }
    }
    else if (choice.clickedButton() != fresh)
        return false;
    if (!parent.rename(staged.path(), parent.filePath("profile")))
        return false;
    staged.setAutoRemove(false);
    return true;
}

bool IsQvAio()
{
    const auto bundle = CFBundleGetMainBundle();
    const auto id = bundle ? CFBundleGetIdentifier(bundle) : nullptr;
    return id && CFEqual(id, CFSTR("org.qv2ray.aio"));
}
