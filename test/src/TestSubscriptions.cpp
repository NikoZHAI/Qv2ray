#define CATCH_CONFIG_MAIN
#include "catch.hpp"
#include "Common.hpp"
#include "components/plugins/QvPluginHost.hpp"
#include "core/connection/Serialization.hpp"

#include "core/handler/ConfigHandler.hpp"
#include "core/handler/SubscriptionFiles.hpp"

#include <QTcpServer>
#include <QTcpSocket>
#include <QTemporaryDir>

namespace
{
    const auto pluginDir = qEnvironmentVariable("QV2RAY_TEST_PLUGIN_DIR", QV_TEST_PLUGIN_DIR);
    const QByteArray sampleLink = "vless://81798b79-794e-45fa-abe0-1ae17012c2ec@192.0.2.1:443?security=tls#local";
    const QByteArray sip008 = R"({"version":1,"servers":[{"remarks":"local","server":"192.0.2.2","server_port":8443,
                                   "method":"aes-256-gcm","password":"local-test"}]})";
}

TEST_CASE("AIO loads both built-in plugins exclusively from the requested directory")
{
    QvTestApplication app;
    QTemporaryDir profile;
    REQUIRE(profile.isValid());
    app.ConfigPath = profile.path() + "/";
    app.StartupArguments.noPlugins = false;
    SECTION("a clean profile can decode both subscription formats")
    {
        QvPluginHost host(nullptr, { pluginDir });
        REQUIRE(host.UsablePlugins().contains("qvplugin_builtin_protocol"));
        REQUIRE(host.UsablePlugins().contains("builtin_subscription_support"));
        const auto plugin = host.GetPlugin("builtin_subscription_support");
        REQUIRE(plugin);
        REQUIRE(QFileInfo(plugin->libraryPath).canonicalPath() == QDir(pluginDir).canonicalPath());
        const auto adapter = plugin->pluginInterface->GetSubscriptionAdapter();
        REQUIRE(adapter);
        for (const auto &type : { QString("simple_base64"), QString("sip008") })
        {
            const auto decoder = adapter->GetSubscriptionDecoder(type);
            REQUIRE(decoder);
            const auto decoded = decoder->DecodeData(type == "sip008" ? sip008 : sampleLink.toBase64());
            REQUIRE(decoded.links.size() == 1);
            QString alias, error;
            const auto nodes = ConvertConfigFromString(decoded.links.first(), &alias, &error);
            REQUIRE(error.isEmpty());
            REQUIRE(nodes.size() == 1);
            REQUIRE(alias == "local");
            const auto protocol = QJsonIO::GetValue(nodes.first().second, "outbounds", 0, "protocol").toString();
            REQUIRE(protocol == (type == "sip008" ? "shadowsocks" : "vless"));
        }
    }
    SECTION("an explicit disable persists")
    {
        GlobalConfig.pluginConfig.pluginStates["builtin_subscription_support"] = false;
        QvPluginHost host(nullptr, { pluginDir });
        REQUIRE(host.AllPlugins().contains("builtin_subscription_support"));
        REQUIRE_FALSE(host.UsablePlugins().contains("builtin_subscription_support"));
    }
}


namespace
{
    using Status = SubscriptionUpdateResult::Status;

    // No user profiles, external subscription servers or GUI prompts.
    class SubscriptionApp : public QvTestApplication
    {
      public:
        MessageOpt acceptChanges = Yes, removeMissing = Yes;
        int removalsAsked = 0;
        MessageOpt MessageBoxAsk(QWidget *, const QString &, const QString &text, const QList<MessageOpt> &) override
        {
            if (text.contains("no longer listed"))
            {
                ++removalsAsked;
                return removeMissing;
            }
            return acceptChanges;
        }
    };

    struct Fixture
    {
        SubscriptionApp app;
        QTemporaryDir profile;
        QTcpServer feed;
        GroupId group;
        int status = 200;
        QByteArray body = sampleLink.toBase64();
        int requests = 0;

        Fixture()
        {
            REQUIRE(profile.isValid());
            app.ConfigPath = profile.path() + "/";
            app.StartupArguments.noPlugins = false;
            REQUIRE(feed.listen(QHostAddress::LocalHost, 0));
            QObject::connect(&feed, &QTcpServer::newConnection, &feed, [this] {
                auto *socket = feed.nextPendingConnection();
                QObject::connect(socket, &QTcpSocket::readyRead, socket, [this, socket] {
                    if (!socket->canReadLine())
                        return;
                    socket->readAll();
                    ++requests;
                    socket->write("HTTP/1.1 " + QByteArray::number(status) + " Test\r\nConnection: close\r\nContent-Length: " +
                                  QByteArray::number(body.size()) + "\r\n\r\n" + body);
                    socket->disconnectFromHost();
                });
            });
            PluginHost = new QvPluginHost(nullptr, { pluginDir });
            ConnectionManager = new QvConfigHandler;
            group = ConnectionManager->CreateGroup("Feed", true);
            ConnectionManager->SetSubscriptionData(group, true, QString("http://127.0.0.1:%1/source").arg(feed.serverPort()));
            ConnectionManager->SetSubscriptionType(group, "simple_base64");
            ConnectionManager->SaveConnectionConfig();
        }

        ~Fixture()
        {
            delete ConnectionManager;
            ConnectionManager = nullptr;
            delete PluginHost;
            PluginHost = nullptr;
        }

        void restart()
        {
            delete ConnectionManager;
            ConnectionManager = new QvConfigHandler;
        }

        QList<ConnectionId> nodes() const { return ConnectionManager->GetConnections(group); }
        QString path(const ConnectionId &cid) const { return profile.filePath("connections/" + cid.toString() + ".qv2ray.json"); }
        SubscriptionUpdateResult update() const { return ConnectionManager->UpdateSubscription(group); }
    };

    QByteArray link(int suffix, const QByteArray &name)
    {
        return QByteArray(sampleLink).replace("192.0.2.1", "192.0.2." + QByteArray::number(suffix)).replace("#local", "#" + name);
    }
}

TEST_CASE_METHOD(Fixture, "Subscription updates commit only confirmed membership changes")
{
    const auto initial = update();
    REQUIRE(initial.status == Status::Updated);
    REQUIRE(initial.added == 1);
    REQUIRE(nodes().size() == 1);
    const auto original = nodes().first();
    REQUIRE(QFileInfo::exists(path(original)));

    SECTION("SIP008 updates through its packaged decoder")
    {
        ConnectionManager->SetSubscriptionType(group, "sip008");
        body = sip008;
        const auto result = update();
        REQUIRE(result.status == Status::Updated);
        REQUIRE(result.updated == 1);
        REQUIRE(nodes().first() == original);
        REQUIRE(GetConnectionInfo(original).protocol == "shadowsocks");
        REQUIRE(GetConnectionInfo(original).port == 8443);
    }
    SECTION("Refreshing or renaming a node reuses its ID and updates the original file")
    {
        body = link(11, "local").toBase64();
        REQUIRE(update().updated == 1);
        REQUIRE(nodes().first() == original);
        REQUIRE(GetConnectionInfo(original).address == "192.0.2.11");
        body = link(11, "renamed").toBase64();
        REQUIRE(update().updated == 1);
        restart();
        REQUIRE(nodes().first() == original);
        REQUIRE(GetDisplayName(original) == "renamed");
        REQUIRE(update().updated == 0);
    }
    SECTION("Duplicate display names do not steal existing IDs from exact matches")
    {
        body = link(7, "local") + "\n" + sampleLink;
        const auto result = update();
        REQUIRE(result.added == 1);
        REQUIRE(nodes().size() == 2);
        REQUIRE(nodes().last() == original);
        REQUIRE(nodes().first() != original);
        REQUIRE(GetConnectionInfo(original).address == "192.0.2.1");
    }
    SECTION("Removed nodes stay gone after two restarts")
    {
        body = link(9, "replacement").toBase64();
        const auto result = update();
        REQUIRE(result.removed == 1);
        REQUIRE(app.removalsAsked == 1);
        REQUIRE_FALSE(QFileInfo::exists(path(original)));
        for (int n = 0; n < 2; ++n)
        {
            restart();
            REQUIRE_FALSE(ConnectionManager->IsValidId(original));
            REQUIRE(ConnectionManager->GetConnections(DefaultGroupId).isEmpty());
            REQUIRE(nodes().size() == 1);
        }
    }
    SECTION("Declining removal leaves the node in its original group")
    {
        app.removeMissing = No;
        body = link(7, "new");
        const auto result = update();
        REQUIRE(result.removed == 0);
        REQUIRE(result.retained == 1);
        REQUIRE(app.removalsAsked == 1);
        restart();
        REQUIRE(nodes().contains(original));
        REQUIRE(nodes().size() == 2);
        REQUIRE(ConnectionManager->GetConnections(DefaultGroupId).isEmpty());
    }
    SECTION("Another group retains the shared file and only its own reference")
    {
        const auto other = ConnectionManager->CreateGroup("Manual", false);
        REQUIRE(ConnectionManager->LinkConnectionWithGroup(original, other));
        body = link(2, "new");
        REQUIRE(update().removed == 1);
        REQUIRE(ConnectionManager->GetConnectionMetaObject(original).__qvConnectionRefCount == 1);
        restart();
        REQUIRE(ConnectionManager->GetConnections(other).contains(original));
        REQUIRE_FALSE(nodes().contains(original));
        REQUIRE(QFileInfo::exists(path(original)));
        REQUIRE(ConnectionManager->RemoveConnectionFromGroup(original, other));
        REQUIRE_FALSE(QFileInfo::exists(path(original)));
    }
    SECTION("Partially invalid data only adds or edits valid entries")
    {
        body = sampleLink + "\n" + link(3, "keep");
        REQUIRE(update().added == 1);
        const auto keep = nodes().last();
        body = link(2, "new") + "\nvless://broken\n" + link(11, "local");
        const auto result = update();
        REQUIRE(result.status == Status::Partial);
        REQUIRE(result.failed == 1);
        REQUIRE(result.added == 1);
        REQUIRE(result.updated == 1);
        REQUIRE(result.retained == 1);
        REQUIRE(app.removalsAsked == 0);
        restart();
        REQUIRE(nodes().size() == 3);
        REQUIRE(nodes().contains(original));
        REQUIRE(nodes().contains(keep));
        REQUIRE(GetConnectionInfo(original).address == "192.0.2.11");
        REQUIRE(ConnectionManager->GetConnections(DefaultGroupId).isEmpty());
    }
    SECTION("A failed file write rolls back the already replaced index")
    {
        const auto index = profile.filePath("connections.json");
        const auto saved = StringFromFile(index);
        const auto dir = QFileInfo(path(original)).absolutePath();
        body = link(11, "replacement");
        REQUIRE(QFile::setPermissions(dir, QFile::ReadOwner | QFile::ExeOwner));
        const auto result = update();
        REQUIRE(QFile::setPermissions(dir, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));
        REQUIRE(result.status == Status::Failed);
        REQUIRE(StringFromFile(index) == saved);
        REQUIRE_FALSE(QFile::exists(profile.filePath(".subscription-rollback.json")));
        REQUIRE(GetConnectionInfo(original).address == "192.0.2.1");
        restart();
        REQUIRE(GetConnectionInfo(original).address == "192.0.2.1");
    }
    SECTION("A disabled decoder leaves the local data alone")
    {
        PluginHost->SetPluginEnabled("builtin_subscription_support", false);
        body = link(2, "new");
        REQUIRE(update().status == Status::Failed);
        REQUIRE(app.removalsAsked == 0);
        REQUIRE(nodes() == QList<ConnectionId>{ original });
    }
    SECTION("An empty response, an invalid feed and an HTTP error do not replace any nodes")
    {
        body.clear();
        REQUIRE(update().status == Status::Failed);
        body = "vless://invalid";
        REQUIRE(update().status == Status::Failed);
        body = link(2, "ignored");
        status = 500;
        REQUIRE(update().status == Status::Failed);
        status = 206;
        REQUIRE(update().status == Status::Failed);
        REQUIRE(app.removalsAsked == 0);
        restart();
        REQUIRE(nodes() == QList<ConnectionId>{ original });
    }
    SECTION("Cancelling the import does not apply any additions or removals")
    {
        body = link(2, "new");
        app.acceptChanges = No;
        REQUIRE(update().status == Status::Cancelled);
        REQUIRE(nodes() == QList<ConnectionId>{ original });
        REQUIRE(app.removalsAsked == 0);
    }
    SECTION("Read-only nodes cannot be silently forgotten on update or removal")
    {
        REQUIRE(QFile::setPermissions(path(original), QFile::ReadOwner));
        body = link(2, "replacement");
        REQUIRE(update().status == Status::Failed);
        REQUIRE(nodes() == QList<ConnectionId>{ original });
        REQUIRE(QFile::setPermissions(path(original), QFile::ReadOwner | QFile::WriteOwner));
        // POSIX unlink permission belongs to the parent directory.
        const auto dir = QFileInfo(path(original)).absolutePath();
        REQUIRE(QFile::setPermissions(dir, QFile::ReadOwner | QFile::ExeOwner));
        const bool removed = ConnectionManager->RemoveConnectionFromGroup(original, group);
        REQUIRE(QFile::setPermissions(dir, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));
        REQUIRE_FALSE(removed);
        restart();
        REQUIRE(nodes() == QList<ConnectionId>{ original });
        REQUIRE(ConnectionManager->GetConnections(DefaultGroupId).isEmpty());
    }
}

TEST_CASE_METHOD(Fixture, "Concurrent updates cannot let an old response overwrite a group")
{
    QList<Status> outcomes;
    QObject::connect(ConnectionManager, &QvConfigHandler::OnSubscriptionAsyncUpdateFinished, &app,
                     [&](const GroupId &, const SubscriptionUpdateResult &result) { outcomes.append(result.status); });
    const auto wait = [&](int count) {
        QElapsedTimer elapsed;
        elapsed.start();
        while (outcomes.size() < count && elapsed.elapsed() < 5000)
        {
            app.processEvents();
            QThread::msleep(5);
        }
        REQUIRE(outcomes.size() == count);
    };
    ConnectionManager->UpdateSubscriptionAsync(group);
    SECTION("Only one download for an overlapping pair")
    {
        ConnectionManager->UpdateSubscriptionAsync(group);
        wait(2);
        REQUIRE(outcomes.first() == Status::Cancelled);
        REQUIRE(outcomes.last() == Status::Updated);
        REQUIRE(requests == 1);
        REQUIRE(nodes().size() == 1);
    }
    SECTION("A replacement subscription address invalidates an outstanding request")
    {
        ConnectionManager->SetSubscriptionData(group, true, QString("http://127.0.0.1:%1/new").arg(feed.serverPort()));
        wait(1);
        REQUIRE(outcomes.first() == Status::Cancelled);
        REQUIRE(nodes().isEmpty());
        REQUIRE(update().status == Status::Updated);
    }
    SECTION("A network error never results in a success notification")
    {
        status = 503;
        wait(1);
        REQUIRE(outcomes.first() == Status::Failed);
        REQUIRE(nodes().isEmpty());
    }
}

TEST_CASE("Recover interrupted subscription files before scanning for orphaned profiles")
{
    QTemporaryDir profile;
    REQUIRE(profile.isValid());
    const QDir dir(profile.path());
    const auto journal = dir.filePath(".subscription-rollback.json");
    const auto oldNode = QStringLiteral("connections/old.qv2ray.json");
    const auto unexpected = QStringLiteral("connections/new.qv2ray.json");
    REQUIRE(dir.mkpath("connections"));
    REQUIRE(StringToFile("partial", dir.filePath("groups.json")));
    REQUIRE(StringToFile("partial", dir.filePath(unexpected)));
    QJsonObject originals{
        { "groups.json", QString::fromLatin1(QByteArray("old groups").toBase64()) },
        { oldNode, QString::fromLatin1(QByteArray("old node").toBase64()) },
        { unexpected, QJsonValue::Null }
    };
    REQUIRE(StringToFile(JsonToString(originals), journal));
    REQUIRE(subscription::recover(dir));
    REQUIRE(StringFromFile(dir.filePath("groups.json")) == "old groups");
    REQUIRE(StringFromFile(dir.filePath(oldNode)) == "old node");
    REQUIRE_FALSE(dir.exists(unexpected));
    REQUIRE_FALSE(dir.exists(journal));
    REQUIRE(subscription::recover(dir));
}
