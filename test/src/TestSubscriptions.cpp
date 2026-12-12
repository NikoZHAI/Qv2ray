#define CATCH_CONFIG_MAIN
#include "catch.hpp"
#include "Common.hpp"
#include "components/plugins/QvPluginHost.hpp"
#include "core/connection/Serialization.hpp"

#include "core/handler/ConfigHandler.hpp"
#include "core/handler/RouteHandler.hpp"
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
        QString warning;
        void MessageBoxWarn(QWidget *, const QString &, const QString &text) override { warning = text; }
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
            auto core = qEnvironmentVariable("QV2RAY_TEST_XRAY");
            if (core.isEmpty())
            {
                // CTest may run without a core installed. The installer smoke
                // test always supplies the actual bundled Xray instead.
                core = profile.filePath("test-core");
                REQUIRE(StringToFile("#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'Xray 26.11.9'; exit 0; fi\n"
                                     "[ \"$1 $2 $3 $4\" = 'run -test -c stdin:' ] || exit 2\ncat >/dev/null\n", core));
                REQUIRE(QFile::setPermissions(core, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));
                REQUIRE(StringToFile("test", profile.filePath("geoip.dat")));
                REQUIRE(StringToFile("test", profile.filePath("geosite.dat")));
            }
            GlobalConfig.kernelConfig.SetKernelPath(core);
            GlobalConfig.kernelConfig.SetAssetsPath(QFileInfo(core).absolutePath());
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
            delete RouteManager;
            RouteManager = nullptr;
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

    QByteArray anotherAccount(QByteArray input)
    {
        return input.replace("81798b79-794e-45fa-abe0-1ae17012c2ec", "21798b79-794e-45fa-abe0-1ae17012c2ed");
    }

    QByteArray link(int suffix, const QByteArray &name)
    {
        return QByteArray(sampleLink).replace("192.0.2.1", "192.0.2." + QByteArray::number(suffix)).replace("#local", "#" + name);
    }
}

#ifdef Q_OS_MACOS
TEST_CASE_METHOD(Fixture, "Explicit reconnect refuses unknown modes, stale membership, missing files and unavailable TUN")
{
    REQUIRE(update().added == 1);
    const ConnectionGroupPair pair{ nodes().first(), group };
    auto legacy = GlobalConfig.toJson();
    legacy["lastConnectedId"] = pair.toJson();
    legacy.remove("lastConnectedMode");
    GlobalConfig.loadJson(legacy);
    REQUIRE(GlobalConfig.lastConnectedId == pair);
    REQUIRE(GlobalConfig.lastConnectedMode == LastConnectionMode::Unknown);
    SECTION("old settings")
    {
        REQUIRE_FALSE(ConnectionManager->ReconnectLastConnection());
        REQUIRE(app.warning.contains("mode is unknown"));
    }
    SECTION("no downgrade when TUN is unavailable")
    {
        GlobalConfig.lastConnectedMode = LastConnectionMode::Tun;
        REQUIRE_FALSE(ConnectionManager->ReconnectLastConnection());
        REQUIRE(app.warning.contains("not ready"));
    }
    SECTION("existing node and group, but no link between them")
    {
        GlobalConfig.lastConnectedMode = LastConnectionMode::Ordinary;
        GlobalConfig.lastConnectedId.groupId = DefaultGroupId;
        REQUIRE_FALSE(ConnectionManager->ReconnectLastConnection());
        REQUIRE(app.warning.contains("original group"));
    }
    SECTION("the cache must not resurrect a node whose file disappeared")
    {
        GlobalConfig.lastConnectedMode = LastConnectionMode::Ordinary;
        REQUIRE(QFile::remove(path(pair.connectionId)));
        REQUIRE_FALSE(ConnectionManager->ReconnectLastConnection());
        REQUIRE(app.warning.contains("original group"));
    }
    REQUIRE(ConnectionManager->CurrentConnection().isEmpty());
}

TEST_CASE_METHOD(Fixture, "A live subscription edit is applied by explicit reconnect, even with TUN preselected")
{
    if (qEnvironmentVariableIsEmpty("QV2RAY_TEST_XRAY"))
        return;
    app.StartupArguments.noAPI = true;
    RouteManager = new RouteHandler;
    GlobalConfig.kernelConfig.enableAPI = false;
    GlobalConfig.inboundConfig.systemProxySettings.setSystemProxy = false;
    GlobalConfig.inboundConfig.useHTTP = false;
    GlobalConfig.inboundConfig.useSocks = true;
    GlobalConfig.inboundConfig.listenip = "127.0.0.1";
    auto &routes = GlobalConfig.defaultRouteConfig.connectionConfig;
    routes.bypassLAN = routes.bypassCN = routes.bypassBT = false;
    QTcpServer first, second, reserved;
    for (auto *server : { &first, &second, &reserved })
        REQUIRE(server->listen(QHostAddress::LocalHost, 0));
    const auto socks = reserved.serverPort();
    GlobalConfig.inboundConfig.socksSettings.port = socks;
    const auto endpoint = [](const QTcpServer &server) {
        return QByteArray(sampleLink).replace("192.0.2.1:443", "127.0.0.1:" + QByteArray::number(server.serverPort()));
    };
    const auto checkPeer = [socks](QTcpServer &expected) {
        QTcpSocket client;
        // QProcess::started precedes Xray binding its inbound after a restart.
        for (int attempt = 0; attempt < 100; ++attempt)
        {
            client.connectToHost(QHostAddress::LocalHost, socks);
            if (client.waitForConnected(100))
                break;
            client.abort();
            QThread::msleep(20);
        }
        REQUIRE(client.state() == QAbstractSocket::ConnectedState);
        client.write(QByteArray::fromHex("050100"));
        REQUIRE(client.waitForReadyRead(2000));
        REQUIRE(client.readAll() == QByteArray::fromHex("0500"));
        client.write(QByteArray::fromHex("050100017f0000010050"));
        REQUIRE(client.waitForBytesWritten(2000));
        REQUIRE((expected.hasPendingConnections() || expected.waitForNewConnection(2500)));
        auto *peer = expected.nextPendingConnection();
        REQUIRE(peer);
        peer->abort();
    };
    body = endpoint(first).toBase64();
    REQUIRE(update().added == 1);
    const ConnectionGroupPair pair{ nodes().first(), group };
    // A failed start on an occupied port must not overwrite history.
    REQUIRE_FALSE(ConnectionManager->StartAutomaticConnection(pair));
    REQUIRE(GlobalConfig.lastConnectedMode == LastConnectionMode::Unknown);
    reserved.close();
    int starts = 0;
    QObject::connect(ConnectionManager, &QvConfigHandler::OnConnected, ConnectionManager, [&starts] { ++starts; });
    const auto started = ConnectionManager->StartAutomaticConnection(pair);
    INFO(app.warning.toStdString());
    REQUIRE(started);
    REQUIRE(GlobalConfig.lastConnectedId == pair);
    REQUIRE(GlobalConfig.lastConnectedMode == LastConnectionMode::Ordinary);
    const auto saved = JsonFromString(StringFromFile(QV2RAY_CONFIG_FILE));
    REQUIRE(saved.value("lastConnectedId").toObject() == pair.toJson());
    REQUIRE(saved.value("lastConnectedMode").toInt() == int(LastConnectionMode::Ordinary));
    ConnectionManager->SetTunModeSelected(true);
    body = endpoint(second).toBase64();
    const auto edit = update();
    REQUIRE(edit.updated == 1);
    REQUIRE(edit.pendingReconnect == 1);
    REQUIRE(edit.summary().contains("on reconnect"));
    REQUIRE(starts == 1);
    checkPeer(first);
    REQUIRE(ConnectionManager->ReconnectLastConnection());
    REQUIRE(starts == 2);
    checkPeer(second);
    body = anotherAccount(endpoint(second)).toBase64();
    const auto replacement = update();
    REQUIRE(replacement.added == 1);
    REQUIRE(replacement.inUse == 1);
    REQUIRE(app.removalsAsked == 0);
    REQUIRE(ConnectionManager->CurrentConnection() == pair);
    ConnectionManager->StopConnection();
    ConnectionManager->RestartConnection();
    REQUIRE(starts == 2);
    GlobalConfig.lastConnectedId.clear();
    GlobalConfig.lastConnectedMode = LastConnectionMode::Unknown;
    GlobalConfig.loadJson(saved);
    REQUIRE(ConnectionManager->ReconnectLastConnection());
    REQUIRE(starts == 3);
    REQUIRE(ConnectionManager->ConnectionState().ordinary == pair);
    REQUIRE(ConnectionManager->ConnectionState().selected);
    ConnectionManager->StopConnection();
    REQUIRE(update().removed == 1);
    REQUIRE(app.removalsAsked == 1);
    REQUIRE(GlobalConfig.lastConnectedId.isEmpty());
    REQUIRE(GlobalConfig.lastConnectedMode == LastConnectionMode::Unknown);
    REQUIRE_FALSE(ConnectionManager->ReconnectLastConnection());
    REQUIRE(starts == 3);
}
#endif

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
        REQUIRE(result.updated == 0);
        REQUIRE(result.added == 1);
        REQUIRE(result.removed == 1);
        REQUIRE(nodes().first() != original);
        REQUIRE(GetConnectionInfo(nodes().first()).protocol == "shadowsocks");
        REQUIRE(GetConnectionInfo(nodes().first()).port == 8443);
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
        body = anotherAccount(link(9, "replacement")).toBase64();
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
        body = anotherAccount(link(7, "new"));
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
        body = anotherAccount(link(2, "new"));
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
        body = anotherAccount(link(2, "new")) + "\nvless://broken\n" + link(11, "local");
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
        body = anotherAccount(link(11, "replacement"));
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
        body = anotherAccount(link(2, "new"));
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
        body = anotherAccount(link(2, "new"));
        app.acceptChanges = No;
        REQUIRE(update().status == Status::Cancelled);
        REQUIRE(nodes() == QList<ConnectionId>{ original });
        REQUIRE(app.removalsAsked == 0);
    }
    SECTION("Read-only nodes cannot be silently forgotten on update or removal")
    {
        REQUIRE(QFile::setPermissions(path(original), QFile::ReadOwner));
        body = anotherAccount(link(2, "replacement"));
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

TEST_CASE_METHOD(Fixture, "Same-name users on one endpoint keep their IDs and traffic across repeated updates")
{
    const auto first = sampleLink;
    const auto second = anotherAccount(first);
    body = first + "\n" + second;
    REQUIRE(update().added == 2);
    const auto a = nodes().first();
    const auto b = nodes().last();
    const auto aRoot = ConnectionManager->GetConnectionRoot(a);
    const auto bRoot = ConnectionManager->GetConnectionRoot(b);
    REQUIRE(aRoot != bRoot);
    const auto local = ConnectionManager->CreateGroup("Local", false);
    REQUIRE(ConnectionManager->LinkConnectionWithGroup(a, local));
    auto *kernel = ConnectionManager->findChild<KernelInstanceHandler *>();
    REQUIRE(kernel);
    kernel->OnStatsDataAvailable({ a, group }, { { API_INBOUND, { 123, 456 } } });
    for (int i = 0; i < 20; ++i)
    {
        const bool reverse = (i % 4) >= 2;
        body = reverse ? second + "\n" + first : first + "\n" + second;
        const auto result = update();
        REQUIRE(result.status == Status::Updated);
        REQUIRE(result.added + result.updated + result.removed == 0);
        REQUIRE(nodes().first() == (reverse ? b : a));
        REQUIRE(ConnectionManager->GetConnectionRoot(a) == aRoot);
        REQUIRE(ConnectionManager->GetConnectionRoot(b) == bRoot);
        REQUIRE(ConnectionManager->GetConnections(local).first() == a);
        auto meta = ConnectionManager->GetConnectionMetaObject(a);
        REQUIRE(meta.stats[API_INBOUND].upLinkData == 123);
        if (i == 9)
            restart();
    }
    REQUIRE(app.removalsAsked == 0);
}

TEST_CASE_METHOD(Fixture, "Accounts can move but a different identity never inherits the old local ID")
{
    REQUIRE(update().added == 1);
    const auto id = nodes().first();
    const auto local = ConnectionManager->CreateGroup("Local", false);
    REQUIRE(ConnectionManager->LinkConnectionWithGroup(id, local));
    const auto saved = ConnectionManager->GetConnectionRoot(id);
    SECTION("A unique user may move, change transport and rename at once")
    {
        body = link(19, "moved").replace("?security=tls", "?security=tls&type=ws&path=%2Ftest");
        REQUIRE(update().updated == 1);
        REQUIRE(nodes().first() == id);
        REQUIRE(GetDisplayName(id) == "moved");
        REQUIRE(GetConnectionInfo(ConnectionManager->GetConnections(local).first()).address == "192.0.2.19");
        REQUIRE(ConnectionManager->GetConnectionContainedIn(id).contains(group));
        REQUIRE(ConnectionManager->GetConnectionContainedIn(id).contains(local));
    }
    SECTION("Even matching the alias and endpoint cannot rotate a UUID")
    {
        app.removeMissing = No;
        body = anotherAccount(sampleLink);
        const auto result = update();
        REQUIRE(result.added == 1);
        REQUIRE(result.retained == 1);
        REQUIRE(result.updated == 0);
        REQUIRE(app.removalsAsked == 1);
        REQUIRE(nodes().first() != id);
        REQUIRE(ConnectionManager->GetConnectionRoot(id) == saved);
        REQUIRE(ConnectionManager->GetConnections(local).first() == id);
        REQUIRE(update().added == 0);
    }
    SECTION("A different alias and account on the same endpoint do not overwrite a linked profile")
    {
        body = anotherAccount(link(1, "new"));
        REQUIRE(update().removed == 1);
        REQUIRE(ConnectionManager->GetConnections(local).first() == id);
        REQUIRE(ConnectionManager->GetConnectionRoot(id) == saved);
        REQUIRE(nodes().first() != id);
    }
    SECTION("An ambiguous credential cannot consume two distinct records")
    {
        body = sampleLink + "\n" + link(7, "second");
        REQUIRE(update().added == 1);
        const auto ids = nodes();
        body = link(9, "unrecognized");
        const auto result = update();
        REQUIRE(result.conflicts == 1);
        REQUIRE(nodes() == ids);
        REQUIRE(app.removalsAsked == 0);
    }
}

TEST_CASE_METHOD(Fixture, "SIP008 server IDs are scoped to one subscription and survive restart")
{
    ConnectionManager->SetSubscriptionType(group, "sip008");
    const auto bound = QByteArray(sip008).replace("\"remarks\"", "\"id\":\"provider-1\",\"remarks\"");
    body = bound;
    SECTION("Stable ID authorizes password rotation and is kept out of core settings")
    {
        REQUIRE(update().added == 1);
        const auto id = nodes().first();
        const auto local = ConnectionManager->CreateGroup("Local", false);
        REQUIRE(ConnectionManager->LinkConnectionWithGroup(id, local));
        const auto keys = ConnectionManager->GetGroupMetaObject(group).subscriptionBindings;
        REQUIRE(keys.contains(id.toString()));
        REQUIRE_FALSE(StringFromFile(profile.filePath("groups.json")).contains("local-test"));
        REQUIRE_FALSE(StringFromFile(path(id)).contains("provider-1"));
        restart();
        REQUIRE(ConnectionManager->GetGroupMetaObject(group).subscriptionBindings == keys);
        body = QByteArray(bound).replace("local-test", "changed").replace("192.0.2.2", "192.0.2.8");
        const auto refreshed = update();
        REQUIRE(refreshed.updated == 1);
        REQUIRE(refreshed.added == 0);
        REQUIRE(nodes().first() == id);
        REQUIRE(GetConnectionInfo(ConnectionManager->GetConnections(local).first()).address == "192.0.2.8");
        REQUIRE(StringFromFile(path(id)).contains("changed"));
    }
    SECTION("Upgrade of unbound records only attaches an ID to a matching account")
    {
        body = sip008;
        REQUIRE(update().added == 1);
        const auto id = nodes().first();
        body = bound;
        REQUIRE(update().added == 0);
        REQUIRE(nodes().first() == id);
        REQUIRE(ConnectionManager->GetGroupMetaObject(group).subscriptionBindings.contains(id.toString()));
    }
    SECTION("Missing binding and a new password require a new local account")
    {
        body = sip008;
        REQUIRE(update().added == 1);
        const auto id = nodes().first();
        app.removeMissing = No;
        body = QByteArray(bound).replace("local-test", "another");
        REQUIRE(update().added == 1);
        REQUIRE(nodes().first() != id);
        REQUIRE(StringFromFile(path(id)).contains("local-test"));
    }
    SECTION("Duplicate IDs cannot rotate credentials or authorize removal")
    {
        REQUIRE(update().added == 1);
        const auto id = nodes().first();
        auto server = QJsonDocument::fromJson(bound).object()["servers"].toArray().first().toObject();
        server["password"] = "other";
        body = QJsonDocument(QJsonObject{ { "servers", QJsonArray{ server, server } } }).toJson();
        const auto result = update();
        REQUIRE(result.status == Status::Failed);
        REQUIRE(result.conflicts == 2);
        REQUIRE(app.removalsAsked == 0);
        REQUIRE(StringFromFile(path(id)).contains("local-test"));
    }
    SECTION("An unbound row cannot claim a provider ID whose own entry was rejected")
    {
        REQUIRE(update().added == 1);
        const auto id = nodes().first();
        const auto before = StringFromFile(path(id));
        const auto binding = ConnectionManager->GetGroupMetaObject(group).subscriptionBindings.value(id.toString());
        auto provider = QJsonDocument::fromJson(bound).object()["servers"].toArray().first().toObject();
        auto unbound = provider;
        unbound.remove("id");
        unbound["server"] = "192.0.2.7";
        auto independent = provider;
        independent["id"] = "provider-2";
        independent["password"] = "other";
        QJsonArray entries{ independent, unbound };
        SECTION("duplicate provider IDs") { entries << provider << provider; }
        SECTION("invalid credentials")
        {
            provider.remove("password");
            entries << provider;
        }
        SECTION("invalid method containing the password separator")
        {
            provider["method"] = "aes-256-gcm:invalid";
            entries << provider;
        }
        body = QJsonDocument(QJsonObject{ { "servers", entries } }).toJson();
        const auto result = update();
        REQUIRE(result.status == Status::Partial);
        REQUIRE(result.added == 1);
        REQUIRE(result.updated == 0);
        REQUIRE(result.retained == 1);
        REQUIRE(result.conflicts >= 1);
        REQUIRE(app.removalsAsked == 0);
        restart();
        REQUIRE(StringFromFile(path(id)) == before);
        REQUIRE(ConnectionManager->GetGroupMetaObject(group).subscriptionBindings.value(id.toString()) == binding);
    }
    SECTION("Changing subscription address invalidates the mapping")
    {
        REQUIRE(update().added == 1);
        const auto id = nodes().first();
        ConnectionManager->SetSubscriptionData(group, true, QString("http://127.0.0.1:%1/replacement").arg(feed.serverPort()));
        REQUIRE(ConnectionManager->GetGroupMetaObject(group).subscriptionBindings.isEmpty());
        app.removeMissing = No;
        body = QByteArray(bound).replace("local-test", "changed");
        REQUIRE(update().added == 1);
        REQUIRE(nodes().first() != id);
        REQUIRE(StringFromFile(path(id)).contains("local-test"));
        ConnectionManager->SetSubscriptionType(group, "simple_base64");
        REQUIRE(ConnectionManager->GetGroupMetaObject(group).subscriptionBindings.isEmpty());
    }
}

TEST_CASE_METHOD(Fixture, "SIP008 rejects missing secrets before matching or writing files")
{
    ConnectionManager->SetSubscriptionType(group, "sip008");
    const auto original = QByteArray(sip008).replace("\"remarks\"", "\"id\":123,\"remarks\"");
    body = original;
    REQUIRE(update().added == 1);
    const auto id = nodes().first();
    const auto before = StringFromFile(path(id));
    const auto index = StringFromFile(profile.filePath("connections.json"));
    const auto groups = StringFromFile(profile.filePath("groups.json"));
    for (const auto &invalid : { QByteArray(original).replace(",\"password\":\"local-test\"", ""),
                                 QByteArray(original).replace("local-test", ""),
                                 QByteArray(original).replace("aes-256-gcm", "aes-256-gcm:invalid"),
                                 QByteArray(original).replace("aes-256-gcm", "2022-blake3-aes-128-gcm"),
                                 QByteArray(original).replace("8443", "0"), QByteArray(original).replace("8443", "65536") })
    {
        body = invalid;
        const auto result = update();
        REQUIRE(result.status == Status::Failed);
        REQUIRE(result.failed == 1);
        REQUIRE(result.issues.size() == 1);
        REQUIRE(result.summary().contains("Failed entries: 1."));
        REQUIRE_FALSE(result.summary().contains("local-test"));
        REQUIRE_FALSE(result.summary().contains("192.0.2.2"));
        REQUIRE(StringFromFile(path(id)) == before);
        REQUIRE(StringFromFile(profile.filePath("connections.json")) == index);
        REQUIRE(StringFromFile(profile.filePath("groups.json")) == groups);
    }
    REQUIRE(app.removalsAsked == 0);
    restart();
    REQUIRE(nodes().first() == id);
    REQUIRE(StringFromFile(path(id)) == before);
    auto malformed = QJsonDocument::fromJson(original).object()["servers"].toArray().first().toObject();
    auto valid = malformed;
    malformed.remove("password");
    valid["id"] = 124;
    valid["remarks"] = "new";
    valid["password"] = "different";
    body = QJsonDocument(QJsonObject{ { "servers", QJsonArray{ malformed, valid } } }).toJson();
    const auto result = update();
    REQUIRE(result.status == Status::Partial);
    REQUIRE(result.added == 1);
    REQUIRE(result.failed == 1);
    REQUIRE(result.retained == 1);
    REQUIRE(result.summary().contains("Entry 1"));
    REQUIRE(StringFromFile(path(id)) == before);
}

TEST_CASE_METHOD(Fixture, "Bad user and transport parameters cannot authorize removals")
{
    REQUIRE(update().added == 1);
    const auto id = nodes().first();
    const auto saved = StringFromFile(path(id));
    const QJsonObject invalidVMess{ { "add", "192.0.2.5" }, { "port", 443 }, { "id", "81798b79-794e-45fa-abe0-1ae17012c2ec" },
                                    { "scy", "unknown" }, { "ps", "local" } };
    body = link(3, "local") + "\nvless://test@192.0.2.2:443?security=reality&pbk=secret\n"
           "socks://user@127.0.0.1:1091\nhttp://:secret@127.0.0.1:1092\n"
           "vless://81798b79-794e-45fa-abe0-1ae17012c2ec@192.0.2.25:443?flow=xtls-rprx-vision&security=none\n"
           "vmess://" + QJsonDocument(invalidVMess).toJson(QJsonDocument::Compact).toBase64();
    const auto result = update();
    REQUIRE(result.status == Status::Partial);
    REQUIRE(result.updated == 1);
    REQUIRE(result.failed == 5);
    REQUIRE(result.issues.size() == 5);
    REQUIRE_FALSE(result.summary().contains("secret"));
    REQUIRE_FALSE(result.summary().contains("vless://"));
    REQUIRE(GetConnectionInfo(id).address == "192.0.2.3");
    REQUIRE(StringFromFile(path(id)) != saved);
    REQUIRE(app.removalsAsked == 0);
}

TEST_CASE_METHOD(Fixture, "HTTP and SOCKS authentication must be complete and retain encoded credentials")
{
    for (const auto &protocol : { QByteArray("http"), QByteArray("socks") })
    {
        body = protocol + "://alice:p%40ss%3Aword@127.0.0.1:1081#test";
        REQUIRE(update().status == Status::Updated);
        const auto id = nodes().first();
        const auto first = ConnectionManager->GetConnectionRoot(id);
        REQUIRE(QJsonIO::GetValue(first, "outbounds", 0, "settings", "servers", 0, "users", 0, "pass").toString() == "p@ss:word");
        for (const auto &auth : { "@", ":@", "alice@", "alice:@", ":secret@" })
        {
            body = protocol + "://" + auth + "127.0.0.1:1081#test";
            const auto rejected = update();
            REQUIRE(rejected.status == Status::Failed);
            REQUIRE_FALSE(rejected.summary().contains("secret"));
            REQUIRE(nodes().first() == id);
            REQUIRE(ConnectionManager->GetConnectionRoot(id) == first);
        }
        body = protocol + "://127.0.0.1:1081#test";
        REQUIRE(update().added == 1);
        REQUIRE(nodes().first() != id);
    }
}

TEST_CASE_METHOD(Fixture, "Actual core validation isolates a rejected entry in a batch")
{
    if (qEnvironmentVariableIsEmpty("QV2RAY_TEST_XRAY"))
        return;
    REQUIRE(update().added == 1);
    const auto id = nodes().first();
    const auto root = ConnectionManager->GetConnectionRoot(id);
    body = anotherAccount(link(3, "usable")) + "\n" + QByteArray(sampleLink).replace("security=tls", "security=tls&fp=unsupported-fingerprint");
    const auto result = update();
    REQUIRE(result.status == Status::Partial);
    REQUIRE(result.added == 1);
    REQUIRE(result.failed == 1);
    REQUIRE(result.retained == 1);
    REQUIRE(result.summary().contains("Entry 2"));
    REQUIRE_FALSE(result.summary().contains("unsupported-fingerprint"));
    REQUIRE(ConnectionManager->GetConnectionRoot(id) == root);
    REQUIRE(app.removalsAsked == 0);
}

TEST_CASE_METHOD(Fixture, "An SSD link can yield usable entries and separate errors")
{
    REQUIRE(update().added == 1);
    const auto id = nodes().first();
    const QByteArray payload = R"({"airport":"local","port":443,"encryption":"aes-256-gcm","password":"test-only",
        "servers":[{"server":"192.0.2.2","remarks":"first"},false,{"server":"192.0.2.3","port":-1},
                   {"server":"192.0.2.4","port":9443,"password":"override","remarks":"second"},{"server":"192.0.2.5","password":""}]})";
    const auto ssd = "ssd://" + payload.toBase64();
    QString name, groupName, error;
    const auto parsed = DecodeShareLink(ssd, name, groupName);
    REQUIRE(groupName == "local");
    REQUIRE(parsed.nodes.size() == 2);
    REQUIRE(parsed.nodes.first().item == 1);
    REQUIRE(parsed.nodes.last().item == 4);
    REQUIRE(parsed.issues.size() == 3);
    REQUIRE(parsed.issues.at(0).item == 2);
    REQUIRE(parsed.issues.at(1).item == 3);
    REQUIRE(parsed.issues.at(2).item == 5);
    REQUIRE(ConvertConfigFromString(ssd, &name, &error).size() == 2);
    REQUIRE(error.contains("SSD server 2"));
    REQUIRE_FALSE(error.contains("test-only"));

    body = (anotherAccount(link(15, "other")) + "\n" + ssd).toBase64();
    auto result = update();
    REQUIRE(result.status == Status::Partial);
    REQUIRE(result.added == 3);
    REQUIRE(result.failed == 3);
    REQUIRE(result.retained == 1);
    REQUIRE(result.issues.first().contains("2.2"));
    REQUIRE(result.issues.last().contains("2.5"));
    REQUIRE_FALSE(result.summary().contains("test-only"));
    REQUIRE_FALSE(result.summary().contains("override"));
    REQUIRE(app.removalsAsked == 0);
    REQUIRE(nodes().size() == 4);
    REQUIRE(GetConnectionInfo(nodes().at(2)).port == 9443);
    REQUIRE(nodes().contains(id));
    restart();
    REQUIRE(nodes().size() == 4);
    REQUIRE(update().added == 0);
    REQUIRE(nodes().contains(id));
    body = "ssd://not-json";
    REQUIRE(update().status == Status::Failed);
    REQUIRE(nodes().size() == 4);
}

TEST_CASE_METHOD(Fixture, "SSD entries rejected by the core retain their original nested positions")
{
    if (qEnvironmentVariableIsEmpty("QV2RAY_TEST_XRAY"))
        return;
    const QByteArray payload = R"({"airport":"local","port":443,"encryption":"aes-256-gcm","password":"test-only",
        "servers":[false,{"server":"192.0.2.3","encryption":"not-supported"},{"server":"192.0.2.4"}]})";
    body = "ssd://" + payload.toBase64();
    const auto result = update();
    REQUIRE(result.status == Status::Partial);
    REQUIRE(result.failed == 2);
    REQUIRE(result.issues.at(0).contains("1.1"));
    REQUIRE(result.issues.at(1).contains("1.2"));
    REQUIRE(nodes().size() == 1);
    REQUIRE(GetConnectionInfo(nodes().first()).address == "192.0.2.4");
}
