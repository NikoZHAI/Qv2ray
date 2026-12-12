#define CATCH_CONFIG_MAIN
#include "catch.hpp"
#include "platforms/macos/QvConnectionState.hpp"

using namespace Qv2ray::platforms::macos;
using namespace Qv2ray::base;
using Action = ConnectionAction;
using State = QvTunClient::State;

TEST_CASE("A subscription cannot remove a running or protected node")
{
    const ConnectionGroupPair node{ ConnectionId("active"), GroupId("group") };
    ConnectionState view{ State::Disabled, node, {}, true, false, false, false, true };
    REQUIRE(view.keepDuringSubscriptionUpdate(node.connectionId));
    REQUIRE_FALSE(view.keepDuringSubscriptionUpdate(ConnectionId("old")));
    view.ordinary.clear();
    REQUIRE_FALSE(view.keepDuringSubscriptionUpdate(node.connectionId));
    view.busy = true;
    REQUIRE(view.keepDuringSubscriptionUpdate(node.connectionId));
    for (const auto state : { State::Offline, State::Connected, State::AwaitingHandover, State::Unverified })
    {
        view = { state, {}, node, false, true, false, false, false };
        REQUIRE(view.keepDuringSubscriptionUpdate(node.connectionId));
        REQUIRE_FALSE(view.keepDuringSubscriptionUpdate(ConnectionId("old")));
    }
}

TEST_CASE("Reconnect uses the running node and never opts into a pending TUN selection")
{
    const ConnectionGroupPair ordinary{ ConnectionId("ordinary"), GroupId("local") };
    const ConnectionGroupPair tun{ ConnectionId("tunnel"), GroupId("other") };
    ConnectionState view{ State::Disabled, ordinary, {}, true, false, false, false, true };
    REQUIRE(view.reconnectTarget() == ordinary);
    REQUIRE(view.action(tun) == Action::SwitchToTun);
    view.ordinary.clear();
    REQUIRE(view.reconnectTarget().isEmpty());
    view = { State::Connected, {}, tun, false, true, false, false, true };
    REQUIRE(view.reconnectTarget() == tun);
    view.state = State::Offline;
    REQUIRE(view.reconnectTarget() == tun);
    view.busy = true;
    REQUIRE(view.reconnectTarget().isEmpty());
    view.busy = false;
    view.restoring = true;
    REQUIRE(view.reconnectTarget().isEmpty());
    view.restoring = false;
    for (const auto state : { State::Unavailable, State::AwaitingHandover, State::Unverified, State::Connecting, State::Disabling })
    {
        view.state = state;
        REQUIRE(view.reconnectTarget().isEmpty());
    }
}

TEST_CASE("Explicit reconnect only uses saved history while idle and cannot downgrade protected sessions")
{
    using Mode = Qv2ray::base::config::LastConnectionMode;
    using Request = ReconnectRequest;
    const ConnectionGroupPair saved{ ConnectionId("saved"), GroupId("local") };
    const ConnectionGroupPair active{ ConnectionId("active"), GroupId("other") };
    ConnectionState view{ State::Disabled, {}, {}, false, false, false, false, true };
    for (bool checked : { false, true })
    {
        view.selected = checked;
        const auto tunnel = view.explicitReconnect(saved, Mode::Tun, true);
        REQUIRE(tunnel.action == Request::Tun);
        REQUIRE(tunnel.target == saved);
        const auto ordinary = view.explicitReconnect(saved, Mode::Ordinary, true);
        REQUIRE(ordinary.action == Request::Ordinary);
        REQUIRE(ordinary.target == saved);
    }
    REQUIRE(view.explicitReconnect({}, Mode::Tun, true).action == Request::MissingNode);
    REQUIRE(view.explicitReconnect(saved, Mode::Unknown, true).action == Request::UnknownMode);
    view.ordinary = active;
    REQUIRE(view.explicitReconnect(saved, Mode::Tun, true).action == Request::Ordinary);
    REQUIRE(view.explicitReconnect(saved, Mode::Tun, true).target == active);
    view = { State::Connected, {}, active, false, true, false, false, false };
    REQUIRE(view.explicitReconnect(saved, Mode::Ordinary, true).action == Request::Tun);
    REQUIRE(view.explicitReconnect(saved, Mode::Ordinary, true).target == active);
    view.restoring = true;
    REQUIRE(view.explicitReconnect(saved, Mode::Ordinary, true).action == Request::Busy);
    view.restoring = false;
    for (auto state : { State::Enabling, State::Connecting, State::Disabling })
    {
        view.state = state;
        REQUIRE(view.explicitReconnect(saved, Mode::Ordinary, true).action == Request::Busy);
    }
    for (auto state : { State::AwaitingHandover, State::Unverified })
    {
        view.state = state;
        REQUIRE(view.explicitReconnect(saved, Mode::Ordinary, true).action == Request::Protected);
    }
    view = { State::Unavailable, {}, {}, false, false, false, false, false };
    REQUIRE(view.explicitReconnect(saved, Mode::Ordinary, true).action == Request::WaitForStatus);
    REQUIRE(view.explicitReconnect(saved, Mode::Tun, false).action == Request::NotReady);
    REQUIRE(view.explicitReconnect(saved, Mode::Ordinary, false).action == Request::Ordinary);
}

TEST_CASE("Saving connection counters preserves missing values and nonzero totals across restarts")
{
    auto node = ConnectionObject::fromJson(QJsonObject{ { "displayName", "local" } });
    REQUIRE(node.lastConnected == 0);
    REQUIRE_FALSE(node.toJson().contains("stats"));
    node.lastConnected = 1700000000;
    node.stats[API_INBOUND].upLinkData += 42;
    node.stats[API_OUTBOUND_PROXY].downLinkData += 5000000000ULL;
    const auto saved = node.toJson();
    REQUIRE(saved.value("stats").toArray().size() == 2);
    const auto bytes = QJsonDocument(saved).toJson(QJsonDocument::Compact);
    auto restored = ConnectionObject::fromJson(QJsonDocument::fromJson(bytes).object());
    REQUIRE(restored.lastConnected == node.lastConnected);
    REQUIRE(restored.stats == node.stats);
    REQUIRE(restored.stats[API_INBOUND].upLinkData == 42);
    REQUIRE(restored.stats[API_INBOUND].downLinkData == 0);
    REQUIRE(restored.stats[API_OUTBOUND_PROXY].upLinkData == 0);
    REQUIRE(restored.stats[API_OUTBOUND_PROXY].downLinkData == 5000000000ULL);
    restored.stats.Clear();
    REQUIRE_FALSE(restored.toJson().contains("stats"));
}

TEST_CASE("Current mode and selected node are independent of the active session")
{
    ConnectionGroupPair a{ ConnectionId("a"), GroupId("one") };
    ConnectionGroupPair b{ ConnectionId("b"), GroupId("one") };
    ConnectionState view{ State::Disabled, {}, {}, false, false, false, false, true };
    REQUIRE(view.action({}) == Action::Unavailable);
    REQUIRE(view.action(a) == Action::Connect);
    view.ordinary = a;
    REQUIRE(view.action(a) == Action::Disconnect);
    REQUIRE(view.action(b) == Action::SwitchNode);
    view.selected = true;
    REQUIRE(view.action(a) == Action::SwitchToTun);
    view.busy = true;
    REQUIRE(view.action(a) == Action::Busy);
    view = { State::Connected, {}, a, false, true, false, false, true };
    REQUIRE(view.action(a) == Action::Disconnect);
    REQUIRE(view.action(b) == Action::SwitchNode);
    REQUIRE(view.action(a) == Action::Disconnect);
    REQUIRE(view.action({}) == Action::Disconnect);
    REQUIRE(view.action({ a.connectionId, GroupId("two") }) == Action::SwitchNode);
    view.state = State::AwaitingHandover;
    REQUIRE(view.action(b) == Action::Resume);
    view.state = State::Offline;
    REQUIRE(view.action(a) == Action::Retry);
    REQUIRE(view.action(b) == Action::SwitchNode);
    view.restoring = true;
    REQUIRE(view.action(a) == Action::Release);
    view.state = State::Unavailable;
    REQUIRE(view.action(b) == Action::Refresh);
    view.state = State::Unverified;
    REQUIRE(view.action(a) == Action::Release);
    for (auto state : { State::Enabling, State::Connecting, State::Disabling })
    {
        view.state = state;
        REQUIRE(view.action(a) == Action::Busy);
        REQUIRE(view.action(b) == Action::Busy);
    }
}
