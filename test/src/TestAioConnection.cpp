#define CATCH_CONFIG_MAIN
#include "catch.hpp"
#include "platforms/macos/QvConnectionState.hpp"

using namespace Qv2ray::platforms::macos;
using namespace Qv2ray::base;
using Action = ConnectionAction;
using State = QvTunClient::State;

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
