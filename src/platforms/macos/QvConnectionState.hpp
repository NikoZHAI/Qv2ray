#pragma once

#include "QvTunClient.hpp"
#include "base/models/QvSettingsObject.hpp"

namespace Qv2ray::platforms::macos
{
    enum class ConnectionAction
    {
        Connect,
        Disconnect,
        SwitchNode,
        SwitchToTun,
        Retry,
        Resume,
        Release,
        Refresh,
        Busy,
        Unavailable,
    };

    struct ReconnectRequest
    {
        enum Action { Ordinary, Tun, Busy, WaitForStatus, Protected, NotReady, UnknownMode, MissingNode };
        Action action;
        base::ConnectionGroupPair target{};
    };

    // A selection is a target, not proof that a tunnel is running. Use this
    // decision for both rendering and dispatch, including after a reselect.
    struct ConnectionState
    {
        using State = QvTunClient::State;
        State state;
        base::ConnectionGroupPair ordinary;
        base::ConnectionGroupPair tunnel;
        bool selected;
        bool hasSession;
        bool busy;
        bool restoring;
        bool ready;

        bool transitioning() const
        {
            return busy || state == State::Enabling || state == State::Connecting || state == State::Disabling;
        }

        bool keepDuringSubscriptionUpdate(const base::ConnectionId &id) const
        {
            // During handover the daemon may not have reported the new target yet.
            if (transitioning())
                return true;
            return ordinary.connectionId == id || (hasSession && (tunnel.isEmpty() || tunnel.connectionId == id));
        }

        // Reapplying settings must never consume a pending mode selection.
        // A protected handover can only be resumed by an explicit action.
        base::ConnectionGroupPair reconnectTarget() const
        {
            if (transitioning() || restoring)
                return {};
            if (hasSession)
                return state == State::Connected || state == State::Offline ? tunnel : base::ConnectionGroupPair{};
            return ordinary;
        }

        ReconnectRequest explicitReconnect(const base::ConnectionGroupPair &last, base::config::LastConnectionMode mode,
                                           bool statusExpected) const
        {
            using Request = ReconnectRequest;
            using Mode = base::config::LastConnectionMode;
            if (transitioning() || restoring)
                return { Request::Busy };
            if (state == State::Unavailable && (hasSession || statusExpected))
                return { Request::WaitForStatus };
            const auto active = reconnectTarget();
            if (!active.isEmpty())
                return { hasSession ? Request::Tun : Request::Ordinary, active };
            if (hasSession)
                return { Request::Protected };
            if (last.isEmpty())
                return { Request::MissingNode };
            if (mode == Mode::Ordinary)
                return { Request::Ordinary, last };
            if (mode != Mode::Tun)
                return { Request::UnknownMode };
            if (!ready)
                return { Request::NotReady };
            return { Request::Tun, last };
        }

        ConnectionAction action(const base::ConnectionGroupPair &target) const
        {
            using Action = ConnectionAction;
            if (transitioning())
                return Action::Busy;
            if (state == State::Unavailable && (hasSession || selected))
                return Action::Refresh;
            if (hasSession)
            {
                if (restoring || state == State::Unverified)
                    return Action::Release;
                if (state == State::AwaitingHandover)
                    return Action::Resume;
                if (!target.isEmpty() && target != tunnel)
                    return Action::SwitchNode;
                return state == State::Offline ? Action::Retry : Action::Disconnect;
            }
            if (selected && !ready)
                return Action::Unavailable;
            if (!ordinary.isEmpty())
            {
                if (selected && !target.isEmpty())
                    return Action::SwitchToTun;
                return target.isEmpty() || target == ordinary ? Action::Disconnect : Action::SwitchNode;
            }
            return target.isEmpty() ? Action::Unavailable : Action::Connect;
        }
    };
}
