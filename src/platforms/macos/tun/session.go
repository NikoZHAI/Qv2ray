package tun

import (
	"context"
	"errors"
	"sync"
	"time"
)

type State string

const (
	Disabled   State = "disabled"
	Enabling   State = "enabling"
	Connecting State = "protected-connecting"
	Connected  State = "connected"
	Offline    State = "protected-offline"
	Disabling  State = "disabling"
	Unverified State = "protection-unverified"
)

type Status struct {
	State      State  `json:"state"`
	Connection string `json:"connectionId,omitempty"`
	Group      string `json:"groupId,omitempty"`
	Message    string `json:"message,omitempty"`
}

type Selection struct {
	Connection string `json:"connectionId"`
	Group      string `json:"groupId"`
}

// Intent is persisted before any OS changes. The current boot identifier and
// installed rule ownership are maintained by the concrete journal and platform.
type Intent struct {
	Selection
	Profile          []byte
	DisableRequested bool
}

type IntentStore interface {
	Save(Intent) error
	Clear() error
}

// Platform operations must be idempotent. Start and Stop manage only the
// tunnel, resolver and routes. Arm and Release manage the independent filter.
// Arm verifies the active filter and deals with any pre-existing flow state
// before reporting success. Release verifies that our filter has been removed.
type Platform interface {
	Preflight(context.Context, Node) error
	Arm(context.Context) error
	Verify(context.Context) error
	CheckTunnel(context.Context) error
	Start(context.Context, Node, uint64) error
	Stop(context.Context) error
	Release(context.Context) error
}

type Session struct {
	operations       sync.Mutex
	statusLock       sync.RWMutex
	status           Status
	platform         Platform
	store            IntentStore
	intent           *Intent
	node             Node
	generation       uint64
	recoveryRequired bool
}

func NewSession(platform Platform, store IntentStore) *Session {
	return &Session{platform: platform, store: store, status: Status{State: Disabled}}
}

func (s *Session) Status() Status {
	s.statusLock.RLock()
	defer s.statusLock.RUnlock()
	return s.status
}

func (s *Session) setState(state State, message string) {
	status := Status{State: state, Message: message}
	if s.intent != nil {
		status.Connection, status.Group = s.intent.Connection, s.intent.Group
	}
	s.statusLock.Lock()
	s.status = status
	s.statusLock.Unlock()
}

// RequireRecovery keeps the owner able to disable protection when the helper
// owns a saved filter but cannot reconstruct its node selection.
func (s *Session) RequireRecovery(message string) {
	s.operations.Lock()
	defer s.operations.Unlock()
	s.recoveryRequired = true
	s.setState(Unverified, message)
}

func (s *Session) Preflight(ctx context.Context, profile []byte) error {
	node, err := ParseProfile(profile)
	if err != nil {
		return err
	}
	s.operations.Lock()
	defer s.operations.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.recoveryRequired {
		return errors.New("disable the previous TUN protection before selecting a connection")
	}
	return s.platform.Preflight(ctx, node)
}

// Enable accepts a new node or replaces the selected node while keeping the
// active filter. Invalid profiles leave an existing session untouched.
func (s *Session) Enable(ctx context.Context, selection Selection, profile []byte) error {
	if selection.Connection == "" || selection.Group == "" {
		return errors.New("select a connection before enabling TUN")
	}
	node, err := ParseProfile(profile)
	if err != nil {
		return err
	}
	s.operations.Lock()
	defer s.operations.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.recoveryRequired {
		return errors.New("disable the previous TUN protection before selecting a connection")
	}

	intent := Intent{Selection: selection, Profile: append([]byte(nil), profile...)}
	if err := s.store.Save(intent); err != nil {
		return errors.New("could not save the TUN recovery record")
	}
	s.intent, s.node = &intent, node
	return s.reconnect(ctx)
}

// Recover reconstructs the session for a verified current-boot record.
func (s *Session) Recover(ctx context.Context, intent Intent) error {
	s.operations.Lock()
	defer s.operations.Unlock()
	s.intent = &intent
	s.node = Node{}
	if intent.DisableRequested {
		return s.disable(ctx)
	}
	node, err := ParseProfile(intent.Profile)
	if err != nil {
		s.setState(Unverified, "Saved TUN node is invalid. Disable protection or choose a node.")
		return err
	}
	s.node = node
	return s.reconnect(ctx)
}

func (s *Session) Reconnect(ctx context.Context) error {
	s.operations.Lock()
	defer s.operations.Unlock()
	if s.intent == nil || s.intent.DisableRequested || s.node.host == "" {
		return nil
	}
	return s.reconnect(ctx)
}

// Reconcile repairs protection or reconnects after a topology change or core
// failure. It also retries an explicit disable interrupted during cleanup.
func (s *Session) Reconcile(ctx context.Context, topologyChanged bool) error {
	s.operations.Lock()
	defer s.operations.Unlock()
	if ctx.Err() != nil || s.intent == nil {
		return ctx.Err()
	}
	if s.intent.DisableRequested {
		return s.disable(ctx)
	}
	if s.node.host == "" {
		return errors.New("the saved TUN connection must be replaced")
	}
	if s.Status().State == Connected && !topologyChanged {
		if err := s.platform.Verify(ctx); err != nil {
			s.setState(Unverified, "Network protection could not be verified.")
		} else {
			if err := s.platform.CheckTunnel(ctx); err == nil {
				return nil
			}
			s.setState(Offline, "Tunnel routes or DNS changed. Reconnecting.")
		}
	}
	return s.reconnect(ctx)
}

func (s *Session) reconnect(ctx context.Context) error {
	s.generation++
	s.setState(Enabling, "")
	if err := s.platform.Arm(ctx); err != nil {
		s.setState(Unverified, "Network protection could not be verified.")
		return err
	}
	s.setState(Connecting, "")
	if err := s.platform.Stop(ctx); err != nil {
		return s.protectedFailure(ctx, "Could not clean up the previous tunnel.", err)
	}
	if err := s.platform.Start(ctx, s.node, s.generation); err != nil {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		return s.protectedFailure(cleanup, "Could not establish the tunnel.", errors.Join(err, s.platform.Stop(cleanup)))
	}
	if err := s.platform.Verify(ctx); err != nil {
		s.setState(Unverified, "Network protection could not be verified.")
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		return errors.Join(err, s.platform.Stop(cleanup))
	}
	s.setState(Connected, "")
	return nil
}

func (s *Session) protectedFailure(ctx context.Context, message string, cause error) error {
	if err := s.platform.Verify(ctx); err != nil {
		s.setState(Unverified, "Network protection could not be verified.")
		return errors.Join(cause, err)
	}
	s.setState(Offline, message)
	return cause
}

// CoreExited associates a process notification with the start that launched it.
func (s *Session) CoreExited(ctx context.Context, generation uint64) {
	s.operations.Lock()
	defer s.operations.Unlock()
	if s.intent == nil || generation != s.generation || s.Status().State != Connected {
		return
	}
	_ = s.protectedFailure(ctx, "The proxy core stopped.", s.platform.Stop(ctx))
}

// Disable is the only normal operation which releases the filter. On partial
// cleanup the intent remains available for retry, including after a restart.
func (s *Session) Disable(ctx context.Context) error {
	s.operations.Lock()
	defer s.operations.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.intent == nil && !s.recoveryRequired {
		return nil
	}
	if s.intent == nil || !s.intent.DisableRequested {
		intent := Intent{DisableRequested: true}
		if s.intent != nil {
			intent.Selection = s.intent.Selection
		}
		if err := s.store.Save(intent); err != nil {
			return errors.New("could not record the request to disable TUN")
		}
		s.intent = &intent
	}
	return s.disable(ctx)
}

// Shutdown stops this process's resources during a launchd stop or restart.
// Only Disable changes the durable intent and releases PF.
func (s *Session) Shutdown(ctx context.Context) error {
	s.operations.Lock()
	defer s.operations.Unlock()
	s.generation++
	return s.platform.Stop(ctx)
}

func (s *Session) disable(ctx context.Context) error {
	s.generation++
	s.setState(Disabling, "")
	if err := s.platform.Stop(ctx); err != nil {
		return s.protectedFailure(ctx, "Could not restore routes or DNS.", err)
	}
	if err := s.platform.Release(ctx); err != nil {
		return s.protectedFailure(ctx, "Could not release network protection.", err)
	}
	if err := s.store.Clear(); err != nil {
		s.setState(Unverified, "Protection was released, but the recovery record could not be cleared.")
		return err
	}
	s.intent = nil
	s.node = Node{}
	s.recoveryRequired = false
	s.setState(Disabled, "")
	return nil
}
