package tun

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strconv"
	"sync"
	"time"
)

type State string

const (
	Disabled         State = "disabled"
	Enabling         State = "enabling"
	AwaitingHandover State = "protected-awaiting-handover"
	Connecting       State = "protected-connecting"
	Connected        State = "connected"
	Offline          State = "protected-offline"
	Disabling        State = "disabling"
	Unverified       State = "protection-unverified"
)

type Status struct {
	Stage            string `json:"stage,omitempty"`
	SessionID        string `json:"sessionId,omitempty"`
	RetryAt          int64  `json:"retryAt,omitempty"`
	DisableRequested bool   `json:"disableRequested,omitempty"`
	State            State  `json:"state"`
	Connection       string `json:"connectionId,omitempty"`
	Group            string `json:"groupId,omitempty"`
	Message          string `json:"message,omitempty"`
	OperationID      string `json:"operationId,omitempty"`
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
	HandoverID       string `json:",omitempty"`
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
	installationCheck func() string
	history           history
	retryAttempt      int
	retryDelay        time.Duration
	retryAt           time.Time
	operations        sync.Mutex
	statusLock        sync.RWMutex
	status            Status
	platform          Platform
	store             IntentStore
	intent            *Intent
	node              Node
	generation        uint64
	recoveryRequired  bool
}

func NewSession(platform Platform, store IntentStore) *Session {
	s := &Session{platform: platform, store: store, status: Status{State: Disabled}}
	s.history.stream = strconv.FormatInt(time.Now().UnixNano(), 36)
	if source, ok := platform.(interface {
		SetReporter(func(string), func(string, string))
	}); ok {
		source.SetReporter(s.stage, s.event)
	}
	return s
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
		status.OperationID = s.intent.HandoverID
		status.DisableRequested = s.intent.DisableRequested
	}
	if state == Connected || state == Disabled {
		s.retryAttempt = 0
	}
	if state == Connected {
		status.SessionID = s.history.stream + "-" + strconv.FormatUint(s.generation, 10)
	}
	if state == Offline && !status.DisableRequested && !s.retryAt.IsZero() {
		status.RetryAt = s.retryAt.UnixMilli()
	}
	s.statusLock.Lock()
	s.recordTransition(status)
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

func (s *Session) preflight(ctx context.Context, node Node) error {
	s.event("info", "检查节点、网络保护和 Xray 配置")
	started := time.Now()
	err := s.platform.Preflight(ctx, node)
	s.statusLock.Lock()
	defer s.statusLock.Unlock()
	if err != nil {
		s.history.append("warning", "连接预检失败，保留原有设置", time.Since(started))
	} else {
		s.history.append("debug", "预检通过", time.Since(started))
	}
	return err
}

// PrepareEnable records the initial selection and verifies PF before the
// ordinary proxy is touched. Until confirmed, recovery only repairs PF.
func (s *Session) PrepareEnable(ctx context.Context, selection Selection, profile []byte) error {
	if selection.Connection == "" || selection.Group == "" {
		return errors.New("Select a connection before enabling TUN.")
	}
	node, err := ParseProfile(profile)
	if err != nil {
		s.event("warning", "节点配置未通过 TUN 兼容性检查")
		return err
	}
	s.operations.Lock()
	defer s.operations.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.intent != nil || s.recoveryRequired {
		return errors.New("A TUN session or recovery is already in progress.")
	}
	if err := s.preflight(ctx, node); err != nil {
		return err
	}
	var operation [16]byte
	if _, err := rand.Read(operation[:]); err != nil {
		return errors.New("Could not create a TUN operation identifier.")
	}
	intent := Intent{Selection: selection, Profile: append([]byte(nil), profile...), HandoverID: hex.EncodeToString(operation[:])}
	if err := s.store.Save(intent); err != nil {
		return errors.New("Could not save the TUN recovery record.")
	}
	s.intent, s.node = &intent, node
	return s.armHandover(ctx)
}

// ConfirmEnable accepts one confirmation for the exact saved operation and
// selection. A restart after this write may resume without the GUI.
func (s *Session) ConfirmEnable(ctx context.Context, selection Selection, operationID string) error {
	s.operations.Lock()
	defer s.operations.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if operationID == "" || s.intent == nil || s.intent.HandoverID != operationID ||
		s.intent.Selection != selection || s.Status().State != AwaitingHandover {
		return errors.New("The TUN handover is no longer awaiting this confirmation.")
	}
	if err := s.platform.Verify(ctx); err != nil {
		s.setState(Unverified, "无法核验网络保护，请检查后台服务和 PF 规则。")
		return err
	}
	intent := *s.intent
	intent.HandoverID = ""
	if err := s.store.Save(intent); err != nil {
		return errors.New("Could not save the TUN handover confirmation.")
	}
	s.intent = &intent
	return s.startProtected(ctx)
}

// Enable replaces the selected node after the initial handover, keeping PF
// active. Reject an invalid replacement before changing the existing intent.
func (s *Session) Enable(ctx context.Context, selection Selection, profile []byte) error {
	if selection.Connection == "" || selection.Group == "" {
		return errors.New("Select a connection before enabling TUN.")
	}
	node, err := ParseProfile(profile)
	if err != nil {
		s.event("warning", "节点配置未通过 TUN 兼容性检查")
		return err
	}
	s.operations.Lock()
	defer s.operations.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.intent == nil || s.intent.DisableRequested || s.intent.HandoverID != "" || s.recoveryRequired {
		return errors.New("Complete the initial TUN handover before changing the connection.")
	}
	if err := s.preflight(ctx, node); err != nil {
		return err
	}

	intent := Intent{Selection: selection, Profile: append([]byte(nil), profile...)}
	if err := s.store.Save(intent); err != nil {
		return errors.New("Could not save the TUN recovery record.")
	}
	s.intent, s.node = &intent, node
	s.retryAttempt = 0
	return s.reconnect(ctx)
}

func (s *Session) armHandover(ctx context.Context) error {
	s.setState(Enabling, "")
	if err := s.platform.Arm(ctx); err != nil {
		s.setState(Unverified, "无法核验网络保护，请检查后台服务和 PF 规则。")
		return err
	}
	s.setState(AwaitingHandover, "")
	return nil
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
	if intent.HandoverID != "" {
		return s.armHandover(ctx)
	}
	return s.reconnect(ctx)
}

// Retry only the saved, already handed-over node. A stale GUI request cannot
// switch nodes, interrupt a successful reconnect or re-enable after disable.
func (s *Session) Retry(ctx context.Context, selection Selection) error {
	s.operations.Lock()
	defer s.operations.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.intent == nil || s.intent.DisableRequested || s.intent.HandoverID != "" ||
		s.intent.Selection != selection || s.Status().State != Offline {
		return errors.New("刷新状态后再重试当前隧道")
	}
	s.event("info", "手动重试连接")
	s.retryAttempt = 0
	return s.reconnect(ctx)
}

func (s *Session) Reconnect(ctx context.Context) error {
	s.operations.Lock()
	defer s.operations.Unlock()
	if s.intent == nil || s.intent.DisableRequested || s.node.host == "" {
		return nil
	}
	if s.intent.HandoverID != "" {
		return s.armHandover(ctx)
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
	if s.intent.HandoverID != "" {
		if s.Status().State == AwaitingHandover && !topologyChanged && s.platform.Verify(ctx) == nil {
			return nil
		}
		return s.armHandover(ctx)
	}
	if topologyChanged {
		s.event("info", "网络变化或系统唤醒，重新检查出口")
		s.retryAttempt = 0
	} else if s.Status().State == Offline && time.Now().Before(s.retryAt) {
		if err := s.platform.Verify(ctx); err == nil {
			return nil
		}
		s.setState(Unverified, "网络保护需要重新核验")
	}
	if s.Status().State == Connected && !topologyChanged {
		if err := s.platform.Verify(ctx); err != nil {
			s.setState(Unverified, "无法核验网络保护，请检查后台服务和 PF 规则。")
		} else {
			if err := s.platform.CheckTunnel(ctx); err == nil {
				return nil
			}
			s.event("warning", "隧道、路由或 DNS 状态变化，正在重连")
		}
	}
	return s.reconnect(ctx)
}

func (s *Session) reconnect(ctx context.Context) error {
	s.retryAt = time.Time{}
	s.setState(Enabling, "")
	if err := s.platform.Arm(ctx); err != nil {
		s.setState(Unverified, "无法核验网络保护，请检查后台服务和 PF 规则。")
		return err
	}
	return s.startProtected(ctx)
}

// tunnelStartError carries a user-visible stage separately from system command
// output, which may contain endpoint addresses and other private settings.
type tunnelStartError struct {
	stage string
	cause error
}

func (e *tunnelStartError) Error() string { return e.stage + ": " + e.cause.Error() }
func (e *tunnelStartError) Unwrap() error { return e.cause }

func (s *Session) startProtected(ctx context.Context) error {
	s.generation++
	s.setState(Connecting, "")
	s.stage("清理旧隧道")
	if err := s.platform.Stop(ctx); err != nil {
		return s.protectedFailure(ctx, "未能清理旧隧道。", err)
	}
	if err := s.platform.Start(ctx, s.node, s.generation); err != nil {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		message := "TUN 启动失败，请查看连接日志。"
		var step *tunnelStartError
		if errors.As(err, &step) {
			message = "TUN 启动失败：" + step.stage
		}
		if errors.Is(err, context.DeadlineExceeded) {
			message += "（超时）"
		}
		return s.protectedFailure(cleanup, message, errors.Join(err, s.platform.Stop(cleanup)))
	}
	if err := s.platform.Verify(ctx); err != nil {
		s.setState(Unverified, "无法核验网络保护，请检查后台服务和 PF 规则。")
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		return errors.Join(err, s.platform.Stop(cleanup))
	}
	s.retryAt = time.Time{}
	s.setState(Connected, "")
	s.readTraffic()
	return nil
}

func (s *Session) protectedFailure(ctx context.Context, message string, cause error) error {
	if err := s.platform.Verify(ctx); err != nil {
		s.event("warning", message)
		s.setState(Unverified, "无法核验网络保护，请检查后台服务和 PF 规则。")
		return errors.Join(cause, err)
	}
	if s.intent != nil && !s.intent.DisableRequested {
		delays := [...]time.Duration{2 * time.Second, 5 * time.Second, 10 * time.Second, 30 * time.Second}
		s.retryDelay = delays[min(s.retryAttempt, len(delays)-1)]
		s.retryAttempt++
		s.retryAt = time.Now().Add(s.retryDelay)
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
	_ = s.protectedFailure(ctx, "Xray 意外退出。", s.platform.Stop(ctx))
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
	s.retryAt = time.Time{}
	s.setState(Disabling, "")
	s.stage("恢复系统 DNS、停止核心并清理隧道路由")
	if err := s.platform.Stop(ctx); err != nil {
		return s.protectedFailure(ctx, "路由或 DNS 仍在恢复中。", err)
	}
	s.stage("解除并核验网络保护")
	if err := s.platform.Release(ctx); err != nil {
		return s.protectedFailure(ctx, "网络保护尚未解除。", err)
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

// SetInstallationCheck supplies read-only host readiness before serving clients.
func (s *Session) SetInstallationCheck(check func() string) { s.installationCheck = check }
