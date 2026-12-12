package tun

import (
	"fmt"
	"time"
)

const logCapacity = 500

// Events contain service-generated descriptions only. Never include an
// outbound profile, a request URL, or the raw output of a system command.
type Event struct {
	Sequence uint64 `json:"seq"`
	At       int64  `json:"at"`
	Level    string `json:"level"`
	Text     string `json:"text"`
	Millis   int64  `json:"ms,omitempty"`
}

type Traffic struct {
	Sequence uint64 `json:"seq"`
	Upload   uint64 `json:"upload"`
	Download uint64 `json:"download"`
	UpRate   uint64 `json:"upRate"`
	DownRate uint64 `json:"downRate"`
}

type Monitor struct {
	Stream  string    `json:"stream"`
	Events  []Event   `json:"events,omitempty"`
	More    bool      `json:"more,omitempty"`
	Traffic *Traffic  `json:"traffic,omitempty"`
	Recent  []Traffic `json:"recent,omitempty"`
}

type history struct {
	stream     string
	events     [logCapacity]Event
	seq        uint64
	stageStart time.Time
	traffic    *Traffic
	lastSample time.Time
	recent     []Traffic
}

func (h *history) append(level, text string, elapsed time.Duration) {
	if text == "" {
		return
	}
	h.seq++
	h.events[(h.seq-1)%logCapacity] = Event{h.seq, time.Now().UnixMilli(), level, text, elapsed.Milliseconds()}
}

// The service and GUI use a bounded newline protocol. A new GUI drains the
// ring in pages. A restarted daemon always has a new stream ID.
func (s *Session) snapshot(request Request) (Status, Monitor) {
	stream, after := request.Stream, request.After
	s.statusLock.RLock()
	defer s.statusLock.RUnlock()
	h := &s.history
	if stream != h.stream || after > h.seq {
		after = 0
	}
	if h.seq-after > logCapacity {
		after = h.seq - logCapacity
	}
	end := min(h.seq, after+40)
	m := Monitor{Stream: h.stream, Traffic: h.traffic, More: end < h.seq}
	for seq := after; seq < end; seq++ {
		m.Events = append(m.Events, h.events[seq%logCapacity])
	}
	// Return missed samples after GUI suspension/restart without counting
	// a replay twice. A device recreated with the same name has a new session.
	for _, sample := range h.recent {
		if h.traffic != nil && sample.Sequence < h.traffic.Sequence && (request.SessionID != s.status.SessionID || sample.Sequence > request.AfterSample) {
			m.Recent = append(m.Recent, sample)
		}
	}
	return s.status, m
}

func (s *Session) stage(text string) {
	s.statusLock.Lock()
	defer s.statusLock.Unlock()
	now := time.Now()
	if s.status.Stage != "" {
		s.history.append("debug", s.status.Stage+"完成", now.Sub(s.history.stageStart))
	}
	s.history.stageStart = now
	s.status.Stage = text
	s.history.append("info", text, 0)
}

func (s *Session) event(level, text string) {
	s.statusLock.Lock()
	defer s.statusLock.Unlock()
	s.history.append(level, text, 0)
}

type trafficReader interface {
	TrafficCounters() (upload, download uint64, err error)
}

// Access to the selected device is serialized with Start and Stop. Polling
// remains responsive even when network setup holds the operations lock.
func (s *Session) sampleTraffic() {
	if !s.operations.TryLock() {
		return
	}
	defer s.operations.Unlock()
	if s.Status().State == Connected {
		s.readTraffic()
	}
}

func (s *Session) readTraffic() {
	reader, ok := s.platform.(trafficReader)
	if !ok {
		return
	}
	up, down, err := reader.TrafficCounters()
	s.statusLock.Lock()
	defer s.statusLock.Unlock()
	h := &s.history
	if err != nil {
		if h.traffic != nil || h.lastSample.IsZero() {
			h.append("warning", "无法读取 utun 流量计数", 0)
		}
		h.traffic = nil
		h.recent = nil
		h.lastSample = time.Now()
		return
	}
	h.sample(time.Now(), up, down)
}

func (h *history) sample(now time.Time, up, down uint64) {
	t := &Traffic{Sequence: 1, Upload: up, Download: down}
	if prev := h.traffic; prev != nil {
		t.Sequence = prev.Sequence + 1
		seconds := now.Sub(h.lastSample).Seconds()
		if seconds > 0 && up >= prev.Upload && down >= prev.Download {
			t.UpRate = uint64(float64(up-prev.Upload) / seconds)
			t.DownRate = uint64(float64(down-prev.Download) / seconds)
		}
	}
	h.lastSample = now
	h.traffic = t
	if len(h.recent) == 60 {
		copy(h.recent, h.recent[1:])
		h.recent = h.recent[:59]
	}
	h.recent = append(h.recent, *t)
}

var stateText = map[State]string{
	Disabled:         "TUN 已关闭，网络设置已恢复",
	Enabling:         "正在核验网络保护",
	AwaitingHandover: "网络保护已就绪，等待普通代理交接",
	Connecting:       "正在建立隧道",
	Connected:        "TUN 已连接，路由与 DNS 校验通过",
	Disabling:        "正在关闭隧道并恢复网络",
	Unverified:       "网络保护状态待核验",
	Offline:          "隧道离线，网络保护仍在运行",
}

func (s *Session) recordTransition(status Status) {
	h := &s.history
	now := time.Now()
	elapsed := time.Duration(0)
	if !h.stageStart.IsZero() && (s.status.Stage != "" || s.status.State == Enabling || s.status.State == Disabling) {
		elapsed = now.Sub(h.stageStart)
	}
	if status.State == Connected && s.status.Stage != "" {
		h.append("debug", s.status.Stage+"完成", elapsed)
	}
	level, text := "info", stateText[status.State]
	if status.Message != "" {
		level, text = "warning", status.Message
		if status.DisableRequested {
			text = "网络恢复待重试 · " + text
		}
	}
	if status.RetryAt > 0 {
		text += fmt.Sprintf("，%d 秒后重试", s.retryDelay/time.Second)
	}
	h.append(level, text, elapsed)
	h.stageStart = now
	if status.State != Connected {
		h.traffic = nil
		h.recent = nil
		h.lastSample = time.Time{}
	}
}
