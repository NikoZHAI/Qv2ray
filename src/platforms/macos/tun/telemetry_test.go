package tun

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

type measuredPlatform struct {
	recordedPlatform
	up, down  uint64
	readError error
}

func (p *measuredPlatform) TrafficCounters() (uint64, uint64, error) {
	return p.up, p.down, p.readError
}

func TestSessionSamplesAndSwitch(t *testing.T) {
	ctx := context.Background()
	p := &measuredPlatform{up: 200, down: 800}
	session := NewSession(p, &recordedStore{platform: &p.recordedPlatform})
	if err := enableTestSession(ctx, session); err != nil {
		t.Fatal(err)
	}
	first, monitor := session.snapshot(Request{})
	if first.SessionID == "" || monitor.Traffic == nil || monitor.Traffic.Download != 800 {
		t.Fatal("no initial sample")
	}
	p.up += 100
	p.down += 50
	session.sampleTraffic()
	_, second := session.snapshot(Request{Stream: monitor.Stream})
	if second.Traffic.Sequence != 2 || second.Traffic.Upload != 300 || monitor.Traffic.Upload != 200 {
		t.Fatal("mutable sample or incorrect totals")
	}
	p.readError = errors.New("temporary")
	session.sampleTraffic()
	if _, m := session.snapshot(Request{}); m.Traffic != nil {
		t.Fatal("stale sample after read error")
	}
	p.readError = nil
	p.up, p.down = 11, 58
	if err := session.Enable(ctx, Selection{Connection: "two", Group: "group"}, []byte(testProfile)); err != nil {
		t.Fatal(err)
	}
	next, m := session.snapshot(Request{})
	if next.SessionID == first.SessionID || m.Traffic.Sequence != 1 || m.Traffic.Upload != 11 || m.Traffic.UpRate != 0 {
		t.Fatal("new tunnel inherited old session counters")
	}
	if err := session.Disable(ctx); err != nil {
		t.Fatal(err)
	}
	if status, m := session.snapshot(Request{}); status.SessionID != "" || m.Traffic != nil {
		t.Fatal("traffic survived disable")
	}
}

func TestCounterDeltaUsesElapsedTime(t *testing.T) {
	var h history
	start := time.Now()
	h.sample(start, 1<<34, 1<<36)
	h.sample(start.Add(1500*time.Millisecond), (1<<34)+1500, (1<<36)+6000)
	if h.traffic.UpRate != 1000 || h.traffic.DownRate != 4000 {
		t.Fatal("time normalization or direction incorrect")
	}
	h.sample(start.Add(2*time.Second), 3, 4)
	if h.traffic.UpRate != 0 || h.traffic.DownRate != 0 {
		t.Fatal("counter reset caused an unsigned rate spike")
	}
}

func TestEventPagesAndRedaction(t *testing.T) {
	p := &recordedPlatform{}
	s := NewSession(p, &recordedStore{platform: p})
	for i := 0; i < 650; i++ {
		s.event("info", fmt.Sprint(i))
	}
	out := &coreDiagnostics{report: s.event}
	for i := 0; i < 2; i++ {
		_, _ = out.Write([]byte("[Error] connection refused token=secret.example"))
	}
	_, m := s.snapshot(Request{Stream: "stale", After: 999})
	if len(m.Events) != 40 || m.Events[0].Sequence != 152 || !m.More {
		t.Fatal("unexpected first page")
	}
	count := 0
	for {
		b, e := json.Marshal(m)
		if e != nil || len(b) > maxRequestBytes || strings.Contains(string(b), "secret.example") {
			t.Fatal("unsafe page")
		}
		count += len(m.Events)
		if !m.More {
			break
		}
		_, m = s.snapshot(Request{Stream: m.Stream, After: m.Events[len(m.Events)-1].Sequence})
	}
	if count != 500 || m.Events[len(m.Events)-1].Text != "Xray 连接被拒绝" {
		t.Fatal("truncated history or missing error")
	}
	if _, next := s.snapshot(Request{Stream: m.Stream, After: 651}); len(next.Events) > 0 {
		t.Fatal("duplicate events")
	}
}

func TestRetryDelayAndManualRetry(t *testing.T) {
	ctx := context.Background()
	p := &recordedPlatform{fail: "start"}
	s := NewSession(p, &recordedStore{platform: p})
	if enableTestSession(ctx, s) == nil {
		t.Fatal("expected startup failure")
	}
	for _, delay := range []int{2, 5, 10, 30, 30} {
		if s.retryDelay != time.Duration(delay)*time.Second || s.Status().RetryAt == 0 {
			t.Fatalf("wrong delay %v", s.retryDelay)
		}
		p.calls = nil
		if err := s.Reconcile(ctx, false); err != nil {
			t.Fatal(err)
		}
		expectCalls(t, p, "verify")
		s.retryAt = time.Now().Add(-time.Second)
		if s.Reconcile(ctx, false) == nil {
			t.Fatal("expected retry")
		}
	}
	p.fail = ""
	if s.Retry(ctx, Selection{Connection: "stale", Group: "group"}) == nil {
		t.Fatal("accepted wrong selection")
	}
	if err := s.Retry(ctx, testSelection); err != nil {
		t.Fatal(err)
	}
	if s.Status().State != Connected || s.Status().RetryAt != 0 || s.retryAttempt != 0 {
		t.Fatal("stale backoff after success")
	}
	if s.Retry(ctx, testSelection) == nil {
		t.Fatal("replayed retry")
	}
	s.CoreExited(ctx, p.generation)
	if s.retryDelay != 2*time.Second {
		t.Fatal("core failure should restart the backoff")
	}
	if err := s.Disable(ctx); err != nil {
		t.Fatal(err)
	}
	p.calls = nil
	if err := s.Reconcile(ctx, true); err != nil {
		t.Fatal(err)
	}
	if s.Retry(ctx, testSelection) == nil {
		t.Fatal("retry rearmed disabled session")
	}
	expectCalls(t, p)
}

func TestConcurrentStatusAndEventSampling(t *testing.T) {
	ctx := context.Background()
	p := &measuredPlatform{}
	s := NewSession(p, &recordedStore{platform: &p.recordedPlatform})
	if err := enableTestSession(ctx, s); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				s.event("debug", "time")
				s.sampleTraffic()
				s.snapshot(Request{})
			}
		}()
	}
	for i := 0; i < 20; i++ {
		if err := s.Disable(ctx); err != nil {
			t.Fatal(err)
		}
		if err := enableTestSession(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	wg.Wait()
}

func TestReplayLastMinuteForReopenedGUI(t *testing.T) {
	s := NewSession(&recordedPlatform{}, nil)
	s.status.SessionID = "connection"
	start := time.Now()
	for i := 0; i < 82; i++ {
		s.history.sample(start.Add(time.Duration(i)*time.Second), uint64(i), uint64(i*2))
	}
	_, m := s.snapshot(Request{})
	if len(m.Recent) != 59 || m.Recent[0].Sequence != 23 || m.Traffic.Sequence != 82 {
		t.Fatal("incomplete or unbounded history")
	}
	_, m = s.snapshot(Request{SessionID: "connection", AfterSample: 79})
	if len(m.Recent) != 2 || m.Recent[0].Sequence != 80 {
		t.Fatal("incorrect delta")
	}
	_, m = s.snapshot(Request{SessionID: "connection", AfterSample: 82})
	if len(m.Recent) != 0 {
		t.Fatal("duplicate samples")
	}
	_, m = s.snapshot(Request{SessionID: "older", AfterSample: 82})
	if len(m.Recent) != 59 {
		t.Fatal("cursor from old device accepted")
	}
}
