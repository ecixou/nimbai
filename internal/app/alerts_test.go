package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"nimbai/internal/notify"
	"nimbai/internal/settings"
	"nimbai/internal/watch"
)

type board struct{ snap watch.Snapshot }

func (b *board) Snapshot() watch.Snapshot { return b.snap }

func problems(n int, sev watch.Severity) watch.Snapshot {
	snap := watch.Snapshot{UpdatedAt: time.Now(), Account: "123456789012"}
	for i := 0; i < n; i++ {
		s := watch.Signal{Key: fmt.Sprintf("alarm|cpu|i-%d", i), Title: "CPU above 90%", Severity: sev, Since: time.Now()}
		snap.Incidents = append(snap.Incidents, watch.Incident{Nodes: []watch.NodeView{{Name: fmt.Sprintf("web-%d", i), Kind: "EC2 instance", Signals: []watch.Signal{s}}}})
	}
	return snap
}

func TestMonitorProblemsReachTheWebhookOnce(t *testing.T) {
	s, base, call := setupServer(t, Hooks{})
	var sent []notify.Event
	down := false
	s.cfg.Notify = func(ctx context.Context, url, key string, e notify.Event) error {
		if url != "https://hooks.example.com/x" || key != "k" {
			t.Errorf("sent to %q with key %q", url, key)
		}
		if down {
			return errors.New("503")
		}
		sent = append(sent, e)
		return nil
	}
	b := &board{snap: problems(1, watch.SevWarn)}
	s.mons.add(&monitor{Spec: MonitorSpec{Kind: "aws", Name: "lab"}, Src: b})
	now := time.Now()

	// no webhook yet: nothing happens
	s.alertRound(context.Background(), now)
	if len(sent) != 0 {
		t.Fatal("sent without a webhook")
	}
	if code, m := call("PUT", "/api/setup/webhook", `{"url":"https://hooks.example.com/x","signing":"k","quiet_from":"22:00"}`); code != 400 {
		t.Fatalf("half quiet hours accepted: %v", m)
	}
	if code, m := call("PUT", "/api/setup/webhook", `{"url":"https://hooks.example.com/x","signing":"k","min_severity":"info"}`); code != 400 {
		t.Fatalf("unknown severity accepted: %v", m)
	}
	if code, m := call("PUT", "/api/setup/webhook", `{"url":"https://hooks.example.com/x","signing":"k"}`); code != 200 {
		t.Fatalf("save: %v", m)
	}

	s.alertRound(context.Background(), now)
	s.alertRound(context.Background(), now.Add(30*time.Second))
	if len(sent) != 1 || sent[0].Type != "incident.opened" || sent[0].Resource != "web-0, EC2 instance" || sent[0].Profile != "lab" {
		t.Fatalf("sent %+v", sent)
	}
	if _, err := os.Stat(s.alertsFile()); err != nil {
		t.Fatal("the state is not kept:", err)
	}
	_, m := call("GET", "/api/setup", "")
	if h := m["webhook"].(map[string]any); h["open"] != float64(1) || h["last_sent"] == nil {
		t.Errorf("status: %v", h)
	}

	// a restarted Nimbai remembers it was said
	s2, err := New(Config{Base: base, Store: settings.NewStore(base), Token: "tok", Notify: s.cfg.Notify})
	if err != nil {
		t.Fatal(err)
	}
	s2.mons.add(&monitor{Spec: MonitorSpec{Kind: "aws", Name: "lab"}, Src: b})
	s2.alertRound(context.Background(), now.Add(time.Minute))
	if len(sent) != 1 {
		t.Fatalf("repeated after a restart: %+v", sent[1:])
	}

	// many at once: one summary; a failed delivery is tried again
	b.snap = problems(6, watch.SevCrit)
	down = true
	s2.alertRound(context.Background(), now.Add(2*time.Minute))
	down = false
	s2.alertRound(context.Background(), now.Add(3*time.Minute))
	last := sent[len(sent)-1]
	// web-0 got worse and five are new: one summary of six
	if len(sent) != 2 || last.Title != "6 new problems" || last.Severity != "crit" ||
		!strings.Contains(last.Detail, "web-1: CPU") || !strings.HasSuffix(last.Detail, "and 1 more") {
		t.Fatalf("sent %+v", sent)
	}
}

func TestDemoAndFailedMonitorsAreNotAnnounced(t *testing.T) {
	s, _, call := setupServer(t, Hooks{})
	n := 0
	s.cfg.Notify = func(context.Context, string, string, notify.Event) error { n++; return nil }
	call("PUT", "/api/setup/webhook", `{"url":"https://hooks.example.com/x"}`)
	s.mons.add(&monitor{Spec: MonitorSpec{Kind: "demo", Name: "demo"}, Src: &board{problems(2, watch.SevCrit)}})
	s.mons.add(&monitor{Spec: MonitorSpec{Kind: "aws", Name: "x"}, Src: failed{MonitorSpec{Kind: "aws", Name: "x"}, "no scan"}})
	s.alertRound(context.Background(), time.Now())
	if n != 0 {
		t.Fatalf("%d sent", n)
	}
}
