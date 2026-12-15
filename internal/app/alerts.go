package app

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"nimbai/internal/notify"
	"nimbai/internal/settings"
	"nimbai/internal/watch"
)

// Notifications: what the monitors find goes to the webhook from Settings.
// The rules (once per problem, resolved only when it stays away, quiet hours)
// are in watch.Alerter; this side delivers and remembers.

// manyAtOnce is how many problems of one kind (opened or resolved) are sent
// one by one; more than that in one round become a single summary, so a
// region going dark does not post forty messages.
const manyAtOnce = 3

type alertBook struct {
	mu       sync.Mutex
	loaded   bool
	by       map[string]*watch.Alerter // by monitor id
	lastSent time.Time
	lastErr  string
}

func (s *Server) alertsFile() string { return filepath.Join(s.cfg.Base, "alerts.json") }

func (s *Server) loadAlerts() {
	b := s.alerts
	if b.loaded {
		return
	}
	b.loaded, b.by = true, map[string]*watch.Alerter{}
	raw, err := os.ReadFile(s.alertsFile())
	if err != nil {
		return
	}
	var saved map[string]watch.AlertState
	if json.Unmarshal(raw, &saved) != nil {
		return
	}
	for id, st := range saved {
		b.by[id] = &watch.Alerter{State: st}
	}
}

func (s *Server) saveAlerts() {
	out := map[string]watch.AlertState{}
	for id, a := range s.alerts.by {
		out[id] = a.State
	}
	raw, _ := json.MarshalIndent(out, "", "  ")
	_ = os.MkdirAll(s.cfg.Base, 0o700)
	tmp := s.alertsFile() + ".tmp"
	if os.WriteFile(tmp, raw, 0o600) == nil {
		_ = os.Rename(tmp, s.alertsFile())
	}
}

// RunAlerts checks the monitors every interval until ctx ends.
func (s *Server) RunAlerts(ctx context.Context, every time.Duration) {
	if every <= 0 {
		every = 30 * time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.alertRound(ctx, time.Now())
		}
	}
}

func policyOf(w settings.Webhook) watch.AlertPolicy {
	p := watch.AlertPolicy{QuietFrom: w.QuietFrom, QuietTo: w.QuietTo}
	if w.MinSeverity == string(watch.SevCrit) {
		p.MinSeverity = watch.SevCrit
	}
	return p
}

// alertRound compares every monitor's board with what was sent and sends the
// difference. Without a webhook it does nothing: when one is set later, what
// is wrong at that moment is announced then.
func (s *Server) alertRound(ctx context.Context, now time.Time) {
	st, err := s.cfg.Store.Load()
	if err != nil || st.Webhook.URLRef == "" {
		return
	}
	b := s.alerts
	b.mu.Lock()
	defer b.mu.Unlock()
	s.loadAlerts()

	url, err := s.cfg.Store.Resolve(st.Webhook.URLRef)
	if err != nil {
		b.lastErr = err.Error()
		return
	}
	sig := ""
	if st.Webhook.SigningRef != "" {
		if sig, err = s.cfg.Store.Resolve(st.Webhook.SigningRef); err != nil {
			b.lastErr = err.Error()
			return
		}
	}
	send := s.cfg.Notify
	if send == nil {
		send = notify.Sender{}.Send
	}
	policy := policyOf(st.Webhook)

	changed := false
	running := map[string]bool{}
	for _, m := range s.mons.all() {
		if _, dead := m.Src.(failed); dead || m.Spec.Kind == "demo" {
			continue
		}
		id := m.Spec.ID()
		running[id] = true
		snap := m.Src.Snapshot()
		if snap.UpdatedAt.IsZero() {
			continue // it has not looked yet
		}
		a := b.by[id]
		if a == nil {
			a = &watch.Alerter{}
			b.by[id] = a
		}
		a.Policy = policy
		alerts := a.Step(snap, now)
		if len(alerts) == 0 {
			continue
		}
		changed = true
		evs, parts := eventsOf(alerts, snap, m.Spec.Name)
		for i, e := range evs {
			cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			err := send(cctx, url, sig, e)
			cancel()
			if err != nil {
				b.lastErr = err.Error()
				for _, rest := range parts[i:] {
					a.Unsend(rest, now)
				}
				break
			}
			b.lastSent, b.lastErr = now, ""
		}
	}
	for id := range b.by {
		if !running[id] {
			delete(b.by, id) // no longer watched: nothing more will be said about it
			changed = true
		}
	}
	if changed {
		s.saveAlerts()
	}
}

// eventsOf turns alerts into messages: one each, or a summary per kind when
// there are many. parts[i] are the alerts behind evs[i].
func eventsOf(alerts []watch.Alert, snap watch.Snapshot, profile string) (evs []notify.Event, parts [][]watch.Alert) {
	var opened, resolved []watch.Alert
	for _, a := range alerts {
		if a.Type == "resolved" {
			resolved = append(resolved, a)
		} else {
			opened = append(opened, a)
		}
	}
	base := notify.Event{Account: snap.Account, Profile: profile}
	for _, group := range []struct {
		typ   string
		list  []watch.Alert
		words string
	}{{"incident.opened", opened, "new problems"}, {"incident.resolved", resolved, "problems resolved"}} {
		if len(group.list) == 0 {
			continue
		}
		if len(group.list) > manyAtOnce {
			e := base
			e.Type, e.Title = group.typ, fmt.Sprintf("%d %s", len(group.list), group.words)
			var names []string
			for i, a := range group.list {
				if a.Severity == watch.SevCrit {
					e.Severity = string(watch.SevCrit)
				}
				if i < 5 {
					names = append(names, a.Resource+": "+a.Title)
				}
			}
			if e.Severity == "" {
				e.Severity = string(watch.SevWarn)
			}
			if n := len(group.list) - len(names); n > 0 {
				names = append(names, fmt.Sprintf("and %d more", n))
			}
			e.Detail = strings.Join(names, "; ")
			evs, parts = append(evs, e), append(parts, group.list)
			continue
		}
		for _, a := range group.list {
			e := base
			e.Type, e.Key, e.Title, e.Severity, e.Since = group.typ, a.Key, a.Title, string(a.Severity), a.Since
			e.Resource, e.Region, e.Detail, e.Link = a.Resource, a.Region, a.Detail, a.Link
			if a.Kind != "" && a.Resource != "" {
				e.Resource = a.Resource + ", " + a.Kind
			}
			if a.Type == "resolved" && a.Lasted > 0 {
				e.Title += ", lasted " + lasted(a.Lasted)
			}
			evs, parts = append(evs, e), append(parts, []watch.Alert{a})
		}
	}
	return evs, parts
}

func lasted(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "under a minute"
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh%02dm", int(d.Hours()), int(d.Minutes())%60)
	}
	return fmt.Sprintf("%d days", int(d.Hours()/24))
}

// alertStatus is what Settings shows under the webhook.
func (s *Server) alertStatus() (lastSent time.Time, lastErr string, open int) {
	b := s.alerts
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, a := range b.by {
		open += len(a.State.Open)
	}
	return b.lastSent, b.lastErr, open
}
