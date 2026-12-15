package watch

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Alerts turn the board into messages for people who are not looking at it:
// one when a problem appears, one when it is gone. The board already waits for
// a problem to be seen more than once; here the rules are about people:
//
//   - a problem is announced once, however long it lasts (a standing one that
//     moves off the board is still open, not fixed);
//   - "resolved" is sent only after the problem has stayed away for Settle, so
//     a flapping alarm does not page twice a minute;
//   - after a start, nothing is called resolved until the monitor has had
//     Warmup to see everything again, so a restart does not announce a fix;
//   - in quiet hours warnings wait (and are dropped if they clear before the
//     morning); critical problems are sent at once;
//   - below MinSeverity nothing is sent.

// AlertPolicy is what the person chose.
type AlertPolicy struct {
	MinSeverity Severity // "" or warn: everything on the board; crit: critical only
	QuietFrom   string   // "22:00"; empty or equal to QuietTo: no quiet hours
	QuietTo     string   // "07:00"
	Settle      time.Duration
	Warmup      time.Duration
	Loc         *time.Location // quiet hours are in this zone; nil: local time
}

// ParseClock reads "HH:MM" as minutes after midnight.
func ParseClock(s string) (int, error) {
	h, m, ok := strings.Cut(strings.TrimSpace(s), ":")
	hh, err1 := strconv.Atoi(h)
	mm, err2 := strconv.Atoi(m)
	if !ok || err1 != nil || err2 != nil || hh < 0 || hh > 23 || mm < 0 || mm > 59 {
		return 0, fmt.Errorf("a time of day is written as HH:MM, for example 22:00")
	}
	return hh*60 + mm, nil
}

// Quiet says whether t falls in the quiet hours. The span may cross midnight.
func (p AlertPolicy) Quiet(t time.Time) bool {
	from, err1 := ParseClock(p.QuietFrom)
	to, err2 := ParseClock(p.QuietTo)
	if err1 != nil || err2 != nil || from == to {
		return false
	}
	if p.Loc != nil {
		t = t.In(p.Loc)
	}
	now := t.Hour()*60 + t.Minute()
	if from < to {
		return now >= from && now < to
	}
	return now >= from || now < to
}

func (p AlertPolicy) wants(s Severity) bool {
	return p.MinSeverity != SevCrit || s == SevCrit
}

// OpenAlert is a problem someone was told about and not yet told is over.
type OpenAlert struct {
	Title    string    `json:"title"`
	Resource string    `json:"resource,omitempty"`
	Severity Severity  `json:"severity"`
	Since    time.Time `json:"since"`
	Sent     time.Time `json:"sent"`
	Gone     time.Time `json:"gone,omitempty"` // when it left the board; zero while it is there
}

// AlertState is kept between runs so a restart does not repeat itself.
type AlertState struct {
	Open map[string]*OpenAlert `json:"open"`
}

// Alert is one message to send.
type Alert struct {
	Type     string // opened | resolved
	Key      string
	Title    string
	Severity Severity
	Resource string // the resource's name
	Kind     string // what the resource is
	Region   string
	Detail   string
	Link     string
	Since    time.Time
	Lasted   time.Duration // for resolved
}

// Alerter remembers what was announced. It is not safe for concurrent use.
type Alerter struct {
	Policy  AlertPolicy
	State   AlertState
	started time.Time
}

func (a *Alerter) settle() time.Duration {
	if a.Policy.Settle > 0 {
		return a.Policy.Settle
	}
	return 10 * time.Minute
}

func (a *Alerter) warmup() time.Duration {
	if a.Policy.Warmup > 0 {
		return a.Policy.Warmup
	}
	return 20 * time.Minute
}

// Step compares the board with what was announced and returns what to send.
// The alerts count as sent; if sending fails, hand them to Unsend.
func (a *Alerter) Step(snap Snapshot, now time.Time) []Alert {
	if a.State.Open == nil {
		a.State.Open = map[string]*OpenAlert{}
	}
	if a.started.IsZero() {
		a.started = now
	}
	quiet := a.Policy.Quiet(now)

	type seen struct {
		sig  Signal
		node NodeView
	}
	present := map[string]seen{}
	for _, in := range snap.Incidents {
		for _, n := range in.Nodes {
			for _, s := range n.Signals {
				if s.Key != "" {
					present[s.Key] = seen{s, n}
				}
			}
		}
	}
	standing := map[string]bool{}
	for _, k := range snap.SuppressedKeys {
		standing[k] = true
	}
	for _, g := range snap.Chronic {
		for _, it := range g.Items {
			if it.Key != "" {
				standing[it.Key] = true
			}
		}
	}

	var out []Alert
	keys := make([]string, 0, len(present))
	for k := range present {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		p := present[k]
		s := p.sig
		if o := a.State.Open[k]; o != nil {
			o.Gone = time.Time{}
			if s.Severity == SevCrit && o.Severity != SevCrit && a.Policy.wants(SevCrit) {
				// it got worse: that is news
				o.Severity, o.Sent = SevCrit, now
				out = append(out, alertOf("opened", s, p.node))
			}
			continue
		}
		if !a.Policy.wants(s.Severity) || (quiet && s.Severity != SevCrit) {
			continue // not wanted, or it waits for the morning
		}
		a.State.Open[k] = &OpenAlert{Title: s.Title, Resource: p.node.Name, Severity: s.Severity, Since: s.Since, Sent: now}
		out = append(out, alertOf("opened", s, p.node))
	}

	open := make([]string, 0, len(a.State.Open))
	for k := range a.State.Open {
		open = append(open, k)
	}
	sort.Strings(open)
	for _, k := range open {
		o := a.State.Open[k]
		if _, here := present[k]; here {
			continue
		}
		if standing[k] {
			o.Gone = time.Time{} // still wrong, only no longer new
			continue
		}
		if o.Gone.IsZero() {
			o.Gone = now
		}
		if now.Sub(o.Gone) < a.settle() || now.Sub(a.started) < a.warmup() {
			continue
		}
		if quiet && o.Severity != SevCrit {
			continue // good news can wait for the morning too
		}
		out = append(out, Alert{Type: "resolved", Key: k, Title: o.Title, Severity: o.Severity, Resource: o.Resource, Since: o.Since, Lasted: o.Gone.Sub(o.Since)})
		delete(a.State.Open, k)
	}
	return out
}

// Unsend puts back alerts that could not be delivered, so the next Step
// tries again.
func (a *Alerter) Unsend(alerts []Alert, now time.Time) {
	for _, al := range alerts {
		switch al.Type {
		case "opened":
			delete(a.State.Open, al.Key) // announced again while it is there
		case "resolved":
			a.State.Open[al.Key] = &OpenAlert{Title: al.Title, Resource: al.Resource, Severity: al.Severity, Since: al.Since, Sent: now, Gone: al.Since.Add(al.Lasted)}
		}
	}
}

func alertOf(typ string, s Signal, n NodeView) Alert {
	al := Alert{Type: typ, Key: s.Key, Title: s.Title, Severity: s.Severity, Resource: n.Name, Kind: n.Kind, Region: n.Region, Link: s.Link, Since: s.Since}
	if len(s.Evidence) > 0 {
		al.Detail = s.Evidence[0]
	}
	return al
}
