package watch

import (
	"testing"
	"time"
)

func board(sigs ...Signal) Snapshot {
	var in []Incident
	for _, s := range sigs {
		in = append(in, Incident{Nodes: []NodeView{{ID: s.NodeID, Name: "db-1", Signals: []Signal{s}}}})
	}
	return Snapshot{Incidents: in}
}

func sig(key string, sev Severity) Signal {
	return Signal{Key: key, Title: "CPU high", Severity: sev, NodeID: "n1", Since: a0, Evidence: []string{"95%"}}
}

var a0 = time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

func types(a []Alert) string {
	s := ""
	for _, x := range a {
		s += x.Type + ":" + x.Key + " "
	}
	return s
}

func TestAlertOnceThenResolvedAfterSettle(t *testing.T) {
	a := &Alerter{Policy: AlertPolicy{Settle: 10 * time.Minute, Warmup: time.Minute}}
	if got := types(a.Step(board(sig("k", SevWarn)), a0)); got != "opened:k " {
		t.Fatalf("first sight: %q", got)
	}
	for i := 1; i < 5; i++ {
		if got := a.Step(board(sig("k", SevWarn)), a0.Add(time.Duration(i)*time.Minute)); len(got) != 0 {
			t.Fatalf("announced twice: %v", types(got))
		}
	}
	// gone, back within the settle time: nothing at all
	a.Step(board(), a0.Add(6*time.Minute))
	if got := a.Step(board(sig("k", SevWarn)), a0.Add(9*time.Minute)); len(got) != 0 {
		t.Fatalf("a flap was announced: %v", types(got))
	}
	a.Step(board(), a0.Add(10*time.Minute))
	if got := a.Step(board(), a0.Add(15*time.Minute)); len(got) != 0 {
		t.Fatalf("resolved too early: %v", types(got))
	}
	got := a.Step(board(), a0.Add(21*time.Minute))
	if types(got) != "resolved:k " || got[0].Resource != "db-1" {
		t.Fatalf("resolved: %+v", got)
	}
	if len(a.State.Open) != 0 {
		t.Error("still open after resolution")
	}
}

func TestEscalationIsNews(t *testing.T) {
	a := &Alerter{}
	a.Step(board(sig("k", SevWarn)), a0)
	got := a.Step(board(sig("k", SevCrit)), a0.Add(time.Minute))
	if types(got) != "opened:k " || got[0].Severity != SevCrit {
		t.Fatalf("escalation: %+v", got)
	}
	if got := a.Step(board(sig("k", SevCrit)), a0.Add(2*time.Minute)); len(got) != 0 {
		t.Fatal("escalation repeated")
	}
}

func TestCriticalOnly(t *testing.T) {
	a := &Alerter{Policy: AlertPolicy{MinSeverity: SevCrit}}
	if got := a.Step(board(sig("w", SevWarn), sig("c", SevCrit)), a0); types(got) != "opened:c " {
		t.Fatalf("got %q", types(got))
	}
}

func TestQuietHoursHoldWarnings(t *testing.T) {
	p := AlertPolicy{QuietFrom: "22:00", QuietTo: "07:00", Loc: time.UTC, Settle: time.Minute, Warmup: time.Minute}
	night := time.Date(2026, 12, 11, 23, 30, 0, 0, time.UTC)
	morning := time.Date(2026, 12, 12, 7, 0, 0, 0, time.UTC)
	a := &Alerter{Policy: p}
	got := a.Step(board(sig("w", SevWarn), sig("c", SevCrit)), night)
	if types(got) != "opened:c " {
		t.Fatalf("night: %q", types(got))
	}
	// a warning that cleared in the night is never heard of
	a.Step(board(sig("w2", SevWarn)), night.Add(time.Hour))
	a.Step(board(sig("w", SevWarn)), night.Add(2*time.Hour))
	got = a.Step(board(sig("w", SevWarn)), morning)
	if types(got) != "opened:w " {
		t.Fatalf("morning: %q", types(got))
	}
	if !p.Quiet(time.Date(2026, 1, 1, 6, 59, 0, 0, time.UTC)) || p.Quiet(time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)) {
		t.Error("quiet span across midnight")
	}
	day := AlertPolicy{QuietFrom: "12:00", QuietTo: "13:00"}
	if !day.Quiet(time.Date(2026, 1, 1, 12, 30, 0, 0, time.Local)) || day.Quiet(time.Date(2026, 1, 1, 13, 0, 0, 0, time.Local)) {
		t.Error("quiet span within a day")
	}
	if (AlertPolicy{QuietFrom: "7:00", QuietTo: "7:00"}).Quiet(a0) {
		t.Error("an empty span is quiet")
	}
}

func TestRestartDoesNotRepeatOrResolve(t *testing.T) {
	a := &Alerter{Policy: AlertPolicy{Settle: time.Minute}}
	a.Step(board(sig("k", SevWarn)), a0)
	state := a.State

	b := &Alerter{Policy: AlertPolicy{Settle: time.Minute}, State: state}
	// the new monitor sees nothing yet
	for i := 0; i < 15; i++ {
		if got := b.Step(board(), a0.Add(time.Hour+time.Duration(i)*time.Minute)); len(got) != 0 {
			t.Fatalf("restart announced %v", types(got))
		}
	}
	if got := b.Step(board(sig("k", SevWarn)), a0.Add(time.Hour+16*time.Minute)); len(got) != 0 {
		t.Fatalf("repeated after restart: %v", types(got))
	}
}

func TestStandingAndSuppressedAreNotResolved(t *testing.T) {
	a := &Alerter{Policy: AlertPolicy{Settle: time.Minute, Warmup: time.Minute}}
	a.Step(board(sig("k", SevWarn), sig("n", SevWarn)), a0)
	snap := Snapshot{
		Chronic:        []ChronicGroup{{Kind: "x", Items: []ChronicItem{{Key: "k"}}}},
		SuppressedKeys: []string{"n"},
	}
	for i := 1; i < 30; i++ {
		if got := a.Step(snap, a0.Add(time.Duration(i)*time.Minute)); len(got) != 0 {
			t.Fatalf("got %v", types(got))
		}
	}
}

func TestUnsendRetries(t *testing.T) {
	a := &Alerter{Policy: AlertPolicy{Settle: time.Minute, Warmup: time.Minute}}
	got := a.Step(board(sig("k", SevWarn)), a0)
	a.Unsend(got, a0)
	if got := a.Step(board(sig("k", SevWarn)), a0.Add(30*time.Second)); types(got) != "opened:k " {
		t.Fatalf("not retried: %q", types(got))
	}
	a.Step(board(), a0.Add(time.Minute))
	got = a.Step(board(), a0.Add(3*time.Minute))
	if types(got) != "resolved:k " {
		t.Fatalf("resolve: %q", types(got))
	}
	a.Unsend(got, a0.Add(3*time.Minute))
	if got := a.Step(board(), a0.Add(4*time.Minute)); types(got) != "resolved:k " {
		t.Fatalf("resolve not retried: %q", types(got))
	}
}

func TestParseClock(t *testing.T) {
	for _, bad := range []string{"", "24:00", "7", "ab:cd", "12:60"} {
		if _, err := ParseClock(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if m, err := ParseClock(" 07:30 "); err != nil || m != 450 {
		t.Errorf("07:30 = %d, %v", m, err)
	}
}
