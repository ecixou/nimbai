package hostcheck

import (
	"fmt"
	"strings"
)

// Severity of a problem. Two levels, like the monitor: something to look at
// soon, and something that is breaking or about to.
type Severity string

const (
	Warn Severity = "warn"
	Crit Severity = "crit"
)

// Problem is one thing wrong inside the machine. Kind is stable and, with the
// machine's id, keys the problem across runs (disk problems also carry the
// mount, so two full disks are two problems).
type Problem struct {
	Kind     string   `json:"kind"`
	Subject  string   `json:"subject,omitempty"` // the mount or unit, when there is one
	Severity Severity `json:"severity"`
	Title    string   `json:"title"`
	Evidence []string `json:"evidence,omitempty"`
	Advice   string   `json:"advice,omitempty"`
}

// Thresholds are the limits the rules use.
type Thresholds struct {
	DiskWarn, DiskCrit     float64 // used %, also for inodes
	MemWarn, MemCrit       float64 // available %, below this is a problem
	LoadPerCPU             float64 // 5-minute load per CPU above this is a problem
	JournalWarn            int     // error lines in the last hour
	MinUptimeForLoadChecks float64 // seconds; a machine that just booted is busy by nature
}

// DefaultThresholds are deliberately quiet: the monitor shows only what is
// wrong, so a rule must not fire on a machine that is merely busy.
func DefaultThresholds() Thresholds {
	return Thresholds{DiskWarn: 85, DiskCrit: 95, MemWarn: 10, MemCrit: 5, LoadPerCPU: 2, JournalWarn: 20, MinUptimeForLoadChecks: 600}
}

// Problems judges a report.
func Problems(r Report, th Thresholds) []Problem {
	var out []Problem
	for _, d := range r.Disks {
		if p, ok := fullness("disk-full", d.Mount, d.UsedPct, "space", th); ok {
			p.Evidence = []string{fmt.Sprintf("%s free of %s", human(d.AvailKB), human(d.SizeKB))}
			p.Advice = "Find what grows (logs, caches, old releases) or enlarge the volume before writes start failing."
			out = append(out, p)
		}
		if p, ok := fullness("inodes-full", d.Mount, d.InodesPct, "inodes", th); ok {
			p.Advice = "Many small files (sessions, caches, mail queues) use up inodes; new files fail even with space left."
			out = append(out, p)
		}
	}
	if r.MemTotalKB > 0 {
		avail := 100 * float64(r.MemAvailKB) / float64(r.MemTotalKB)
		if avail < th.MemWarn {
			p := Problem{Kind: "memory-low", Severity: Warn, Title: fmt.Sprintf("memory nearly used up: %.0f%% available", avail),
				Evidence: []string{fmt.Sprintf("%s available of %s", human(r.MemAvailKB), human(r.MemTotalKB))},
				Advice:   "The kernel kills processes when memory runs out. Find the largest process or give the machine more memory."}
			if avail < th.MemCrit {
				p.Severity = Crit
			}
			if r.SwapTotalKB > 0 {
				p.Evidence = append(p.Evidence, fmt.Sprintf("swap %s free of %s", human(r.SwapFreeKB), human(r.SwapTotalKB)))
			}
			out = append(out, p)
		}
	}
	if r.OOMKills > 0 {
		out = append(out, Problem{Kind: "oom-kills", Severity: Crit,
			Title:    fmt.Sprintf("the kernel killed processes for lack of memory (%d in 24 h)", r.OOMKills),
			Evidence: []string{"kernel log: \"Out of memory\""},
			Advice:   "Something was killed and may not have come back. Check which process and why it grew."})
	}
	if r.CPUs > 0 && r.UptimeSec >= th.MinUptimeForLoadChecks && r.Load5/float64(r.CPUs) > th.LoadPerCPU {
		out = append(out, Problem{Kind: "overloaded", Severity: Warn,
			Title:    fmt.Sprintf("overloaded: load %.1f on %d CPU(s)", r.Load5, r.CPUs),
			Evidence: []string{fmt.Sprintf("5-minute load average %.2f, 1-minute %.2f", r.Load5, r.Load1)},
			Advice:   "More work is queued than the CPUs can do; requests slow down. A load that high can also mean processes stuck on disk or network."})
	}
	if len(r.FailedUnits) > 0 {
		ev := r.FailedUnits
		if len(ev) > 8 {
			ev = append(append([]string{}, ev[:8]...), fmt.Sprintf("and %d more", len(r.FailedUnits)-8))
		}
		out = append(out, Problem{Kind: "failed-units", Severity: Warn,
			Title:    fmt.Sprintf("%d service(s) failed: %s", len(r.FailedUnits), strings.Join(first(r.FailedUnits, 3), ", ")),
			Evidence: ev,
			Advice:   "systemctl status <unit> shows why. A failed service is not running and was not restarted."})
	}
	if n := journalTotal(r.JournalErrors); n >= th.JournalWarn {
		var ev []string
		for _, j := range first(r.JournalErrors, 5) {
			ev = append(ev, fmt.Sprintf("%d× %s", j.Count, j.Text))
		}
		out = append(out, Problem{Kind: "journal-errors", Severity: Warn,
			Title: fmt.Sprintf("%d errors in the system log in the last hour", n), Evidence: ev,
			Advice: "journalctl -p err --since -1h shows them in full."})
	}
	if r.RebootRequired {
		out = append(out, Problem{Kind: "reboot-required", Severity: Warn, Title: "updates are waiting for a reboot",
			Evidence: []string{"/var/run/reboot-required exists"},
			Advice:   "Installed updates (often the kernel or security fixes) are not in effect until the machine restarts."})
	}
	return out
}

func fullness(kind, mount string, pct float64, what string, th Thresholds) (Problem, bool) {
	if pct < th.DiskWarn {
		return Problem{}, false
	}
	p := Problem{Kind: kind, Subject: mount, Severity: Warn, Title: fmt.Sprintf("%s is %.0f%% full (%s)", mount, pct, what)}
	if pct >= th.DiskCrit {
		p.Severity = Crit
	}
	return p, true
}

func journalTotal(js []JournalLine) int {
	n := 0
	for _, j := range js {
		n += j.Count
	}
	return n
}

func first[T any](s []T, n int) []T {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// human prints a size given in KiB.
func human(kb int64) string {
	f := float64(kb)
	for _, u := range []string{"KiB", "MiB", "GiB", "TiB"} {
		if f < 1024 || u == "TiB" {
			if u == "KiB" {
				return fmt.Sprintf("%.0f %s", f, u)
			}
			return fmt.Sprintf("%.1f %s", f, u)
		}
		f /= 1024
	}
	return ""
}

// Summary is a few short facts for a map node: what the machine looks like
// from inside, even when nothing is wrong.
func Summary(r Report) map[string]string {
	m := map[string]string{}
	if r.MemTotalKB > 0 {
		m["host.memory"] = fmt.Sprintf("%.0f%% available of %s", 100*float64(r.MemAvailKB)/float64(r.MemTotalKB), human(r.MemTotalKB))
	}
	var ds []string
	for _, d := range r.Disks {
		ds = append(ds, fmt.Sprintf("%s %.0f%%", d.Mount, d.UsedPct))
	}
	if len(ds) > 0 {
		m["host.disks"] = strings.Join(ds, ", ")
	}
	if r.CPUs > 0 {
		m["host.load"] = fmt.Sprintf("%.2f on %d CPU(s)", r.Load5, r.CPUs)
	}
	if r.UptimeSec > 0 {
		m["host.uptime"] = fmt.Sprintf("%.1f days", r.UptimeSec/86400)
	}
	if len(r.FailedUnits) > 0 {
		m["host.failed"] = strings.Join(first(r.FailedUnits, 5), ", ")
	}
	if len(r.Unreadable) > 0 {
		m["host.unreadable"] = strings.Join(r.Unreadable, ", ")
	}
	return m
}
