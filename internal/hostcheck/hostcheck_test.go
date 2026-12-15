package hostcheck

import (
	"context"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"
)

const sample = Version + `
== uptime
86400.50 170000.00
== load
0.10 0.20 0.15 1/200 1234
== cpus
2
== mem
MemTotal:        1000000 kB
MemAvailable:      40000 kB
SwapTotal:             0 kB
SwapFree:              0 kB
== disk
Filesystem     1024-blocks    Used Available Capacity Mounted on
/dev/nvme0n1p1     8000000 7700000    300000      97% /
/dev/nvme1n1       1000000  100000    900000      10% /mnt/my data
/dev/loop0           50000   50000         0     100% /snap/core/1
== inodes
Filesystem     Inodes IUsed IFree IUse% Mounted on
/dev/nvme0n1p1 500000 50000 450000   10% /
/dev/nvme1n1   100000 90000  10000   90% /mnt/my data
== failed
nginx.service loaded failed failed A high performance web server
== journal
     30 nginx: bind() to 0.0.0.0:80 failed (98: Address already in use)
      2 kernel: something odd
== oom
1
== reboot
yes
== end
`

func TestParseReadsEverySection(t *testing.T) {
	r, err := Parse(sample)
	if err != nil {
		t.Fatal(err)
	}
	if r.CPUs != 2 || r.Load5 != 0.20 || r.UptimeSec < 86400 || r.MemAvailKB != 40000 || r.OOMKills != 1 || !r.RebootRequired {
		t.Fatalf("scalars: %+v", r)
	}
	if len(r.Disks) != 2 {
		t.Fatalf("snap images must be ignored, mounts with spaces kept: %+v", r.Disks)
	}
	if r.Disks[1].Mount != "/mnt/my data" || r.Disks[1].InodesPct != 90 || r.Disks[0].UsedPct != 97 {
		t.Fatalf("disks: %+v", r.Disks)
	}
	if len(r.FailedUnits) != 1 || r.FailedUnits[0] != "nginx.service" {
		t.Fatalf("failed: %v", r.FailedUnits)
	}
	if len(r.JournalErrors) != 2 || r.JournalErrors[0].Count != 30 || !strings.HasPrefix(r.JournalErrors[0].Text, "nginx: bind()") {
		t.Fatalf("journal: %+v", r.JournalErrors)
	}
}

func TestProblemsFromTheSample(t *testing.T) {
	r, _ := Parse(sample)
	got := map[string]Severity{}
	for _, p := range Problems(r, DefaultThresholds()) {
		got[p.Kind+" "+p.Subject] = p.Severity
	}
	want := map[string]Severity{
		"disk-full /": Crit, "inodes-full /mnt/my data": Warn, "memory-low ": Crit, "oom-kills ": Crit,
		"failed-units ": Warn, "journal-errors ": Warn, "reboot-required ": Warn,
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %q, want %q (all: %v)", k, got[k], v, got)
		}
	}
	if _, ok := got["overloaded "]; ok {
		t.Error("load 0.2 on 2 CPUs is not overloaded")
	}
	if len(got) != len(want) {
		t.Errorf("unexpected problems: %v", got)
	}
}

func TestAHealthyMachineHasNoProblems(t *testing.T) {
	r := Report{UptimeSec: 1e6, Load5: 0.5, CPUs: 2, MemTotalKB: 1000, MemAvailKB: 600,
		Disks: []Disk{{Mount: "/", SizeKB: 100, AvailKB: 50, UsedPct: 50, InodesPct: 5}}}
	if p := Problems(r, DefaultThresholds()); len(p) != 0 {
		t.Fatalf("%+v", p)
	}
}

func TestUnreadableIsNotTheSameAsNothingWrong(t *testing.T) {
	out := strings.Replace(sample, "== failed\nnginx.service loaded failed failed A high performance web server\n", "== failed\n!unreadable\n", 1)
	r, err := Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.FailedUnits) != 0 || len(r.Unreadable) != 1 || r.Unreadable[0] != "failed" {
		t.Fatalf("%+v", r)
	}
}

func TestOutputFromAnotherScriptOrCutShortIsRefused(t *testing.T) {
	if _, err := Parse("nimbai-hostcheck 0\n== end\n"); err == nil {
		t.Error("another version must be refused")
	}
	if _, err := Parse(strings.Split(sample, "== oom")[0]); err == nil {
		t.Error("output without its end must be refused")
	}
}

func TestLoadIsIgnoredRightAfterBoot(t *testing.T) {
	r := Report{UptimeSec: 60, Load5: 10, CPUs: 1}
	for _, p := range Problems(r, DefaultThresholds()) {
		if p.Kind == "overloaded" {
			t.Fatal("a machine that just booted is busy by nature")
		}
	}
	r.UptimeSec = 3600
	if p := Problems(r, DefaultThresholds()); len(p) != 1 || p[0].Kind != "overloaded" {
		t.Fatalf("%+v", p)
	}
}

// The script is the security boundary: it must not write anywhere, take input
// or reach the network. This is a coarse lint, not a proof; review changes to
// Script by hand as well.
func TestScriptOnlyReads(t *testing.T) {
	for _, bad := range []string{"rm ", "mv ", "cp ", "tee ", "dd ", "curl", "wget", "nc ", "sudo", "$1", "$@", "$*", "eval", "chmod", "chown", "kill", "restart", "stop", "start", "mkdir", "touch"} {
		if strings.Contains(Script, bad) {
			t.Errorf("the script contains %q", bad)
		}
	}
	// redirections only to /dev/null
	for _, m := range regexp.MustCompile(`\d?>&?\s*(\S+)`).FindAllStringSubmatch(Script, -1) {
		if to := strings.TrimRight(m[1], ";"); to != "/dev/null" && to != "1" {
			t.Errorf("redirection to %q", to)
		}
	}
	if regexp.MustCompile(`systemctl\s+(?:[^l\n]|l[^i])`).MatchString(strings.ReplaceAll(Script, "command -v systemctl", "")) {
		t.Error("systemctl may only list")
	}
}

// Run the real script on this machine: the parser must understand what an
// actual system prints, not only the sample.
func TestScriptRunsHereAndParses(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, sh, "-c", Script).Output()
	if err != nil {
		t.Fatalf("script failed: %v\n%s", err, out)
	}
	r, err := Parse(string(out))
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if r.MemTotalKB == 0 || r.CPUs == 0 || len(r.Disks) == 0 {
		t.Fatalf("a real machine has memory, CPUs and a disk: %+v\n%s", r, out)
	}
}
