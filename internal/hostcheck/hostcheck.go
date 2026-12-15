// Package hostcheck looks inside a Linux server with one fixed, read-only
// script and turns what it prints into problems. It knows nothing about
// clouds: the script reaches the machine over SSH, AWS SSM Run Command or
// anything else that can run it, and the same rules judge the output.
//
// The script is the whole contract. It takes no input, so nothing a caller
// passes can change what runs on the machine. It reads files under /proc,
// runs df, systemctl and journalctl in listing modes, and writes nothing.
package hostcheck

import (
	"bufio"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Version is printed by the script on its first line. Output with another
// version is refused rather than misread.
const Version = "nimbai-hostcheck 1"

// Script is what runs on the machine. It is POSIX sh and uses only tools
// present on every systemd distribution; a missing tool leaves its section
// empty or marked unreadable, it does not fail the run.
const Script = `#!/bin/sh
# Nimbai host check: read-only. Lists, never changes. Takes no input.
export LC_ALL=C
echo "` + Version + `"
echo "== uptime"; cat /proc/uptime 2>/dev/null
echo "== load"; cat /proc/loadavg 2>/dev/null
echo "== cpus"; getconf _NPROCESSORS_ONLN 2>/dev/null
echo "== mem"; grep -E '^(MemTotal|MemAvailable|SwapTotal|SwapFree):' /proc/meminfo 2>/dev/null
echo "== disk"; df -P -k -x tmpfs -x devtmpfs -x squashfs -x overlay -x efivarfs 2>/dev/null
echo "== inodes"; df -P -i -x tmpfs -x devtmpfs -x squashfs -x overlay -x efivarfs 2>/dev/null
echo "== failed"
if command -v systemctl >/dev/null 2>&1; then systemctl list-units --state=failed --no-legend --plain --no-pager 2>/dev/null; else echo "!unreadable"; fi
echo "== journal"
if command -v journalctl >/dev/null 2>&1 && journalctl -n 0 -q >/dev/null 2>&1; then
  journalctl -p err --since "-1h" -q --no-pager -o cat 2>/dev/null | cut -c1-200 | sort | uniq -c | sort -rn | head -n 10
else echo "!unreadable"; fi
echo "== oom"
if command -v journalctl >/dev/null 2>&1 && journalctl -n 0 -q >/dev/null 2>&1; then
  journalctl -k --since "-24h" -q --no-pager 2>/dev/null | grep -ci 'out of memory'
else echo "!unreadable"; fi
echo "== reboot"; if [ -f /var/run/reboot-required ]; then echo yes; else echo no; fi
echo "== end"
`

// Disk is one mounted filesystem.
type Disk struct {
	Mount     string  `json:"mount"`
	SizeKB    int64   `json:"size_kb"`
	AvailKB   int64   `json:"avail_kb"`
	UsedPct   float64 `json:"used_pct"`
	InodesPct float64 `json:"inodes_pct,omitempty"`
}

// JournalLine is one error message and how often it appeared in the hour.
type JournalLine struct {
	Count int    `json:"count"`
	Text  string `json:"text"`
}

// Report is what the script saw. A section that could not be read is left at
// its zero value and named in Unreadable, so "no failed units" and "could not
// ask" never look the same.
type Report struct {
	UptimeSec      float64       `json:"uptime_sec"`
	Load1          float64       `json:"load1"`
	Load5          float64       `json:"load5"`
	CPUs           int           `json:"cpus"`
	MemTotalKB     int64         `json:"mem_total_kb"`
	MemAvailKB     int64         `json:"mem_avail_kb"`
	SwapTotalKB    int64         `json:"swap_total_kb"`
	SwapFreeKB     int64         `json:"swap_free_kb"`
	Disks          []Disk        `json:"disks,omitempty"`
	FailedUnits    []string      `json:"failed_units,omitempty"`
	JournalErrors  []JournalLine `json:"journal_errors,omitempty"`
	OOMKills       int           `json:"oom_kills"`
	RebootRequired bool          `json:"reboot_required"`
	Unreadable     []string      `json:"unreadable,omitempty"`
}

// Parse reads the script's output.
func Parse(out string) (Report, error) {
	var r Report
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	if !sc.Scan() || strings.TrimSpace(sc.Text()) != Version {
		return r, fmt.Errorf("the output is not from %q (an older or changed check script?)", Version)
	}
	sections := map[string][]string{}
	cur, ended := "", false
	for sc.Scan() {
		ln := strings.TrimRight(sc.Text(), "\r")
		if strings.HasPrefix(ln, "== ") {
			cur = strings.TrimPrefix(ln, "== ")
			if cur == "end" {
				ended = true
				break
			}
			sections[cur] = nil
			continue
		}
		if cur != "" && strings.TrimSpace(ln) != "" {
			sections[cur] = append(sections[cur], ln)
		}
	}
	if !ended {
		return r, fmt.Errorf("the check output was cut off before its end")
	}
	unreadable := func(name string) bool {
		s := sections[name]
		if len(s) == 1 && strings.TrimSpace(s[0]) == "!unreadable" {
			r.Unreadable = append(r.Unreadable, name)
			return true
		}
		return false
	}
	if f := fields(sections["uptime"]); len(f) > 0 {
		r.UptimeSec, _ = strconv.ParseFloat(f[0], 64)
	}
	if f := fields(sections["load"]); len(f) >= 2 {
		r.Load1, _ = strconv.ParseFloat(f[0], 64)
		r.Load5, _ = strconv.ParseFloat(f[1], 64)
	}
	if f := fields(sections["cpus"]); len(f) > 0 {
		r.CPUs, _ = strconv.Atoi(f[0])
	}
	for _, ln := range sections["mem"] {
		f := strings.Fields(ln)
		if len(f) < 2 {
			continue
		}
		v, _ := strconv.ParseInt(f[1], 10, 64)
		switch f[0] {
		case "MemTotal:":
			r.MemTotalKB = v
		case "MemAvailable:":
			r.MemAvailKB = v
		case "SwapTotal:":
			r.SwapTotalKB = v
		case "SwapFree:":
			r.SwapFreeKB = v
		}
	}
	r.Disks = parseDF(sections["disk"], sections["inodes"])
	if !unreadable("failed") {
		for _, ln := range sections["failed"] {
			if f := strings.Fields(ln); len(f) > 0 {
				r.FailedUnits = append(r.FailedUnits, f[0])
			}
		}
	}
	if !unreadable("journal") {
		for _, ln := range sections["journal"] {
			t := strings.TrimSpace(ln)
			i := strings.IndexByte(t, ' ')
			if i < 0 {
				continue
			}
			n, err := strconv.Atoi(t[:i])
			if err != nil {
				continue
			}
			r.JournalErrors = append(r.JournalErrors, JournalLine{Count: n, Text: strings.TrimSpace(t[i+1:])})
		}
	}
	if !unreadable("oom") {
		if f := fields(sections["oom"]); len(f) > 0 {
			r.OOMKills, _ = strconv.Atoi(f[0])
		}
	}
	if f := fields(sections["reboot"]); len(f) > 0 {
		r.RebootRequired = f[0] == "yes"
	}
	return r, nil
}

func fields(lines []string) []string {
	if len(lines) == 0 {
		return nil
	}
	return strings.Fields(lines[0])
}

// parseDF reads `df -P` (blocks or inodes); the mount point is the last column
// and may contain spaces, so columns are taken from the left.
func parseDF(blocks, inodes []string) []Disk {
	type row struct {
		size, avail int64
		pct         float64
		mount       string
	}
	read := func(lines []string) []row {
		var out []row
		for i, ln := range lines {
			if i == 0 && strings.HasPrefix(ln, "Filesystem") {
				continue
			}
			f := strings.Fields(ln)
			if len(f) < 6 {
				continue
			}
			size, _ := strconv.ParseInt(f[1], 10, 64)
			avail, _ := strconv.ParseInt(f[3], 10, 64)
			pct, err := strconv.ParseFloat(strings.TrimSuffix(f[4], "%"), 64)
			if err != nil { // "-" for filesystems without inodes
				pct = -1
			}
			out = append(out, row{size, avail, pct, strings.Join(f[5:], " ")})
		}
		return out
	}
	ino := map[string]float64{}
	for _, r := range read(inodes) {
		if r.pct >= 0 {
			ino[r.mount] = r.pct
		}
	}
	var disks []Disk
	seen := map[string]bool{}
	for _, r := range read(blocks) {
		if r.size == 0 || seen[r.mount] || ignoredMount(r.mount) {
			continue
		}
		seen[r.mount] = true
		disks = append(disks, Disk{Mount: r.mount, SizeKB: r.size, AvailKB: r.avail, UsedPct: max(r.pct, 0), InodesPct: ino[r.mount]})
	}
	sort.Slice(disks, func(i, j int) bool { return disks[i].Mount < disks[j].Mount })
	return disks
}

// ignoredMount drops filesystems that are full by design (snap images,
// read-only media) and would only raise noise.
func ignoredMount(m string) bool {
	return strings.HasPrefix(m, "/snap/") || strings.HasPrefix(m, "/run") || strings.HasPrefix(m, "/sys") ||
		strings.HasPrefix(m, "/proc") || strings.HasPrefix(m, "/dev")
}
