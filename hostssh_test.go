package main

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	awsDiscovery "nimbai/internal/aws"
	"nimbai/internal/hostcheck"
	"nimbai/internal/settings"
	"nimbai/internal/sshx"
)

const okReport = hostcheck.Version + `
== uptime
100000 1
== load
0.1 0.1 0.1 1/1 1
== cpus
2
== mem
MemTotal: 1000000 kB
MemAvailable: 500000 kB
== disk
Filesystem 1024-blocks Used Available Capacity Mounted on
/dev/root 8000000 1000000 7000000 13% /
== inodes
== failed
== journal
== oom
0
== reboot
no
== end
`

func sshStore(t *testing.T, s settings.SSH) *settings.Store {
	t.Helper()
	st := settings.NewStore(t.TempDir())
	if err := st.SetSecret("ssh-key", "KEY\n"); err != nil {
		t.Fatal(err)
	}
	s.KeyRef = "secret:ssh-key"
	if err := st.Save(settings.Settings{SSH: s}); err != nil {
		t.Fatal(err)
	}
	return st
}

type fakeRuns struct {
	mu    sync.Mutex
	hosts []string
	keys  map[string]string // host -> pinned key it was given
	fail  map[string]error
}

func (f *fakeRuns) run(_ context.Context, c sshx.Config, _ *sshx.Jump) (string, sshx.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hosts = append(f.hosts, c.Host)
	if f.keys == nil {
		f.keys = map[string]string{}
	}
	f.keys[c.Host] = c.HostKey
	if err := f.fail[c.Host]; err != nil {
		return "", sshx.Result{}, err
	}
	return okReport, sshx.Result{HostKey: "ssh-ed25519 KEY-" + c.Host, FirstSeen: c.HostKey == ""}, nil
}

func TestSSHSingleServerChecksOnlyItsInstanceAndPinsTheKey(t *testing.T) {
	store := sshStore(t, settings.SSH{Host: "web.example", User: "nimbai"})
	f := &fakeRuns{}
	p := &sshPath{store: store, key: []byte("KEY"), run: f.run,
		resolve: func(context.Context, string) ([]string, error) { return []string{"203.0.113.5"}, nil }}
	st, _ := store.Load()
	p.cfg = st.SSH

	got := p.check(context.Background(), []awsDiscovery.HostTarget{{ID: "i-other", PublicIP: "198.51.100.1"}, {ID: "i-web", PublicIP: "203.0.113.5"}})
	if len(got) != 1 || got["i-web"].Err != nil || len(f.hosts) != 1 || f.hosts[0] != "web.example" {
		t.Fatalf("only the matching instance: %+v hosts %v", got, f.hosts)
	}
	st, _ = store.Load()
	if st.SSH.HostKey != "ssh-ed25519 KEY-web.example" {
		t.Fatalf("first contact pins the key: %+v", st.SSH)
	}
}

func TestSSHJumpHostPinsEachInstance(t *testing.T) {
	store := sshStore(t, settings.SSH{Host: "bastion", Port: 2222, User: "nimbai", Bastion: true, HostKey: "ssh-ed25519 BASTION",
		Known: map[string]string{"i-a": "ssh-ed25519 OLD-A"}})
	f := &fakeRuns{}
	var jumpCfg sshx.Config
	p := &sshPath{store: store, key: []byte("KEY"), run: f.run,
		jump: func(_ context.Context, c sshx.Config) (*sshx.Jump, error) { jumpCfg = c; return &sshx.Jump{}, nil }}
	st, _ := store.Load()
	p.cfg = st.SSH
	got := p.check(context.Background(), []awsDiscovery.HostTarget{
		{ID: "i-a", PrivateIP: "10.0.0.1"}, {ID: "i-b", PrivateIP: "10.0.0.2"}, {ID: "i-c"}})

	if jumpCfg.Host != "bastion" || jumpCfg.Port != 2222 || jumpCfg.HostKey != "ssh-ed25519 BASTION" {
		t.Fatalf("the jump host with its own port and pinned key: %+v", jumpCfg)
	}
	if len(got) != 2 || got["i-a"].Err != nil || got["i-b"].Err != nil {
		t.Fatalf("instances with a private address are checked: %+v", got)
	}
	if f.keys["10.0.0.1"] != "ssh-ed25519 OLD-A" || f.keys["10.0.0.2"] != "" {
		t.Fatalf("each instance's own pinned key is used: %v", f.keys)
	}
	st, _ = store.Load()
	if st.SSH.Known["i-a"] != "ssh-ed25519 OLD-A" || st.SSH.Known["i-b"] != "ssh-ed25519 KEY-10.0.0.2" {
		t.Fatalf("new instances are pinned, known ones kept: %v", st.SSH.Known)
	}
}

func TestSSHJumpHostDownIsSaidOnEachServer(t *testing.T) {
	store := sshStore(t, settings.SSH{Host: "bastion", User: "nimbai", Bastion: true})
	p := &sshPath{store: store, key: []byte("KEY"), run: (&fakeRuns{}).run,
		jump: func(context.Context, sshx.Config) (*sshx.Jump, error) {
			return nil, errors.New("cannot reach bastion:22")
		}}
	st, _ := store.Load()
	p.cfg = st.SSH
	got := p.check(context.Background(), []awsDiscovery.HostTarget{{ID: "i-a", PrivateIP: "10.0.0.1"}})
	if got["i-a"].Err == nil || !strings.Contains(got["i-a"].Err.Error(), "jump host bastion") {
		t.Fatalf("%+v", got)
	}
}

func TestNoSSHSettingsNoPath(t *testing.T) {
	if hostSSHFromSettings(settings.NewStore(t.TempDir())) != nil {
		t.Fatal("without SSH settings there is no SSH path")
	}
}
