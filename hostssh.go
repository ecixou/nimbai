package main

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	awsDiscovery "nimbai/internal/aws"
	"nimbai/internal/hostcheck"
	"nimbai/internal/settings"
	"nimbai/internal/sshx"
)

// hostSSHFromSettings builds the SSH path for host checks from the SSH
// settings, or nil when there are none. Two shapes, as the Settings screen
// offers them:
//
//   - a single server: the instance whose public or private address is the
//     configured host is checked, with the key pinned by "Test";
//   - a jump host (bastion): every instance SSM does not reach is checked at
//     its private address through it, as the same user with the same key, and
//     each instance's server key is pinned on first contact.
//
// What runs is sshx.RunHostCheck, which can run only the fixed script.
func hostSSHFromSettings(store *settings.Store) awsDiscovery.HostSSH {
	st, err := store.Load()
	if err != nil || st.SSH.Host == "" || st.SSH.KeyRef == "" {
		return nil
	}
	key, err := store.Resolve(st.SSH.KeyRef)
	if err != nil || key == "" {
		return nil
	}
	p := &sshPath{store: store, cfg: st.SSH, key: []byte(key), run: sshx.RunHostCheck, jump: sshx.OpenJump, resolve: net.DefaultResolver.LookupHost}
	return p.check
}

type sshPath struct {
	store   *settings.Store
	cfg     settings.SSH
	key     []byte
	run     func(context.Context, sshx.Config, *sshx.Jump) (string, sshx.Result, error)
	jump    func(context.Context, sshx.Config) (*sshx.Jump, error)
	resolve func(context.Context, string) ([]string, error)
}

// pinMu keeps two runs (a scan and the monitor) from losing each other's pins.
var pinMu sync.Mutex

// pin stores server keys seen for the first time. host is the single
// server's or jump host's key; known are instance keys behind a jump host.
func (p *sshPath) pin(host string, known map[string]string) {
	if host == "" && len(known) == 0 {
		return
	}
	pinMu.Lock()
	defer pinMu.Unlock()
	st, err := p.store.Load()
	if err != nil || st.SSH.Host != p.cfg.Host {
		return // the settings changed meanwhile: do not pin into another setup
	}
	if host != "" && st.SSH.HostKey == "" {
		st.SSH.HostKey = host
	}
	for id, k := range known {
		if st.SSH.Known == nil {
			st.SSH.Known = map[string]string{}
		}
		if st.SSH.Known[id] == "" {
			st.SSH.Known[id] = k
		}
	}
	_ = p.store.Save(st)
}

func (p *sshPath) conf(host, hostKey string) sshx.Config {
	return sshx.Config{Host: host, Port: p.cfg.Port, User: p.cfg.User, Key: p.key, HostKey: hostKey}
}

func result(out string, err error) awsDiscovery.HostResult {
	if err != nil {
		return awsDiscovery.HostResult{Err: err}
	}
	r, err := hostcheck.Parse(out)
	return awsDiscovery.HostResult{Report: r, Err: err}
}

func (p *sshPath) check(ctx context.Context, targets []awsDiscovery.HostTarget) map[string]awsDiscovery.HostResult {
	if p.cfg.Bastion {
		return p.throughJump(ctx, targets)
	}
	return p.single(ctx, targets)
}

// single checks the one instance that is the configured server.
func (p *sshPath) single(ctx context.Context, targets []awsDiscovery.HostTarget) map[string]awsDiscovery.HostResult {
	addrs := map[string]bool{}
	if ip := net.ParseIP(p.cfg.Host); ip != nil {
		addrs[ip.String()] = true
	} else if list, err := p.resolve(ctx, p.cfg.Host); err == nil {
		for _, a := range list {
			addrs[a] = true
		}
	}
	out := map[string]awsDiscovery.HostResult{}
	for _, t := range targets {
		if !addrs[t.PublicIP] && !addrs[t.PrivateIP] {
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, 45*time.Second)
		text, res, err := p.run(cctx, p.conf(p.cfg.Host, p.cfg.HostKey), nil)
		cancel()
		out[t.ID] = result(text, err)
		if err == nil && res.FirstSeen {
			p.pin(res.HostKey, nil)
		}
		break // one server, one instance
	}
	return out
}

// throughJump checks every target with a private address through the jump host.
func (p *sshPath) throughJump(ctx context.Context, targets []awsDiscovery.HostTarget) map[string]awsDiscovery.HostResult {
	var reach []awsDiscovery.HostTarget
	for _, t := range targets {
		if t.PrivateIP != "" {
			reach = append(reach, t)
		}
	}
	out := map[string]awsDiscovery.HostResult{}
	if len(reach) == 0 {
		return out
	}
	jctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	j, err := p.jump(jctx, p.conf(p.cfg.Host, p.cfg.HostKey))
	cancel()
	if err != nil {
		// the jump host being down or replaced is worth seeing on each server
		// it hides, so it is not silence
		err = errors.New("the jump host " + p.cfg.Host + ": " + err.Error())
		for _, t := range reach {
			out[t.ID] = awsDiscovery.HostResult{Err: err}
		}
		return out
	}
	defer j.Close()
	jumpPin := ""
	if j.Res.FirstSeen {
		jumpPin = j.Res.HostKey
	}
	var mu sync.Mutex
	newKeys := map[string]string{}
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for _, t := range reach {
		wg.Add(1)
		sem <- struct{}{}
		go func(t awsDiscovery.HostTarget) {
			defer wg.Done()
			defer func() { <-sem }()
			cctx, cancel := context.WithTimeout(ctx, 45*time.Second)
			defer cancel()
			c := p.conf(t.PrivateIP, p.cfg.Known[t.ID])
			c.Port = 22 // the configured port is the jump host's
			text, res, err := p.run(cctx, c, j)
			mu.Lock()
			defer mu.Unlock()
			out[t.ID] = result(text, err)
			if err == nil && res.FirstSeen {
				newKeys[t.ID] = res.HostKey
			}
		}(t)
	}
	wg.Wait()
	p.pin(jumpPin, newKeys)
	return out
}
