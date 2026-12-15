package sshx

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"net"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func newKey(t *testing.T) (ssh.Signer, []byte) {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	blk, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	s, _ := ssh.NewSignerFromKey(priv)
	return s, pem.EncodeToMemory(blk)
}

// server accepts one user with one key, on a loopback port.
func server(t *testing.T, host ssh.Signer, allowed ssh.PublicKey) (string, int) {
	t.Helper()
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(c ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if c.User() == "nimbai" && bytes.Equal(k.Marshal(), allowed.Marshal()) {
			return nil, nil
		}
		return nil, errors.New("no")
	}}
	cfg.AddHostKey(host)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for ch := range chans {
					_ = ch.Reject(ssh.Prohibited, "nothing runs here")
				}
				sc.Close()
			}()
		}
	}()
	h, p, _ := net.SplitHostPort(ln.Addr().String())
	n, _ := strconv.Atoi(p)
	return h, n
}

func TestProbePinsTheServerKeyOnFirstContact(t *testing.T) {
	hostKey, _ := newKey(t)
	client, clientPEM := newKey(t)
	h, p := server(t, hostKey, client.PublicKey())
	ctx := context.Background()
	c := Config{Host: h, Port: p, User: "nimbai", Key: clientPEM}

	r, err := Probe(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	if !r.FirstSeen || !strings.HasPrefix(r.Fingerprint, "SHA256:") || r.Fingerprint != ssh.FingerprintSHA256(hostKey.PublicKey()) {
		t.Fatalf("%+v", r)
	}
	c.HostKey = r.HostKey
	if r2, err := Probe(ctx, c); err != nil || r2.FirstSeen {
		t.Fatalf("second contact: %+v %v", r2, err)
	}

	// another machine answering at the same address is refused
	other, _ := newKey(t)
	c.HostKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(other.PublicKey())))
	if _, err := Probe(ctx, c); !errors.Is(err, ErrHostKeyChanged) {
		t.Errorf("err = %v, want ErrHostKeyChanged", err)
	}
}

func TestProbeExplainsCommonMistakes(t *testing.T) {
	hostKey, _ := newKey(t)
	client, _ := newKey(t)
	_, strangerPEM := newKey(t)
	h, p := server(t, hostKey, client.PublicKey())
	ctx := context.Background()

	if _, err := Probe(ctx, Config{Host: h, Port: p, User: "nimbai", Key: strangerPEM}); err == nil || !strings.Contains(err.Error(), "authorized_keys") {
		t.Errorf("wrong key: %v", err)
	}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	blk, _ := ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte("pw"))
	if _, err := Probe(ctx, Config{Host: h, Port: p, User: "nimbai", Key: pem.EncodeToMemory(blk)}); err == nil || !strings.Contains(err.Error(), "passphrase") {
		t.Errorf("passphrase key: %v", err)
	}
	if _, err := Probe(ctx, Config{Host: h, Port: p, User: "nimbai", Key: []byte("ssh-ed25519 AAAA... public key by mistake")}); err == nil || !strings.Contains(err.Error(), "BEGIN") {
		t.Errorf("public key pasted: %v", err)
	}
	for _, bad := range []Config{{Host: "", User: "u", Key: []byte("k")}, {Host: "h", User: "", Key: []byte("k")}, {Host: "a b", User: "u", Key: []byte("k")}, {Host: "h", User: "u"}} {
		if err := bad.Validate(); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	// nothing listening
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	ln.Close()
	n, _ := strconv.Atoi(port)
	_, clientPEM := newKey(t)
	if _, err := Probe(ctx, Config{Host: "127.0.0.1", Port: n, User: "nimbai", Key: clientPEM}); err == nil || !strings.Contains(err.Error(), "cannot reach") {
		t.Errorf("closed port: %v", err)
	}
}
