// Package sshx reaches machines over SSH for the read-only checks that need
// to look inside an instance. Probe proves that a connection works and runs
// nothing; RunHostCheck runs the fixed hostcheck.Script and nothing else.
//
// The server's key is pinned on first contact (trust on first use): the
// caller stores what Probe returns, and every later connection must present
// the same key, so a machine that answers in its place is refused.
package sshx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"nimbai/internal/hostcheck"
)

// Config says where and as whom to connect.
type Config struct {
	Host    string
	Port    int // 22 when zero
	User    string
	Key     []byte // private key, PEM or OpenSSH format, not passphrase-protected
	HostKey string // pinned server key in authorized_keys form; empty on first contact
}

// Result is what a successful probe learned.
type Result struct {
	HostKey     string `json:"host_key"`    // to pin (authorized_keys form)
	Fingerprint string `json:"fingerprint"` // SHA256:..., to show and compare
	Banner      string `json:"version"`     // the server's SSH version string
	FirstSeen   bool   `json:"first_seen"`  // true when the key was not pinned before
}

// ErrHostKeyChanged means the server presented a key other than the pinned one.
var ErrHostKeyChanged = errors.New("the server's key is not the one seen before")

// Validate checks the fields before any network use.
func (c Config) Validate() error {
	if c.Host == "" || strings.ContainsAny(c.Host, " /@\t\n") {
		return fmt.Errorf("enter a host name or address")
	}
	if c.Port < 0 || c.Port > 65535 {
		return fmt.Errorf("port %d is out of range", c.Port)
	}
	if c.User == "" || strings.ContainsAny(c.User, " @:/\t\n") {
		return fmt.Errorf("enter the user name to log in as")
	}
	if len(c.Key) == 0 {
		return fmt.Errorf("a private key is needed")
	}
	return nil
}

// ParseKey reads a private key and gives a clear reason when it cannot.
func ParseKey(pem []byte) (ssh.Signer, error) {
	s, err := ssh.ParsePrivateKey(bytes.TrimSpace(pem))
	var pp *ssh.PassphraseMissingError
	switch {
	case errors.As(err, &pp):
		return nil, fmt.Errorf("this key is protected by a passphrase; use a key without one for Nimbai (a separate, read-only user is best)")
	case err != nil:
		return nil, fmt.Errorf("this is not a private key Nimbai can read (paste the whole file, including the BEGIN and END lines): %w", err)
	}
	return s, nil
}

// Probe connects, authenticates and disconnects.
func Probe(ctx context.Context, c Config) (Result, error) {
	cl, res, err := dial(ctx, c, nil)
	if err != nil {
		return res, err
	}
	_ = cl.Close()
	return res, nil
}

// Jump is an open connection to a jump host (bastion), through which other
// machines are reached. Close it when done.
type Jump struct {
	cl  *ssh.Client
	Res Result
}

// OpenJump connects to a jump host, with its key pinned like any other.
func OpenJump(ctx context.Context, c Config) (*Jump, error) {
	cl, res, err := dial(ctx, c, nil)
	if err != nil {
		return nil, err
	}
	return &Jump{cl: cl, Res: res}, nil
}

func (j *Jump) Close() error {
	if j == nil || j.cl == nil {
		return nil
	}
	return j.cl.Close()
}

// RunHostCheck runs hostcheck.Script on a machine and returns its output. It
// is the only thing this package can run: there is no way to pass a command.
// The script goes to `sh -s` on stdin, so nothing of it is parsed by the
// login shell, and it takes no input. With via set, the machine is reached
// through that jump host.
func RunHostCheck(ctx context.Context, c Config, via *Jump) (string, Result, error) {
	cl, res, err := dial(ctx, c, via)
	if err != nil {
		return "", res, err
	}
	defer cl.Close()
	s, err := cl.NewSession()
	if err != nil {
		return "", res, fmt.Errorf("cannot open a session on %s: %w", c.Host, err)
	}
	defer s.Close()
	var out, errb bytes.Buffer
	s.Stdin = strings.NewReader(hostcheck.Script)
	s.Stdout, s.Stderr = &limited{b: &out, n: 256 << 10}, &limited{b: &errb, n: 4 << 10}
	done := make(chan error, 1)
	go func() { done <- s.Run("sh -s") }()
	select {
	case <-ctx.Done():
		_ = cl.Close()
		return "", res, fmt.Errorf("no answer from %s in time", c.Host)
	case err := <-done:
		if err != nil {
			msg := strings.Join(strings.Fields(errb.String()), " ")
			if len(msg) > 160 {
				msg = msg[:160] + "…"
			}
			return "", res, fmt.Errorf("the check failed on %s: %v %s", c.Host, err, msg)
		}
	}
	return out.String(), res, nil
}

// limited keeps at most n bytes: a machine must not be able to fill memory.
type limited struct {
	b *bytes.Buffer
	n int
}

func (l *limited) Write(p []byte) (int, error) {
	if room := l.n - l.b.Len(); room > 0 {
		if len(p) > room {
			l.b.Write(p[:room])
		} else {
			l.b.Write(p)
		}
	}
	return len(p), nil
}

// dial connects and authenticates, directly or through a jump host, and
// checks the server's key against the pinned one.
func dial(ctx context.Context, c Config, via *Jump) (*ssh.Client, Result, error) {
	if err := c.Validate(); err != nil {
		return nil, Result{}, err
	}
	signer, err := ParseKey(c.Key)
	if err != nil {
		return nil, Result{}, err
	}
	var pinned ssh.PublicKey
	if c.HostKey != "" {
		pinned, _, _, _, err = ssh.ParseAuthorizedKey([]byte(c.HostKey))
		if err != nil {
			return nil, Result{}, fmt.Errorf("the stored server key is damaged: %w", err)
		}
	}
	var res Result
	cfg := &ssh.ClientConfig{
		User:    c.User,
		Auth:    []ssh.AuthMethod{ssh.PublicKeys(signer)},
		Timeout: 15 * time.Second,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			res.HostKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
			res.Fingerprint = ssh.FingerprintSHA256(key)
			if pinned == nil {
				res.FirstSeen = true
				return nil
			}
			if !bytes.Equal(pinned.Marshal(), key.Marshal()) {
				return fmt.Errorf("%w: it now shows %s, expected %s; if the machine was rebuilt, forget the stored key and test again",
					ErrHostKeyChanged, res.Fingerprint, ssh.FingerprintSHA256(pinned))
			}
			return nil
		},
	}
	port := c.Port
	if port == 0 {
		port = 22
	}
	addr := net.JoinHostPort(c.Host, strconv.Itoa(port))
	var conn net.Conn
	if via != nil {
		conn, err = via.cl.DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, Result{}, fmt.Errorf("cannot reach %s through the jump host: %w", addr, err)
		}
	} else {
		d := net.Dialer{Timeout: 15 * time.Second}
		conn, err = d.DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, Result{}, fmt.Errorf("cannot reach %s: %w", addr, err)
		}
		if dl, ok := ctx.Deadline(); ok {
			_ = conn.SetDeadline(dl)
		}
	}
	// a machine that accepts the connection and then says nothing must not hold
	// the handshake past the caller's deadline (a tunnelled conn has no deadline)
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	sc, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	stop()
	if err != nil {
		conn.Close()
		if errors.Is(err, ErrHostKeyChanged) {
			return nil, res, err
		}
		if strings.Contains(err.Error(), "unable to authenticate") {
			return nil, res, fmt.Errorf("%s refused the key for user %s (is the public key in ~%s/.ssh/authorized_keys?)", addr, c.User, c.User)
		}
		return nil, res, fmt.Errorf("SSH to %s failed: %w", addr, err)
	}
	res.Banner = string(sc.ServerVersion())
	return ssh.NewClient(sc, chans, reqs), res, nil
}

// Fingerprint is the SHA256 fingerprint of a key in authorized_keys form,
// or "" when it cannot be read.
func Fingerprint(authorizedKey string) string {
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(authorizedKey))
	if err != nil {
		return ""
	}
	return ssh.FingerprintSHA256(k)
}
