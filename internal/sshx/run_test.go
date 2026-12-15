package sshx

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"nimbai/internal/hostcheck"
)

// execServer is an SSH server that records what it is asked to run and what
// arrives on stdin, answers with canned output, and (with forward set) lets
// clients open tunnels, like a jump host.
type execServer struct {
	mu      sync.Mutex
	cmds    []string
	stdin   []string
	answer  string
	forward bool
}

func (e *execServer) start(t *testing.T, host ssh.Signer, allowed ssh.PublicKey) (string, int) {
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
			go e.serve(c, cfg)
		}
	}()
	h, p, _ := net.SplitHostPort(ln.Addr().String())
	n, _ := strconv.Atoi(p)
	return h, n
}

func (e *execServer) serve(c net.Conn, cfg *ssh.ServerConfig) {
	sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	defer sc.Close()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		switch nc.ChannelType() {
		case "session":
			ch, reqs, _ := nc.Accept()
			go e.session(ch, reqs)
		case "direct-tcpip":
			if !e.forward {
				_ = nc.Reject(ssh.Prohibited, "no tunnels")
				continue
			}
			// host string, port uint32, origin host, origin port
			d := nc.ExtraData()
			l := binary.BigEndian.Uint32(d[:4])
			host := string(d[4 : 4+l])
			port := binary.BigEndian.Uint32(d[4+l : 8+l])
			up, err := net.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
			if err != nil {
				_ = nc.Reject(ssh.ConnectionFailed, err.Error())
				continue
			}
			ch, reqs, _ := nc.Accept()
			go ssh.DiscardRequests(reqs)
			go func() { io.Copy(ch, up); ch.CloseWrite() }()
			go func() { io.Copy(up, ch); up.Close() }()
		default:
			_ = nc.Reject(ssh.UnknownChannelType, "no")
		}
	}
}

func (e *execServer) session(ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer ch.Close()
	for r := range reqs {
		if r.Type != "exec" {
			_ = r.Reply(false, nil)
			continue
		}
		l := binary.BigEndian.Uint32(r.Payload[:4])
		cmd := string(r.Payload[4 : 4+l])
		_ = r.Reply(true, nil)
		in, _ := io.ReadAll(ch)
		e.mu.Lock()
		e.cmds, e.stdin = append(e.cmds, cmd), append(e.stdin, string(in))
		e.mu.Unlock()
		_, _ = io.WriteString(ch, e.answer)
		_, _ = ch.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
		return
	}
}

func TestRunHostCheckSendsOnlyTheFixedScript(t *testing.T) {
	hostKey, _ := newKey(t)
	client, clientPEM := newKey(t)
	srv := &execServer{answer: "the report"}
	h, p := srv.start(t, hostKey, client.PublicKey())
	c := Config{Host: h, Port: p, User: "nimbai", Key: clientPEM}

	out, res, err := RunHostCheck(context.Background(), c, nil)
	if err != nil || out != "the report" || !res.FirstSeen {
		t.Fatalf("out=%q res=%+v err=%v", out, res, err)
	}
	if len(srv.cmds) != 1 || srv.cmds[0] != "sh -s" || srv.stdin[0] != hostcheck.Script {
		t.Fatalf("the command is fixed and the script comes on stdin: %q", srv.cmds)
	}
	// pinned: the same server is accepted, another one is refused
	c.HostKey = res.HostKey
	if _, r2, err := RunHostCheck(context.Background(), c, nil); err != nil || r2.FirstSeen {
		t.Fatalf("second run: %+v %v", r2, err)
	}
	other, _ := newKey(t)
	c.HostKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(other.PublicKey())))
	if _, _, err := RunHostCheck(context.Background(), c, nil); !errors.Is(err, ErrHostKeyChanged) {
		t.Fatalf("err = %v, want ErrHostKeyChanged", err)
	}
	if len(srv.cmds) != 2 {
		t.Fatalf("nothing runs on a server whose key changed: %d runs", len(srv.cmds))
	}
}

func TestRunHostCheckThroughAJumpHost(t *testing.T) {
	jumpKey, _ := newKey(t)
	targetKey, _ := newKey(t)
	client, clientPEM := newKey(t)
	jump := &execServer{forward: true}
	jh, jp := jump.start(t, jumpKey, client.PublicKey())
	target := &execServer{answer: "inside"}
	th, tp := target.start(t, targetKey, client.PublicKey())

	j, err := OpenJump(context.Background(), Config{Host: jh, Port: jp, User: "nimbai", Key: clientPEM})
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	if !j.Res.FirstSeen || j.Res.Fingerprint != ssh.FingerprintSHA256(jumpKey.PublicKey()) {
		t.Fatalf("the jump host's own key is pinned too: %+v", j.Res)
	}
	out, res, err := RunHostCheck(context.Background(), Config{Host: th, Port: tp, User: "nimbai", Key: clientPEM}, j)
	if err != nil || out != "inside" || res.Fingerprint != ssh.FingerprintSHA256(targetKey.PublicKey()) {
		t.Fatalf("out=%q res=%+v err=%v", out, res, err)
	}
	if len(jump.cmds) != 0 || len(target.cmds) != 1 {
		t.Fatalf("nothing runs on the jump host: jump %q target %q", jump.cmds, target.cmds)
	}
}

func TestOutputIsCapped(t *testing.T) {
	var b bytes.Buffer
	l := &limited{b: &b, n: 10}
	n, err := l.Write([]byte(strings.Repeat("x", 25)))
	if n != 25 || err != nil || b.Len() != 10 {
		t.Fatalf("n=%d err=%v len=%d", n, err, b.Len())
	}
}
