package app

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"nimbai/internal/settings"
	"nimbai/internal/sshx"

	"golang.org/x/crypto/ssh"
)

func testKey(t *testing.T) string {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	blk, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(blk))
}

func setupServer(t *testing.T, hooks Hooks) (*Server, string, func(method, path, body string) (int, map[string]any)) {
	t.Helper()
	t.Setenv(settings.PassphraseEnv, "")
	s, ts, base := newTestServer(t, hooks)
	call := func(method, path, body string) (int, map[string]any) {
		resp := do(t, ts, method, path, body, nil)
		b, _ := io.ReadAll(resp.Body)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		return resp.StatusCode, m
	}
	return s, base, call
}

func TestFirstRunNeedsSetupUntilThereIsAccessOrItIsSkipped(t *testing.T) {
	var names []string
	s, _, call := setupServer(t, Hooks{Profiles: func() ([]string, error) { return names, nil }})
	if !s.NeedsSetup() {
		t.Fatal("a first run without profiles needs setup")
	}
	if _, m := call("GET", "/api/state", ""); m["needs_setup"] != true {
		t.Errorf("state: %v", m)
	}
	names = []string{"lab"}
	if s.NeedsSetup() {
		t.Error("a profile is enough to start")
	}
	names = nil
	if code, m := call("POST", "/api/setup/done", `{"done":true}`); code != 200 || m["done"] != true {
		t.Fatalf("%d %v", code, m)
	}
	if s.NeedsSetup() {
		t.Error("asked again after it was skipped")
	}
}

func TestAccessTest(t *testing.T) {
	_, _, call := setupServer(t, Hooks{TestAccess: func(_ context.Context, n string) (string, string, error) {
		if n == "bad" {
			return "", "", errors.New("ExpiredToken")
		}
		return "123456789012", "arn:aws:iam::123456789012:user/x", nil
	}})
	if code, m := call("POST", "/api/setup/aws/test", `{"name":"lab"}`); code != 200 || m["account"] != "123456789012" {
		t.Errorf("%d %v", code, m)
	}
	if code, m := call("POST", "/api/setup/aws/test", `{"name":"bad"}`); code != 400 || !strings.Contains(m["error"].(string), "ExpiredToken") {
		t.Errorf("%d %v", code, m)
	}
	if code, _ := call("POST", "/api/setup/aws/test", `{"name":"a;b"}`); code != 400 {
		t.Errorf("odd name: %d", code)
	}
}

func TestSSHKeyIsStoredEncryptedAndServerKeyPinned(t *testing.T) {
	var probes []sshx.Config
	s, base, call := setupServer(t, Hooks{})
	s.cfg.SSHProbe = func(_ context.Context, c sshx.Config) (sshx.Result, error) {
		probes = append(probes, c)
		if c.HostKey != "" && c.HostKey != "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGaF9z7SFbYTw0K+bpkrkCESDG7t5G37lqrqfq4oiMsz" {
			return sshx.Result{}, sshx.ErrHostKeyChanged
		}
		return sshx.Result{HostKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGaF9z7SFbYTw0K+bpkrkCESDG7t5G37lqrqfq4oiMsz", Fingerprint: "SHA256:x", FirstSeen: c.HostKey == ""}, nil
	}
	body, _ := json.Marshal(map[string]any{"host": "bastion.example.com", "user": "nimbai", "bastion": true, "key": testKey(t)})
	code, m := call("PUT", "/api/setup/ssh", string(body))
	if code != 200 || m["has_key"] != true || strings.Contains(toJSON(m), "PRIVATE") {
		t.Fatalf("%d %v", code, m)
	}
	for _, f := range []string{"settings.json", "secrets.enc"} {
		if b, _ := os.ReadFile(filepath.Join(base, f)); strings.Contains(string(b), "OPENSSH") {
			t.Errorf("%s shows the private key", f)
		}
	}
	if code, m := call("POST", "/api/setup/ssh/test", ""); code != 200 || m["first_seen"] != true {
		t.Fatalf("%d %v", code, m)
	}
	if !strings.Contains(string(probes[0].Key), "BEGIN OPENSSH") {
		t.Error("the stored key did not reach the probe")
	}
	// the key is now pinned, and shown as a fingerprint
	if _, m := call("GET", "/api/setup", ""); !strings.HasPrefix(m["ssh"].(map[string]any)["fingerprint"].(string), "SHA256:") {
		t.Errorf("no fingerprint: %v", m["ssh"])
	}
	if code, _ := call("POST", "/api/setup/ssh/test", ""); code != 200 || probes[1].HostKey == "" {
		t.Errorf("second test did not use the pinned key: %d %+v", code, probes[1])
	}
	// a new host forgets the old pin; saving without a key keeps the stored one
	if code, m := call("PUT", "/api/setup/ssh", `{"host":"10.0.0.9","user":"nimbai"}`); code != 200 || m["fingerprint"] != nil {
		t.Errorf("%d %v", code, m)
	}
	if code, _ := call("PUT", "/api/setup/ssh", `{"host":"h","user":"u","key":"ssh-ed25519 AAAA public"}`); code != 400 {
		t.Errorf("a public key was accepted: %d", code)
	}
	if code, _ := call("PUT", "/api/setup/ssh", `{"clear":true}`); code != 200 || settings.NewStore(base).HasSecret(sshKeySecret) {
		t.Error("remove left the key behind")
	}
}

func TestWebhookAddressIsSecretAndTestIsSent(t *testing.T) {
	var got string
	var sig string
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got, sig = string(b), r.Header.Get("X-Nimbai-Signature")
	}))
	defer hook.Close()
	_, base, call := setupServer(t, Hooks{})
	url := hook.URL + "/services/T000/B000/TOKENPART"
	code, m := call("PUT", "/api/setup/webhook", `{"url":"`+url+`","signing":"s3"}`)
	if code != 200 || m["has_url"] != true || m["has_signing"] != true || strings.Contains(toJSON(m), "TOKENPART") {
		t.Fatalf("%d %v", code, m)
	}
	if b, _ := os.ReadFile(filepath.Join(base, "settings.json")); strings.Contains(string(b), "TOKENPART") {
		t.Error("the webhook address is in settings.json")
	}
	if code, m := call("POST", "/api/setup/webhook/test", ""); code != 200 {
		t.Fatalf("%d %v", code, m)
	}
	if !strings.Contains(got, `"type":"test"`) || !strings.HasPrefix(sig, "sha256=") {
		t.Errorf("body %s sig %q", got, sig)
	}
	if code, _ := call("PUT", "/api/setup/webhook", `{"url":"file:///etc/passwd"}`); code != 400 {
		t.Errorf("odd address: %d", code)
	}
	if code, _ := call("PUT", "/api/setup/webhook", `{"clear":true}`); code != 200 {
		t.Error("clear")
	}
	if code, _ := call("POST", "/api/setup/webhook/test", ""); code != 400 {
		t.Error("test without an address")
	}
}

func TestSettingsLiveOnTheMainPage(t *testing.T) {
	_, ts, _ := newTestServer(t, Hooks{})
	resp := do(t, ts, "GET", "/", "", nil)
	b, _ := io.ReadAll(resp.Body)
	for _, want := range []string{`id="tab-aws"`, `id="tab-gcp"`, `id="tab-model"`, `data-tab="setup"`, "/static/settings.js", "/static/theme.js", `id="theme"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("main page lacks %s", want)
		}
	}
	if strings.Count(string(b), `id="llm-provider"`) != 1 || strings.Contains(string(b), `id="s-provider"`) {
		t.Error("the model is configured in more than one place")
	}
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "unsafe-inline") {
		t.Errorf("csp %q", csp)
	}
	for _, js := range []string{"/static/settings.js", "/static/theme.js"} {
		if r := do(t, ts, "GET", js, "", nil); r.StatusCode != 200 || !strings.HasPrefix(r.Header.Get("Content-Type"), "text/javascript") {
			t.Errorf("%s: %d", js, r.StatusCode)
		}
	}
	if r := do(t, ts, "GET", "/setup", "", nil); r.StatusCode != 303 || r.Header.Get("Location") != "/#settings" {
		t.Errorf("/setup: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
}

func TestHealthzSaysNimbaiAndALockedBrowserIsToldWhatToDo(t *testing.T) {
	_, ts, _ := newTestServer(t, Hooks{})
	resp, err := http.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(b) != "nimbai\n" {
		t.Errorf("healthz: %d %q", resp.StatusCode, b)
	}
	resp, _ = http.Get(ts.URL + "/api/settings")
	b, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 401 || !strings.Contains(string(b), "nimbai open") || strings.Contains(string(b), "provider") {
		t.Errorf("locked: %d %s", resp.StatusCode, b)
	}
}

// A first run has no history at all; the page must get lists, not nulls.
func TestFreshStateHasEmptyListsNotNull(t *testing.T) {
	_, ts, _ := newTestServer(t, Hooks{})
	resp := do(t, ts, "GET", "/api/state", "", nil)
	b, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(b), `"scans":[]`) {
		t.Errorf("state: %s", b)
	}
}
