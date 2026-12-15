package app

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nimbai/internal/awsauth"
	"nimbai/internal/settings"
)

// fakeConns stores for real and fakes only what would call AWS.
type fakeConns struct {
	*awsauth.Manager
	approve chan error
}

func (f *fakeConns) Test(_ context.Context, name string) (awsauth.Identity, error) {
	if name == "broken" {
		return awsauth.Identity{}, errors.New("InvalidClientTokenId")
	}
	return awsauth.Identity{Account: "123456789012", ARN: "arn:aws:iam::123456789012:user/" + name}, nil
}

func (f *fakeConns) Login(_ context.Context, name string) (string, string, time.Time, func(context.Context) error, error) {
	return "https://acme.awsapps.com/start/#/device?user_code=WXYZ-1234", "WXYZ-1234", time.Now().Add(time.Minute),
		func(ctx context.Context) error {
			select {
			case err := <-f.approve:
				return err
			case <-ctx.Done():
				return ctx.Err()
			}
		}, nil
}

func (f *fakeConns) Accounts(context.Context, string) ([]awsauth.Account, error) {
	return []awsauth.Account{{ID: "123456789012", Name: "prod", Roles: []string{"ReadOnlyAccess"}}}, nil
}

func newConnServer(t *testing.T) (*fakeConns, string, func(method, path, body string) (int, map[string]any)) {
	t.Helper()
	s, ts, base := newTestServer(t, Hooks{
		CLIProfiles: func() ([]string, error) { return []string{"legacy"}, nil },
		RoleTemplate: func(_ context.Context, q TemplateRequest) (TemplateResult, error) {
			return TemplateResult{Template: "{}", TrustedAccount: q.TrustedAccount, ExternalID: "nimbai-generated"}, nil
		},
	})
	fc := &fakeConns{Manager: awsauth.New(base, settings.NewStore(base)), approve: make(chan error, 1)}
	s.cfg.Connections = fc
	call := func(method, path, body string) (int, map[string]any) {
		resp := do(t, ts, method, path, body, nil)
		b, _ := io.ReadAll(resp.Body)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		return resp.StatusCode, m
	}
	return fc, base, call
}

func TestConnectionsAreSavedWithoutEchoingSecrets(t *testing.T) {
	_, base, call := newConnServer(t)
	code, m := call("PUT", "/api/connections", `{"name":"lab","method":"keys","access_key_id":"AKIAABCDEFGHIJKLMNOP","secret_access_key":"very-secret-value"}`)
	if code != 200 {
		t.Fatalf("%d %v", code, m)
	}
	raw, _ := json.Marshal(m)
	if strings.Contains(string(raw), "very-secret-value") || strings.Contains(string(raw), "secret_ref") {
		t.Fatalf("the answer reveals the secret or its reference: %s", raw)
	}
	if !strings.Contains(string(raw), `"has_secret":true`) || !strings.Contains(string(raw), `"legacy"`) {
		t.Errorf("list %s", raw)
	}
	for _, f := range []string{"connections.json", "settings.json"} {
		if b, _ := os.ReadFile(filepath.Join(base, f)); strings.Contains(string(b), "very-secret-value") {
			t.Errorf("%s holds the secret", f)
		}
	}
	// saving again without the secret keeps it; the browser cannot redirect it
	code, m = call("PUT", "/api/connections", `{"name":"lab","method":"keys","access_key_id":"AKIAABCDEFGHIJKLMNOP","region":"eu-north-1","secret_ref":"env:HOME"}`)
	if code != 200 {
		t.Fatalf("%d %v", code, m)
	}
	cs, _ := settings.NewStore(base).Resolve("secret:aws-key-lab")
	if cs != "very-secret-value" {
		t.Errorf("stored secret is %q", cs)
	}
	b, _ := os.ReadFile(filepath.Join(base, "connections.json"))
	if strings.Contains(string(b), "env:HOME") {
		t.Error("the browser pointed a key at an environment variable")
	}

	if code, m := call("POST", "/api/connections/lab/test", ""); code != 200 || m["account"] != "123456789012" {
		t.Errorf("test: %d %v", code, m)
	}
	if code, m := call("PUT", "/api/connections", `{"name":"x","method":"keys","access_key_id":"nope","secret_access_key":"s"}`); code != 400 || m["error"] == "" {
		t.Errorf("bad key accepted: %d %v", code, m)
	}
	if code, _ := call("DELETE", "/api/connections/lab", ""); code != 200 {
		t.Errorf("delete: %d", code)
	}
	if code, _ := call("POST", "/api/connections/..%2Fetc/test", ""); code != 400 && code != 404 {
		t.Errorf("odd name: %d", code)
	}
}

func TestBrowserSignInIsPolledUntilApproved(t *testing.T) {
	fc, _, call := newConnServer(t)
	if code, m := call("PUT", "/api/connections", `{"name":"org","method":"sso","sso_start_url":"https://acme.awsapps.com/start/","sso_region":"eu-north-1"}`); code != 200 {
		t.Fatalf("%d %v", code, m)
	}
	code, m := call("POST", "/api/connections/org/login", "")
	if code != 200 || m["code"] != "WXYZ-1234" || m["state"] != "pending" {
		t.Fatalf("%d %v", code, m)
	}
	if _, m := call("GET", "/api/connections/org/login", ""); m["state"] != "pending" {
		t.Fatalf("%v", m)
	}
	fc.approve <- nil
	deadline := time.Now().Add(2 * time.Second)
	for {
		_, m = call("GET", "/api/connections/org/login", "")
		if m["state"] == "done" || time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if m["state"] != "done" {
		t.Fatalf("state %v", m)
	}
	if code, m := call("GET", "/api/connections/org/accounts", ""); code != 200 || !strings.Contains(toJSON(m), "ReadOnlyAccess") {
		t.Errorf("accounts %d %v", code, m)
	}
	if code, _ := call("GET", "/api/connections/other/login", ""); code != 404 {
		t.Errorf("no sign-in: %d", code)
	}
	// the trailing slash of the portal address is dropped
	cs, _ := fc.List()
	if cs[0].StartURL != "https://acme.awsapps.com/start" {
		t.Errorf("start url %q", cs[0].StartURL)
	}
}

func TestRoleTemplateEndpoint(t *testing.T) {
	_, _, call := newConnServer(t)
	code, m := call("POST", "/api/connections/template", `{"trusted_account":"111122223333"}`)
	if code != 200 || m["external_id"] != "nimbai-generated" || m["trusted_account"] != "111122223333" {
		t.Errorf("%d %v", code, m)
	}
	if code, _ := call("POST", "/api/connections/template", `{"source":"a;b$(x)"}`); code != 400 {
		t.Errorf("odd source: %d", code)
	}
}

func TestConnectionWritesNeedTheHeader(t *testing.T) {
	_, ts, _ := newTestServer(t, Hooks{})
	resp := do(t, ts, "PUT", "/api/connections", `{}`, func(r *http.Request) { r.Header.Del("X-Nimbai") })
	if resp.StatusCode != 403 {
		t.Errorf("status %d", resp.StatusCode)
	}
	if resp := do(t, ts, "GET", "/api/connections", "", nil); resp.StatusCode != 501 {
		t.Errorf("without a manager: %d", resp.StatusCode)
	}
}

func toJSON(v any) string { b, _ := json.Marshal(v); return string(b) }
