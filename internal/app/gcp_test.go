package app

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"nimbai/internal/settings"
)

type fakeGCP struct {
	conns []GCPConn
	key   string // the last key handed over
	fail  error
}

func (f *fakeGCP) List() ([]GCPConn, error) { return f.conns, nil }
func (f *fakeGCP) Login() GCPLogin          { return GCPLogin{Found: true, Kind: "authorized_user", Path: "/x"} }
func (f *fakeGCP) Save(ctx context.Context, c GCPConn, key string) (GCPConn, error) {
	if f.fail != nil {
		return GCPConn{}, f.fail
	}
	f.key = key
	c.ProjectNumber = "42"
	f.conns = append(f.conns, c)
	return c, nil
}
func (f *fakeGCP) Test(ctx context.Context, name string) (GCPConn, error) { return f.conns[0], nil }
func (f *fakeGCP) Remove(name string) error                               { f.conns = nil; return nil }

func newGCPServer(t *testing.T, g GCP, hooks Hooks) *httptest.Server {
	t.Helper()
	base := t.TempDir()
	s, err := New(Config{Base: base, Store: settings.NewStore(base), Token: "tok", Hooks: hooks, GCP: g})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	s.SetAllowedHosts(strings.TrimPrefix(ts.URL, "http://"))
	return ts
}

func TestGCPConnectionsAreCheckedAndTheKeyIsNeverReturned(t *testing.T) {
	g := &fakeGCP{}
	ts := newGCPServer(t, g, Hooks{})
	for _, bad := range []string{
		`{"name":"lab","project":"Nimbai Lab"}`,                    // a name, not an ID
		`{"name":"lab","project":"123456789012"}`,                  // a number
		`{"name":"../x","project":"nimbai-lab"}`,                   // a path
		`{"name":"lab","project":"nimbai-lab","act_as":"someone"}`, // not a service account
		`{"name":"lab","project":"nimbai-lab","key":"{\"a\":1}"}`,  // not a key
		`{"name":"lab","project":"nimbai-lab","key":"not json at all"}`,
	} {
		if r := do(t, ts, "PUT", "/api/gcp/connections", bad, nil); r.StatusCode != 400 {
			t.Errorf("%s: accepted (%d)", bad, r.StatusCode)
		}
	}
	if len(g.conns) != 0 {
		t.Fatal("a refused request reached the store")
	}
	key := `{"type":"service_account","client_email":"r@nimbai-lab.iam.gserviceaccount.com","private_key":"SECRET-PART"}`
	body, _ := json.Marshal(map[string]string{"name": "lab", "project": "nimbai-lab", "act_as": "nimbai-reader@nimbai-lab.iam.gserviceaccount.com", "key": key})
	r := do(t, ts, "PUT", "/api/gcp/connections", string(body), nil)
	b, _ := io.ReadAll(r.Body)
	if r.StatusCode != 200 || g.key != key || g.conns[0].Login != "key" {
		t.Fatalf("save: %d %s (login %q)", r.StatusCode, b, g.conns[0].Login)
	}
	r = do(t, ts, "GET", "/api/gcp", "", nil)
	list, _ := io.ReadAll(r.Body)
	for _, s := range [][]byte{b, list} {
		if strings.Contains(string(s), "SECRET-PART") {
			t.Fatalf("the key came back: %s", s)
		}
	}
	if !strings.Contains(string(list), `"project":"nimbai-lab"`) {
		t.Fatalf("list: %s", list)
	}
	// the scan list sees it too
	r = do(t, ts, "GET", "/api/state", "", nil)
	var st struct {
		GCP []GCPConn `json:"gcp"`
	}
	_ = json.NewDecoder(r.Body).Decode(&st)
	if len(st.GCP) != 1 || st.GCP[0].Name != "lab" {
		t.Fatalf("state: %+v", st.GCP)
	}
	// a failed test is the answer, and nothing is saved
	g.fail = errors.New("Permission iam.serviceAccounts.getAccessToken denied")
	r = do(t, ts, "PUT", "/api/gcp/connections", `{"name":"other","project":"other-project"}`, nil)
	b, _ = io.ReadAll(r.Body)
	if r.StatusCode != 400 || !strings.Contains(string(b), "getAccessToken") || len(g.conns) != 1 {
		t.Fatalf("failed test: %d %s", r.StatusCode, b)
	}
	if r := do(t, ts, "DELETE", "/api/gcp/connections/lab", "", nil); r.StatusCode != 200 || g.conns != nil {
		t.Fatalf("remove: %d", r.StatusCode)
	}
}

func TestScanRequestCarriesTheCloud(t *testing.T) {
	got := make(chan ScanRequest, 1)
	hooks := Hooks{Scan: func(ctx context.Context, r ScanRequest, c string, progress func(string)) (string, error) {
		got <- r
		return "", errors.New("stop here")
	}}
	ts := newGCPServer(t, &fakeGCP{}, hooks)
	if r := do(t, ts, "POST", "/api/scan", `{"cloud":"azure","profile":"x"}`, nil); r.StatusCode != 400 {
		t.Fatalf("unknown cloud accepted: %d", r.StatusCode)
	}
	if r := do(t, ts, "POST", "/api/scan", `{"cloud":"gcp","profile":"lab"}`, nil); r.StatusCode != 202 {
		t.Fatalf("start: %d", r.StatusCode)
	}
	select {
	case r := <-got:
		if r.Cloud != "gcp" || r.Profile != "lab" {
			t.Fatalf("hook got %+v", r)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("scan did not start")
	}
}
