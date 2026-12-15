package gcp

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

func req(method, u string) *http.Request {
	r, _ := http.NewRequest(method, u, nil)
	return r
}

func TestGuardLetsOnlyReadsThrough(t *testing.T) {
	ok := []*http.Request{
		req("GET", "https://compute.googleapis.com/compute/v1/projects/p/aggregated/instances"),
		req("GET", "https://cloudasset.googleapis.com/v1/projects/p:searchAllResources"),
		req("POST", "https://oauth2.googleapis.com/token"),
		req("POST", "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/a@b:generateAccessToken"),
	}
	for _, r := range ok {
		if !Allowed(r) {
			t.Errorf("refused %s %s", r.Method, r.URL)
		}
	}
	bad := []*http.Request{
		req("POST", "https://compute.googleapis.com/compute/v1/projects/p/zones/z/instances"),
		req("DELETE", "https://compute.googleapis.com/compute/v1/projects/p/zones/z/instances/vm"),
		req("PATCH", "https://storage.googleapis.com/storage/v1/b/x"),
		req("PUT", "https://cloudresourcemanager.googleapis.com/v1/projects/p"),
		req("POST", "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/a@b:signBlob"),
		req("POST", "https://oauth2.googleapis.com/revoke"),
		req("GET", "http://compute.googleapis.com/x"),
		req("GET", "https://evil.example.com/x"),
		req("GET", "https://googleapis.com.evil.example/x"),
	}
	for _, r := range bad {
		if Allowed(r) {
			t.Errorf("let through %s %s", r.Method, r.URL)
		}
	}
	log := NewAPILog(nil, "p")
	g := &Guard{Base: http.DefaultTransport, Log: log}
	_, err := g.RoundTrip(bad[0])
	var b *ErrBlocked
	if !errors.As(err, &b) {
		t.Fatalf("want ErrBlocked, got %v", err)
	}
	if c, bl := log.Counts(); c != 0 || bl != 1 {
		t.Fatalf("counts %d/%d", c, bl)
	}
}

func TestNames(t *testing.T) {
	for in, want := range map[string]string{
		"compute.googleapis.com/Instance":    "google_compute_instance",
		"logging.googleapis.com/LogView":     "google_logging_log_view",
		"spanner.googleapis.com/Instance":    "google_spanner_instance",
		"storage.googleapis.com/Bucket":      "google_storage_bucket",
		"run.googleapis.com/Service":         "google_cloud_run_v2_service",
		"iam.googleapis.com/ServiceAccount":  "google_service_account",
		"pubsub.googleapis.com/Subscription": "google_pubsub_subscription",
	} {
		if got := TFType(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
	for in, want := range map[string]string{"europe-north1-a": "europe-north1", "us-central1": "us-central1", "global": "global", "": "global", "eu": "eu"} {
		if got := regionOf(in); got != want {
			t.Errorf("regionOf(%q) = %q", in, got)
		}
	}
}

func TestFirewallOpenFromInternet(t *testing.T) {
	var f gceFirewall
	_ = json.Unmarshal([]byte(`{"direction":"INGRESS","sourceRanges":["0.0.0.0/0"],"allowed":[{"IPProtocol":"tcp","ports":["20-25","80"]},{"IPProtocol":"tcp","ports":["3389"]}]}`), &f)
	if got := strings.Join(f.openFromInternet(), ";"); got != "RDP (3389);SSH (22)" {
		t.Fatalf("got %q", got)
	}
	f.SourceRanges = []string{"10.0.0.0/8"}
	if len(f.openFromInternet()) != 0 {
		t.Fatal("internal range flagged")
	}
	f.SourceRanges, f.Disabled = []string{"::/0"}, true
	if len(f.openFromInternet()) != 0 {
		t.Fatal("disabled rule flagged")
	}
	var all gceFirewall
	_ = json.Unmarshal([]byte(`{"sourceRanges":["0.0.0.0/0"],"allowed":[{"IPProtocol":"all"}]}`), &all)
	if got := strings.Join(all.openFromInternet(), ";"); got != "all ports" {
		t.Fatalf("all: %q", got)
	}
}

// fakeGoogle answers like Google's APIs. The client keeps the real URLs (so
// the guard sees them); a transport under the guard sends them here.
type fakeGoogle struct {
	t      *testing.T
	mu     sync.Mutex
	paths  []string
	assets string // searchAllResources answer; "" = API disabled
	key    *rsa.PrivateKey
	// answers for the other APIs; "" = an empty list
	iam, keys, sql, gke, recs string
}

const disabled = `{"error":{"code":403,"status":"PERMISSION_DENIED","message":"API has not been used in project lab before or it is disabled.","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"SERVICE_DISABLED","metadata":{"service":"%s"}}]}}`

func orEmpty(s, empty string) string {
	if s == "" {
		return empty
	}
	return s
}

func (g *fakeGoogle) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	g.paths = append(g.paths, r.Method+" "+r.Host+r.URL.Path)
	g.mu.Unlock()
	if r.Host == "oauth2.googleapis.com" {
		_ = r.ParseForm()
		if r.Form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" || strings.Count(r.Form.Get("assertion"), ".") != 2 {
			http.Error(w, `{"error":"invalid_grant"}`, 400)
			return
		}
		io.WriteString(w, `{"access_token":"tok","expires_in":3600}`)
		return
	}
	if r.Header.Get("Authorization") != "Bearer tok" {
		w.WriteHeader(401)
		return
	}
	switch {
	case strings.HasSuffix(r.URL.Path, ":searchAllIamPolicies"):
		io.WriteString(w, orEmpty(g.iam, `{}`))
	case strings.HasSuffix(r.URL.Path, "/keys"):
		if r.URL.Query().Get("keyTypes") != "USER_MANAGED" {
			g.t.Errorf("keys asked without USER_MANAGED")
		}
		io.WriteString(w, orEmpty(g.keys, `{}`))
	case strings.HasSuffix(r.URL.Path, "/recommendations"):
		if strings.Contains(r.URL.Path, "instance.IdleResourceRecommender") && strings.Contains(r.URL.Path, "/europe-north1-a/") {
			io.WriteString(w, orEmpty(g.recs, `{}`))
			return
		}
		io.WriteString(w, `{}`)
	case r.Host == "sqladmin.googleapis.com":
		if g.sql == "" {
			w.WriteHeader(403)
			fmt.Fprintf(w, disabled, "sqladmin.googleapis.com")
			return
		}
		io.WriteString(w, g.sql)
	case r.Host == "container.googleapis.com":
		if g.gke == "" {
			w.WriteHeader(403)
			fmt.Fprintf(w, disabled, "container.googleapis.com")
			return
		}
		io.WriteString(w, g.gke)
	case strings.HasSuffix(r.URL.Path, ":searchAllResources"):
		if g.assets == "" {
			w.WriteHeader(403)
			io.WriteString(w, `{"error":{"code":403,"status":"PERMISSION_DENIED","message":"Cloud Asset API has not been used in project lab before or it is disabled.","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"SERVICE_DISABLED","metadata":{"service":"cloudasset.googleapis.com"}}]}}`)
			return
		}
		io.WriteString(w, g.assets)
	case strings.HasSuffix(r.URL.Path, "/aggregated/instances"):
		io.WriteString(w, `{"items":{"zones/europe-north1-a":{"instances":[{"name":"web","status":"RUNNING",
		 "selfLink":"https://www.googleapis.com/compute/v1/projects/lab/zones/europe-north1-a/instances/web",
		 "machineType":"https://www.googleapis.com/compute/v1/projects/lab/zones/europe-north1-a/machineTypes/e2-micro",
		 "zone":"https://www.googleapis.com/compute/v1/projects/lab/zones/europe-north1-a",
		 "networkInterfaces":[{"network":"https://www.googleapis.com/compute/v1/projects/lab/global/networks/default",
		   "subnetwork":"https://www.googleapis.com/compute/v1/projects/lab/regions/europe-north1/subnetworks/default",
		   "networkIP":"10.166.0.2","accessConfigs":[{"natIP":"34.88.1.2"}]}],
		 "disks":[{"source":"https://www.googleapis.com/compute/v1/projects/lab/zones/europe-north1-a/disks/web","boot":true}],
		 "serviceAccounts":[{"email":"621@developer.gserviceaccount.com"},{"email":"621-compute@developer.gserviceaccount.com","scopes":["https://www.googleapis.com/auth/cloud-platform"]}]}]}}}`)
	case strings.HasSuffix(r.URL.Path, "/aggregated/disks"):
		io.WriteString(w, `{"items":{"zones/europe-north1-a":{"disks":[
		 {"name":"web","sizeGb":"10","type":"x/diskTypes/pd-balanced","zone":"x/zones/europe-north1-a","users":["x"],
		  "selfLink":"https://www.googleapis.com/compute/v1/projects/lab/zones/europe-north1-a/disks/web"},
		 {"name":"old","sizeGb":"100","type":"x/diskTypes/pd-standard","zone":"x/zones/europe-north1-a",
		  "selfLink":"https://www.googleapis.com/compute/v1/projects/lab/zones/europe-north1-a/disks/old"}]}},
		 "nextPageToken":""}`)
	case strings.HasSuffix(r.URL.Path, "/aggregated/addresses"):
		io.WriteString(w, `{"items":{"regions/europe-north1":{"addresses":[{"name":"spare","address":"34.88.9.9","addressType":"EXTERNAL","status":"RESERVED",
		 "region":"x/regions/europe-north1","selfLink":"https://www.googleapis.com/compute/v1/projects/lab/regions/europe-north1/addresses/spare"}]}}}`)
	case strings.HasSuffix(r.URL.Path, "/global/firewalls"):
		if r.URL.Query().Get("pageToken") == "" {
			io.WriteString(w, `{"items":[{"name":"default-allow-ssh","direction":"INGRESS","sourceRanges":["0.0.0.0/0"],"allowed":[{"IPProtocol":"tcp","ports":["22"]}],
			 "network":"https://www.googleapis.com/compute/v1/projects/lab/global/networks/default",
			 "selfLink":"https://www.googleapis.com/compute/v1/projects/lab/global/firewalls/default-allow-ssh"}],"nextPageToken":"p2"}`)
			return
		}
		io.WriteString(w, `{"items":[{"name":"internal","direction":"INGRESS","sourceRanges":["10.128.0.0/9"],"allowed":[{"IPProtocol":"all"}],
		 "network":"https://www.googleapis.com/compute/v1/projects/lab/global/networks/default",
		 "selfLink":"https://www.googleapis.com/compute/v1/projects/lab/global/firewalls/internal"}]}`)
	default:
		g.t.Errorf("unexpected %s %s", r.Method, r.URL)
		w.WriteHeader(404)
	}
}

type redirect struct{ to *url.URL }

func (rd redirect) RoundTrip(r *http.Request) (*http.Response, error) {
	r2 := r.Clone(r.Context())
	r2.Host = r.URL.Host
	r2.URL.Scheme, r2.URL.Host = rd.to.Scheme, rd.to.Host
	return http.DefaultTransport.RoundTrip(r2)
}

func newFake(t *testing.T, assets string) (*fakeGoogle, *Client) {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	keyJSON, _ := json.Marshal(map[string]string{
		"type": "service_account", "project_id": "lab", "client_email": "nimbai-reader@lab.iam.gserviceaccount.com",
		"private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
	})
	g := &fakeGoogle{t: t, assets: assets, key: k}
	srv := httptest.NewServer(g)
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	log := NewAPILog(nil, "lab")
	hc := NewHTTP(log, redirect{u})
	ts, id, err := FromJSON(hc, keyJSON)
	if err != nil {
		t.Fatal(err)
	}
	if id.Email != "nimbai-reader@lab.iam.gserviceaccount.com" || id.Project != "lab" {
		t.Fatalf("identity %+v", id)
	}
	return g, NewClient(hc, ts, id, log)
}

func byName(out Out, name string) map[string]string {
	for _, n := range out.Nodes {
		if n.Name == name {
			m := map[string]string{"type": n.Type, "status": string(n.Status), "vpc": n.VPCID, "region": n.Region, "waste": n.WasteReason}
			for k, v := range n.Attrs {
				m[k] = v
			}
			return m
		}
	}
	return nil
}

func TestScanWithInventory(t *testing.T) {
	assets := `{"results":[
	 {"name":"//compute.googleapis.com/projects/lab/zones/europe-north1-a/instances/web","assetType":"compute.googleapis.com/Instance","displayName":"web","location":"europe-north1-a","labels":{"goog-terraform-provisioned":"true"},"state":"RUNNING"},
	 {"name":"//compute.googleapis.com/projects/lab/global/networks/default","assetType":"compute.googleapis.com/Network","displayName":"default","location":"global"},
	 {"name":"//compute.googleapis.com/projects/lab/regions/europe-north1/subnetworks/default","assetType":"compute.googleapis.com/Subnetwork","displayName":"default","location":"europe-north1"},
	 {"name":"//storage.googleapis.com/lab-logs","assetType":"storage.googleapis.com/Bucket","displayName":"lab-logs","location":"europe-north1"},
	 {"name":"//serviceusage.googleapis.com/projects/621/services/compute.googleapis.com","assetType":"serviceusage.googleapis.com/Service"}]}`
	g, c := newFake(t, assets)
	out := Scan(context.Background(), c, "lab")
	if len(out.Warnings) > 0 {
		t.Fatalf("warnings %v", out.Warnings)
	}
	web := byName(out, "web")
	if web["status"] != "managed" || web["vpc"] != "//compute.googleapis.com/projects/lab/global/networks/default" ||
		web["public_ip"] != "34.88.1.2" || web["private_ip"] != "10.166.0.2" || web["machine_type"] != "e2-micro" || web["region"] != "europe-north1" {
		t.Fatalf("web %v", web)
	}
	if old := byName(out, "old"); old["waste"] != "Unattached disk" {
		t.Fatalf("old disk %v", old)
	}
	if sp := byName(out, "spare"); sp["waste"] != "Unused static external IP" {
		t.Fatalf("address %v", sp)
	}
	if byName(out, "compute.googleapis.com") != nil {
		t.Fatal("enabled-service bookkeeping is on the map")
	}
	if b := byName(out, "lab-logs"); b["type"] != "google_storage_bucket" || b["status"] != "shadow_it" {
		t.Fatalf("bucket %v", b)
	}
	rules := map[string]bool{}
	for _, f := range out.Findings {
		rules[f.Rule] = true
	}
	for _, r := range []string{"gcp.firewall-admin-open", "gcp.vm-default-service-account", "gcp.default-network"} {
		if !rules[r] {
			t.Errorf("missing finding %s (have %v)", r, rules)
		}
	}
	if !out.Inventory || len(out.Regions) != 1 || out.Regions[0] != "europe-north1" {
		t.Fatalf("inventory %v regions %v", out.Inventory, out.Regions)
	}
	cov := CostServices(out.Inventory, out.Nodes)
	if cov["google_sql_database_instance"] == "" {
		t.Fatal("inventory scan should cover types it did not find")
	}
	for _, p := range g.paths {
		if !strings.HasPrefix(p, "GET ") && p != "POST oauth2.googleapis.com/token" {
			t.Errorf("write call %s", p)
		}
	}
	if calls, blocked := c.Log.Counts(); calls == 0 || blocked != 0 {
		t.Fatalf("calls %d blocked %d", calls, blocked)
	}
}

func TestScanWithoutInventoryStillMapsCompute(t *testing.T) {
	_, c := newFake(t, "")
	out := Scan(context.Background(), c, "lab")
	if out.Inventory || len(out.Warnings) != 1 || !strings.Contains(out.Warnings[0], "gcloud services enable cloudasset.googleapis.com --project lab") {
		t.Fatalf("warnings %v", out.Warnings)
	}
	if web := byName(out, "web"); web == nil || web["type"] != "google_compute_instance" {
		t.Fatalf("web not mapped from Compute: %v", web)
	}
	if cov := CostServices(out.Inventory, out.Nodes); cov["google_storage_bucket"] != "" {
		t.Fatal("a Compute-only scan must not claim to cover buckets")
	}
}

func TestImpersonationURL(t *testing.T) {
	u := "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/nimbai-reader@lab.iam.gserviceaccount.com:generateAccessToken"
	if got := saFromImpersonationURL(u); got != "nimbai-reader@lab.iam.gserviceaccount.com" {
		t.Fatal(got)
	}
}
