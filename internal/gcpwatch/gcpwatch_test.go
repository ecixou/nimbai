package gcpwatch

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"nimbai/internal/engine"
	"nimbai/internal/gcp"
	"nimbai/internal/watch"
)

type tok struct{}

func (tok) Token(context.Context) (string, error) { return "t", nil }

type redirect struct{ to *url.URL }

func (rd redirect) RoundTrip(r *http.Request) (*http.Response, error) {
	r2 := r.Clone(r.Context())
	r2.Host = r.URL.Host
	r2.URL.Scheme, r2.URL.Host = rd.to.Scheme, rd.to.Host
	return http.DefaultTransport.RoundTrip(r2)
}

// fake answers by host and path; metrics by the metric type in the filter.
type fake struct {
	mu      sync.Mutex
	methods []string
	answers map[string]string // key: path suffix or metric type
	status  map[string]int
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.methods = append(f.methods, r.Method)
	f.mu.Unlock()
	key := r.URL.Path
	if strings.HasSuffix(r.URL.Path, "/timeSeries") {
		flt := r.URL.Query().Get("filter")
		i := strings.Index(flt, `metric.type="`)
		key = flt[i+13:]
		key = key[:strings.Index(key, `"`)]
	}
	for k, v := range f.answers {
		if strings.HasSuffix(key, k) {
			if st := f.status[k]; st != 0 {
				w.WriteHeader(st)
			}
			io.WriteString(w, v)
			return
		}
	}
	io.WriteString(w, `{}`)
}

func source(t *testing.T, f *fake) Source {
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	log := gcp.NewAPILog(nil, "lab")
	return Source{C: gcp.NewClient(gcp.NewHTTP(log, redirect{u}), tok{}, gcp.Identity{}, log), Project: "lab"}
}

const vmID = "//compute.googleapis.com/projects/lab/zones/europe-north1-a/instances/web"

func graph() *watch.Graph {
	return watch.NewGraph(engine.ScanResult{Nodes: []engine.ResourceNode{
		{ID: vmID, Name: "web", Type: "google_compute_instance", Attrs: map[string]string{"state": "running"}},
		{ID: "//compute.googleapis.com/projects/lab/zones/europe-north1-a/instances/gone", Name: "gone", Type: "google_compute_instance", Attrs: map[string]string{"state": "running"}},
		{ID: "//cloudsql.googleapis.com/projects/lab/instances/db", Name: "db", Type: "google_sql_database_instance"},
		{ID: "//pubsub.googleapis.com/projects/lab/subscriptions/orders", Name: "orders", Type: "google_pubsub_subscription"},
	}})
}

const instancesAnswer = `{"items":{"zones/europe-north1-a":{"instances":[{"id":"42","name":"web","status":"TERMINATED","zone":"x/zones/europe-north1-a"}]}}}`

func ts(resource, metric, value string) string {
	return `{"timeSeries":[{"metric":{"labels":{` + metric + `}},"resource":{"labels":{` + resource + `}},"points":[
	 {"interval":{"endTime":"2026-12-15T10:10:00Z"},"value":{"doubleValue":` + value + `}},
	 {"interval":{"endTime":"2026-12-15T10:05:00Z"},"value":{"doubleValue":` + value + `}},
	 {"interval":{"endTime":"2026-12-15T10:00:00Z"},"value":{"doubleValue":` + value + `}}]}]}`
}

func kinds(obs []watch.Observation) map[string]watch.Observation {
	m := map[string]watch.Observation{}
	for _, o := range obs {
		m[o.Kind] = o
	}
	return m
}

func run(t *testing.T, c watch.Collector) ([]watch.Observation, error) {
	t.Helper()
	return c.Collect(context.Background(), &watch.Env{Graph: graph(), Now: time.Date(2026, 12, 15, 10, 12, 0, 0, time.UTC)})
}

func TestProblemsAreFound(t *testing.T) {
	f := &fake{answers: map[string]string{
		"/aggregated/instances":                    instancesAnswer,
		"instance/cpu/utilization":                 ts(`"zone":"europe-north1-a"`, `"instance_name":"web"`, "0.97"),
		"agent.googleapis.com/disk/percent_used":   ts(`"instance_id":"42"`, `"device":"/dev/sda1","state":"used"`, "96.5"),
		"agent.googleapis.com/memory/percent_used": ts(`"instance_id":"42"`, `"state":"used"`, "50"),
		"/uptimeCheckConfigs":                      `{"uptimeCheckConfigs":[{"name":"projects/lab/uptimeCheckConfigs/site-1","displayName":"shop"}]}`,
		"uptime_check/check_passed":                `{"timeSeries":[` + series3("site-1", "usa", "0") + `,` + series3("site-1", "eur", "0") + `,` + series3("site-1", "apac", "1") + `]}`,
		"/events":                                  `{"events":[{"name":"e1","title":"Compute Engine errors in europe-north1","state":"ACTIVE","relevance":"IMPACTED","startTime":"2026-12-15T09:00:00Z","eventImpacts":[{"product":{"productName":"Compute Engine"},"location":{"locationName":"europe-north1"}}]},{"name":"e2","title":"elsewhere","state":"ACTIVE","relevance":"NOT_IMPACTED"}]}`,
		"/v1/projects/lab/instances":               `{"items":[{"name":"db","state":"SUSPENDED"}]}`,
		"subscription/oldest_unacked_message_age":  ts(`"subscription_id":"orders"`, ``, "30000"),
	}}
	s := source(t, f)
	all := map[string]watch.Observation{}
	for _, c := range Collectors(s) {
		obs, err := run(t, c)
		if err != nil {
			t.Fatalf("%s: %v", c.Name(), err)
		}
		for k, v := range kinds(obs) {
			all[k] = v
		}
	}
	want := map[string]watch.Severity{
		"vm.stopped": watch.SevWarn, "vm.gone": watch.SevWarn, "vm.cpu": watch.SevWarn,
		"host.disk": watch.SevCrit, "uptime.down": watch.SevCrit, "health.incident": watch.SevCrit,
		"sql.state": watch.SevCrit, "pubsub.backlog": watch.SevCrit,
	}
	for k, sev := range want {
		o, ok := all[k]
		if !ok {
			t.Errorf("missing %s", k)
			continue
		}
		if o.Severity != sev {
			t.Errorf("%s: %s, want %s", k, o.Severity, sev)
		}
	}
	if _, ok := all["host.memory"]; ok {
		t.Error("memory at 50% is not a problem")
	}
	if o := all["host.disk"]; o.NodeID != vmID || !strings.Contains(o.Title, "/dev/sda1 is 96% full") {
		t.Errorf("disk %+v", o)
	}
	if o := all["uptime.down"]; o.Title != "shop is not answering" {
		t.Errorf("uptime %+v", o)
	}
	if o := all["health.incident"]; !o.Immediate {
		t.Error("a Google incident needs no second look")
	}
	for _, m := range f.methods {
		if m != "GET" {
			t.Errorf("%s call", m)
		}
	}
}

func series3(check, loc, v string) string {
	return `{"metric":{"labels":{"check_id":"` + check + `","checker_location":"` + loc + `"}},"resource":{"labels":{}},"points":[{"interval":{"endTime":"2026-12-15T10:10:00Z"},"value":{"doubleValue":` + v + `}}]}`
}

func TestQuietAndUnavailable(t *testing.T) {
	f := &fake{answers: map[string]string{
		"/aggregated/instances": `{"items":{"zones/europe-north1-a":{"instances":[{"id":"42","name":"web","status":"RUNNING","zone":"x/zones/europe-north1-a"},{"id":"43","name":"gone","status":"RUNNING","zone":"x/zones/europe-north1-a"}]}}}`,
		"/events":               `{"error":{"code":403,"status":"PERMISSION_DENIED","message":"Service Health API has not been used in project lab before or it is disabled.","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"SERVICE_DISABLED","metadata":{"service":"servicehealth.googleapis.com"}}]}}`,
	}, status: map[string]int{"/events": 403}}
	s := source(t, f)
	for _, c := range Collectors(s) {
		obs, err := run(t, c)
		switch c.Name() {
		case "host", "uptime", "health":
			if !errors.Is(err, watch.ErrNotAvailable) {
				t.Errorf("%s: want not available, got %v", c.Name(), err)
			}
		default:
			if err != nil {
				t.Errorf("%s: %v", c.Name(), err)
			}
		}
		if len(obs) > 0 {
			t.Errorf("%s: healthy project raised %v", c.Name(), obs)
		}
	}
}
