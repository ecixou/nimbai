// Package gcpwatch is the Problem Monitor's view of a Google Cloud project.
// It reads what Google already measures (Compute state, Cloud Monitoring
// metrics, Service Health, Cloud SQL state) and runs nothing on any machine:
// the "inside the server" signals come from the Ops Agent's metrics.
package gcpwatch

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"nimbai/internal/gcp"
	"nimbai/internal/watch"
)

// Source is what every collector reads from.
type Source struct {
	C       *gcp.Client
	Project string
}

// Collectors are the GCP monitor's collectors.
func Collectors(s Source) []watch.Collector {
	return []watch.Collector{&vmC{s}, &hostC{s}, &uptimeC{s}, &healthC{s}, &sqlC{s}, &pubsubC{s}}
}

func console(path, project string) string {
	return "https://console.cloud.google.com/" + path + "?project=" + url.QueryEscape(project)
}

func instanceID(project, zone, name string) string {
	return "//compute.googleapis.com/projects/" + project + "/zones/" + zone + "/instances/" + name
}

// unavailable turns "the API is off" and "no permission" into
// watch.ErrNotAvailable: a source this project does not use is not blindness.
func unavailable(err error, project string) error {
	if err == nil {
		return nil
	}
	if _, off := gcp.ServiceDisabled(err); off || gcp.Denied(err) {
		return fmt.Errorf("%w: %s", watch.ErrNotAvailable, gcp.Describe(err, project))
	}
	return err
}

type gceInst struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Status   string `json:"status"`
	Zone     string `json:"zone"`
	SelfLink string `json:"selfLink"`
}

// instances lists the project's VMs now (one aggregated call).
func instances(ctx context.Context, s Source) ([]gceInst, error) {
	var out []gceInst
	err := s.C.Pages(ctx, "compute", "/compute/v1/projects/"+s.Project+"/aggregated/instances", nil, func(raw json.RawMessage) error {
		var p struct {
			Items map[string]struct {
				Instances []gceInst `json:"instances"`
			} `json:"items"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return err
		}
		for _, sc := range p.Items {
			out = append(out, sc.Instances...)
		}
		return nil
	})
	for i := range out {
		out[i].Zone = out[i].Zone[strings.LastIndex(out[i].Zone, "/")+1:]
	}
	return out, err
}

// ---------- VMs: state and CPU ----------

type vmC struct{ s Source }

func (*vmC) Name() string  { return "vm" }
func (*vmC) Metered() bool { return false }

func (v *vmC) Collect(ctx context.Context, env *watch.Env) ([]watch.Observation, error) {
	known := env.Graph.NodesOf("google_compute_instance")
	if len(known) == 0 {
		return nil, nil
	}
	now, err := instances(ctx, v.s)
	if err != nil {
		return nil, err
	}
	cur := map[string]gceInst{}
	for _, in := range now {
		cur[instanceID(v.s.Project, in.Zone, in.Name)] = in
	}
	var out []watch.Observation
	for _, n := range known {
		if n.Attrs["state"] != "running" {
			continue // the map already knew it was not running
		}
		in, ok := cur[n.ID]
		switch {
		case !ok:
			out = append(out, watch.Observation{Signal: watch.Signal{
				Key: "vm|gone|" + n.ID, Kind: "vm.gone", NodeID: n.ID, Severity: watch.SevWarn,
				Title: n.Name + " is gone", Evidence: []string{"the last scan saw it running; Compute no longer lists it"},
				Link: console("compute/instances", v.s.Project),
			}})
		case in.Status != "RUNNING":
			out = append(out, watch.Observation{Signal: watch.Signal{
				Key: "vm|stopped|" + n.ID, Kind: "vm.stopped", NodeID: n.ID, Severity: watch.SevWarn,
				Title:    n.Name + " is " + strings.ToLower(in.Status),
				Evidence: []string{"the last scan saw it running", "status now: " + in.Status},
				Link:     console("compute/instancesDetail/zones/"+in.Zone+"/instances/"+in.Name, v.s.Project),
			}})
		}
	}
	// CPU: three 5-minute means in a row above 90%.
	ts, err := v.s.C.ReadMetric(ctx, v.s.Project, `metric.type="compute.googleapis.com/instance/cpu/utilization"`,
		20*time.Minute, 5*time.Minute, "ALIGN_MEAN", env.Now)
	if err != nil {
		return out, nil // state was read; CPU is extra
	}
	for _, t := range ts {
		id := instanceID(v.s.Project, t.Resource["zone"], t.Metric["instance_name"])
		if _, ok := env.Graph.Node(id); !ok || len(t.Points) < 3 {
			continue
		}
		hot := true
		for _, p := range t.Points[:3] {
			if p.Value < 0.9 {
				hot = false
			}
		}
		if hot {
			out = append(out, watch.Observation{Signal: watch.Signal{
				Key: "vm|cpu|" + id, Kind: "vm.cpu", NodeID: id, Severity: watch.SevWarn,
				Title: fmt.Sprintf("CPU at %.0f%% for 15 minutes", t.Points[0].Value*100), Threshold: "CPU ≥ 90% (5-minute mean, 3 in a row)",
				Series: series("CPU", "%", t, 100), Evidence: []string{"next: is something stuck in a loop, or is the machine too small?"},
			}})
		}
	}
	return out, nil
}

func series(name, unit string, t gcp.TimeSeries, scale float64) *watch.Series {
	s := &watch.Series{Name: name, Unit: unit}
	for i := len(t.Points) - 1; i >= 0; i-- {
		s.Points = append(s.Points, watch.Point{T: t.Points[i].End, V: t.Points[i].Value * scale})
	}
	return s
}

// ---------- inside the server: Ops Agent metrics ----------

// hostC reads disk and memory as the Ops Agent reports them. Nothing is run
// on the machine; a VM without the agent simply has no such metrics.
type hostC struct{ s Source }

func (*hostC) Name() string         { return "host" }
func (*hostC) Metered() bool        { return false }
func (*hostC) Every() time.Duration { return 5 * time.Minute }

func (h *hostC) Collect(ctx context.Context, env *watch.Env) ([]watch.Observation, error) {
	if len(env.Graph.NodesOf("google_compute_instance")) == 0 {
		return nil, nil
	}
	vms, err := instances(ctx, h.s)
	if err != nil {
		return nil, err
	}
	byID := map[string]string{} // numeric instance id -> node id
	for _, in := range vms {
		byID[in.ID] = instanceID(h.s.Project, in.Zone, in.Name)
	}
	disk, err := h.s.C.ReadMetric(ctx, h.s.Project,
		`metric.type="agent.googleapis.com/disk/percent_used" AND metric.labels.state="used"`, 15*time.Minute, 5*time.Minute, "ALIGN_MEAN", env.Now)
	if err != nil {
		return nil, unavailable(err, h.s.Project)
	}
	mem, err := h.s.C.ReadMetric(ctx, h.s.Project,
		`metric.type="agent.googleapis.com/memory/percent_used" AND metric.labels.state="used"`, 15*time.Minute, 5*time.Minute, "ALIGN_MEAN", env.Now)
	if err != nil {
		return nil, unavailable(err, h.s.Project)
	}
	if len(disk) == 0 && len(mem) == 0 {
		return nil, fmt.Errorf("%w: no VM reports Ops Agent metrics (install the Ops Agent to see disk and memory)", watch.ErrNotAvailable)
	}
	var out []watch.Observation
	for _, t := range disk {
		p, ok := t.Latest()
		id := byID[t.Resource["instance_id"]]
		dev := t.Metric["device"]
		if !ok || id == "" || p.Value < 90 || strings.HasPrefix(dev, "/dev/loop") {
			continue
		}
		sev := watch.SevWarn
		if p.Value >= 95 {
			sev = watch.SevCrit
		}
		out = append(out, watch.Observation{Signal: watch.Signal{
			Key: "host|disk|" + id + "|" + dev, Kind: "host.disk", NodeID: id, Severity: sev,
			Title: fmt.Sprintf("%s is %.0f%% full", dev, p.Value), Threshold: "used ≥ 90% (warn), 95% (critical)",
			Series:   series("disk used", "%", t, 1),
			Evidence: []string{"from the Ops Agent", "next: logs or caches that grow, old releases; or grow the disk"},
		}})
	}
	for _, t := range mem {
		p, ok := t.Latest()
		id := byID[t.Resource["instance_id"]]
		if !ok || id == "" || p.Value < 95 {
			continue
		}
		out = append(out, watch.Observation{Signal: watch.Signal{
			Key: "host|memory|" + id, Kind: "host.memory", NodeID: id, Severity: watch.SevWarn,
			Title: fmt.Sprintf("memory %.0f%% used", p.Value), Threshold: "used ≥ 95%",
			Series:   series("memory used", "%", t, 1),
			Evidence: []string{"from the Ops Agent", "next: which process grows; the OOM killer is close"},
		}})
	}
	return out, nil
}

// ---------- uptime checks ----------

type uptimeC struct{ s Source }

func (*uptimeC) Name() string  { return "uptime" }
func (*uptimeC) Metered() bool { return false }

func (u *uptimeC) Collect(ctx context.Context, env *watch.Env) ([]watch.Observation, error) {
	var cfg struct {
		Checks []struct {
			Name        string `json:"name"`
			DisplayName string `json:"displayName"`
		} `json:"uptimeCheckConfigs"`
	}
	if err := u.s.C.Get(ctx, "monitoring", "/v3/projects/"+u.s.Project+"/uptimeCheckConfigs", nil, &cfg); err != nil {
		return nil, unavailable(err, u.s.Project)
	}
	if len(cfg.Checks) == 0 {
		return nil, fmt.Errorf("%w: no uptime checks are set up in Cloud Monitoring", watch.ErrNotAvailable)
	}
	names := map[string]string{}
	for _, c := range cfg.Checks {
		names[c.Name[strings.LastIndex(c.Name, "/")+1:]] = c.DisplayName
	}
	ts, err := u.s.C.ReadMetric(ctx, u.s.Project, `metric.type="monitoring.googleapis.com/uptime_check/check_passed"`,
		10*time.Minute, 5*time.Minute, "ALIGN_FRACTION_TRUE", env.Now)
	if err != nil {
		return nil, err
	}
	// one series per check and checker location: a check is down when most
	// locations fail, so one bad network path is not an outage
	type tally struct{ fail, all int }
	byCheck := map[string]*tally{}
	for _, t := range ts {
		p, ok := t.Latest()
		if !ok {
			continue
		}
		id := t.Metric["check_id"]
		if byCheck[id] == nil {
			byCheck[id] = &tally{}
		}
		byCheck[id].all++
		if p.Value < 0.5 {
			byCheck[id].fail++
		}
	}
	var out []watch.Observation
	for _, id := range sortedKeys(byCheck) {
		t := byCheck[id]
		if t.fail*2 <= t.all {
			continue
		}
		name := firstNonEmpty(names[id], id)
		out = append(out, watch.Observation{Signal: watch.Signal{
			Key: "uptime|" + id, Kind: "uptime.down", Severity: watch.SevCrit,
			Title: name + " is not answering", Threshold: "most checker locations failing",
			Evidence: []string{fmt.Sprintf("%d of %d locations fail", t.fail, t.all)},
			Link:     console("monitoring/uptime", u.s.Project),
		}})
	}
	return out, nil
}

// ---------- Google's own incidents ----------

type healthC struct{ s Source }

func (*healthC) Name() string         { return "health" }
func (*healthC) Metered() bool        { return false }
func (*healthC) Every() time.Duration { return 2 * time.Minute }

func (h *healthC) Collect(ctx context.Context, env *watch.Env) ([]watch.Observation, error) {
	var p struct {
		Events []struct {
			Name        string    `json:"name"`
			Title       string    `json:"title"`
			Description string    `json:"description"`
			State       string    `json:"state"`
			Relevance   string    `json:"relevance"`
			Start       time.Time `json:"startTime"`
			Impacts     []struct {
				Product struct {
					Name string `json:"productName"`
				} `json:"product"`
				Location struct {
					Name string `json:"locationName"`
				} `json:"location"`
			} `json:"eventImpacts"`
		} `json:"events"`
	}
	q := url.Values{"filter": {`state=ACTIVE`}}
	if err := h.s.C.Get(ctx, "servicehealth", "/v1/projects/"+h.s.Project+"/locations/global/events", q, &p); err != nil {
		return nil, unavailable(err, h.s.Project)
	}
	var out []watch.Observation
	for _, e := range p.Events {
		if e.State != "ACTIVE" || e.Relevance == "NOT_IMPACTED" {
			continue
		}
		sev := watch.SevWarn
		if e.Relevance == "IMPACTED" {
			sev = watch.SevCrit
		}
		ev := []string{"Google Cloud incident, relevance to this project: " + strings.ToLower(firstNonEmpty(e.Relevance, "unknown"))}
		for _, im := range e.Impacts {
			ev = append(ev, im.Product.Name+" in "+im.Location.Name)
		}
		out = append(out, watch.Observation{Immediate: true, Signal: watch.Signal{
			Key: "health|" + e.Name, Kind: "health.incident", Severity: sev, Since: e.Start,
			Title: e.Title, Evidence: ev, Link: console("servicehealth", h.s.Project),
		}})
	}
	return out, nil
}

// ---------- Cloud SQL ----------

type sqlC struct{ s Source }

func (*sqlC) Name() string  { return "sql" }
func (*sqlC) Metered() bool { return false }

func (q *sqlC) Collect(ctx context.Context, env *watch.Env) ([]watch.Observation, error) {
	known := env.Graph.NodesOf("google_sql_database_instance")
	if len(known) == 0 {
		return nil, nil
	}
	var p struct {
		Items []struct {
			Name  string `json:"name"`
			State string `json:"state"`
		} `json:"items"`
	}
	if err := q.s.C.Get(ctx, "sqladmin", "/v1/projects/"+q.s.Project+"/instances", nil, &p); err != nil {
		return nil, err
	}
	state := map[string]string{}
	for _, it := range p.Items {
		state[it.Name] = it.State
	}
	var out []watch.Observation
	for _, n := range known {
		st, ok := state[n.Name]
		if !ok || st == "RUNNABLE" {
			continue
		}
		sev := watch.SevCrit
		if st == "MAINTENANCE" || st == "PENDING_CREATE" {
			sev = watch.SevWarn
		}
		out = append(out, watch.Observation{Signal: watch.Signal{
			Key: "sql|state|" + n.ID, Kind: "sql.state", NodeID: n.ID, Severity: sev,
			Title: n.Name + " is " + strings.ToLower(st), Evidence: []string{"Cloud SQL state " + st},
			Link: console("sql/instances/"+n.Name+"/overview", q.s.Project),
		}})
	}
	ts, err := q.s.C.ReadMetric(ctx, q.s.Project, `metric.type="cloudsql.googleapis.com/database/disk/utilization"`,
		15*time.Minute, 5*time.Minute, "ALIGN_MEAN", env.Now)
	if err != nil {
		return out, nil
	}
	for _, t := range ts {
		p, ok := t.Latest()
		name := t.Resource["database_id"]
		name = name[strings.LastIndex(name, ":")+1:]
		id := "//cloudsql.googleapis.com/projects/" + q.s.Project + "/instances/" + name
		if !ok || p.Value < 0.9 {
			continue
		}
		if _, known := env.Graph.Node(id); !known {
			continue
		}
		out = append(out, watch.Observation{Signal: watch.Signal{
			Key: "sql|disk|" + id, Kind: "sql.disk", NodeID: id, Severity: watch.SevWarn,
			Title: fmt.Sprintf("database disk %.0f%% full", p.Value*100), Threshold: "≥ 90%",
			Series: series("disk used", "%", t, 100), Evidence: []string{"next: turn on automatic storage increase, or clean up"},
		}})
	}
	return out, nil
}

// ---------- Pub/Sub backlog ----------

type pubsubC struct{ s Source }

func (*pubsubC) Name() string  { return "pubsub" }
func (*pubsubC) Metered() bool { return false }

func (b *pubsubC) Collect(ctx context.Context, env *watch.Env) ([]watch.Observation, error) {
	if len(env.Graph.NodesOf("google_pubsub_subscription")) == 0 {
		return nil, nil
	}
	ts, err := b.s.C.ReadMetric(ctx, b.s.Project, `metric.type="pubsub.googleapis.com/subscription/oldest_unacked_message_age"`,
		15*time.Minute, 5*time.Minute, "ALIGN_MAX", env.Now)
	if err != nil {
		return nil, err
	}
	var out []watch.Observation
	for _, t := range ts {
		p, ok := t.Latest()
		if !ok || p.Value < 3600 {
			continue
		}
		sub := t.Resource["subscription_id"]
		id := "//pubsub.googleapis.com/projects/" + b.s.Project + "/subscriptions/" + sub
		age := time.Duration(p.Value) * time.Second
		sev := watch.SevWarn
		if age >= 6*time.Hour {
			sev = watch.SevCrit
		}
		out = append(out, watch.Observation{Signal: watch.Signal{
			Key: "pubsub|age|" + id, Kind: "pubsub.backlog", NodeID: id, Severity: sev,
			Title:     fmt.Sprintf("oldest message waits %s", age.Round(time.Minute)),
			Threshold: "oldest unacked ≥ 1 h (warn), 6 h (critical)", Chronic: age >= watch.ChronicAfter,
			Series:   series("oldest unacked", "s", t, 1),
			Evidence: []string{"subscription " + sub, "next: is the consumer running, and is it failing on one message?"},
		}})
	}
	return out, nil
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}
