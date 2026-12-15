package gcp

import (
	"context"
	"math"
	"sort"
	"strconv"
	"strings"

	"nimbai/internal/engine"
)

// recommenders are Google's own cost advice for Compute, by the kind of
// location they are asked for.
var recommenders = []struct {
	id    string
	scope string // zone | region
}{
	{"google.compute.instance.IdleResourceRecommender", "zone"},
	{"google.compute.instance.MachineTypeRecommender", "zone"},
	{"google.compute.disk.IdleResourceRecommender", "zone"},
	{"google.compute.address.IdleResourceRecommender", "region"},
}

type recommendation struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Subtype     string `json:"recommenderSubtype"`
	Priority    string `json:"priority"`
	Impact      struct {
		Category string `json:"category"`
		Cost     struct {
			Cost struct {
				Units string `json:"units"`
				Nanos int64  `json:"nanos"`
			} `json:"cost"`
			Duration string `json:"duration"`
		} `json:"costProjection"`
	} `json:"primaryImpact"`
	Content struct {
		Groups []struct {
			Ops []struct {
				Resource string `json:"resource"`
			} `json:"operations"`
		} `json:"operationGroups"`
	} `json:"content"`
	State struct {
		State string `json:"state"`
	} `json:"stateInfo"`
}

// monthly turns a cost projection (negative = saving, over a duration such
// as "2592000s") into a positive monthly saving.
func (r recommendation) monthly() float64 {
	u, _ := strconv.ParseFloat(r.Impact.Cost.Cost.Units, 64)
	v := u + float64(r.Impact.Cost.Cost.Nanos)/1e9
	secs, _ := strconv.ParseFloat(strings.TrimSuffix(r.Impact.Cost.Duration, "s"), 64)
	if secs <= 0 {
		secs = 30 * 86400
	}
	m := -v * (730 * 3600) / secs
	if m < 0 {
		return 0
	}
	return math.Round(m*100) / 100
}

func (r recommendation) resource() string {
	for _, g := range r.Content.Groups {
		for _, op := range g.Ops {
			if strings.HasPrefix(op.Resource, "//") {
				return op.Resource
			}
		}
	}
	return ""
}

// recommenderFindings asks only the zones and regions where the project has
// Compute resources, so a project in one zone costs a handful of calls.
func recommenderFindings(ctx context.Context, c *Client, project string, nodes []engine.ResourceNode) ([]engine.Finding, []string) {
	zones, regions := map[string]bool{}, map[string]bool{}
	byID := map[string]engine.ResourceNode{}
	for _, n := range nodes {
		byID[n.ID] = n
		if !strings.HasPrefix(n.Type, "google_compute_") {
			continue
		}
		if z := n.Attrs["zone"]; z != "" {
			zones[z] = true
		}
		if n.Region != "" && n.Region != "global" {
			regions[n.Region] = true
		}
	}
	var out []engine.Finding
	var warns []string
	for _, rc := range recommenders {
		locs := zones
		if rc.scope == "region" {
			locs = regions
		}
		for _, loc := range sortedKeys(locs) {
			var p struct {
				Recs []recommendation `json:"recommendations"`
			}
			path := "/v1/projects/" + project + "/locations/" + loc + "/recommenders/" + rc.id + "/recommendations"
			if err := c.get(ctx, "recommender", path, nil, &p); err != nil {
				// one answer says it all: the API is off or the role is missing
				return out, append(warns, "recommender: "+Describe(err, project))
			}
			for _, r := range p.Recs {
				if r.State.State != "" && r.State.State != "ACTIVE" {
					continue
				}
				res := r.resource()
				n, ok := byID[res]
				if !ok {
					n = engine.ResourceNode{ID: res, Name: shortName(res), Region: regionOf(loc)}
				}
				f := finding("gcp.recommender."+strings.ToLower(firstNonEmpty(r.Subtype, "advice")), engine.SevLow,
					r.Description, "Google's own recommendation, based on the last weeks of use; check with the owner before acting.",
					n, "recommender: "+rc.id, "priority: "+strings.ToLower(r.Priority))
				f.Source, f.Pillar = "recommender", engine.PillarCost
				f.Confidence = engine.ConfMedium
				f.MonthlyCost = r.monthly()
				f.ID = engine.FindingID(f.Source, f.Rule, r.Name)
				f.GroupKey = f.Rule + "|" + r.Name
				out = append(out, f)
			}
		}
	}
	return out, warns
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
