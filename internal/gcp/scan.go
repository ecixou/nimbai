package gcp

import (
	"context"
	"sort"
	"time"

	"nimbai/internal/engine"
)

// Out is what a project scan found, for the shared pipeline to finish.
type Out struct {
	Nodes    []engine.ResourceNode
	Edges    []engine.Edge
	Findings []engine.Finding
	Warnings []string
	Regions  []string
	Checks   []string
	// Inventory says Cloud Asset Inventory answered, so every type was seen.
	Inventory bool
	// Incomplete are "region/type" pairs whose list could not be read.
	Incomplete []string
}

// Scan reads one project: the inventory first, then the Compute details.
// Without the Cloud Asset API it still maps Compute.
func Scan(ctx context.Context, c *Client, project string) Out {
	var out Out
	assets, err := c.SearchAssets(ctx, "projects/"+project)
	if err != nil {
		out.Warnings = append(out.Warnings, "inventory: "+Describe(err, project)+"; only Compute is mapped")
		out.Checks = []string{"compute"}
	} else {
		out.Checks = []string{"inventory", "compute"}
		out.Inventory = true
	}
	g := newGraph(NodesFromAssets(assets))
	cw := enrichCompute(ctx, c, project, g)
	out.Warnings = append(out.Warnings, cw...)
	if len(cw) > 0 && err != nil {
		out.Incomplete = append(out.Incomplete, "global/google_compute_instance")
	}
	// Data stores: asked when the inventory lists some, or when there is no
	// inventory to say (then "API not enabled" simply means none).
	for _, ds := range []struct {
		name, typ string
		run       func(context.Context, *Client, string, *graph) ([]engine.Finding, error)
	}{
		{"cloudsql", "google_sql_database_instance", sqlFindings},
		{"gke", "google_container_cluster", gkeFindings},
	} {
		if out.Inventory && !g.has(ds.typ) {
			continue
		}
		fs, err := ds.run(ctx, c, project, g)
		if _, off := ServiceDisabled(err); off && !out.Inventory {
			continue
		}
		if err != nil {
			out.Warnings = append(out.Warnings, ds.name+": "+Describe(err, project))
			out.Incomplete = append(out.Incomplete, "global/"+ds.typ)
			continue
		}
		out.Checks = append(out.Checks, ds.name)
		out.Findings = append(out.Findings, fs...)
	}

	out.Nodes, out.Edges = dropIdleDefaultSubnets(g.list(), g.edges), g.edges
	out.Findings = append(out.Findings, Findings(out.Nodes)...)

	if out.Inventory {
		if bs, err := c.SearchIAM(ctx, "projects/"+project); err != nil {
			out.Warnings = append(out.Warnings, "iam: "+Describe(err, project))
		} else {
			out.Checks = append(out.Checks, "iam")
			out.Findings = append(out.Findings, iamFindings(bs, g.nodes, project)...)
		}
	}
	if fs, err := keyFindings(ctx, c, project, out.Nodes, time.Now()); err != nil {
		out.Warnings = append(out.Warnings, "service account keys: "+Describe(err, project))
	} else {
		out.Checks = append(out.Checks, "sa-keys")
		out.Findings = append(out.Findings, fs...)
	}
	fs, ws := recommenderFindings(ctx, c, project, out.Nodes)
	out.Findings = append(out.Findings, fs...)
	out.Warnings = append(out.Warnings, ws...)
	if len(ws) == 0 {
		out.Checks = append(out.Checks, "recommender")
	}

	regs := map[string]bool{}
	for _, n := range out.Nodes {
		if n.Region != "" && n.Region != "global" {
			regs[n.Region] = true
		}
	}
	for r := range regs {
		out.Regions = append(out.Regions, r)
	}
	sort.Strings(out.Regions)
	return out
}

// dropIdleDefaultSubnets removes the subnets Google makes for the default
// network in every region (40 and more) when nothing is in them: they are
// not something anyone built, and they would bury the map.
func dropIdleDefaultSubnets(ns []engine.ResourceNode, es []engine.Edge) []engine.ResourceNode {
	used := map[string]bool{}
	for _, e := range es {
		used[e.Target] = true
	}
	out := ns[:0]
	for _, n := range ns {
		if n.Type == "google_compute_subnetwork" && n.ManagedBy == "Google (project default)" && !used[n.ID] {
			continue
		}
		out = append(out, n)
	}
	return out
}

// CostServices maps the node types this scan can produce to a billing
// service name: the diff compares only types both scans covered.
func CostServices(inventory bool, nodes []engine.ResourceNode) map[string]string {
	m := map[string]string{
		"google_compute_instance": "Compute Engine",
		"google_compute_disk":     "Compute Engine",
		"google_compute_address":  "Compute Engine",
		"google_compute_firewall": "Compute Engine",
	}
	if !inventory {
		return m
	}
	// The inventory lists every type, so a known type missing means gone.
	for at, t := range tfTypes {
		if _, ok := m[t]; !ok && !skipTypes[t] {
			m[t] = at
		}
	}
	for _, n := range nodes {
		if _, ok := m[n.Type]; !ok {
			m[n.Type] = n.Attrs["asset_type"]
		}
	}
	return m
}
