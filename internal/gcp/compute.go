package gcp

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"nimbai/internal/engine"
)

// fullName turns a Compute selfLink into the inventory's full resource name.
func fullName(selfLink string) string {
	if i := strings.Index(selfLink, "/compute/v1/"); i >= 0 {
		return "//compute.googleapis.com/" + selfLink[i+len("/compute/v1/"):]
	}
	return selfLink
}

type gceInstance struct {
	Name        string            `json:"name"`
	SelfLink    string            `json:"selfLink"`
	Status      string            `json:"status"`
	MachineType string            `json:"machineType"`
	Zone        string            `json:"zone"`
	Labels      map[string]string `json:"labels"`
	Interfaces  []struct {
		Network    string `json:"network"`
		Subnetwork string `json:"subnetwork"`
		NetworkIP  string `json:"networkIP"`
		Access     []struct {
			NatIP string `json:"natIP"`
		} `json:"accessConfigs"`
	} `json:"networkInterfaces"`
	Disks []struct {
		Source string `json:"source"`
		Boot   bool   `json:"boot"`
	} `json:"disks"`
	ServiceAccounts []struct {
		Email  string   `json:"email"`
		Scopes []string `json:"scopes"`
	} `json:"serviceAccounts"`
	Scheduling struct {
		Preemptible bool `json:"preemptible"`
	} `json:"scheduling"`
}

type gceDisk struct {
	Name     string            `json:"name"`
	SelfLink string            `json:"selfLink"`
	SizeGb   string            `json:"sizeGb"`
	Type     string            `json:"type"`
	Zone     string            `json:"zone"`
	Region   string            `json:"region"`
	Users    []string          `json:"users"`
	Labels   map[string]string `json:"labels"`
	Created  string            `json:"creationTimestamp"`
}

type gceAddress struct {
	Name        string            `json:"name"`
	SelfLink    string            `json:"selfLink"`
	Address     string            `json:"address"`
	AddressType string            `json:"addressType"`
	Status      string            `json:"status"`
	Region      string            `json:"region"`
	Users       []string          `json:"users"`
	Labels      map[string]string `json:"labels"`
}

// aggregated reads a Compute aggregatedList: items is a map of scope to a
// list under key.
func aggregated[T any](ctx context.Context, c *Client, project, kind string) ([]T, error) {
	var out []T
	err := c.pages(ctx, "compute", "/compute/v1/projects/"+project+"/aggregated/"+kind, nil, func(raw json.RawMessage) error {
		var p struct {
			Items map[string]map[string]json.RawMessage `json:"items"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return err
		}
		for _, scope := range p.Items {
			if list, ok := scope[kind]; ok {
				var xs []T
				if err := json.Unmarshal(list, &xs); err != nil {
					return err
				}
				out = append(out, xs...)
			}
		}
		return nil
	})
	return out, err
}

// graph holds the nodes by ID while the Compute details are merged in.
type graph struct {
	nodes map[string]*engine.ResourceNode
	order []string
	edges []engine.Edge
}

func newGraph(ns []engine.ResourceNode) *graph {
	g := &graph{nodes: map[string]*engine.ResourceNode{}}
	for i := range ns {
		n := ns[i]
		g.nodes[n.ID] = &n
		g.order = append(g.order, n.ID)
	}
	return g
}

// node returns the node for id, creating it from a Compute answer when the
// inventory did not list it (Cloud Asset API off).
func (g *graph) node(id, typ, name, loc string, labels map[string]string) *engine.ResourceNode {
	if n, ok := g.nodes[id]; ok {
		if n.Attrs == nil {
			n.Attrs = map[string]string{}
		}
		return n
	}
	n := NodesFromAssets([]Asset{{Name: id, AssetType: typ, DisplayName: name, Location: loc, Labels: labels}})[0]
	g.nodes[id] = &n
	g.order = append(g.order, id)
	return &n
}

func (g *graph) has(typ string) bool {
	for _, n := range g.nodes {
		if n.Type == typ {
			return true
		}
	}
	return false
}

func (g *graph) link(src, dst, label string) {
	g.edges = append(g.edges, engine.Edge{Source: src, Target: dst, Label: label})
}

func (g *graph) list() []engine.ResourceNode {
	out := make([]engine.ResourceNode, 0, len(g.order))
	for _, id := range g.order {
		out = append(out, *g.nodes[id])
	}
	return out
}

// enrichCompute adds what the inventory does not say: networks for the map,
// addresses for SSH, which disks and addresses are in use, list prices.
func enrichCompute(ctx context.Context, c *Client, project string, g *graph) []string {
	var warns []string
	insts, err := aggregated[gceInstance](ctx, c, project, "instances")
	if err != nil {
		return []string{"compute:instances: " + Describe(err, project)}
	}
	for _, in := range insts {
		id := fullName(in.SelfLink)
		zone := shortName(in.Zone)
		n := g.node(id, "compute.googleapis.com/Instance", in.Name, zone, in.Labels)
		mt := shortName(in.MachineType)
		n.Attrs["machine_type"] = mt
		n.Attrs["state"] = strings.ToLower(in.Status)
		n.Attrs["zone"] = zone
		if in.Scheduling.Preemptible {
			n.Attrs["spot"] = "true"
		}
		for i, ni := range in.Interfaces {
			if i == 0 {
				n.VPCID = fullName(ni.Network)
				n.SubnetID = fullName(ni.Subnetwork)
				n.Attrs["private_ip"] = ni.NetworkIP
				for _, a := range ni.Access {
					if a.NatIP != "" {
						n.Attrs["public_ip"] = a.NatIP
					}
				}
			}
			g.link(id, fullName(ni.Subnetwork), "in")
			// the subnet and the network itself are drawn inside the network
			if s, ok := g.nodes[fullName(ni.Subnetwork)]; ok {
				s.VPCID = fullName(ni.Network)
			}
			if nw, ok := g.nodes[fullName(ni.Network)]; ok {
				nw.VPCID = nw.ID
			}
		}
		for _, d := range in.Disks {
			// a disk sits with its VM in the network picture
			if dn, ok := g.nodes[fullName(d.Source)]; ok && dn.VPCID == "" {
				dn.VPCID = n.VPCID
			}
		}
		for _, d := range in.Disks {
			g.link(id, fullName(d.Source), "attached")
		}
		for _, sa := range in.ServiceAccounts {
			n.Attrs["service_account"] = sa.Email
			n.Attrs["scopes"] = strings.Join(shortScopes(sa.Scopes), ",")
		}
		if in.Status == "RUNNING" {
			cost, known := machineMonthly(mt)
			n.MonthlyCost, n.CostSource = cost, engine.CostEstimated
			if !known {
				n.Evidence = append(n.Evidence, "price for "+mt+" unknown, flat estimate used")
			}
		} else {
			n.CostSource = engine.CostEstimated
			n.Evidence = append(n.Evidence, "instance is "+strings.ToLower(in.Status)+": compute is not billed, its disks are")
		}
	}

	disks, err := aggregated[gceDisk](ctx, c, project, "disks")
	if err != nil {
		warns = append(warns, "compute:disks: "+Describe(err, project))
	}
	for _, d := range disks {
		loc := shortName(d.Zone)
		if loc == "" {
			loc = shortName(d.Region)
		}
		n := g.node(fullName(d.SelfLink), "compute.googleapis.com/Disk", d.Name, loc, d.Labels)
		size, _ := strconv.Atoi(d.SizeGb)
		typ := shortName(d.Type)
		n.Attrs["size_gb"], n.Attrs["disk_type"] = d.SizeGb, typ
		n.MonthlyCost, n.CostSource = diskMonthly(typ, size), engine.CostEstimated
		n.Drivers = map[string]float64{"gb": float64(size)}
		if len(d.Users) == 0 {
			n.Status, n.WasteReason, n.Confidence = engine.StatusOrphanWaste, "Unattached disk", engine.ConfHigh
			n.Evidence = append(n.Evidence, fmt.Sprintf("no instance uses it, %d GB %s, created %s", size, typ, d.Created))
		}
	}

	addrs, err := aggregated[gceAddress](ctx, c, project, "addresses")
	if err != nil {
		warns = append(warns, "compute:addresses: "+Describe(err, project))
	}
	for _, a := range addrs {
		typ := "compute.googleapis.com/Address"
		if a.Region == "" {
			typ = "compute.googleapis.com/GlobalAddress"
		}
		n := g.node(fullName(a.SelfLink), typ, a.Name, shortName(a.Region), a.Labels)
		n.Attrs["address"], n.Attrs["address_type"] = a.Address, strings.ToLower(a.AddressType)
		n.Attrs["state"] = strings.ToLower(a.Status)
		for _, u := range a.Users {
			g.link(fullName(u), n.ID, "uses")
		}
		if a.AddressType == "EXTERNAL" {
			n.MonthlyCost, n.CostSource = externalIPMonthly, engine.CostEstimated
			if a.Status == "RESERVED" {
				n.Status, n.WasteReason, n.Confidence = engine.StatusOrphanWaste, "Unused static external IP", engine.ConfHigh
				n.Evidence = append(n.Evidence, "reserved, not attached to anything: billed every hour")
			}
		}
	}
	warns = append(warns, firewalls(ctx, c, project, g)...)
	return warns
}

type gceFirewall struct {
	Name         string   `json:"name"`
	SelfLink     string   `json:"selfLink"`
	Network      string   `json:"network"`
	Direction    string   `json:"direction"`
	Disabled     bool     `json:"disabled"`
	SourceRanges []string `json:"sourceRanges"`
	TargetTags   []string `json:"targetTags"`
	Allowed      []struct {
		Proto string   `json:"IPProtocol"`
		Ports []string `json:"ports"`
	} `json:"allowed"`
}

// adminPorts are the ports that must not be open to the whole internet.
var adminPorts = map[int]string{22: "SSH", 3389: "RDP"}

// openFromInternet lists the admin ports an enabled ingress rule opens to
// 0.0.0.0/0 or ::/0 ("all" opens every port).
func (f gceFirewall) openFromInternet() []string {
	if f.Disabled || (f.Direction != "" && f.Direction != "INGRESS") {
		return nil
	}
	world := false
	for _, r := range f.SourceRanges {
		if r == "0.0.0.0/0" || r == "::/0" {
			world = true
		}
	}
	if !world {
		return nil
	}
	hit := map[string]bool{}
	for _, a := range f.Allowed {
		if a.Proto != "tcp" && a.Proto != "all" {
			continue
		}
		if len(a.Ports) == 0 {
			hit["all ports"] = true
			continue
		}
		for _, p := range a.Ports {
			lo, hi := p, p
			if i := strings.Index(p, "-"); i > 0 {
				lo, hi = p[:i], p[i+1:]
			}
			l, _ := strconv.Atoi(lo)
			h, _ := strconv.Atoi(hi)
			for port, name := range adminPorts {
				if port >= l && port <= h {
					hit[fmt.Sprintf("%s (%d)", name, port)] = true
				}
			}
		}
	}
	var out []string
	for k := range hit {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func firewalls(ctx context.Context, c *Client, project string, g *graph) []string {
	var fws []gceFirewall
	err := c.pages(ctx, "compute", "/compute/v1/projects/"+project+"/global/firewalls", nil, func(raw json.RawMessage) error {
		var p struct {
			Items []gceFirewall `json:"items"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return err
		}
		fws = append(fws, p.Items...)
		return nil
	})
	if err != nil {
		return []string{"compute:firewalls: " + Describe(err, project)}
	}
	for _, f := range fws {
		n := g.node(fullName(f.SelfLink), "compute.googleapis.com/Firewall", f.Name, "global", nil)
		n.VPCID = fullName(f.Network)
		n.Attrs["direction"] = strings.ToLower(f.Direction)
		n.Attrs["source_ranges"] = strings.Join(f.SourceRanges, ",")
		if len(f.TargetTags) > 0 {
			n.Attrs["target_tags"] = strings.Join(f.TargetTags, ",")
		} else {
			n.Attrs["target_tags"] = "(all instances in the network)"
		}
		if f.Disabled {
			n.Attrs["state"] = "disabled"
		}
		if open := f.openFromInternet(); len(open) > 0 {
			n.Attrs["open_to_internet"] = strings.Join(open, ", ")
		}
	}
	return nil
}

// shortScopes names the OAuth scopes a VM's service account gets.
func shortScopes(s []string) []string {
	out := make([]string, len(s))
	for i, x := range s {
		out[i] = strings.TrimPrefix(x, "https://www.googleapis.com/auth/")
	}
	return out
}
