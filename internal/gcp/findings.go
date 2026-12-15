package gcp

import (
	"strings"

	"nimbai/internal/engine"
)

func finding(rule string, sev engine.Severity, title, rec string, n engine.ResourceNode, evidence ...string) engine.Finding {
	f := engine.Finding{
		Pillar: engine.PillarSecurity, Source: "own", Rule: rule, Severity: sev, Title: title,
		ResourceID: n.ID, ResourceName: n.Name, ResourceType: n.Type, Region: n.Region,
		Evidence: evidence, Recommendation: rec, Confidence: engine.ConfHigh, Effort: "low",
		// one line per resource: the titles name what each one opens
		Affected: 1, Resources: []string{n.ID}, GroupKey: rule + "|" + n.ID,
	}
	f.ID = engine.FindingID(f.Source, f.Rule, n.ID)
	return f
}

// Findings are the project checks that need nothing beyond the inventory and
// Compute answers already read.
func Findings(nodes []engine.ResourceNode) []engine.Finding {
	var out []engine.Finding
	for _, n := range nodes {
		switch n.Type {
		case "google_compute_firewall":
			if open := n.Attrs["open_to_internet"]; open != "" {
				out = append(out, finding("gcp.firewall-admin-open", engine.SevHigh,
					"Firewall rule opens "+open+" to the whole internet",
					"Limit source ranges to known addresses, or use IAP TCP forwarding (35.235.240.0/20) instead of a public port.",
					n, "source ranges: "+n.Attrs["source_ranges"], "applies to: "+n.Attrs["target_tags"]))
			}
		case "google_compute_instance":
			sa := n.Attrs["service_account"]
			if strings.HasSuffix(sa, "-compute@developer.gserviceaccount.com") {
				sev, why := engine.SevMedium, "the default Compute service account, which projects often grant Editor"
				if strings.Contains(n.Attrs["scopes"], "cloud-platform") {
					sev, why = engine.SevHigh, "the default Compute service account with full API access (cloud-platform scope)"
				}
				out = append(out, finding("gcp.vm-default-service-account", sev,
					"VM runs as "+why,
					"Give the VM its own service account with only the roles it needs.",
					n, "service account: "+sa, "scopes: "+n.Attrs["scopes"]))
			}
		case "google_compute_network":
			if n.Name == "default" {
				out = append(out, finding("gcp.default-network", engine.SevLow,
					"The default network is still there",
					"Build your own network with only the rules you need, then delete the default one; it comes with wide firewall rules.",
					n, "auto-created with every project"))
			}
		}
	}
	return out
}
