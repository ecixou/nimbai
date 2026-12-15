package gcp

import (
	"context"
	"strings"

	"nimbai/internal/engine"
)

type sqlInstance struct {
	Name            string `json:"name"`
	Region          string `json:"region"`
	DatabaseVersion string `json:"databaseVersion"`
	State           string `json:"state"`
	Settings        struct {
		Tier             string            `json:"tier"`
		AvailabilityType string            `json:"availabilityType"`
		DeletionProt     bool              `json:"deletionProtectionEnabled"`
		Labels           map[string]string `json:"userLabels"`
		IP               struct {
			IPv4       bool   `json:"ipv4Enabled"`
			RequireSSL bool   `json:"requireSsl"`
			SSLMode    string `json:"sslMode"`
			Networks   []struct {
				Value string `json:"value"`
				Name  string `json:"name"`
			} `json:"authorizedNetworks"`
		} `json:"ipConfiguration"`
		Backup struct {
			Enabled bool `json:"enabled"`
			PITR    bool `json:"pointInTimeRecoveryEnabled"`
		} `json:"backupConfiguration"`
	} `json:"settings"`
}

// sqlFindings reads Cloud SQL instances: who can reach them, and whether
// there is anything to restore from.
func sqlFindings(ctx context.Context, c *Client, project string, g *graph) ([]engine.Finding, error) {
	var p struct {
		Items []sqlInstance `json:"items"`
	}
	if err := c.get(ctx, "sqladmin", "/v1/projects/"+project+"/instances", nil, &p); err != nil {
		return nil, err
	}
	var out []engine.Finding
	for _, s := range p.Items {
		n := g.node("//cloudsql.googleapis.com/projects/"+project+"/instances/"+s.Name, "sqladmin.googleapis.com/Instance", s.Name, s.Region, s.Settings.Labels)
		n.Attrs["engine"], n.Attrs["tier"] = strings.ToLower(s.DatabaseVersion), s.Settings.Tier
		n.Attrs["availability"] = strings.ToLower(s.Settings.AvailabilityType)
		n.Attrs["public_ip"] = boolText(s.Settings.IP.IPv4)
		n.Attrs["backups"] = boolText(s.Settings.Backup.Enabled)
		var world []string
		for _, an := range s.Settings.IP.Networks {
			if an.Value == "0.0.0.0/0" || an.Value == "::/0" {
				world = append(world, an.Value)
			}
		}
		if s.Settings.IP.IPv4 && len(world) > 0 {
			out = append(out, finding("gcp.sql-open-to-internet", engine.SevCritical,
				"Database accepts connections from the whole internet",
				"Remove 0.0.0.0/0 from authorized networks; use private IP or the Cloud SQL Auth Proxy.",
				*n, "authorized networks: "+strings.Join(world, ", ")))
		}
		sslOff := !s.Settings.IP.RequireSSL && (s.Settings.IP.SSLMode == "" || s.Settings.IP.SSLMode == "ALLOW_UNENCRYPTED_AND_ENCRYPTED")
		if s.Settings.IP.IPv4 && sslOff {
			out = append(out, finding("gcp.sql-no-ssl", engine.SevMedium,
				"Database has a public address and allows unencrypted connections",
				"Set SSL mode to ENCRYPTED_ONLY (or require client certificates).",
				*n, "ipv4Enabled=true, sslMode="+firstNonEmpty(s.Settings.IP.SSLMode, "not set")))
		}
		if !s.Settings.Backup.Enabled {
			f := finding("gcp.sql-no-backups", engine.SevHigh,
				"Database has automatic backups turned off",
				"Turn on automated backups (and point-in-time recovery for production).",
				*n, "backupConfiguration.enabled=false")
			f.Pillar = engine.PillarReliability
			out = append(out, f)
		}
		if !s.Settings.DeletionProt {
			f := finding("gcp.sql-no-deletion-protection", engine.SevLow,
				"Database can be deleted in one step",
				"Turn on deletion protection for databases that matter.",
				*n, "deletionProtectionEnabled=false")
			f.Pillar = engine.PillarReliability
			out = append(out, f)
		}
	}
	return out, nil
}

type gkeCluster struct {
	Name     string `json:"name"`
	Location string `json:"location"`
	Status   string `json:"status"`
	Version  string `json:"currentMasterVersion"`
	Network  string `json:"network"`
	Private  *struct {
		PrivateEndpoint bool `json:"enablePrivateEndpoint"`
		PrivateNodes    bool `json:"enablePrivateNodes"`
	} `json:"privateClusterConfig"`
	MAN struct {
		Enabled bool `json:"enabled"`
		Blocks  []struct {
			CIDR string `json:"cidrBlock"`
		} `json:"cidrBlocks"`
	} `json:"masterAuthorizedNetworksConfig"`
	LegacyABAC struct {
		Enabled bool `json:"enabled"`
	} `json:"legacyAbac"`
	Release struct {
		Channel string `json:"channel"`
	} `json:"releaseChannel"`
	NodePools []struct {
		Name   string `json:"name"`
		Config struct {
			SA string `json:"serviceAccount"`
		} `json:"config"`
	} `json:"nodePools"`
	Labels map[string]string `json:"resourceLabels"`
}

// gkeFindings reads GKE clusters: who can reach the control plane, and
// settings Google itself calls legacy.
func gkeFindings(ctx context.Context, c *Client, project string, g *graph) ([]engine.Finding, error) {
	var p struct {
		Clusters []gkeCluster `json:"clusters"`
	}
	if err := c.get(ctx, "container", "/v1/projects/"+project+"/locations/-/clusters", nil, &p); err != nil {
		return nil, err
	}
	var out []engine.Finding
	for _, k := range p.Clusters {
		n := g.node("//container.googleapis.com/projects/"+project+"/locations/"+k.Location+"/clusters/"+k.Name,
			"container.googleapis.com/Cluster", k.Name, k.Location, k.Labels)
		n.Attrs["version"], n.Attrs["release_channel"] = k.Version, strings.ToLower(firstNonEmpty(k.Release.Channel, "none"))
		if k.Network != "" {
			n.VPCID = "//compute.googleapis.com/projects/" + project + "/global/networks/" + k.Network
		}
		public := k.Private == nil || !k.Private.PrivateEndpoint
		open := !k.MAN.Enabled
		for _, b := range k.MAN.Blocks {
			if b.CIDR == "0.0.0.0/0" {
				open = true
			}
		}
		if public && open {
			out = append(out, finding("gcp.gke-public-endpoint", engine.SevHigh,
				"Kubernetes control plane is reachable from the whole internet",
				"Turn on authorized networks with your office/VPN ranges, or use a private endpoint.",
				*n, "public endpoint, authorized networks off or 0.0.0.0/0"))
		}
		if k.LegacyABAC.Enabled {
			out = append(out, finding("gcp.gke-legacy-abac", engine.SevHigh,
				"Cluster still uses legacy ABAC authorization",
				"Turn off legacy ABAC and use RBAC.",
				*n, "legacyAbac.enabled=true"))
		}
		for _, np := range k.NodePools {
			if np.Config.SA == "" || np.Config.SA == "default" || strings.HasSuffix(np.Config.SA, "-compute@developer.gserviceaccount.com") {
				out = append(out, finding("gcp.gke-default-sa", engine.SevMedium,
					"Cluster nodes run as the default Compute service account",
					"Give node pools a minimal service account (logging, monitoring, pulling images).",
					*n, "node pool "+np.Name))
				break
			}
		}
		if k.Release.Channel == "" || k.Release.Channel == "UNSPECIFIED" {
			f := finding("gcp.gke-no-release-channel", engine.SevLow,
				"Cluster is not on a release channel",
				"Enrol the cluster in a release channel so upgrades are planned, not forced.",
				*n, "version "+k.Version)
			f.Pillar = engine.PillarReliability
			out = append(out, f)
		}
	}
	return out, nil
}

func boolText(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}
