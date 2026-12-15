package gcp

import (
	"context"
	"encoding/json"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"nimbai/internal/engine"
)

// Asset is one result of Cloud Asset Inventory's searchAllResources.
type Asset struct {
	Name        string            `json:"name"` // //compute.googleapis.com/projects/p/zones/z/instances/vm
	AssetType   string            `json:"assetType"`
	Project     string            `json:"project"` // projects/NUMBER
	DisplayName string            `json:"displayName"`
	Location    string            `json:"location"`
	Labels      map[string]string `json:"labels"`
	State       string            `json:"state"`
	CreateTime  string            `json:"createTime"`
	ParentName  string            `json:"parentFullResourceName"`
	Attrs       map[string]any    `json:"additionalAttributes"`
}

// SearchAssets lists every resource Cloud Asset Inventory knows in a scope
// (projects/ID, folders/N or organizations/N).
func (c *Client) SearchAssets(ctx context.Context, scope string) ([]Asset, error) {
	var out []Asset
	q := url.Values{"pageSize": {"500"}}
	err := c.pages(ctx, "cloudasset", "/v1/"+scope+":searchAllResources", q, func(raw json.RawMessage) error {
		var p struct {
			Results []Asset `json:"results"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return err
		}
		out = append(out, p.Results...)
		return nil
	})
	return out, err
}

// tfTypes maps asset types to the Terraform resource type, so that state
// files match and names read the way people already know them.
var tfTypes = map[string]string{
	"compute.googleapis.com/Instance":             "google_compute_instance",
	"compute.googleapis.com/Disk":                 "google_compute_disk",
	"compute.googleapis.com/Snapshot":             "google_compute_snapshot",
	"compute.googleapis.com/Image":                "google_compute_image",
	"compute.googleapis.com/Address":              "google_compute_address",
	"compute.googleapis.com/GlobalAddress":        "google_compute_global_address",
	"compute.googleapis.com/Network":              "google_compute_network",
	"compute.googleapis.com/Subnetwork":           "google_compute_subnetwork",
	"compute.googleapis.com/Firewall":             "google_compute_firewall",
	"compute.googleapis.com/Router":               "google_compute_router",
	"compute.googleapis.com/Route":                "google_compute_route",
	"compute.googleapis.com/ForwardingRule":       "google_compute_forwarding_rule",
	"compute.googleapis.com/GlobalForwardingRule": "google_compute_global_forwarding_rule",
	"compute.googleapis.com/BackendService":       "google_compute_backend_service",
	"compute.googleapis.com/InstanceGroup":        "google_compute_instance_group",
	"compute.googleapis.com/InstanceTemplate":     "google_compute_instance_template",
	"storage.googleapis.com/Bucket":               "google_storage_bucket",
	"sqladmin.googleapis.com/Instance":            "google_sql_database_instance",
	"container.googleapis.com/Cluster":            "google_container_cluster",
	"container.googleapis.com/NodePool":           "google_container_node_pool",
	"run.googleapis.com/Service":                  "google_cloud_run_v2_service",
	"run.googleapis.com/Job":                      "google_cloud_run_v2_job",
	"cloudfunctions.googleapis.com/Function":      "google_cloudfunctions2_function",
	"cloudfunctions.googleapis.com/CloudFunction": "google_cloudfunctions_function",
	"pubsub.googleapis.com/Topic":                 "google_pubsub_topic",
	"pubsub.googleapis.com/Subscription":          "google_pubsub_subscription",
	"iam.googleapis.com/ServiceAccount":           "google_service_account",
	"iam.googleapis.com/ServiceAccountKey":        "google_service_account_key",
	"bigquery.googleapis.com/Dataset":             "google_bigquery_dataset",
	"bigquery.googleapis.com/Table":               "google_bigquery_table",
	"secretmanager.googleapis.com/Secret":         "google_secret_manager_secret",
	"cloudkms.googleapis.com/KeyRing":             "google_kms_key_ring",
	"cloudkms.googleapis.com/CryptoKey":           "google_kms_crypto_key",
	"redis.googleapis.com/Instance":               "google_redis_instance",
	"artifactregistry.googleapis.com/Repository":  "google_artifact_registry_repository",
	"dns.googleapis.com/ManagedZone":              "google_dns_managed_zone",
	"logging.googleapis.com/LogBucket":            "google_logging_project_bucket_config",
	"logging.googleapis.com/LogSink":              "google_logging_project_sink",
	"cloudresourcemanager.googleapis.com/Project": "google_project",
	"serviceusage.googleapis.com/Service":         "google_project_service",
}

var camel = regexp.MustCompile(`([a-z0-9])([A-Z])`)

// TFType is the Terraform type for an asset type; unknown ones get a name
// built the same way (logging.googleapis.com/LogView → google_logging_log_view).
func TFType(assetType string) string {
	if t, ok := tfTypes[assetType]; ok {
		return t
	}
	svc, kind, ok := strings.Cut(assetType, "/")
	if !ok {
		return "google_" + strings.ToLower(assetType)
	}
	svc = strings.TrimSuffix(svc, ".googleapis.com")
	return "google_" + strings.ToLower(svc+"_"+camel.ReplaceAllString(kind, "${1}_${2}"))
}

func groupOf(t string) string {
	switch {
	case strings.Contains(t, "instance_group"), strings.Contains(t, "instance_template"):
		return "COMPUTE"
	case strings.HasPrefix(t, "google_compute_instance"), strings.Contains(t, "container"),
		strings.Contains(t, "cloud_run"), strings.Contains(t, "cloudfunctions"):
		return "COMPUTE"
	case strings.HasPrefix(t, "google_compute_disk"), strings.HasPrefix(t, "google_compute_snapshot"),
		strings.HasPrefix(t, "google_compute_image"), strings.HasPrefix(t, "google_storage"),
		strings.Contains(t, "artifact_registry"):
		return "STORAGE"
	case strings.HasPrefix(t, "google_compute_"), strings.HasPrefix(t, "google_dns"):
		return "NETWORK"
	case strings.Contains(t, "sql"), strings.Contains(t, "redis"), strings.Contains(t, "bigquery"),
		strings.Contains(t, "spanner"), strings.Contains(t, "firestore"), strings.Contains(t, "bigtable"):
		return "DATABASE"
	case strings.Contains(t, "pubsub"):
		return "MESSAGING"
	case strings.Contains(t, "logging"), strings.Contains(t, "monitoring"):
		return "LOGS"
	case strings.Contains(t, "service_account"), strings.Contains(t, "kms"), strings.Contains(t, "secret"),
		strings.Contains(t, "iam"):
		return "SECURITY"
	}
	return "OTHER"
}

// skipTypes are listed by the inventory but are bookkeeping, not things a
// person runs: they would only crowd the map.
var skipTypes = map[string]bool{
	"google_project":                           true,
	"google_project_service":                   true,
	"google_compute_route":                     true,
	"google_compute_project":                   true, // project-wide Compute metadata
	"google_compute_instance_settings":         true, // project-wide VM defaults
	"google_cloudbilling_project_billing_info": true,
}

// googleDefault says whether Google made the resource with the project: the
// default network, its subnets and default-allow-* rules, the default Compute
// service account. Nobody wrote them, so "not from code" says nothing; the
// risky ones still get their own findings.
func googleDefault(t, name string) bool {
	switch t {
	case "google_compute_network", "google_compute_subnetwork":
		return name == "default"
	case "google_compute_firewall":
		return strings.HasPrefix(name, "default-allow-")
	case "google_service_account":
		return name == "Compute Engine default service account"
	}
	return false
}

// regionOf turns a zone (europe-north1-a) into its region; regions and
// "global" stay as they are.
func regionOf(loc string) string {
	if loc == "" {
		return "global"
	}
	parts := strings.Split(loc, "-")
	if len(parts) == 3 && len(parts[2]) == 1 {
		return parts[0] + "-" + parts[1]
	}
	return loc
}

// shortName is the last path segment of a full resource name.
func shortName(full string) string {
	return full[strings.LastIndex(full, "/")+1:]
}

// NodesFromAssets turns inventory results into map nodes.
func NodesFromAssets(as []Asset) []engine.ResourceNode {
	var out []engine.ResourceNode
	for _, a := range as {
		t := TFType(a.AssetType)
		if skipTypes[t] {
			continue
		}
		name := a.DisplayName
		if name == "" {
			name = shortName(a.Name)
		}
		n := engine.ResourceNode{
			ID: a.Name, Name: name, Type: t, Group: groupOf(t),
			Region: regionOf(a.Location), Tags: a.Labels,
			CostSource: engine.CostNotAvailable,
			Attrs:      map[string]string{"asset_type": a.AssetType},
		}
		if a.Location != "" && a.Location != n.Region {
			n.Attrs["zone"] = a.Location
		}
		if a.State != "" {
			n.Attrs["state"] = strings.ToLower(a.State)
		}
		if a.CreateTime != "" {
			n.Attrs["created"] = a.CreateTime
		}
		cl := engine.ClassifyManagement(a.Labels)
		n.Status, n.ManagedBy, n.Confidence = cl.Status, cl.ManagedBy, cl.Confidence
		n.Evidence = append(n.Evidence, strings.Replace(cl.Evidence, "tag", "label", 1))
		if cl.Status == engine.StatusShadowIT && googleDefault(t, name) {
			n.Status, n.ManagedBy, n.Confidence = engine.StatusManaged, "Google (project default)", engine.ConfHigh
			n.Evidence = []string{"created by Google together with the project"}
		}
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
