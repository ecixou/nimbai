package gcp

import (
	"context"
	"strings"
	"testing"
	"time"

	"nimbai/internal/engine"
)

const postureAssets = `{"results":[
 {"name":"//compute.googleapis.com/projects/lab/zones/europe-north1-a/instances/web","assetType":"compute.googleapis.com/Instance","displayName":"web","location":"europe-north1-a"},
 {"name":"//storage.googleapis.com/lab-site","assetType":"storage.googleapis.com/Bucket","displayName":"lab-site","location":"eu"},
 {"name":"//iam.googleapis.com/projects/lab/serviceAccounts/111","assetType":"iam.googleapis.com/ServiceAccount","displayName":"deployer"},
 {"name":"//cloudsql.googleapis.com/projects/lab/instances/db","assetType":"sqladmin.googleapis.com/Instance","displayName":"db","location":"europe-north1"},
 {"name":"//container.googleapis.com/projects/lab/locations/europe-north1/clusters/k","assetType":"container.googleapis.com/Cluster","displayName":"k","location":"europe-north1"}]}`

func rulesOf(fs []engine.Finding) map[string]engine.Finding {
	m := map[string]engine.Finding{}
	for _, f := range fs {
		m[f.Rule] = f
	}
	return m
}

func TestPostureChecks(t *testing.T) {
	g, c := newFake(t, postureAssets)
	g.iam = `{"results":[
	 {"resource":"//storage.googleapis.com/lab-site","policy":{"bindings":[{"role":"roles/storage.objectViewer","members":["allUsers"]}]}},
	 {"resource":"//cloudresourcemanager.googleapis.com/projects/621","policy":{"bindings":[
	   {"role":"roles/owner","members":["user:me@example.com"]},
	   {"role":"roles/editor","members":["serviceAccount:621-compute@developer.gserviceaccount.com"]},
	   {"role":"roles/iam.serviceAccountTokenCreator","members":["user:dev@example.com"]}]}}]}`
	old := time.Now().AddDate(0, 0, -200).UTC().Format(time.RFC3339)
	g.keys = `{"keys":[{"name":"projects/lab/serviceAccounts/deployer@lab.iam.gserviceaccount.com/keys/abc","validAfterTime":"` + old + `"}]}`
	g.sql = `{"items":[{"name":"db","region":"europe-north1","databaseVersion":"POSTGRES_16","settings":{"tier":"db-f1-micro",
	  "ipConfiguration":{"ipv4Enabled":true,"authorizedNetworks":[{"value":"0.0.0.0/0"}]},"backupConfiguration":{"enabled":false}}}]}`
	g.gke = `{"clusters":[{"name":"k","location":"europe-north1","currentMasterVersion":"1.30","network":"default",
	  "legacyAbac":{"enabled":true},"nodePools":[{"name":"pool","config":{"serviceAccount":"default"}}]}]}`
	g.recs = `{"recommendations":[{"name":"projects/621/locations/europe-north1-a/recommenders/x/recommendations/r1",
	  "description":"Save cost by stopping Idle VM 'web'.","recommenderSubtype":"STOP_VM","priority":"P4",
	  "primaryImpact":{"category":"COST","costProjection":{"cost":{"units":"-6","nanos":-110000000},"duration":"2592000s"}},
	  "content":{"operationGroups":[{"operations":[{"resource":"//compute.googleapis.com/projects/lab/zones/europe-north1-a/instances/web"}]}]},
	  "stateInfo":{"state":"ACTIVE"}}]}`

	out := Scan(context.Background(), c, "lab")
	if len(out.Warnings) > 0 {
		t.Fatalf("warnings %v", out.Warnings)
	}
	r := rulesOf(out.Findings)
	want := map[string]engine.Severity{
		"gcp.public-access":                 engine.SevCritical,
		"gcp.basic-role":                    engine.SevHigh,
		"gcp.sa-impersonation-project-wide": engine.SevMedium,
		"gcp.sa-key":                        engine.SevHigh,
		"gcp.sql-open-to-internet":          engine.SevCritical,
		"gcp.sql-no-ssl":                    engine.SevMedium,
		"gcp.sql-no-backups":                engine.SevHigh,
		"gcp.gke-public-endpoint":           engine.SevHigh,
		"gcp.gke-legacy-abac":               engine.SevHigh,
		"gcp.gke-default-sa":                engine.SevMedium,
		"gcp.recommender.stop_vm":           engine.SevLow,
	}
	for rule, sev := range want {
		f, ok := r[rule]
		if !ok {
			t.Errorf("missing %s", rule)
			continue
		}
		if f.Severity != sev {
			t.Errorf("%s: severity %s, want %s", rule, f.Severity, sev)
		}
	}
	if _, ok := r["gcp.sa-owner"]; ok {
		t.Error("a person as Owner is not a service-account-owner finding")
	}
	if f := r["gcp.public-access"]; f.ResourceName != "lab-site" || !strings.Contains(strings.Join(f.Evidence, ";"), "allUsers has roles/storage.objectViewer") {
		t.Errorf("public bucket %+v", f)
	}
	if f := r["gcp.recommender.stop_vm"]; f.MonthlyCost < 6.1 || f.MonthlyCost > 6.3 || f.ResourceName != "web" || f.Source != "recommender" {
		t.Errorf("recommendation %+v", f)
	}
	for _, ch := range []string{"inventory", "compute", "cloudsql", "gke", "iam", "sa-keys", "recommender"} {
		if !strings.Contains(strings.Join(out.Checks, ","), ch) {
			t.Errorf("check %s did not run: %v", ch, out.Checks)
		}
	}
	db := byName(out, "db")
	if db["engine"] != "postgres_16" || db["backups"] != "no" {
		t.Errorf("db %v", db)
	}
	for _, p := range g.paths {
		if !strings.HasPrefix(p, "GET ") && p != "POST oauth2.googleapis.com/token" {
			t.Errorf("write call %s", p)
		}
	}
}

func TestDataStoresSkippedWhenInventoryHasNone(t *testing.T) {
	g, c := newFake(t, `{"results":[]}`)
	out := Scan(context.Background(), c, "lab")
	for _, p := range g.paths {
		if strings.Contains(p, "sqladmin") || strings.Contains(p, "container.googleapis") {
			t.Errorf("asked %s although the inventory lists no such resource", p)
		}
	}
	if len(out.Warnings) > 0 {
		t.Fatalf("warnings %v", out.Warnings)
	}
}
