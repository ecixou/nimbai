package gcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"nimbai/internal/engine"
)

// Binding is one role given to members on a resource.
type Binding struct {
	Resource string // full resource name
	Role     string
	Members  []string
}

// SearchIAM lists every IAM policy binding in a scope through Cloud Asset
// Inventory (a GET, unlike getIamPolicy, which is a POST on most APIs).
func (c *Client) SearchIAM(ctx context.Context, scope string) ([]Binding, error) {
	var out []Binding
	q := url.Values{"pageSize": {"500"}}
	err := c.pages(ctx, "cloudasset", "/v1/"+scope+":searchAllIamPolicies", q, func(raw json.RawMessage) error {
		var p struct {
			Results []struct {
				Resource string `json:"resource"`
				Policy   struct {
					Bindings []struct {
						Role    string   `json:"role"`
						Members []string `json:"members"`
					} `json:"bindings"`
				} `json:"policy"`
			} `json:"results"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return err
		}
		for _, r := range p.Results {
			for _, b := range r.Policy.Bindings {
				out = append(out, Binding{Resource: r.Resource, Role: b.Role, Members: b.Members})
			}
		}
		return nil
	})
	return out, err
}

func isProject(resource string) bool {
	return strings.HasPrefix(resource, "//cloudresourcemanager.googleapis.com/projects/")
}

// iamFindings: resources anyone can reach, basic roles, risky grants.
func iamFindings(bs []Binding, byID map[string]*engine.ResourceNode, project string) []engine.Finding {
	var out []engine.Finding
	type key struct{ rule, res string }
	acc := map[key]*engine.Finding{}
	add := func(rule string, sev engine.Severity, pillar engine.Pillar, title, rec, res, ev string) {
		k := key{rule, res}
		if f, ok := acc[k]; ok {
			f.Evidence = append(f.Evidence, ev)
			return
		}
		n := engine.ResourceNode{ID: res, Name: shortName(res)}
		if x, ok := byID[res]; ok {
			n = *x
		} else if isProject(res) {
			n.Name, n.Type = project, "google_project"
		}
		f := finding(rule, sev, title, rec, n, ev)
		f.Pillar = pillar
		acc[k] = &f
	}
	for _, b := range bs {
		for _, m := range b.Members {
			switch {
			case m == "allUsers" || m == "allAuthenticatedUsers":
				who := "anyone on the internet"
				if m == "allAuthenticatedUsers" {
					who = "anyone with a Google account"
				}
				sev := engine.SevHigh
				if strings.HasPrefix(b.Resource, "//storage.googleapis.com/") || isProject(b.Resource) {
					sev = engine.SevCritical
				}
				add("gcp.public-access", sev, engine.PillarSecurity,
					shortName(b.Resource)+" is open to "+who,
					"Remove "+m+" from the policy unless the resource is meant to be public (a website bucket); then make it a deliberate, documented exception.",
					b.Resource, fmt.Sprintf("%s has %s", m, b.Role))
			case isProject(b.Resource) && b.Role == "roles/editor":
				sev := engine.SevMedium
				title := "A basic Editor role is granted on the project"
				if strings.HasSuffix(m, "-compute@developer.gserviceaccount.com") || strings.HasSuffix(m, "@appspot.gserviceaccount.com") {
					sev, title = engine.SevHigh, "The default service account is Editor of the project"
				}
				add("gcp.basic-role", sev, engine.PillarSecurity, title,
					"Replace basic roles with predefined roles that fit the job; a default service account should not be Editor: every VM on it can change almost anything.",
					b.Resource, m+" is "+b.Role)
			case isProject(b.Resource) && b.Role == "roles/owner" && strings.HasPrefix(m, "serviceAccount:"):
				add("gcp.sa-owner", engine.SevHigh, engine.PillarSecurity,
					"A service account is Owner of the project",
					"Give the account only the roles its job needs; Owner can also grant itself anything else.",
					b.Resource, m+" is roles/owner")
			case isProject(b.Resource) && (b.Role == "roles/iam.serviceAccountTokenCreator" || b.Role == "roles/iam.serviceAccountUser"):
				add("gcp.sa-impersonation-project-wide", engine.SevMedium, engine.PillarSecurity,
					"Someone may act as every service account in the project",
					"Grant "+b.Role+" on the one service account that is needed, not on the whole project.",
					b.Resource, m+" has "+b.Role)
			}
		}
	}
	for _, f := range acc {
		sort.Strings(f.Evidence)
		out = append(out, *f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// keyFindings lists user-managed keys of the project's service accounts:
// a key file is a password that never expires unless someone sets it to.
func keyFindings(ctx context.Context, c *Client, project string, nodes []engine.ResourceNode, now time.Time) ([]engine.Finding, error) {
	var out []engine.Finding
	for _, n := range nodes {
		if n.Type != "google_service_account" {
			continue
		}
		var p struct {
			Keys []struct {
				Name       string    `json:"name"`
				ValidAfter time.Time `json:"validAfterTime"`
				Disabled   bool      `json:"disabled"`
			} `json:"keys"`
		}
		path := "/v1/projects/" + project + "/serviceAccounts/" + url.PathEscape(shortName(n.ID)) + "/keys"
		if err := c.get(ctx, "iam", path, url.Values{"keyTypes": {"USER_MANAGED"}}, &p); err != nil {
			return out, err
		}
		for _, k := range p.Keys {
			if k.Disabled {
				continue
			}
			age := int(now.Sub(k.ValidAfter).Hours() / 24)
			sev, title := engine.SevMedium, "A service account has a key file"
			if age > 90 {
				sev, title = engine.SevHigh, fmt.Sprintf("A service account key is %d days old", age)
			}
			f := finding("gcp.sa-key", sev, title,
				"Prefer acting as the account (impersonation, workload identity) to key files; if a key is needed, rotate it within 90 days and delete the old one.",
				n, "key "+shortName(k.Name), fmt.Sprintf("created %s (%d days ago)", k.ValidAfter.Format("2006-01-02"), age))
			f.ID = engine.FindingID(f.Source, f.Rule, k.Name)
			f.GroupKey = f.Rule + "|" + k.Name
			out = append(out, f)
		}
	}
	return out, nil
}
