package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"nimbai/internal/engine"
	"nimbai/internal/gcp"
	"nimbai/internal/settings"
)

// gcpCredentials reads the login a connection names: empty is the gcloud
// application-default login, secret:NAME a key pasted into the app (kept in
// the encrypted store under base), anything else a file.
func gcpCredentials(base, ref string) ([]byte, error) {
	if name, ok := strings.CutPrefix(ref, "secret:"); ok {
		dir, err := gcpHome(base)
		if err != nil {
			return nil, err
		}
		v, err := settings.NewStore(dir).Resolve("secret:" + name)
		if err != nil {
			return nil, fmt.Errorf("the stored Google key: %w", err)
		}
		return []byte(v), nil
	}
	path := ref
	if path == "" {
		path = gcp.ADCPath()
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("no Google credentials at %s: run `gcloud auth application-default login`, or pass --gcp-credentials", path)
	}
	return b, nil
}

// gcpClient builds the guarded client from the login a connection names,
// acting as a service account if asked.
func gcpClient(base, credsRef, actAs, project string, log *gcp.APILog) (*gcp.Client, error) {
	b, err := gcpCredentials(base, credsRef)
	if err != nil {
		return nil, err
	}
	return gcpClientFrom(b, actAs, project, log)
}

func gcpClientFrom(b []byte, actAs, project string, log *gcp.APILog) (*gcp.Client, error) {
	hc := gcp.NewHTTP(log, nil)
	ts, id, err := gcp.FromJSON(hc, b)
	if err != nil {
		return nil, err
	}
	if id.QuotaProject == "" && id.Kind != "service_account" {
		// a person's login bills API quota to a project; the scanned one is
		// the natural choice (gcloud warns "Cannot find a quota project")
		id.QuotaProject = project
	}
	if actAs != "" {
		ts = gcp.Impersonate(hc, ts, actAs, id.QuotaProject)
		id = gcp.Identity{Kind: "impersonated", Email: actAs, QuotaProject: id.QuotaProject}
	}
	return gcp.NewClient(hc, ts, id, log), nil
}

func scanGCP(ctx context.Context, f *scanFlags) (*engine.ScanResult, []string, error) {
	// --gcp names a saved connection (nimbai connect gcp) or a project ID;
	// flags given on the command line win over what was saved.
	project, creds, actAs := f.gcpProject, f.gcpCreds, f.gcpAs
	if dir, err := gcpHome(f.historyDir); err == nil {
		if sc, ok, err := gcp.NewConnections(dir).Find(f.gcpProject); err != nil {
			return nil, nil, err
		} else if ok {
			project = sc.Project
			creds, actAs = firstNonEmpty(creds, sc.Credentials), firstNonEmpty(actAs, sc.ActAs)
		}
	}
	owner, err := engine.LoadContext(f.contextPath)
	if err != nil {
		return nil, nil, err
	}
	var log *gcp.APILog
	if f.apiLog != "" {
		lf, err := os.OpenFile(f.apiLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return nil, nil, fmt.Errorf("api log: %w", err)
		}
		defer lf.Close()
		log = gcp.NewAPILog(lf, project)
	} else {
		log = gcp.NewAPILog(nil, project)
	}
	c, err := gcpClient(f.historyDir, creds, actAs, project, log)
	if err != nil {
		return nil, nil, err
	}
	who := c.ID.Kind
	if c.ID.Email != "" {
		who += " " + c.ID.Email
	}
	if err := c.Check(ctx); err != nil {
		return nil, nil, err
	}
	fmt.Fprintf(os.Stderr, "project %s: scanning as %s\n", project, who)
	f.say("project %s: reading the inventory", project)
	start := time.Now()
	out := gcp.Scan(ctx, c, project)
	if ctx.Err() != nil {
		return nil, nil, ctx.Err()
	}
	if len(out.Nodes) == 0 && len(out.Warnings) > 0 {
		return nil, nil, fmt.Errorf("nothing could be read: %s", out.Warnings[0])
	}
	f.say("inventory done: %d resources, %d findings", len(out.Nodes), len(out.Findings))
	res := engine.ScanResult{
		Timestamp: time.Now().UTC(), Profile: "gcp:" + project, Account: project, Cloud: "gcp",
		Regions: out.Regions, Nodes: out.Nodes, Edges: out.Edges, Findings: out.Findings,
		Warnings: out.Warnings, Checks: out.Checks, IncompleteTypes: out.Incomplete,
	}
	return finishScan(ctx, f, res, gcp.CostServices(out.Inventory, out.Nodes), owner, start, "gcp-"+project, false, log.Counts)
}
