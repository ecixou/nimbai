package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"nimbai/internal/app"
	"nimbai/internal/engine"
	"nimbai/internal/gcp"
	"nimbai/internal/gcpwatch"
	"nimbai/internal/history"
	"nimbai/internal/watch"
)

// startGCPMonitor watches a saved Google Cloud connection (or a project ID
// with your own login). Like the AWS monitor it takes the map from the
// latest scan and only asks what is wrong now. Every call it makes is a free
// read; nothing is metered.
func startGCPMonitor(ctx context.Context, base, apiLogPath, name string) (app.LiveSource, error) {
	conn, ok, err := gcp.NewConnections(base).Find(name)
	if err != nil {
		return nil, err
	}
	if !ok {
		conn = gcp.Connection{Name: name, Project: name}
	}
	_, res, err := history.LatestForProfile(base, "gcp:"+conn.Project)
	if err != nil {
		return nil, fmt.Errorf("no scan of %q yet: run one first (the monitor uses it as its map): nimbai scan --gcp %s", conn.Project, name)
	}
	log := gcp.NewAPILog(nil, conn.Project)
	if apiLogPath != "" {
		lf, err := os.OpenFile(apiLogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return nil, fmt.Errorf("api log: %w", err)
		}
		go func() { <-ctx.Done(); lf.Close() }()
		log = gcp.NewAPILog(lf, conn.Project)
	}
	c, err := gcpClient(base, conn.Credentials, conn.ActAs, conn.Project, log)
	if err != nil {
		return nil, err
	}
	if err := c.Check(ctx); err != nil {
		return nil, fmt.Errorf("cannot reach Google Cloud as %s: %w", firstNonEmpty(conn.ActAs, "your login"), err)
	}
	g := watch.NewGraph(res)
	tr := watch.NewTracker(3, 2)
	tr.SetNeed("host", 1)   // five-minute means from the agent, not spikes
	tr.SetNeed("vm", 2)     // a stopped VM: two looks, a minute apart
	tr.SetNeed("pubsub", 1) // the metric is already the age of the oldest message
	tr.SetNeed("sql", 2)
	notesPath := filepath.Join(base, "context.json")
	r := &watch.Runner{
		Collectors: gcpwatch.Collectors(gcpwatch.Source{C: c, Project: conn.Project}),
		Tracker:    tr,
		Graph:      g,
		Budget:     watch.NewBudget(0), // nothing metered
		Interval:   30 * time.Second,
		Notes: func() engine.Context {
			n, _ := engine.LoadContext(notesPath)
			return n
		},
		Account: res.Account,
		Profile: name,
		Kind:    "gcp",
		Stats:   log.Counts,
	}
	go r.Run(ctx)
	return r, nil
}
