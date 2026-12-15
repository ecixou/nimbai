package awswatch

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	awsd "nimbai/internal/aws"
	"nimbai/internal/hostcheck"
	"nimbai/internal/watch"
)

// hostC looks inside running EC2 instances with the same fixed, read-only
// script a scan uses (internal/hostcheck), sent through the NimbaiHostChecks
// SSM document, and over SSH (Source.HostSSH) to the instances SSM does not
// reach. It is the only collector that runs anything on a machine, so it is
// paced: one SendCommand per region every few minutes.
//
// It needs no switch of its own. An account that has not set host checks up
// has no document and no permission to send it, and no SSH settings; the
// collector then reports itself unavailable and the runner looks again now
// and then.
type hostC struct {
	s Source
	// wait is how long one run waits for answers; the runner gives a collector
	// 90 seconds in all.
	wait time.Duration
}

func (*hostC) Name() string         { return "host" }
func (*hostC) Metered() bool        { return false }
func (*hostC) Every() time.Duration { return 5 * time.Minute }

func (h *hostC) Collect(ctx context.Context, env *watch.Env) ([]watch.Observation, error) {
	wait := h.wait
	if wait <= 0 {
		wait = 60 * time.Second
	}
	byRegion := map[string][]awsd.HostTarget{}
	for _, n := range env.Graph.NodesOf("aws_instance") {
		if n.Attrs["state"] == "running" {
			byRegion[n.Region] = append(byRegion[n.Region], awsd.TargetOf(n))
		}
	}
	var asked, notSetUp atomic.Int32
	th := hostcheck.DefaultThresholds()
	out, err := perRegion(ctx, h.s, []string{"aws_instance"}, func(region string) ([]watch.Observation, error) {
		targets := byRegion[region]
		if len(targets) == 0 {
			return nil, nil
		}
		asked.Add(1)
		api, err := h.s.Clients.SSM(ctx, region)
		if err != nil {
			return nil, err
		}
		results, via, err := awsd.CheckHosts(ctx, api, h.s.HostSSH, targets, wait)
		switch {
		case errors.Is(err, awsd.ErrHostChecksNotSetUp):
			if h.s.HostSSH == nil {
				notSetUp.Add(1)
			}
			// set up in some regions and not others: watch what we can
		case err != nil && len(results) == 0:
			return nil, err
		}
		var obs []watch.Observation
		for _, t := range targets {
			id := t.ID
			res, ok := results[id]
			if !ok {
				continue // neither SSM nor SSH reaches it: nothing to say, the scan says why
			}
			if res.Err != nil {
				// A machine that SSM reaches but that cannot answer a one-second
				// script is often the problem itself: a full disk, no memory.
				obs = append(obs, watch.Observation{Signal: watch.Signal{
					Key: "host|" + id + "|check-failed", Kind: "host.check-failed", NodeID: id, Severity: watch.SevWarn,
					Title:     "could not look inside the server",
					Threshold: "the read-only host check did not complete",
					Evidence:  []string{oneLine(res.Err.Error(), 200), "checked via " + via[id]},
				}})
				continue
			}
			for _, p := range hostcheck.Problems(res.Report, th) {
				obs = append(obs, hostObservation(id, p))
			}
		}
		return obs, nil
	})
	if err != nil {
		return nil, err
	}
	if n := asked.Load(); n > 0 && notSetUp.Load() == n {
		return nil, fmt.Errorf("%w: the %s document is not set up; re-run the access block with host checks (nimbai connect cloudshell --host-checks)",
			watch.ErrNotAvailable, awsd.HostChecksDocument)
	}
	return out, nil
}

func hostObservation(id string, p hostcheck.Problem) watch.Observation {
	sev := watch.SevWarn
	if p.Severity == hostcheck.Crit {
		sev = watch.SevCrit
	}
	ev := append([]string(nil), p.Evidence...)
	if p.Advice != "" {
		ev = append(ev, "next: "+p.Advice)
	}
	key := "host|" + id + "|" + p.Kind
	if p.Subject != "" {
		key += "|" + p.Subject
	}
	return watch.Observation{Signal: watch.Signal{
		Key: key, Kind: "host." + p.Kind, NodeID: id, Severity: sev, Title: p.Title, Evidence: ev,
		Threshold: "read-only check inside the server",
		// waiting updates are worth knowing, but nothing is sick right now
		Chronic: p.Kind == "reboot-required",
	}}
}
