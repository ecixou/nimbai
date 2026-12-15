package aws

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"nimbai/internal/engine"
	"nimbai/internal/hostcheck"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	ssmTypes "github.com/aws/aws-sdk-go-v2/service/ssm/types"
	"github.com/aws/smithy-go"
)

// Checks inside EC2 instances go through SSM Run Command, which is a write
// API: with the stock AWS-RunShellScript document it runs anything as root.
// Nimbai never uses that. The access stack creates a document of its own,
// HostChecksDocument, holding hostcheck.Script and taking no parameters, and
// the role may send only that document. The guard enforces the same in code,
// so even a bug cannot make Nimbai run something else.

// HostChecksDocument is the SSM document the access stack creates.
const HostChecksDocument = "NimbaiHostChecks"

// HostCheckActions are the IAM actions for checks inside instances. SendCommand
// is limited to HostChecksDocument by the role template, not here.
var HostCheckActions = []string{"ssm:DescribeInstanceInformation", "ssm:SendCommand", "ssm:GetCommandInvocation"}

// HostChecksDocumentContent is the document body for CloudFormation.
func HostChecksDocumentContent() map[string]any {
	return map[string]any{
		"schemaVersion": "2.2",
		"description":   "Nimbai host check: read-only. Lists disk, memory, load, failed services and recent errors. Takes no parameters.",
		"mainSteps": []any{map[string]any{
			"action":       "aws:runShellScript",
			"name":         "nimbaiHostCheck",
			"precondition": map[string]any{"StringEquals": []string{"platformType", "Linux"}},
			"inputs":       map[string]any{"timeoutSeconds": "60", "runCommand": strings.Split(strings.TrimRight(hostcheck.Script, "\n"), "\n")},
		}},
	}
}

// sendCommandAllowed is the guard's exception: the host check document, by
// name, on listed instances, with nothing that could change what runs or send
// its output anywhere.
func sendCommandAllowed(in any) error {
	q, ok := in.(*ssm.SendCommandInput)
	if !ok || q == nil {
		return errors.New("unexpected input")
	}
	switch {
	case aws.ToString(q.DocumentName) != HostChecksDocument:
		return fmt.Errorf("only the %s document may be sent, not %q", HostChecksDocument, aws.ToString(q.DocumentName))
	case len(q.Parameters) > 0, q.DocumentVersion != nil, q.DocumentHash != nil:
		return errors.New("the document must be sent as is, without parameters or another version")
	case len(q.Targets) > 0, len(q.InstanceIds) == 0:
		return errors.New("instances must be listed by id")
	case q.OutputS3BucketName != nil, q.OutputS3KeyPrefix != nil, q.CloudWatchOutputConfig != nil,
		q.NotificationConfig != nil, q.ServiceRoleArn != nil, q.AlarmConfiguration != nil:
		return errors.New("the output may not be sent anywhere")
	}
	return nil
}

// SSMAPI is the part of the SSM client host checks use.
type SSMAPI interface {
	DescribeInstanceInformation(context.Context, *ssm.DescribeInstanceInformationInput, ...func(*ssm.Options)) (*ssm.DescribeInstanceInformationOutput, error)
	SendCommand(context.Context, *ssm.SendCommandInput, ...func(*ssm.Options)) (*ssm.SendCommandOutput, error)
	GetCommandInvocation(context.Context, *ssm.GetCommandInvocationInput, ...func(*ssm.Options)) (*ssm.GetCommandInvocationOutput, error)
}

// HostResult is one instance's check.
type HostResult struct {
	Report hostcheck.Report
	Err    error
}

// HostRun is what a run in one region found.
type HostRun struct {
	Results    map[string]HostResult
	NotManaged []string // running instances SSM does not reach (no agent, no role, offline, not Linux)
}

// ErrHostChecksNotSetUp means the account has no NimbaiHostChecks document in
// the region, or the role may not send it.
var ErrHostChecksNotSetUp = errors.New("host checks are not set up")

var pollEvery = 2 * time.Second

// RunHostChecks sends the host check document to the listed instances that SSM
// reaches and waits up to `wait` for their answers. Scans and the monitor share
// it, so both run exactly the same script.
func RunHostChecks(ctx context.Context, api SSMAPI, ids []string, wait time.Duration) (HostRun, error) {
	run := HostRun{Results: map[string]HostResult{}}
	online := map[string]bool{}
	for i := 0; i < len(ids); i += 50 {
		chunk := ids[i:min(i+50, len(ids))]
		var token *string
		for {
			out, err := api.DescribeInstanceInformation(ctx, &ssm.DescribeInstanceInformationInput{
				Filters:   []ssmTypes.InstanceInformationStringFilter{{Key: aws.String("InstanceIds"), Values: chunk}},
				NextToken: token,
			})
			if err != nil {
				return run, err
			}
			for _, ii := range out.InstanceInformationList {
				if ii.PingStatus == ssmTypes.PingStatusOnline && ii.PlatformType == ssmTypes.PlatformTypeLinux {
					online[aws.ToString(ii.InstanceId)] = true
				}
			}
			if token = out.NextToken; token == nil {
				break
			}
		}
	}
	var managed []string
	for _, id := range ids {
		if online[id] {
			managed = append(managed, id)
		} else {
			run.NotManaged = append(run.NotManaged, id)
		}
	}
	type sent struct{ cmd, id string }
	var pending []sent
	for i := 0; i < len(managed); i += 50 {
		chunk := managed[i:min(i+50, len(managed))]
		out, err := api.SendCommand(ctx, &ssm.SendCommandInput{
			DocumentName:   aws.String(HostChecksDocument),
			InstanceIds:    chunk,
			TimeoutSeconds: aws.Int32(60),
			Comment:        aws.String("Nimbai read-only host check"),
		})
		if err != nil {
			var ae smithy.APIError
			if errors.As(err, &ae) && (ae.ErrorCode() == "InvalidDocument" || ae.ErrorCode() == "AccessDeniedException") {
				return run, fmt.Errorf("%w: %s", ErrHostChecksNotSetUp, ae.ErrorCode())
			}
			return run, err
		}
		for _, id := range chunk {
			pending = append(pending, sent{aws.ToString(out.Command.CommandId), id})
		}
	}
	deadline := time.Now().Add(wait)
	for len(pending) > 0 {
		var still []sent
		for _, p := range pending {
			inv, err := api.GetCommandInvocation(ctx, &ssm.GetCommandInvocationInput{CommandId: aws.String(p.cmd), InstanceId: aws.String(p.id)})
			if err != nil {
				var ae smithy.APIError
				if errors.As(err, &ae) && ae.ErrorCode() == "InvocationDoesNotExist" {
					still = append(still, p) // not registered yet, right after sending
					continue
				}
				run.Results[p.id] = HostResult{Err: err}
				continue
			}
			switch inv.Status {
			case ssmTypes.CommandInvocationStatusPending, ssmTypes.CommandInvocationStatusInProgress, ssmTypes.CommandInvocationStatusDelayed:
				still = append(still, p)
			case ssmTypes.CommandInvocationStatusSuccess:
				r, err := hostcheck.Parse(aws.ToString(inv.StandardOutputContent))
				run.Results[p.id] = HostResult{Report: r, Err: err}
			default:
				msg := strings.TrimSpace(aws.ToString(inv.StandardErrorContent))
				run.Results[p.id] = HostResult{Err: fmt.Errorf("the check ended %s %s", inv.Status, oneLineOf(msg, 160))}
			}
		}
		pending = still
		if len(pending) == 0 {
			break
		}
		if time.Now().After(deadline) {
			for _, p := range pending {
				run.Results[p.id] = HostResult{Err: errors.New("no answer in time")}
			}
			break
		}
		select {
		case <-ctx.Done():
			return run, ctx.Err()
		case <-time.After(pollEvery):
		}
	}
	return run, nil
}

func oneLineOf(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > n {
		s = s[:n] + "…"
	}
	return s
}

// HostTarget is an instance as the SSH path needs it.
type HostTarget struct {
	ID, Name, PrivateIP, PublicIP string
}

// HostSSH runs the host check over SSH on the targets it can reach and returns
// their results by instance id. Targets it has no way to reach (no matching
// SSH settings) are left out of the map. The caller builds it from the SSH
// settings; this package knows nothing about keys or where they are kept.
type HostSSH func(ctx context.Context, targets []HostTarget) map[string]HostResult

// TargetOf reads what the SSH path needs from an instance node.
func TargetOf(n engine.ResourceNode) HostTarget {
	return HostTarget{ID: n.ID, Name: n.Name, PrivateIP: n.Attrs["private_ip"], PublicIP: n.Attrs["public_ip"]}
}

// CheckHosts is the order both scans and the monitor use: SSM first, then SSH
// for what SSM did not reach. via names the path of each result. ssmErr is
// SSM's own failure, if any, which does not stop SSH from trying.
func CheckHosts(ctx context.Context, api SSMAPI, viaSSH HostSSH, targets []HostTarget, wait time.Duration) (results map[string]HostResult, via map[string]string, ssmErr error) {
	results, via = map[string]HostResult{}, map[string]string{}
	ids := make([]string, 0, len(targets))
	for _, t := range targets {
		ids = append(ids, t.ID)
	}
	if api != nil {
		run, err := RunHostChecks(ctx, api, ids, wait)
		ssmErr = err
		for id, r := range run.Results {
			results[id], via[id] = r, "SSM"
		}
	}
	if viaSSH == nil {
		return results, via, ssmErr
	}
	var rest []HostTarget
	for _, t := range targets {
		if _, done := results[t.ID]; !done {
			rest = append(rest, t)
		}
	}
	if len(rest) > 0 {
		for id, r := range viaSSH(ctx, rest) {
			results[id], via[id] = r, "SSH"
		}
	}
	return results, via, ssmErr
}

// hostChecks runs the checks on the region's running instances and adds what
// they found to the instance nodes and the findings.
func (c *collector) hostChecks(ctx context.Context, api SSMAPI, viaSSH HostSSH) {
	var targets []HostTarget
	idx := map[string]int{}
	for i, n := range c.nodes {
		if n.Type == "aws_instance" && n.Attrs["state"] == "running" {
			targets = append(targets, TargetOf(n))
			idx[n.ID] = i
		}
	}
	if len(targets) == 0 {
		return
	}
	sort.Slice(targets, func(i, j int) bool { return targets[i].ID < targets[j].ID })
	results, via, err := CheckHosts(ctx, api, viaSSH, targets, 90*time.Second)
	switch {
	case errors.Is(err, ErrHostChecksNotSetUp) && viaSSH == nil:
		c.mu.Lock()
		c.warnings = append(c.warnings, fmt.Sprintf("%s/hostchecks: the %s document is missing in this region or the role may not send it; "+
			"re-run the access block (nimbai connect cloudshell) in this region to look inside servers", c.region, HostChecksDocument))
		c.mu.Unlock()
		return
	case err != nil && !errors.Is(err, ErrHostChecksNotSetUp):
		c.warn("hostchecks", err)
		if len(results) == 0 {
			return
		}
	}
	th := hostcheck.DefaultThresholds()
	for _, t := range targets {
		n := &c.nodes[idx[t.ID]]
		res, ok := results[t.ID]
		switch {
		case !ok && viaSSH != nil:
			setAttr(n, "host.check", "not reachable through SSM or the SSH settings")
			continue
		case !ok:
			setAttr(n, "host.check", "not reachable through SSM (no agent, no instance role, or offline)")
			continue
		case res.Err != nil:
			setAttr(n, "host.check", "failed via "+via[t.ID]+": "+oneLineOf(res.Err.Error(), 120))
			continue
		}
		setAttr(n, "host.check", "ok via "+via[t.ID])
		for k, v := range hostcheck.Summary(res.Report) {
			setAttr(n, k, v)
		}
		for _, p := range hostcheck.Problems(res.Report, th) {
			c.findings = append(c.findings, hostFinding(*n, p))
		}
	}
}

func setAttr(n *engine.ResourceNode, k, v string) {
	if n.Attrs == nil {
		n.Attrs = map[string]string{}
	}
	n.Attrs[k] = v
}

func hostFinding(n engine.ResourceNode, p hostcheck.Problem) engine.Finding {
	sev, pillar := engine.SevMedium, engine.PillarReliability
	if p.Severity == hostcheck.Crit {
		sev = engine.SevHigh
	}
	if p.Kind == "reboot-required" {
		sev, pillar = engine.SevLow, engine.PillarSecurity
	}
	rule := "host." + p.Kind
	return engine.Finding{
		ID: engine.FindingID("own", rule, n.ID+"|"+p.Subject), Pillar: pillar, Source: "own", Rule: rule, Severity: sev,
		Title: p.Title, ResourceID: n.ID, ResourceName: n.Name, ResourceType: n.Type, Region: n.Region,
		Evidence: p.Evidence, Recommendation: p.Advice, Confidence: engine.ConfHigh, GroupKey: rule,
	}
}
