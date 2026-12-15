package aws

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/costexplorer"
	ceTypes "github.com/aws/aws-sdk-go-v2/service/costexplorer/types"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
)

// DoctorResult is the outcome of one access probe.
type DoctorResult struct {
	Name     string
	Scope    string
	OK       bool
	Problems []string
}

// Doctor checks, before an engagement starts, which parts of a scan will
// work with the credentials at hand. Each check is run on its own against one
// region and reported separately, so "what will be missing" is known up front
// instead of discovered as warnings in a finished report.
func (dc *DiscoveryClient) Doctor(ctx context.Context, region string) []DoctorResult {
	var out []DoctorResult
	add := func(name, scope string, problems []string) {
		out = append(out, DoctorResult{Name: name, Scope: scope, OK: len(problems) == 0, Problems: problems})
	}

	if acct, err := dc.AccountID(ctx); err != nil {
		add("identity", "account", []string{oneLineErr(err)})
		return out // nothing else can work
	} else {
		add("identity", "account "+acct, nil)
	}

	cfg, err := dc.loadConfig(ctx, region)
	if err != nil {
		add("config", region, []string{oneLineErr(err)})
		return out
	}
	if _, err := ec2.NewFromConfig(cfg).DescribeRegions(ctx, &ec2.DescribeRegionsInput{}); err != nil {
		add("regions", "ec2:DescribeRegions", []string{oneLineErr(err)})
	} else {
		add("regions", "ec2:DescribeRegions", nil)
	}
	ceCfg, _ := dc.loadConfig(ctx, "us-east-1")
	now := time.Now().UTC()
	start := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC).AddDate(0, -1, 0)
	end := start.AddDate(0, 1, 0)
	_, ceErr := costexplorer.NewFromConfig(ceCfg).GetCostAndUsage(ctx, &costexplorer.GetCostAndUsageInput{
		TimePeriod:  &ceTypes.DateInterval{Start: aws.String(start.Format("2006-01-02")), End: aws.String(end.Format("2006-01-02"))},
		Granularity: ceTypes.GranularityMonthly, Metrics: []string{"UnblendedCost"},
	})
	if ceErr != nil {
		add("cost-explorer", "ce:GetCostAndUsage", []string{oneLineErr(ceErr)})
	} else {
		add("cost-explorer", "ce:GetCostAndUsage", nil)
	}

	for _, sc := range dc.Scanners {
		c := newCollector(region, dc.Th)
		scope := "region " + region
		switch {
		case sc.Regional != nil:
			sc.Regional(ctx, cfg, c)
		case sc.Global != nil:
			scope = "account"
			sc.Global(ctx, dc, c)
		}
		add(sc.Name, scope, c.warnings)
	}
	sort.SliceStable(out, func(i, j int) bool { return !out[i].OK && out[j].OK })
	return out
}

func oneLineErr(err error) string {
	if why := explainDenied(err); why != "" {
		return why
	}
	return firstLine(strings.Join(strings.Fields(err.Error()), " "), 220)
}

// DoctorSummary turns the results into a short verdict for an engagement.
func DoctorSummary(rs []DoctorResult) (ok, failed int, lines []string) {
	for _, r := range rs {
		if r.OK {
			ok++
			continue
		}
		failed++
		lines = append(lines, fmt.Sprintf("%s (%s): %s", r.Name, r.Scope, strings.Join(r.Problems, "; ")))
	}
	return
}

var deniedAction = regexp.MustCompile(`not authorized to perform: ([A-Za-z0-9-]+:[A-Za-z0-9]+)`)
var overlapAction = regexp.MustCompile(`explicit deny on overlapping operation: ([A-Za-z0-9-]+:[A-Za-z0-9]+)`)

// explainDenied turns an access-denied error into the reason a person can
// act on (and Cost Explorer's "no data yet"). The raw messages are long and the deciding words come last, past
// the point where they are cut. "" when err is not a known denial.
func explainDenied(err error) string {
	if err == nil {
		return ""
	}
	m := err.Error()
	if strings.Contains(m, "DataUnavailableException") {
		return "Cost Explorer has no data yet: a new account, or Cost Explorer was just turned on; it fills within about 24 hours"
	}
	action := ""
	if x := deniedAction.FindStringSubmatch(m); x != nil {
		action = x[1]
	} else if x := overlapAction.FindStringSubmatch(m); x != nil {
		action = x[1]
	}
	if action == "" {
		action = "this call"
	}
	switch {
	case strings.Contains(m, "service control policy") || strings.Contains(m, "explicit deny on overlapping"):
		return "access denied to " + action + " " + scpDenied + " above the account, not by Nimbai's role; " +
			"AWS free-plan accounts block some services and regions, otherwise ask whoever runs the organization"
	case strings.Contains(m, "permissions boundary"):
		return "access denied to " + action + " by a permissions boundary on the role"
	case strings.Contains(m, "no identity-based policy allows"):
		return "the credentials lack " + action + " (nimbai policy lists every action needed)"
	case strings.Contains(m, "explicit deny in an identity-based policy"):
		return "access denied to " + action + " by an explicit Deny in a policy attached to these credentials"
	}
	return ""
}

// scpDenied marks a warning written by explainDenied for an SCP.
const scpDenied = "by an organization policy (SCP)"

// closeRegion folds a region that an organization policy closes to the
// account into one line. Companies (and AWS free-plan accounts) often allow
// only a few regions; without this, every check of every closed region
// would repeat the same denial, hundreds of lines that hide the real ones.
func closeRegion(region string, r *ScanOutput) {
	if len(r.Warnings) < 3 || len(r.Nodes) > 0 {
		return
	}
	for _, w := range r.Warnings {
		if !strings.Contains(w, scpDenied) {
			return
		}
	}
	r.Skipped = append(r.Skipped, fmt.Sprintf("%s: closed to this account by an organization policy (SCP); nothing there could be read (%d checks refused)", region, len(r.Warnings)))
	r.Warnings = nil
}

// DescribeError is the explained form of an AWS error when the reason is
// known, otherwise its first line.
func DescribeError(err error) string { return oneLineErr(err) }
