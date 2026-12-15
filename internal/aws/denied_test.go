package aws

import (
	"errors"
	"strings"
	"testing"

	"nimbai/internal/engine"
)

// Messages as AWS returned them to a free-plan account (2026-12-10).
func TestExplainDenied(t *testing.T) {
	cases := []struct{ msg, want string }{
		{"operation error GuardDuty: ListDetectors, https response error StatusCode: 403, AccessDeniedException: User: arn:aws:sts::111122223333:assumed-role/r/nimbai is not authorized to perform: guardduty:ListDetectors on resource: arn:aws:guardduty:eu-north-1:111122223333:detector/* with an explicit deny in a service control policy: arn:aws:organizations::618836028516:policy/o-x/service_control_policy/p-y",
			"guardduty:ListDetectors by an organization policy (SCP)"},
		{"operation error Support: DescribeTrustedAdvisorChecks, https response error StatusCode: 400, api error AccessDeniedException: Access denied due to explicit deny on overlapping operation: trustedadvisor:DescribeChecks",
			"trustedadvisor:DescribeChecks by an organization policy (SCP)"},
		{"AccessDenied: User: arn:aws:iam::1:user/u is not authorized to perform: rds:DescribeDBInstances on resource: * because no identity-based policy allows the rds:DescribeDBInstances action",
			"the credentials lack rds:DescribeDBInstances"},
	}
	for _, c := range cases {
		if got := explainDenied(errors.New(c.msg)); !strings.Contains(got, c.want) {
			t.Errorf("%q\n got %q", c.want, got)
		}
		if got := oneLineErr(errors.New(c.msg)); !strings.Contains(got, c.want) {
			t.Errorf("oneLineErr lost the reason: %q", got)
		}
	}
	if !strings.Contains(explainDenied(errors.New("DataUnavailableException: Data is not available")), "no data yet") {
		t.Error("Cost Explorer without data")
	}
	if explainDenied(errors.New("ThrottlingException: Rate exceeded")) != "" {
		t.Error("explained something it does not know")
	}
}

func TestRegionClosedBySCPBecomesOneLine(t *testing.T) {
	scp := explainDenied(errors.New("is not authorized to perform: ec2:DescribeInstances on resource: * with an explicit deny in a service control policy: arn:x"))
	r := ScanOutput{Warnings: []string{"ap-south-1/ec2:instances: " + scp, "ap-south-1/rds:instances: " + scp, "ap-south-1/s3:x: " + scp}}
	closeRegion("ap-south-1", &r)
	if len(r.Warnings) != 0 || len(r.Skipped) != 1 || !strings.Contains(r.Skipped[0], "closed to this account") {
		t.Fatalf("%+v", r)
	}

	// one real problem among the denials keeps them all visible
	r = ScanOutput{Warnings: []string{"a: " + scp, "b: " + scp, "c: ThrottlingException"}}
	closeRegion("eu-west-1", &r)
	if len(r.Warnings) != 3 || len(r.Skipped) != 0 {
		t.Errorf("folded a region with another problem: %+v", r)
	}
	// so does a region where something was read
	r = ScanOutput{Warnings: []string{"a: " + scp, "b: " + scp, "c: " + scp}, Nodes: make([]engine.ResourceNode, 1)}
	closeRegion("eu-west-1", &r)
	if len(r.Warnings) != 3 {
		t.Error("folded a region that has resources")
	}
}
