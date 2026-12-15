package engine

import "testing"

func f(id, rule, source, region string, sev Severity) Finding {
	return Finding{ID: id, Rule: rule, Source: source, Region: region, Severity: sev, Title: rule, ResourceType: "aws_instance"}
}

func web(checked bool) ResourceNode {
	n := ResourceNode{ID: "i-1", Type: "aws_instance", Region: "eu-north-1", Attrs: map[string]string{}}
	if checked {
		n.Attrs["host.check"] = "ok via SSM"
	}
	return n
}

func TestDiffListsProblemsThatAppearedAndWentAway(t *testing.T) {
	prev := ScanResult{Regions: []string{"eu-north-1"}, Nodes: []ResourceNode{web(true)}, Findings: []Finding{
		f("mfa", "root-mfa", "own", "", SevCritical),
		f("old", "sg-open", "own", "eu-north-1", SevHigh),
	}}
	cur := ScanResult{Regions: []string{"eu-north-1"}, Nodes: []ResourceNode{web(true)}, Findings: []Finding{
		f("mfa", "root-mfa", "own", "", SevCritical),
		f("disk", "host.disk-full", "own", "eu-north-1", SevHigh),
		f("unit", "host.failed-units", "own", "eu-north-1", SevMedium),
		f("note", "tidy", "own", "eu-north-1", SevInfo),
		{ID: "w", Rule: "waste", Source: "own", Severity: SevHigh, Derived: true},
	}}
	d := Compare(prev, cur)
	if len(d.NewFindings) != 2 || d.NewFindings[0].ID != "disk" || d.NewFindings[1].ID != "unit" {
		t.Fatalf("new, worst first, no info and no derived: %+v", d.NewFindings)
	}
	if len(d.Resolved) != 1 || d.Resolved[0].ID != "old" {
		t.Fatalf("resolved: %+v", d.Resolved)
	}
	if d.Empty() {
		t.Fatal("new problems are a material change")
	}
}

func TestDiffDoesNotCallASkippedCheckFixed(t *testing.T) {
	// the baseline looked inside servers, this scan did not
	prev := ScanResult{Regions: []string{"eu-north-1", "eu-west-1"}, Nodes: []ResourceNode{web(true)}, Findings: []Finding{
		f("disk", "host.disk-full", "own", "eu-north-1", SevHigh),
		f("west", "sg-open", "own", "eu-west-1", SevHigh),
		f("ph", "prowler-x", "prowler", "eu-north-1", SevHigh),
	}}
	cur := ScanResult{Regions: []string{"eu-north-1"}, Nodes: []ResourceNode{web(false)}}
	d := Compare(prev, cur)
	if len(d.Resolved) != 0 || len(d.NewFindings) != 0 {
		t.Fatalf("no host checks, a region not scanned and a source not used say nothing: %+v", d.Resolved)
	}
}
