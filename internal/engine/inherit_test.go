package engine

import "testing"

func TestRootVolumeBelongsToItsInstance(t *testing.T) {
	res := ScanResult{
		Nodes: []ResourceNode{
			{ID: "i-1", Name: "web", Type: "aws_instance", Status: StatusManaged, ManagedBy: "CloudFormation",
				Tags: map[string]string{"Owner": "platform"}, IaC: &IaCInfo{Source: "cloudformation", Origin: "lab", Address: "Web"}},
			{ID: "vol-root", Name: "vol-root", Type: "aws_ebs_volume", Status: StatusShadowIT},
			{ID: "vol-loose", Name: "vol-loose", Type: "aws_ebs_volume", Status: StatusShadowIT},
		},
		Edges: []Edge{{Source: "i-1", Target: "vol-root", Label: "attached"}},
		IaC:   &IaCSummary{Considered: 3, Matched: 1, Unmanaged: 2},
	}
	Finalize(&res, nil)
	Finalize(&res, nil) // runs more than once in a scan: nothing may count twice

	root, loose := res.Nodes[1], res.Nodes[2]
	if root.Status != StatusManaged || root.IaC == nil || root.IaC.Address != "Web (attached volume)" || root.Owner != "platform" {
		t.Errorf("root volume: %+v", root)
	}
	if loose.Status != StatusShadowIT || loose.Owner != "" {
		t.Errorf("a volume attached to nothing inherited something: %+v", loose)
	}
	if res.IaC.Unmanaged != 1 || res.IaC.Inherited != 1 || res.ShadowCount != 1 {
		t.Errorf("summary: %+v, shadow %d", res.IaC, res.ShadowCount)
	}
	for _, f := range res.Findings {
		if f.Rule == "ops.no-owner" && f.Affected != 1 {
			t.Errorf("owner finding counts %d", f.Affected)
		}
	}
}
