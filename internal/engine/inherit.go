package engine

import "fmt"

// A volume made together with its instance (the root disk, or one in the
// instance's block device list) has no entry of its own in a CloudFormation
// stack or a Terraform state, and usually no tags. It belongs to the
// instance: it is managed and owned the way the instance is. Without this
// every root disk of a well-run account is reported as unmanaged and
// ownerless.

// inheritFromAttached copies management and owner from an instance to the
// volumes attached to it, where the volume says nothing of its own.
func inheritFromAttached(res *ScanResult) {
	at := make(map[string]int, len(res.Nodes))
	for i, n := range res.Nodes {
		at[n.ID] = i
	}
	for _, e := range res.Edges {
		if e.Label != "attached" {
			continue
		}
		pi, ok1 := at[e.Source]
		vi, ok2 := at[e.Target]
		if !ok1 || !ok2 {
			continue
		}
		inst, vol := &res.Nodes[pi], &res.Nodes[vi]
		if inst.Type != "aws_instance" || vol.Type != "aws_ebs_volume" {
			continue
		}
		if vol.Status == StatusShadowIT && inst.Status == StatusManaged {
			vol.Status, vol.ManagedBy, vol.Confidence = StatusManaged, inst.ManagedBy, inst.Confidence
			if inst.IaC != nil {
				vol.IaC = &IaCInfo{Source: inst.IaC.Source, Origin: inst.IaC.Origin, Address: inst.IaC.Address + " (attached volume)", Module: inst.IaC.Module}
				if res.IaC != nil && res.IaC.Unmanaged > 0 {
					res.IaC.Unmanaged--
					res.IaC.Inherited++
				}
			}
			how := inst.ManagedBy
			if how == "" {
				how = "its tags"
			}
			vol.Evidence = append(vol.Evidence, fmt.Sprintf("attached to %s, which is managed by %s; a volume made with its instance has no entry of its own", inst.Name, how))
		}
		if vol.Owner == "" && inst.Owner != "" {
			vol.Owner, vol.OwnerSource = inst.Owner, "attached to "+inst.Name
		}
	}
}
