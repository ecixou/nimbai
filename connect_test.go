package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"nimbai/internal/app"
	"nimbai/internal/awsauth"
)

// The role template carries every action the tool can use, the monitor's
// included; IAM would refuse it halfway through the stack if it grew past the
// inline limit, so the limit is checked here as the checks are added.
func TestRoleTemplateCarriesTheWholePolicyWithinTheIAMLimit(t *testing.T) {
	doc, n, err := policyDoc("", "", true, true)
	if err != nil {
		t.Fatal(err)
	}
	var v any
	_ = json.Unmarshal(doc, &v)
	compact, _ := json.Marshal(v)
	if len(compact) > awsauth.MaxInlinePolicy*9/10 {
		t.Errorf("policy is %d characters, close to the %d limit: split it before it breaks", len(compact), awsauth.MaxInlinePolicy)
	}
	res, err := roleTemplateHook(context.Background(), app.TemplateRequest{TrustedAccount: "111122223333", Watch: true})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(res.ExternalID, "nimbai-") || !strings.Contains(res.Template, `"sts:ExternalId"`) {
		t.Errorf("%+v", res)
	}
	for _, a := range []string{"ec2:DescribeInstances", "ce:GetCostAndUsage"} {
		if !strings.Contains(res.Template, a) {
			t.Errorf("template lacks %s (of %d actions)", a, n)
		}
	}
	for _, w := range []string{"Create", "Delete", "Put", "Update", "Modify", "Terminate"} {
		if strings.Contains(res.Template, ":"+w) {
			t.Errorf("template grants a %s action", w)
		}
	}
}
