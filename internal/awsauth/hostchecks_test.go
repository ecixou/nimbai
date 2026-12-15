package awsauth

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func hostCheckTemplate(t *testing.T) []byte {
	t.Helper()
	tpl, err := RoleTemplate("111122223333", "nimbai-abc", []byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["ec2:DescribeInstances"],"Resource":"*"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	content := map[string]any{"schemaVersion": "2.2", "mainSteps": []any{map[string]any{"action": "aws:runShellScript", "name": "x",
		"inputs": map[string]any{"runCommand": []string{"#!/bin/sh", "echo 'it''s' \"$HOME\""}}}}}
	out, err := AddHostChecks(tpl, "NimbaiHostChecks", content)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestHostChecksAllowOnlyTheirOwnDocument(t *testing.T) {
	var tpl struct {
		Resources map[string]struct {
			Type       string         `json:"Type"`
			Properties map[string]any `json:"Properties"`
		} `json:"Resources"`
	}
	if err := json.Unmarshal(hostCheckTemplate(t), &tpl); err != nil {
		t.Fatal(err)
	}
	doc := tpl.Resources["NimbaiHostChecksDocument"]
	if doc.Type != "AWS::SSM::Document" || doc.Properties["Name"] != "NimbaiHostChecks" || doc.Properties["DocumentType"] != "Command" {
		t.Fatalf("document: %+v", doc)
	}
	pols, _ := json.Marshal(tpl.Resources["NimbaiReadOnlyRole"].Properties["Policies"])
	s := string(pols)
	if !strings.Contains(s, `"ssm:SendCommand"`) || !strings.Contains(s, ":document/NimbaiHostChecks") || !strings.Contains(s, ":instance/*") {
		t.Fatalf("SendCommand must be limited to the document and instances: %s", s)
	}
	if strings.Contains(s, "AWS-RunShellScript") || strings.Contains(s, `"ssm:*"`) || strings.Contains(s, `"ssm:StartSession"`) {
		t.Fatalf("nothing broader may be granted: %s", s)
	}
	// SendCommand appears in exactly one statement, and that one has no "*" resource
	var policies []struct {
		PolicyDocument struct {
			Statement []struct {
				Action   any `json:"Action"`
				Resource any `json:"Resource"`
			} `json:"Statement"`
		} `json:"PolicyDocument"`
	}
	_ = json.Unmarshal(pols, &policies)
	n := 0
	for _, p := range policies {
		for _, st := range p.PolicyDocument.Statement {
			a, _ := json.Marshal(st.Action)
			if strings.Contains(string(a), "ssm:SendCommand") {
				n++
				if r, _ := json.Marshal(st.Resource); strings.Contains(string(r), `"*"`) {
					t.Errorf("SendCommand on every resource: %s", r)
				}
			}
		}
	}
	if n != 1 {
		t.Errorf("SendCommand in %d statements", n)
	}
}

func TestCloudShellBlockWithHostChecksIsValidBash(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	s, err := CloudShellScript(CloudShellOptions{Template: hostCheckTemplate(t), ExternalID: "nimbai-abc", TrustedAccount: "111122223333", Actions: 1, HostChecks: true})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(s, "NimbaiHostChecks in this region") {
		t.Error("the comment must tell the owner about the document")
	}
	f := filepath.Join(t.TempDir(), "b.sh")
	if err := os.WriteFile(f, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(bash, "-n", f).CombinedOutput(); err != nil {
		t.Fatalf("bash -n: %v\n%s", err, out)
	}
}
