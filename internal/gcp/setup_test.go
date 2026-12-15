package gcp

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// runBlock runs a Cloud Shell block against a fake gcloud and returns what it
// printed and the calls it made.
func runBlock(t *testing.T, block string) (string, string) {
	t.Helper()
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	_ = os.Mkdir(bin, 0o755)
	log := filepath.Join(dir, "calls")
	fake := `#!/bin/bash
echo "$*" >> "` + log + `"
case "$*" in
  "config get-value project"*) echo cloudshell-proj ;;
  "config get-value account"*) echo me@example.com ;;
  "iam service-accounts keys list"*) echo oldkey1 ;;
  "iam service-accounts keys create"*) printf '{\n  "type": "service_account",\n  "client_email": "nimbai-reader@x.iam.gserviceaccount.com",\n  "private_key": "-----BEGIN PRIVATE KEY-----\\nabc\\n-----END PRIVATE KEY-----\\n"\n}\n' > "$5" ;;
esac
`
	_ = os.WriteFile(filepath.Join(bin, "gcloud"), []byte(fake), 0o755)
	cmd := exec.Command(bash, "-c", block)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	calls, _ := os.ReadFile(log)
	return string(out), string(calls)
}

func TestQuickStartBlockPrintsTheProjectAndKey(t *testing.T) {
	if _, err := exec.LookPath("base64"); err != nil {
		t.Skip("no base64")
	}
	out, calls := runBlock(t, SetupScript("my-project-1", true))
	var line string
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, CodePrefix) {
			line = l
		}
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(line, CodePrefix))
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var c QuickCode
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatalf("%v: %s", err, raw)
	}
	var key struct {
		Type string `json:"type"`
	}
	_ = json.Unmarshal(c.Key, &key)
	if c.Project != "my-project-1" || key.Type != "service_account" {
		t.Fatalf("code: %s", raw)
	}
	for _, want := range []string{"keys delete oldkey1", "--role roles/cloudasset.viewer", "services enable compute.googleapis.com"} {
		if !strings.Contains(calls, want) {
			t.Errorf("no call %q:\n%s", want, calls)
		}
	}
	if strings.Contains(calls, "service-accounts delete ") || strings.Contains(calls, "serviceAccountTokenCreator") {
		t.Errorf("unexpected call:\n%s", calls)
	}
	for _, r := range ReaderRoles {
		if strings.Contains(r, "admin") || strings.Contains(r, "editor") || strings.Contains(r, "owner") {
			t.Errorf("role %s is not read-only", r)
		}
	}
}

func TestLoginBlockMakesNoKeyAndUsesCloudShellsProject(t *testing.T) {
	// an odd project is not put into the script: Cloud Shell's own is used
	out, calls := runBlock(t, SetupScript("x; rm -rf /", false))
	if strings.Contains(calls, "keys create") || strings.Contains(out, CodePrefix) {
		t.Fatalf("a key was made:\n%s", calls)
	}
	if !strings.Contains(calls, "--member user:me@example.com --role roles/iam.serviceAccountTokenCreator") ||
		!strings.Contains(out, "act as nimbai-reader@cloudshell-proj.iam.gserviceaccount.com") {
		t.Fatalf("calls:\n%s\nout:\n%s", calls, out)
	}
}
