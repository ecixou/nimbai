package awsauth

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func scriptFor(t *testing.T, self bool) string {
	t.Helper()
	tpl, err := RoleTemplate("111122223333", "nimbai-abc", []byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["ec2:DescribeInstances"],"Resource":"*"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	s, err := CloudShellScript(CloudShellOptions{Template: tpl, ExternalID: "nimbai-abc", Self: self, TrustedAccount: "111122223333", Actions: 1})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestCloudShellScriptIsValidBashAndReadsNoInput(t *testing.T) {
	for _, self := range []bool{true, false} {
		s := scriptFor(t, self)
		if !strings.HasPrefix(s, "cat > nimbai-access.sh <<'NIMBAI_SCRIPT'\n") || !strings.HasSuffix(s, "NIMBAI_SCRIPT\nbash nimbai-access.sh\n") {
			t.Fatalf("not a paste block:\n%s", s)
		}
		inner := strings.TrimPrefix(s, "cat > nimbai-access.sh <<'NIMBAI_SCRIPT'\n")
		inner = inner[:strings.LastIndex(inner, "NIMBAI_SCRIPT\n")]
		for _, l := range strings.Split(inner, "\n") {
			// reading from a pipe is fine; reading the terminal would eat the paste
			if strings.HasPrefix(strings.TrimSpace(l), "read ") && !strings.Contains(l, "< <(") {
				t.Errorf("reads input: %s", l)
			}
		}
		if self != strings.Contains(inner, "create-user") {
			t.Errorf("self=%v but create-user present=%v", self, !self)
		}
		if !strings.Contains(inner, `ExternalId="$EXT"`) || !strings.Contains(inner, "EXT='nimbai-abc'") {
			t.Error("the external ID is not set on every run")
		}
		if self && !strings.Contains(inner, `TrustedAccountId="$ACCT"`) || !self && !strings.Contains(inner, "TrustedAccountId=111122223333") {
			t.Error("wrong trusted account")
		}
		bash, err := exec.LookPath("bash")
		if err != nil {
			continue
		}
		f := filepath.Join(t.TempDir(), "s.sh")
		_ = os.WriteFile(f, []byte(inner), 0o600)
		if out, err := exec.Command(bash, "-n", f).CombinedOutput(); err != nil {
			t.Errorf("self=%v: bash -n: %v\n%s", self, err, out)
		}
		_ = os.WriteFile(f, []byte(s), 0o600)
		if out, err := exec.Command(bash, "-n", f).CombinedOutput(); err != nil {
			t.Errorf("self=%v: outer block: %v\n%s", self, err, out)
		}
	}
}

// The Quick start block is run for real, against a fake aws command: the line
// it prints must decode to what Nimbai needs, an older key must be retired,
// and the removal command must be shown, not run.
func TestQuickStartBlockPrintsOneLineWithTheNewKey(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	if _, err := exec.LookPath("base64"); err != nil {
		t.Skip("no base64")
	}
	tpl, _ := RoleTemplate("000000000000", "nimbai-abc", []byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["ec2:DescribeInstances"],"Resource":"*"}]}`))
	s, err := CloudShellScript(CloudShellOptions{Template: tpl, ExternalID: "nimbai-abc", Self: true, Code: true, Actions: 1})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	_ = os.Mkdir(bin, 0o755)
	log := filepath.Join(dir, "calls")
	fake := `#!/bin/bash
echo "$*" >> "` + log + `"
case "$*" in
  "sts get-caller-identity"*) echo 111122223333 ;;
  "cloudformation describe-stacks"*) echo "arn:aws:iam::111122223333:role/nimbai-readonly-Role-ABC" ;;
  "iam list-access-keys"*) echo "AKIAOLD0000000000000" ;;
  "iam create-access-key"*) printf 'AKIANEW0000000000000\tsec/ret+KEY=\n' ;;
esac
`
	_ = os.WriteFile(filepath.Join(bin, "aws"), []byte(fake), 0o755)
	cmd := exec.Command(bash, "-c", s)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "AWS_REGION=eu-north-1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var line string
	for _, l := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(l, CodePrefix) {
			line = l
		}
	}
	if line == "" {
		t.Fatalf("no code line:\n%s", out)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(line, CodePrefix))
	if err != nil {
		t.Fatal(err)
	}
	var c QuickCode
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatalf("%v: %s", err, raw)
	}
	want := QuickCode{Account: "111122223333", Region: "eu-north-1", Role: "arn:aws:iam::111122223333:role/nimbai-readonly-Role-ABC",
		Ext: "nimbai-abc", KeyID: "AKIANEW0000000000000", Secret: "sec/ret+KEY="}
	if c != want {
		t.Fatalf("code %+v, want %+v", c, want)
	}
	calls, _ := os.ReadFile(log)
	if !strings.Contains(string(calls), "iam delete-access-key --user-name nimbai-runner --access-key-id AKIAOLD0000000000000") {
		t.Errorf("the older key was not retired:\n%s", calls)
	}
	if strings.Contains(string(calls), "delete-user ") || strings.Contains(string(calls), "delete-stack") {
		t.Errorf("the removal command ran:\n%s", calls)
	}
	if !strings.Contains(string(out), RemoveAllCommand) {
		t.Errorf("the removal command is not shown as is:\n%s", out)
	}
}

func TestCloudShellScriptRefusesBadInput(t *testing.T) {
	tpl := []byte(`{}`)
	if _, err := CloudShellScript(CloudShellOptions{Template: tpl, ExternalID: "x'; rm -rf /", Self: true}); err == nil {
		t.Error("an external ID with a quote was accepted")
	}
	if _, err := CloudShellScript(CloudShellOptions{Template: tpl, ExternalID: "nimbai-a", TrustedAccount: "12"}); err == nil {
		t.Error("a bad trusted account was accepted")
	}
	if _, err := CloudShellScript(CloudShellOptions{Template: []byte("{\nNIMBAI_TEMPLATE\n}"), ExternalID: "nimbai-a", Self: true}); err == nil {
		t.Error("a template that ends the heredoc was accepted")
	}
}
