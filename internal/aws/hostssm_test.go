package aws

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"nimbai/internal/engine"
	"nimbai/internal/hostcheck"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsmiddleware "github.com/aws/aws-sdk-go-v2/aws/middleware"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	ssmTypes "github.com/aws/aws-sdk-go-v2/service/ssm/types"
	"github.com/aws/smithy-go"
	"github.com/aws/smithy-go/middleware"
)

const fullDiskOutput = hostcheck.Version + `
== uptime
100000 1
== load
0.1 0.1 0.1 1/1 1
== cpus
2
== mem
MemTotal: 1000000 kB
MemAvailable: 500000 kB
== disk
Filesystem 1024-blocks Used Available Capacity Mounted on
/dev/root 8000000 7800000 200000 98% /
== inodes
== failed
== journal
== oom
0
== reboot
no
== end
`

type fakeSSM struct {
	online   []string
	sendErr  error
	sent     []*ssm.SendCommandInput
	notYet   int // GetCommandInvocation answers "does not exist" this many times first
	outputs  map[string]string
	statuses map[string]ssmTypes.CommandInvocationStatus
}

func (f *fakeSSM) DescribeInstanceInformation(_ context.Context, in *ssm.DescribeInstanceInformationInput, _ ...func(*ssm.Options)) (*ssm.DescribeInstanceInformationOutput, error) {
	asked := map[string]bool{}
	for _, v := range in.Filters[0].Values {
		asked[v] = true
	}
	out := &ssm.DescribeInstanceInformationOutput{}
	for _, id := range f.online {
		if asked[id] {
			out.InstanceInformationList = append(out.InstanceInformationList, ssmTypes.InstanceInformation{
				InstanceId: aws.String(id), PingStatus: ssmTypes.PingStatusOnline, PlatformType: ssmTypes.PlatformTypeLinux})
		}
	}
	return out, nil
}

func (f *fakeSSM) SendCommand(_ context.Context, in *ssm.SendCommandInput, _ ...func(*ssm.Options)) (*ssm.SendCommandOutput, error) {
	if f.sendErr != nil {
		return nil, f.sendErr
	}
	if err := sendCommandAllowed(in); err != nil {
		return nil, err
	}
	f.sent = append(f.sent, in)
	return &ssm.SendCommandOutput{Command: &ssmTypes.Command{CommandId: aws.String("cmd-1")}}, nil
}

func (f *fakeSSM) GetCommandInvocation(_ context.Context, in *ssm.GetCommandInvocationInput, _ ...func(*ssm.Options)) (*ssm.GetCommandInvocationOutput, error) {
	if f.notYet > 0 {
		f.notYet--
		return nil, &smithy.GenericAPIError{Code: "InvocationDoesNotExist"}
	}
	id := aws.ToString(in.InstanceId)
	st := ssmTypes.CommandInvocationStatusSuccess
	if s, ok := f.statuses[id]; ok {
		st = s
	}
	return &ssm.GetCommandInvocationOutput{Status: st, StandardOutputContent: aws.String(f.outputs[id])}, nil
}

func init() { pollEvery = time.Millisecond }

func TestHostChecksRunOnlyOnManagedInstancesAndJudgeTheOutput(t *testing.T) {
	f := &fakeSSM{online: []string{"i-a"}, notYet: 2, outputs: map[string]string{"i-a": fullDiskOutput}}
	c := newCollector("eu-north-1", DefaultThresholds())
	c.add(engine.ResourceNode{ID: "i-a", Name: "web", Type: "aws_instance", Attrs: map[string]string{"state": "running"}})
	c.add(engine.ResourceNode{ID: "i-b", Name: "old", Type: "aws_instance", Attrs: map[string]string{"state": "running"}})
	c.add(engine.ResourceNode{ID: "i-c", Name: "off", Type: "aws_instance", Attrs: map[string]string{"state": "stopped"}})
	c.hostChecks(context.Background(), f, nil)

	if len(f.sent) != 1 || len(f.sent[0].InstanceIds) != 1 || f.sent[0].InstanceIds[0] != "i-a" {
		t.Fatalf("only the managed, running instance is asked: %+v", f.sent)
	}
	if len(c.findings) != 1 || c.findings[0].Rule != "host.disk-full" || c.findings[0].ResourceID != "i-a" || c.findings[0].Severity != engine.SevHigh {
		t.Fatalf("findings: %+v", c.findings)
	}
	if c.nodes[0].Attrs["host.check"] != "ok via SSM" || !strings.Contains(c.nodes[0].Attrs["host.disks"], "/ 98%") {
		t.Errorf("web attrs: %v", c.nodes[0].Attrs)
	}
	if !strings.Contains(c.nodes[1].Attrs["host.check"], "not reachable") {
		t.Errorf("an instance SSM does not reach must say so: %v", c.nodes[1].Attrs)
	}
	if _, ok := c.nodes[2].Attrs["host.check"]; ok {
		t.Error("a stopped instance is not checked")
	}
}

func TestMissingDocumentIsOneClearWarning(t *testing.T) {
	f := &fakeSSM{online: []string{"i-a"}, sendErr: &smithy.GenericAPIError{Code: "InvalidDocument"}}
	c := newCollector("eu-north-1", DefaultThresholds())
	c.add(engine.ResourceNode{ID: "i-a", Type: "aws_instance", Attrs: map[string]string{"state": "running"}})
	c.hostChecks(context.Background(), f, nil)
	if len(c.warnings) != 1 || !strings.Contains(c.warnings[0], "nimbai connect cloudshell") || len(c.findings) != 0 {
		t.Fatalf("warnings %v findings %v", c.warnings, c.findings)
	}
}

// fakeSSH answers for the instances it was told it can reach.
func fakeSSH(reach map[string]string, asked *[]HostTarget) HostSSH {
	return func(_ context.Context, ts []HostTarget) map[string]HostResult {
		out := map[string]HostResult{}
		for _, t := range ts {
			*asked = append(*asked, t)
			if o, ok := reach[t.ID]; ok {
				r, err := hostcheck.Parse(o)
				out[t.ID] = HostResult{Report: r, Err: err}
			}
		}
		return out
	}
}

func TestSSHChecksWhatSSMDoesNotReach(t *testing.T) {
	f := &fakeSSM{online: []string{"i-a"}, outputs: map[string]string{"i-a": fullDiskOutput}}
	var asked []HostTarget
	c := newCollector("eu-north-1", DefaultThresholds())
	c.add(engine.ResourceNode{ID: "i-a", Name: "web", Type: "aws_instance", Attrs: map[string]string{"state": "running"}})
	c.add(engine.ResourceNode{ID: "i-b", Name: "old", Type: "aws_instance", Attrs: map[string]string{"state": "running", "private_ip": "10.0.0.7"}})
	c.add(engine.ResourceNode{ID: "i-d", Name: "lost", Type: "aws_instance", Attrs: map[string]string{"state": "running"}})
	c.hostChecks(context.Background(), f, fakeSSH(map[string]string{"i-b": fullDiskOutput}, &asked))

	if len(asked) != 2 || asked[0].ID != "i-b" || asked[0].PrivateIP != "10.0.0.7" || asked[1].ID != "i-d" {
		t.Fatalf("SSH is asked only about what SSM did not reach, with addresses: %+v", asked)
	}
	if c.nodes[0].Attrs["host.check"] != "ok via SSM" || c.nodes[1].Attrs["host.check"] != "ok via SSH" {
		t.Fatalf("each result names its path: %v / %v", c.nodes[0].Attrs, c.nodes[1].Attrs)
	}
	if !strings.Contains(c.nodes[2].Attrs["host.check"], "SSM or the SSH settings") {
		t.Errorf("unreached by both: %v", c.nodes[2].Attrs)
	}
	if len(c.findings) != 2 || c.findings[1].ResourceID != "i-b" {
		t.Fatalf("findings from both paths: %+v", c.findings)
	}
}

func TestSSHWorksWithoutTheDocument(t *testing.T) {
	f := &fakeSSM{online: []string{"i-a"}, sendErr: &smithy.GenericAPIError{Code: "InvalidDocument"}}
	var asked []HostTarget
	c := newCollector("eu-north-1", DefaultThresholds())
	c.add(engine.ResourceNode{ID: "i-a", Type: "aws_instance", Attrs: map[string]string{"state": "running"}})
	c.hostChecks(context.Background(), f, fakeSSH(map[string]string{"i-a": fullDiskOutput}, &asked))
	if len(c.warnings) != 0 || c.nodes[0].Attrs["host.check"] != "ok via SSH" || len(c.findings) != 1 {
		t.Fatalf("warnings %v attrs %v findings %v", c.warnings, c.nodes[0].Attrs, c.findings)
	}
}

func TestAFailedRunIsReportedNotJudged(t *testing.T) {
	f := &fakeSSM{online: []string{"i-a"}, statuses: map[string]ssmTypes.CommandInvocationStatus{"i-a": ssmTypes.CommandInvocationStatusFailed}}
	run, err := RunHostChecks(context.Background(), f, []string{"i-a"}, time.Second)
	if err != nil || run.Results["i-a"].Err == nil || !strings.Contains(run.Results["i-a"].Err.Error(), "Failed") {
		t.Fatalf("%v %+v", err, run)
	}
}

func TestGuardLetsOnlyTheHostCheckDocumentThrough(t *testing.T) {
	ok := &ssm.SendCommandInput{DocumentName: aws.String(HostChecksDocument), InstanceIds: []string{"i-a"}, TimeoutSeconds: aws.Int32(60), Comment: aws.String("x")}
	if err := sendCommandAllowed(ok); err != nil {
		t.Fatalf("the host check must pass: %v", err)
	}
	bad := map[string]*ssm.SendCommandInput{
		"stock shell":   {DocumentName: aws.String("AWS-RunShellScript"), InstanceIds: []string{"i-a"}},
		"parameters":    {DocumentName: aws.String(HostChecksDocument), InstanceIds: []string{"i-a"}, Parameters: map[string][]string{"commands": {"rm -rf /"}}},
		"other version": {DocumentName: aws.String(HostChecksDocument), InstanceIds: []string{"i-a"}, DocumentVersion: aws.String("1")},
		"by tag":        {DocumentName: aws.String(HostChecksDocument), Targets: []ssmTypes.Target{{Key: aws.String("tag:x")}}},
		"output to s3":  {DocumentName: aws.String(HostChecksDocument), InstanceIds: []string{"i-a"}, OutputS3BucketName: aws.String("b")},
		"service role":  {DocumentName: aws.String(HostChecksDocument), InstanceIds: []string{"i-a"}, ServiceRoleArn: aws.String("arn")},
	}
	for name, in := range bad {
		if err := sendCommandAllowed(in); err == nil {
			t.Errorf("%s must be refused", name)
		}
	}
	if err := sendCommandAllowed(&ssm.StartSessionInput{}); err == nil {
		t.Error("another input type must be refused")
	}
}

func TestGuardMiddlewareAppliesTheExceptionToSendCommandOnly(t *testing.T) {
	l := NewAPILog(nil, "lab")
	call := func(service, op string, params any) (reached bool, err error) {
		reg := awsmiddleware.RegisterServiceMetadata{ServiceID: service, OperationName: op, Region: "eu-north-1"}
		_, _, err = reg.HandleInitialize(context.Background(), middleware.InitializeInput{Parameters: params},
			middleware.InitializeHandlerFunc(func(ctx context.Context, in middleware.InitializeInput) (middleware.InitializeOutput, middleware.Metadata, error) {
				return l.handle(ctx, in, middleware.InitializeHandlerFunc(func(context.Context, middleware.InitializeInput) (middleware.InitializeOutput, middleware.Metadata, error) {
					reached = true
					return middleware.InitializeOutput{}, middleware.Metadata{}, nil
				}))
			}))
		return
	}
	if r, err := call("SSM", "SendCommand", &ssm.SendCommandInput{DocumentName: aws.String(HostChecksDocument), InstanceIds: []string{"i-a"}}); err != nil || !r {
		t.Fatalf("the host check must pass the guard: %v", err)
	}
	if r, err := call("SSM", "SendCommand", &ssm.SendCommandInput{DocumentName: aws.String("AWS-RunShellScript"), InstanceIds: []string{"i-a"}}); err == nil || r {
		t.Fatal("any other document must be blocked before it reaches AWS")
	}
	for _, op := range []string{"StartSession", "CreateDocument", "UpdateDocument", "PutParameter"} {
		if r, err := call("SSM", op, nil); err == nil || r {
			t.Errorf("SSM %s must stay blocked", op)
		}
	}
	if _, blocked := l.Counts(); blocked != 5 {
		t.Errorf("blocked = %d", blocked)
	}
}

func TestDocumentHoldsExactlyTheScript(t *testing.T) {
	b, err := json.Marshal(HostChecksDocumentContent())
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Parameters map[string]any `json:"parameters"`
		MainSteps  []struct {
			Action string `json:"action"`
			Inputs struct {
				RunCommand []string `json:"runCommand"`
			} `json:"inputs"`
		} `json:"mainSteps"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Parameters) != 0 {
		t.Error("the document must take no parameters")
	}
	if len(doc.MainSteps) != 1 || doc.MainSteps[0].Action != "aws:runShellScript" ||
		strings.Join(doc.MainSteps[0].Inputs.RunCommand, "\n")+"\n" != hostcheck.Script {
		t.Error("the document must run hostcheck.Script, unchanged")
	}
	if strings.Contains(string(b), "{{") {
		t.Error("no SSM parameter placeholders")
	}
}
