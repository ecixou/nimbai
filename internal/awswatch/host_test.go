package awswatch

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	ssmTypes "github.com/aws/aws-sdk-go-v2/service/ssm/types"
	"github.com/aws/smithy-go"

	awsd "nimbai/internal/aws"
	"nimbai/internal/engine"
	"nimbai/internal/hostcheck"
	"nimbai/internal/watch"
)

const sickHost = hostcheck.Version + `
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
/dev/root 8000000 7760000 240000 97% /
== inodes
== failed
nimbai-test-fail.service loaded failed failed /bin/false
== journal
== oom
0
== reboot
yes
== end
`

// fakeSSM answers like SSM does: instances it reaches, then one result each.
type fakeSSM struct {
	online  []string
	output  map[string]string // instance -> stdout; missing means the run failed
	sendErr error
	sent    []*ssm.SendCommandInput
}

func (f *fakeSSM) DescribeInstanceInformation(_ context.Context, in *ssm.DescribeInstanceInformationInput, _ ...func(*ssm.Options)) (*ssm.DescribeInstanceInformationOutput, error) {
	var list []ssmTypes.InstanceInformation
	for _, id := range f.online {
		list = append(list, ssmTypes.InstanceInformation{InstanceId: aws.String(id), PingStatus: ssmTypes.PingStatusOnline, PlatformType: ssmTypes.PlatformTypeLinux})
	}
	return &ssm.DescribeInstanceInformationOutput{InstanceInformationList: list}, nil
}

func (f *fakeSSM) SendCommand(_ context.Context, in *ssm.SendCommandInput, _ ...func(*ssm.Options)) (*ssm.SendCommandOutput, error) {
	f.sent = append(f.sent, in)
	if f.sendErr != nil {
		return nil, f.sendErr
	}
	return &ssm.SendCommandOutput{Command: &ssmTypes.Command{CommandId: aws.String("c1")}}, nil
}

func (f *fakeSSM) GetCommandInvocation(_ context.Context, in *ssm.GetCommandInvocationInput, _ ...func(*ssm.Options)) (*ssm.GetCommandInvocationOutput, error) {
	out, ok := f.output[aws.ToString(in.InstanceId)]
	if !ok {
		return &ssm.GetCommandInvocationOutput{Status: ssmTypes.CommandInvocationStatusFailed, StandardErrorContent: aws.String("No space left on device")}, nil
	}
	return &ssm.GetCommandInvocationOutput{Status: ssmTypes.CommandInvocationStatusSuccess, StandardOutputContent: aws.String(out)}, nil
}

func instances() *watch.Env {
	return env(
		engine.ResourceNode{ID: "i-sick", Name: "web", Type: "aws_instance", Region: "eu-west-1", Attrs: map[string]string{"state": "running"}},
		engine.ResourceNode{ID: "i-broken", Name: "worker", Type: "aws_instance", Region: "eu-west-1", Attrs: map[string]string{"state": "running"}},
		engine.ResourceNode{ID: "i-nossm", Name: "legacy", Type: "aws_instance", Region: "eu-west-1", Attrs: map[string]string{"state": "running"}},
		engine.ResourceNode{ID: "i-off", Name: "spare", Type: "aws_instance", Region: "eu-west-1", Attrs: map[string]string{"state": "stopped"}},
	)
}

func TestHostCollectorReportsProblemsInsideServers(t *testing.T) {
	f := &fake{ssm: &fakeSSM{online: []string{"i-sick", "i-broken"}, output: map[string]string{"i-sick": sickHost}}}
	obs, err := (&hostC{s: src(f)}).Collect(context.Background(), instances())
	if err != nil {
		t.Fatal(err)
	}
	if len(f.ssm.sent) != 1 || aws.ToString(f.ssm.sent[0].DocumentName) != awsd.HostChecksDocument {
		t.Fatalf("want one send of the host check document, got %+v", f.ssm.sent)
	}
	if ids := strings.Join(f.ssm.sent[0].InstanceIds, ","); ids != "i-broken,i-sick" {
		t.Fatalf("only running instances SSM reaches are asked: %s", ids)
	}
	got := map[string]watch.Observation{}
	for _, o := range obs {
		got[o.Kind+"@"+o.NodeID] = o
	}
	disk, ok := got["host.disk-full@i-sick"]
	if !ok || disk.Severity != watch.SevCrit || !strings.Contains(disk.Title, "97%") {
		t.Fatalf("full disk: %+v (all: %v)", disk, keys(got))
	}
	if f := got["host.failed-units@i-sick"]; f.Severity != watch.SevWarn || !strings.Contains(f.Title, "nimbai-test-fail") {
		t.Fatalf("failed unit: %+v", f)
	}
	if r := got["host.reboot-required@i-sick"]; !r.Chronic {
		t.Fatalf("waiting updates are chronic, not sick now: %+v", r)
	}
	if b := got["host.check-failed@i-broken"]; b.Severity != watch.SevWarn || !strings.Contains(strings.Join(b.Evidence, " "), "No space left") {
		t.Fatalf("a server that cannot answer is reported: %+v", b)
	}
	for k := range got {
		if strings.HasSuffix(k, "@i-nossm") || strings.HasSuffix(k, "@i-off") {
			t.Fatalf("no signal for a server SSM does not reach or that is stopped: %s", k)
		}
	}
	if !strings.HasSuffix(disk.Key, "|/") {
		t.Fatalf("the key names the mount, so two full disks are two signals: %s", disk.Key)
	}
}

func TestHostCollectorUnavailableWhenNotSetUp(t *testing.T) {
	f := &fake{ssm: &fakeSSM{online: []string{"i-sick"}, sendErr: &smithy.GenericAPIError{Code: "InvalidDocument", Message: "no such document"}}}
	_, err := (&hostC{s: src(f)}).Collect(context.Background(), instances())
	if !errors.Is(err, watch.ErrNotAvailable) || !strings.Contains(err.Error(), "--host-checks") {
		t.Fatalf("want not available with a hint, got %v", err)
	}
}

func TestHostCollectorQuietWithoutInstances(t *testing.T) {
	f := &fake{ssm: &fakeSSM{}}
	obs, err := (&hostC{s: src(f)}).Collect(context.Background(), env())
	if err != nil || len(obs) != 0 || len(f.ssm.sent) != 0 {
		t.Fatalf("nothing to ask: obs=%v err=%v sent=%d", obs, err, len(f.ssm.sent))
	}
}

func TestHostCollectorRegionFailureFails(t *testing.T) {
	f := &fake{failRegion: "eu-west-1", ssm: &fakeSSM{online: []string{"i-sick"}}}
	if _, err := (&hostC{s: src(f)}).Collect(context.Background(), instances()); err == nil {
		t.Fatal("a region that fails must fail the collector: half an answer is not all clear")
	}
}

func keys(m map[string]watch.Observation) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
