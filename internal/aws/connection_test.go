package aws

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
)

type fakeSource map[string]string // name -> access key id

func (f fakeSource) Lookup(_ context.Context, name string) (aws.CredentialsProvider, string, bool, error) {
	id, ok := f[name]
	if !ok {
		return nil, "", false, nil
	}
	return aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
		return aws.Credentials{AccessKeyID: id, SecretAccessKey: "s"}, nil
	}), "eu-north-1", true, nil
}

func TestConnectionNamesBypassTheSharedConfig(t *testing.T) {
	// a config file without the name: reading it as a profile would fail
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "config")
	_ = os.WriteFile(cfgFile, []byte("[profile other]\nregion = us-west-2\n"), 0o600)
	t.Setenv("AWS_CONFIG_FILE", cfgFile)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(dir, "none"))
	SetCredentialSource(fakeSource{"lab": "AKIAFROMCONNECTION00"})
	t.Cleanup(func() { SetCredentialSource(nil) })

	ctx := context.Background()
	dc := NewDiscoveryClient("lab", 1)
	cfg, err := dc.loadConfig(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Region != "eu-north-1" {
		t.Errorf("region %q, want the connection's default", cfg.Region)
	}
	c, err := cfg.Credentials.Retrieve(ctx)
	if err != nil || c.AccessKeyID != "AKIAFROMCONNECTION00" {
		t.Fatalf("%+v %v", c, err)
	}
	if cfg, _ := dc.loadConfig(ctx, "ap-south-1"); cfg.Region != "ap-south-1" {
		t.Errorf("explicit region ignored: %q", cfg.Region)
	}
	if !IsConnection(ctx, "lab") || IsConnection(ctx, "other") {
		t.Error("IsConnection")
	}
	if err := dc.RunSSOLogin(ctx); err == nil || !strings.Contains(err.Error(), "nimbai connect login lab") {
		t.Errorf("RunSSOLogin on a connection: %v", err)
	}

	// a name that is not a connection is still read as a profile
	if _, err := NewDiscoveryClient("missing", 1).loadConfig(ctx, ""); err == nil {
		t.Error("an unknown profile loaded without error")
	}
}
