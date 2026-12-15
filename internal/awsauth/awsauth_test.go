package awsauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sso"
	ssotypes "github.com/aws/aws-sdk-go-v2/service/sso/types"
	"github.com/aws/aws-sdk-go-v2/service/ssooidc"
	oidctypes "github.com/aws/aws-sdk-go-v2/service/ssooidc/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	ststypes "github.com/aws/aws-sdk-go-v2/service/sts/types"
)

// memSecrets stands in for the settings store.
type memSecrets map[string]string

func (s memSecrets) SetSecret(n, v string) error {
	if v == "" {
		delete(s, n)
	} else {
		s[n] = v
	}
	return nil
}

func (s memSecrets) Resolve(ref string) (string, error) {
	v, ok := s[strings.TrimPrefix(ref, "secret:")]
	if !ok {
		return "", fmt.Errorf("no secret %s", ref)
	}
	return v, nil
}

func newTest(t *testing.T) (*Manager, memSecrets) {
	t.Helper()
	sec := memSecrets{}
	m := New(t.TempDir(), sec)
	m.poll = time.Millisecond
	m.baseFn = func(context.Context, string) (aws.CredentialsProvider, error) {
		return aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: "DEFAULTCHAIN", SecretAccessKey: "x"}, nil
		}), nil
	}
	return m, sec
}

const key = "AKIAABCDEFGHIJKLMNOP"

func TestValidate(t *testing.T) {
	good := []Connection{
		{Name: "prod", Method: MethodSSO, StartURL: "https://acme.awsapps.com/start", SSORegion: "eu-north-1"},
		{Name: "prod", Method: MethodSSO, StartURL: "https://acme.awsapps.com/start", SSORegion: "eu-north-1", AccountID: "123456789012", RoleName: "ReadOnly"},
		{Name: "k", Method: MethodKeys, AccessKeyID: key, SecretRef: "secret:x"},
		{Name: "client-a", Method: MethodRole, RoleARN: "arn:aws:iam::123456789012:role/NimbaiReadOnly-ABC", ExternalID: "nimbai-1234", Region: "eu-west-1"},
	}
	for _, c := range good {
		if err := c.Validate(); err != nil {
			t.Errorf("%+v: %v", c, err)
		}
	}
	bad := []Connection{
		{Name: "../x", Method: MethodKeys, AccessKeyID: key, SecretRef: "secret:x"},
		{Name: "a b", Method: MethodKeys, AccessKeyID: key, SecretRef: "secret:x"},
		{Name: "p", Method: MethodSSO, StartURL: "http://acme.awsapps.com/start", SSORegion: "eu-north-1"},
		{Name: "p", Method: MethodSSO, StartURL: "https://acme.awsapps.com/start"},
		{Name: "p", Method: MethodSSO, StartURL: "https://acme.awsapps.com/start", SSORegion: "eu-north-1", AccountID: "12"},
		{Name: "k", Method: MethodKeys, AccessKeyID: "nope", SecretRef: "secret:x"},
		{Name: "k", Method: MethodKeys, AccessKeyID: key},
		{Name: "r", Method: MethodRole, RoleARN: "arn:aws:iam::1:role/x"},
		{Name: "r", Method: MethodRole, RoleARN: "arn:aws:iam::123456789012:role/x", ExternalID: "bad id"},
		{Name: "r", Method: MethodRole, RoleARN: "arn:aws:iam::123456789012:role/x", Source: "r"},
		{Name: "x", Method: "password"},
		{Name: "k", Method: MethodKeys, AccessKeyID: key, SecretRef: "secret:x", Region: "mars"},
	}
	for _, c := range bad {
		if err := c.Validate(); err == nil {
			t.Errorf("accepted %+v", c)
		}
	}
}

func TestKeysAreStoredApartAndResolvedLazily(t *testing.T) {
	m, sec := newTest(t)
	if err := m.Save(Connection{Name: "lab", Method: MethodKeys, AccessKeyID: key}, "s3cr3t-value"); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(m.dir, "connections.json"))
	if strings.Contains(string(b), "s3cr3t-value") {
		t.Fatal("the secret access key was written to connections.json")
	}
	if fi, _ := os.Stat(filepath.Join(m.dir, "connections.json")); fi.Mode().Perm() != 0o600 {
		t.Errorf("connections.json mode %v", fi.Mode().Perm())
	}
	p, region, ok, err := m.Lookup(context.Background(), "lab")
	if err != nil || !ok || region != "us-east-1" {
		t.Fatalf("lookup: %v %v %q", ok, err, region)
	}
	c, err := p.Retrieve(context.Background())
	if err != nil || c.AccessKeyID != key || c.SecretAccessKey != "s3cr3t-value" {
		t.Fatalf("creds %+v %v", c, err)
	}
	// saving again without a secret keeps the stored one
	if err := m.Save(Connection{Name: "lab", Method: MethodKeys, AccessKeyID: key, SecretRef: "secret:aws-key-lab", Region: "eu-north-1"}, ""); err != nil {
		t.Fatal(err)
	}
	if _, region, _, _ := m.Lookup(context.Background(), "lab"); region != "eu-north-1" {
		t.Errorf("region after update %q", region)
	}
	if err := m.Remove("lab"); err != nil {
		t.Fatal(err)
	}
	if len(sec) != 0 {
		t.Errorf("secret left behind after remove: %v", sec)
	}
	if _, _, ok, _ := m.Lookup(context.Background(), "lab"); ok {
		t.Error("removed connection still found")
	}
}

func TestNotAConnectionFallsThrough(t *testing.T) {
	m, _ := newTest(t)
	if _, _, ok, err := m.Lookup(context.Background(), "some-cli-profile"); ok || err != nil {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
}

func TestNameOfACLIProfileIsRefused(t *testing.T) {
	m, _ := newTest(t)
	m.Profiles = func() ([]string, error) { return []string{"prod"}, nil }
	err := m.Save(Connection{Name: "prod", Method: MethodKeys, AccessKeyID: key}, "x")
	if err == nil || !strings.Contains(err.Error(), "AWS CLI profile") {
		t.Fatalf("err = %v", err)
	}
}

// ---- role ----------------------------------------------------------------------

type fakeSTS struct {
	base aws.CredentialsProvider
	in   *sts.AssumeRoleInput
}

func (f *fakeSTS) GetCallerIdentity(ctx context.Context, _ *sts.GetCallerIdentityInput, _ ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error) {
	c, err := f.base.Retrieve(ctx)
	if err != nil {
		return nil, err
	}
	return &sts.GetCallerIdentityOutput{Account: aws.String("999999999999"), Arn: aws.String("arn:aws:sts::999999999999:assumed-role/x/" + c.AccessKeyID)}, nil
}

func (f *fakeSTS) AssumeRole(ctx context.Context, in *sts.AssumeRoleInput, _ ...func(*sts.Options)) (*sts.AssumeRoleOutput, error) {
	f.in = in
	c, err := f.base.Retrieve(ctx)
	if err != nil {
		return nil, err
	}
	exp := time.Now().Add(time.Hour)
	return &sts.AssumeRoleOutput{Credentials: &ststypes.Credentials{
		AccessKeyId: aws.String("ASSUMED-BY-" + c.AccessKeyID), SecretAccessKey: aws.String("s"), SessionToken: aws.String("t"), Expiration: &exp,
	}}, nil
}

func TestRoleIsAssumedWithExternalIDFromItsSource(t *testing.T) {
	m, _ := newTest(t)
	var calls []*fakeSTS
	m.stsFor = func(_ context.Context, _ string, p aws.CredentialsProvider) (stsAPI, error) {
		f := &fakeSTS{base: p}
		calls = append(calls, f)
		return f, nil
	}
	if err := m.Save(Connection{Name: "home", Method: MethodKeys, AccessKeyID: key}, "x"); err != nil {
		t.Fatal(err)
	}
	arn := "arn:aws:iam::123456789012:role/NimbaiReadOnly"
	if err := m.Save(Connection{Name: "client", Method: MethodRole, RoleARN: arn, ExternalID: "nimbai-abc", Source: "home"}, ""); err != nil {
		t.Fatal(err)
	}
	p, _, _, err := m.Lookup(context.Background(), "client")
	if err != nil {
		t.Fatal(err)
	}
	c, err := p.Retrieve(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if c.AccessKeyID != "ASSUMED-BY-"+key {
		t.Errorf("role was not assumed with the source's keys: %s", c.AccessKeyID)
	}
	in := calls[0].in
	if aws.ToString(in.RoleArn) != arn || aws.ToString(in.ExternalId) != "nimbai-abc" || aws.ToString(in.RoleSessionName) != "nimbai" {
		t.Errorf("AssumeRole input %+v", in)
	}

	// without a source the default chain assumes it
	if err := m.Save(Connection{Name: "direct", Method: MethodRole, RoleARN: arn}, ""); err != nil {
		t.Fatal(err)
	}
	p, _, _, _ = m.Lookup(context.Background(), "direct")
	if c, _ := p.Retrieve(context.Background()); c.AccessKeyID != "ASSUMED-BY-DEFAULTCHAIN" {
		t.Errorf("default chain not used: %s", c.AccessKeyID)
	}

	// a source still in use cannot be removed
	if err := m.Remove("home"); err == nil {
		t.Error("removed a connection another one depends on")
	}
	// and sources cannot loop
	if err := m.Save(Connection{Name: "a", Method: MethodRole, RoleARN: arn, Source: "b"}, ""); err != nil {
		t.Fatal(err)
	}
	if err := m.Save(Connection{Name: "b", Method: MethodRole, RoleARN: arn, Source: "a"}, ""); err == nil {
		t.Error("accepted a loop of role sources")
	}
}

func TestTestReportsTheIdentity(t *testing.T) {
	m, _ := newTest(t)
	m.stsFor = func(_ context.Context, _ string, p aws.CredentialsProvider) (stsAPI, error) {
		return &fakeSTS{base: p}, nil
	}
	_ = m.Save(Connection{Name: "lab", Method: MethodKeys, AccessKeyID: key}, "x")
	id, err := m.Test(context.Background(), "lab")
	if err != nil || id.Account != "999999999999" || !strings.HasSuffix(id.ARN, key) {
		t.Fatalf("%+v %v", id, err)
	}
	if _, err := m.Test(context.Background(), "nope"); err == nil {
		t.Error("tested a connection that does not exist")
	}
}

func TestRoleTemplate(t *testing.T) {
	pol := []byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["ec2:DescribeInstances"],"Resource":"*"}]}`)
	b, err := RoleTemplate("111122223333", "nimbai-xyz", pol)
	if err != nil {
		t.Fatal(err)
	}
	var tpl map[string]any
	if err := json.Unmarshal(b, &tpl); err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{`"sts:ExternalId"`, `"111122223333"`, `"nimbai-xyz"`, `ec2:DescribeInstances`, `"AWS::IAM::Role"`, `"RoleArn"`} {
		if !strings.Contains(s, want) {
			t.Errorf("template lacks %s", want)
		}
	}
	if strings.Contains(s, "RoleName") {
		t.Error("a fixed role name would need CAPABILITY_NAMED_IAM and clash on a second stack")
	}
	if _, err := RoleTemplate("12", "nimbai-xyz", pol); err == nil {
		t.Error("accepted a bad account")
	}
	if id := NewExternalID(); !validExternalID(id) || len(id) < 30 || id == NewExternalID() {
		t.Errorf("external id %q", id)
	}
}

// ---- sso -----------------------------------------------------------------------

type fakeOIDC struct {
	registers, polls int
	pending          int // polls answered "pending" before success
	refreshed        bool
	deny             bool
}

func (f *fakeOIDC) RegisterClient(context.Context, *ssooidc.RegisterClientInput, ...func(*ssooidc.Options)) (*ssooidc.RegisterClientOutput, error) {
	f.registers++
	return &ssooidc.RegisterClientOutput{ClientId: aws.String("cid"), ClientSecret: aws.String("csec"), ClientSecretExpiresAt: time.Now().Add(90 * 24 * time.Hour).Unix()}, nil
}

func (f *fakeOIDC) StartDeviceAuthorization(_ context.Context, in *ssooidc.StartDeviceAuthorizationInput, _ ...func(*ssooidc.Options)) (*ssooidc.StartDeviceAuthorizationOutput, error) {
	return &ssooidc.StartDeviceAuthorizationOutput{
		DeviceCode: aws.String("dev"), UserCode: aws.String("ABCD-EFGH"), ExpiresIn: 600,
		VerificationUriComplete: aws.String(aws.ToString(in.StartUrl) + "/#/device?user_code=ABCD-EFGH"),
	}, nil
}

func (f *fakeOIDC) CreateToken(_ context.Context, in *ssooidc.CreateTokenInput, _ ...func(*ssooidc.Options)) (*ssooidc.CreateTokenOutput, error) {
	if aws.ToString(in.GrantType) == "refresh_token" {
		f.refreshed = true
		return &ssooidc.CreateTokenOutput{AccessToken: aws.String("tok2"), ExpiresIn: 3600}, nil
	}
	f.polls++
	if f.deny {
		return nil, &oidctypes.AccessDeniedException{}
	}
	if f.polls <= f.pending {
		return nil, &oidctypes.AuthorizationPendingException{}
	}
	return &ssooidc.CreateTokenOutput{AccessToken: aws.String("tok1"), RefreshToken: aws.String("ref1"), ExpiresIn: 3600}, nil
}

type fakePortal struct{ lastToken string }

func (f *fakePortal) GetRoleCredentials(_ context.Context, in *sso.GetRoleCredentialsInput, _ ...func(*sso.Options)) (*sso.GetRoleCredentialsOutput, error) {
	f.lastToken = aws.ToString(in.AccessToken)
	return &sso.GetRoleCredentialsOutput{RoleCredentials: &ssotypes.RoleCredentials{
		AccessKeyId: aws.String("ASIA-" + aws.ToString(in.AccountId) + "-" + aws.ToString(in.RoleName)), SecretAccessKey: aws.String("s"),
		SessionToken: aws.String("t"), Expiration: time.Now().Add(time.Hour).UnixMilli(),
	}}, nil
}

func (f *fakePortal) ListAccounts(context.Context, *sso.ListAccountsInput, ...func(*sso.Options)) (*sso.ListAccountsOutput, error) {
	return &sso.ListAccountsOutput{AccountList: []ssotypes.AccountInfo{{AccountId: aws.String("123456789012"), AccountName: aws.String("prod")}}}, nil
}

func (f *fakePortal) ListAccountRoles(context.Context, *sso.ListAccountRolesInput, ...func(*sso.Options)) (*sso.ListAccountRolesOutput, error) {
	return &sso.ListAccountRolesOutput{RoleList: []ssotypes.RoleInfo{{RoleName: aws.String("ReadOnlyAccess")}}}, nil
}

func TestSSOSignInPickRoleAndRenew(t *testing.T) {
	m, _ := newTest(t)
	oidc, portal := &fakeOIDC{pending: 2}, &fakePortal{}
	m.oidc = func(string) oidcAPI { return oidc }
	m.portal = func(string) portalAPI { return portal }
	ctx := context.Background()
	c := Connection{Name: "org", Method: MethodSSO, StartURL: "https://acme.awsapps.com/start", SSORegion: "eu-north-1"}
	if err := m.Save(c, ""); err != nil {
		t.Fatal(err)
	}
	if m.SignedIn("org") {
		t.Fatal("signed in before signing in")
	}
	if _, _, _, err := m.Lookup(ctx, "org"); err == nil {
		t.Fatal("credentials without an account and role")
	}
	dl, err := m.StartLogin(ctx, "org")
	if err != nil {
		t.Fatal(err)
	}
	if dl.Code != "ABCD-EFGH" || !strings.Contains(dl.URL, "user_code=ABCD-EFGH") {
		t.Fatalf("login %+v", dl)
	}
	if err := dl.Wait(ctx); err != nil {
		t.Fatal(err)
	}
	if oidc.polls != 3 || !m.SignedIn("org") {
		t.Fatalf("polls=%d signedIn=%v", oidc.polls, m.SignedIn("org"))
	}
	if fi, _ := os.Stat(m.tokenFile("org")); fi.Mode().Perm() != 0o600 {
		t.Errorf("session file mode %v", fi.Mode().Perm())
	}
	accts, err := m.Accounts(ctx, "org")
	if err != nil || len(accts) != 1 || accts[0].Roles[0] != "ReadOnlyAccess" {
		t.Fatalf("%+v %v", accts, err)
	}
	c.AccountID, c.RoleName = accts[0].ID, accts[0].Roles[0]
	if err := m.Save(c, ""); err != nil {
		t.Fatal(err)
	}
	p, _, _, err := m.Lookup(ctx, "org")
	if err != nil {
		t.Fatal(err)
	}
	cr, err := p.Retrieve(ctx)
	if err != nil || cr.AccessKeyID != "ASIA-123456789012-ReadOnlyAccess" || portal.lastToken != "tok1" {
		t.Fatalf("%+v %v token=%s", cr, err, portal.lastToken)
	}

	// an expired token is renewed with the refresh token, without the browser
	m.now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	if _, err := m.ssoRoleCredentials(ctx, c); err != nil || !oidc.refreshed || portal.lastToken != "tok2" {
		t.Fatalf("refresh: %v refreshed=%v token=%s", err, oidc.refreshed, portal.lastToken)
	}

	// a second sign-in reuses the registered client
	if _, err := m.StartLogin(ctx, "org"); err != nil || oidc.registers != 1 {
		t.Errorf("registers=%d err=%v", oidc.registers, err)
	}

	// once the client registration is gone too, only the browser helps
	m.now = func() time.Time { return time.Now().Add(100 * 24 * time.Hour) }
	if _, err := m.ssoRoleCredentials(ctx, c); !errors.Is(err, ErrSignInNeeded) {
		t.Errorf("err = %v, want ErrSignInNeeded", err)
	}
	if m.SignedIn("org") {
		t.Error("still signed in after everything expired")
	}
	if err := m.Remove("org"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(m.tokenFile("org")); !os.IsNotExist(err) {
		t.Error("session file left behind after remove")
	}
}

func TestSSORefusedInTheBrowser(t *testing.T) {
	m, _ := newTest(t)
	m.oidc = func(string) oidcAPI { return &fakeOIDC{deny: true} }
	_ = m.Save(Connection{Name: "org", Method: MethodSSO, StartURL: "https://acme.awsapps.com/start", SSORegion: "eu-north-1"}, "")
	dl, err := m.StartLogin(context.Background(), "org")
	if err != nil {
		t.Fatal(err)
	}
	if err := dl.Wait(context.Background()); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("err = %v", err)
	}
	if m.SignedIn("org") {
		t.Error("signed in after a refusal")
	}
}
