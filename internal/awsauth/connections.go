// Package awsauth keeps the ways Nimbai can reach an AWS account besides the
// profiles of the AWS CLI: a browser sign-in to IAM Identity Center (SSO),
// an access key, and a role assumed with an external ID. Each is a named
// connection; everywhere else in the tool a connection name is used exactly
// like a profile name.
//
// Nothing secret is written to connections.json: an access key's secret part
// lives in the settings secret store, and an SSO session in its own private
// file under sso/.
package awsauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// Connection methods.
const (
	MethodSSO  = "sso"  // browser sign-in to IAM Identity Center
	MethodKeys = "keys" // an IAM user's access key
	MethodRole = "role" // AssumeRole, usually with an external ID
)

// Connection describes how to obtain credentials for one account. Which
// fields matter depends on Method.
type Connection struct {
	Name   string `json:"name"`
	Method string `json:"method"`
	// Region is used for calls that need one and none was given; us-east-1
	// when empty.
	Region string `json:"region,omitempty"`

	// sso
	StartURL  string `json:"sso_start_url,omitempty"`
	SSORegion string `json:"sso_region,omitempty"`
	AccountID string `json:"account_id,omitempty"`
	RoleName  string `json:"role_name,omitempty"`

	// keys
	AccessKeyID string `json:"access_key_id,omitempty"`
	SecretRef   string `json:"secret_ref,omitempty"` // secret:NAME or env:NAME

	// role
	RoleARN    string `json:"role_arn,omitempty"`
	ExternalID string `json:"external_id,omitempty"`
	// Source gives the credentials that assume the role: an AWS CLI profile
	// or another connection. Empty means the SDK's default chain.
	Source string `json:"source,omitempty"`
}

var (
	nameRe       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)
	regionRe     = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-\d$`)
	accountRe    = regexp.MustCompile(`^\d{12}$`)
	roleNameRe   = regexp.MustCompile(`^[\w+=,.@-]{1,64}$`)
	accessKeyRe  = regexp.MustCompile(`^(AKIA|ASIA)[A-Z0-9]{16}$`)
	roleARNRe    = regexp.MustCompile(`^arn:aws[a-z-]*:iam::\d{12}:role/[\w+=,.@/-]{1,512}$`)
	externalIDRe = regexp.MustCompile(`^[\w+=,.@:/-]+$`)
)

// validExternalID follows the limits of sts:AssumeRole.
func validExternalID(s string) bool {
	return len(s) >= 2 && len(s) <= 1224 && externalIDRe.MatchString(s)
}

// ValidName reports whether s can name a connection.
func ValidName(s string) bool { return nameRe.MatchString(s) }

// Validate checks the fields the method needs. An SSO connection may be saved
// before its account and role are chosen (they come from the sign-in), so
// those two are checked only when present.
func (c Connection) Validate() error {
	if !nameRe.MatchString(c.Name) {
		return fmt.Errorf("connection name %q: use letters, digits, dot, dash or underscore (up to 63)", c.Name)
	}
	if c.Region != "" && !regionRe.MatchString(c.Region) {
		return fmt.Errorf("region %q does not look like an AWS region", c.Region)
	}
	switch c.Method {
	case MethodSSO:
		if !strings.HasPrefix(c.StartURL, "https://") || strings.ContainsAny(c.StartURL, " \t\n") {
			return fmt.Errorf("the SSO start URL must be an https:// address (the AWS access portal URL)")
		}
		if !regionRe.MatchString(c.SSORegion) {
			return fmt.Errorf("the SSO region is required: the region where IAM Identity Center is enabled")
		}
		if c.AccountID != "" && !accountRe.MatchString(c.AccountID) {
			return fmt.Errorf("account ID %q must be 12 digits", c.AccountID)
		}
		if c.RoleName != "" && !roleNameRe.MatchString(c.RoleName) {
			return fmt.Errorf("role name %q is not valid", c.RoleName)
		}
	case MethodKeys:
		if !accessKeyRe.MatchString(c.AccessKeyID) {
			return fmt.Errorf("the access key ID should look like AKIA followed by 16 letters and digits")
		}
		if !strings.HasPrefix(c.SecretRef, "secret:") && !strings.HasPrefix(c.SecretRef, "env:") {
			return fmt.Errorf("the secret access key is missing")
		}
	case MethodRole:
		if !roleARNRe.MatchString(c.RoleARN) {
			return fmt.Errorf("role ARN %q should look like arn:aws:iam::123456789012:role/NAME", c.RoleARN)
		}
		if c.ExternalID != "" && !validExternalID(c.ExternalID) {
			return fmt.Errorf("the external ID may use letters, digits and +=,.@:/- (2 to 1224 characters)")
		}
		if c.Source == c.Name {
			return fmt.Errorf("a role connection cannot use itself as its source")
		}
	default:
		return fmt.Errorf("unknown method %q (sso, keys or role)", c.Method)
	}
	return nil
}

// Secrets is the part of the settings store a connection needs.
type Secrets interface {
	SetSecret(name, value string) error
	Resolve(ref string) (string, error)
}

// Manager stores connections and turns them into credentials.
type Manager struct {
	dir     string
	secrets Secrets
	// Profiles lists the AWS CLI profiles, so that a connection cannot take
	// the name of one. May be nil.
	Profiles func() ([]string, error)

	mu    sync.Mutex
	conns []Connection // nil until loaded
	cache map[string]aws.CredentialsProvider

	// replaced in tests
	oidc   func(region string) oidcAPI
	portal func(region string) portalAPI
	stsFor func(ctx context.Context, region string, creds aws.CredentialsProvider) (stsAPI, error)
	baseFn func(ctx context.Context, profile string) (aws.CredentialsProvider, error)
	now    func() time.Time
	poll   time.Duration // device-flow polling when the service names no interval
}

// New returns a manager that keeps its files in dir (normally ~/.nimbai).
func New(dir string, secrets Secrets) *Manager {
	return &Manager{
		dir: dir, secrets: secrets, cache: map[string]aws.CredentialsProvider{},
		oidc: newOIDC, portal: newPortal, stsFor: newSTS, baseFn: profileCredentials, now: time.Now, poll: 5 * time.Second,
	}
}

func (m *Manager) file() string { return filepath.Join(m.dir, "connections.json") }

func (m *Manager) loadLocked() ([]Connection, error) {
	if m.conns != nil {
		return m.conns, nil
	}
	b, err := os.ReadFile(m.file())
	if errors.Is(err, os.ErrNotExist) {
		m.conns = []Connection{}
		return m.conns, nil
	}
	if err != nil {
		return nil, err
	}
	var cs []Connection
	if err := json.Unmarshal(b, &cs); err != nil {
		return nil, fmt.Errorf("connections.json: %w", err)
	}
	m.conns = cs
	return cs, nil
}

func (m *Manager) writeLocked(cs []Connection) error {
	if err := os.MkdirAll(m.dir, 0o700); err != nil {
		return err
	}
	sort.Slice(cs, func(i, j int) bool { return cs[i].Name < cs[j].Name })
	b, _ := json.MarshalIndent(cs, "", "  ")
	if err := writePrivate(m.file(), b); err != nil {
		return err
	}
	m.conns = cs
	m.cache = map[string]aws.CredentialsProvider{}
	return nil
}

func writePrivate(path string, b []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// List returns the saved connections, sorted by name.
func (m *Manager) List() ([]Connection, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cs, err := m.loadLocked()
	return slices.Clone(cs), err
}

// Get returns one connection.
func (m *Manager) Get(name string) (Connection, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.getLocked(name)
}

func (m *Manager) getLocked(name string) (Connection, bool, error) {
	cs, err := m.loadLocked()
	if err != nil {
		return Connection{}, false, err
	}
	for _, c := range cs {
		if c.Name == name {
			return c, true, nil
		}
	}
	return Connection{}, false, nil
}

// Save adds a connection or replaces the one with the same name. For an
// access key, secret is the secret part and is kept in the secret store;
// pass "" to keep the one already stored.
func (m *Manager) Save(c Connection, secret string) error {
	c.Name = strings.TrimSpace(c.Name)
	if m.Profiles != nil {
		if ps, err := m.Profiles(); err == nil && slices.Contains(ps, c.Name) {
			return fmt.Errorf("%q is already an AWS CLI profile; choose another name", c.Name)
		}
	}
	secret = strings.TrimSpace(secret)
	if c.Method == MethodKeys && secret != "" {
		c.SecretRef = "secret:" + keySecretName(c.Name)
	}
	if err := c.Validate(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cs, err := m.loadLocked()
	if err != nil {
		return err
	}
	if c.Method == MethodRole && c.Source != "" {
		if err := sourceCycle(cs, c); err != nil {
			return err
		}
	}
	// the secret is stored only once everything else is known to be valid
	if c.Method == MethodKeys && secret != "" {
		if m.secrets == nil {
			return fmt.Errorf("no secret store")
		}
		if err := m.secrets.SetSecret(keySecretName(c.Name), secret); err != nil {
			return err
		}
	}
	out := slices.DeleteFunc(slices.Clone(cs), func(x Connection) bool { return x.Name == c.Name })
	return m.writeLocked(append(out, c))
}

func keySecretName(conn string) string { return "aws-key-" + conn }

// sourceCycle refuses a chain of role sources that comes back to itself.
func sourceCycle(cs []Connection, c Connection) error {
	byName := map[string]Connection{}
	for _, x := range cs {
		byName[x.Name] = x
	}
	byName[c.Name] = c
	seen := map[string]bool{c.Name: true}
	for cur := c.Source; cur != ""; {
		if seen[cur] {
			return fmt.Errorf("the role sources of %q form a loop", c.Name)
		}
		seen[cur] = true
		next, ok := byName[cur]
		if !ok || next.Method != MethodRole {
			return nil
		}
		cur = next.Source
	}
	return nil
}

// Remove deletes a connection with its stored secret and SSO session.
func (m *Manager) Remove(name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cs, err := m.loadLocked()
	if err != nil {
		return err
	}
	c, ok, _ := m.getLocked(name)
	if !ok {
		return fmt.Errorf("no connection named %q", name)
	}
	for _, x := range cs {
		if x.Method == MethodRole && x.Source == name {
			return fmt.Errorf("connection %q uses %q as its source; change or remove it first", x.Name, name)
		}
	}
	if c.Method == MethodKeys && m.secrets != nil && c.SecretRef == "secret:"+keySecretName(name) {
		_ = m.secrets.SetSecret(keySecretName(name), "")
	}
	_ = os.Remove(m.tokenFile(name))
	out := slices.DeleteFunc(slices.Clone(cs), func(x Connection) bool { return x.Name == name })
	return m.writeLocked(out)
}

// Lookup gives the credentials and default region of a connection. ok is
// false when name is not a connection (it may be an AWS CLI profile).
func (m *Manager) Lookup(ctx context.Context, name string) (aws.CredentialsProvider, string, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok, err := m.getLocked(name)
	if err != nil || !ok {
		return nil, "", false, err
	}
	p, err := m.providerLocked(ctx, c, 0)
	if err != nil {
		return nil, "", true, err
	}
	return p, regionOr(c.Region), true, nil
}

func regionOr(r string) string {
	if r == "" {
		return "us-east-1"
	}
	return r
}

func (m *Manager) providerLocked(ctx context.Context, c Connection, depth int) (aws.CredentialsProvider, error) {
	if p := m.cache[c.Name]; p != nil {
		return p, nil
	}
	if depth > 4 {
		return nil, fmt.Errorf("role sources nested too deeply at %q", c.Name)
	}
	var p aws.CredentialsProvider
	switch c.Method {
	case MethodSSO:
		if c.AccountID == "" || c.RoleName == "" {
			return nil, fmt.Errorf("connection %q has no account and role yet: sign in and choose them", c.Name)
		}
		p = aws.NewCredentialsCache(aws.CredentialsProviderFunc(func(ctx context.Context) (aws.Credentials, error) {
			return m.ssoRoleCredentials(ctx, c)
		}))
	case MethodKeys:
		id, ref := c.AccessKeyID, c.SecretRef
		p = aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			sec, err := m.secrets.Resolve(ref)
			if err != nil {
				return aws.Credentials{}, fmt.Errorf("secret access key of connection %q: %w", c.Name, err)
			}
			return aws.Credentials{AccessKeyID: id, SecretAccessKey: sec, Source: "nimbai connection " + c.Name}, nil
		})
	case MethodRole:
		base, err := m.sourceLocked(ctx, c.Source, depth)
		if err != nil {
			return nil, err
		}
		p, err = m.assumeRole(ctx, c, base)
		if err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("unknown method %q", c.Method)
	}
	m.cache[c.Name] = p
	return p, nil
}

// sourceLocked resolves the credentials a role is assumed with.
func (m *Manager) sourceLocked(ctx context.Context, source string, depth int) (aws.CredentialsProvider, error) {
	if source != "" {
		if sc, ok, err := m.getLocked(source); err != nil {
			return nil, err
		} else if ok {
			return m.providerLocked(ctx, sc, depth+1)
		}
	}
	return m.baseFn(ctx, source)
}

// profileCredentials reads an AWS CLI profile, or the default chain for "".
func profileCredentials(ctx context.Context, profile string) (aws.CredentialsProvider, error) {
	opts := []func(*config.LoadOptions) error{}
	if profile != "" {
		opts = append(opts, config.WithSharedConfigProfile(profile))
	}
	cfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, err
	}
	return cfg.Credentials, nil
}

// Identity is what STS says about a connection's credentials.
type Identity struct {
	Account string `json:"account"`
	ARN     string `json:"arn"`
}

// Test asks STS who the connection's credentials belong to. It is the call
// every caller is allowed to make, so it proves the connection works without
// needing any permission.
func (m *Manager) Test(ctx context.Context, name string) (Identity, error) {
	p, region, ok, err := m.Lookup(ctx, name)
	if err != nil {
		return Identity{}, err
	}
	if !ok {
		return Identity{}, fmt.Errorf("no connection named %q", name)
	}
	cl, err := m.stsFor(ctx, region, p)
	if err != nil {
		return Identity{}, err
	}
	out, err := cl.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return Identity{}, err
	}
	return Identity{Account: aws.ToString(out.Account), ARN: aws.ToString(out.Arn)}, nil
}

// forget drops a cached provider, after a new sign-in for example.
func (m *Manager) forget(name string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.cache, name)
}
