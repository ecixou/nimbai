package awsauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sso"
	"github.com/aws/aws-sdk-go-v2/service/ssooidc"
	oidctypes "github.com/aws/aws-sdk-go-v2/service/ssooidc/types"
)

// Browser sign-in uses the OAuth device flow of IAM Identity Center, the same
// one `aws sso login` uses, without needing the AWS CLI: Nimbai shows an
// address and a code, the user approves in any browser (another machine is
// fine, which is what makes it work on a server), and Nimbai receives a token
// that it trades for short-lived role credentials.
//
// These calls go to the Identity Center endpoints, not to the audited
// account, and change nothing there.

type oidcAPI interface {
	RegisterClient(context.Context, *ssooidc.RegisterClientInput, ...func(*ssooidc.Options)) (*ssooidc.RegisterClientOutput, error)
	StartDeviceAuthorization(context.Context, *ssooidc.StartDeviceAuthorizationInput, ...func(*ssooidc.Options)) (*ssooidc.StartDeviceAuthorizationOutput, error)
	CreateToken(context.Context, *ssooidc.CreateTokenInput, ...func(*ssooidc.Options)) (*ssooidc.CreateTokenOutput, error)
}

type portalAPI interface {
	GetRoleCredentials(context.Context, *sso.GetRoleCredentialsInput, ...func(*sso.Options)) (*sso.GetRoleCredentialsOutput, error)
	ListAccounts(context.Context, *sso.ListAccountsInput, ...func(*sso.Options)) (*sso.ListAccountsOutput, error)
	ListAccountRoles(context.Context, *sso.ListAccountRolesInput, ...func(*sso.Options)) (*sso.ListAccountRolesOutput, error)
}

func newOIDC(region string) oidcAPI     { return ssooidc.New(ssooidc.Options{Region: region}) }
func newPortal(region string) portalAPI { return sso.New(sso.Options{Region: region}) }

// ssoSession is the private file kept per connection.
type ssoSession struct {
	StartURL        string    `json:"start_url"`
	Region          string    `json:"region"`
	AccessToken     string    `json:"access_token"`
	ExpiresAt       time.Time `json:"expires_at"`
	RefreshToken    string    `json:"refresh_token,omitempty"`
	ClientID        string    `json:"client_id"`
	ClientSecret    string    `json:"client_secret"`
	ClientExpiresAt time.Time `json:"client_expires_at"`
}

// ErrSignInNeeded means the SSO session is missing or expired and could not
// be renewed.
var ErrSignInNeeded = errors.New("sign-in needed")

func (m *Manager) tokenFile(name string) string {
	return filepath.Join(m.dir, "sso", name+".json")
}

func (m *Manager) readSession(name string) (ssoSession, error) {
	var s ssoSession
	b, err := os.ReadFile(m.tokenFile(name))
	if err != nil {
		return s, err
	}
	return s, json.Unmarshal(b, &s)
}

func (m *Manager) writeSession(name string, s ssoSession) error {
	if err := os.MkdirAll(filepath.Join(m.dir, "sso"), 0o700); err != nil {
		return err
	}
	b, _ := json.Marshal(s)
	return writePrivate(m.tokenFile(name), b)
}

// DeviceLogin is a sign-in in progress: show URL and Code to the user, then
// call Wait.
type DeviceLogin struct {
	Name      string    `json:"name"`
	URL       string    `json:"url"`  // opens the approval page with the code filled in
	Code      string    `json:"code"` // the code the page shows, to compare
	ExpiresAt time.Time `json:"expires_at"`

	m          *Manager
	conn       Connection
	sess       ssoSession
	deviceCode string
	interval   time.Duration
}

// StartLogin begins a browser sign-in for an SSO connection.
func (m *Manager) StartLogin(ctx context.Context, name string) (*DeviceLogin, error) {
	c, ok, err := m.Get(name)
	if err != nil {
		return nil, err
	}
	if !ok || c.Method != MethodSSO {
		return nil, fmt.Errorf("%q is not an SSO connection", name)
	}
	cl := m.oidc(c.SSORegion)
	sess, _ := m.readSession(name)
	// a registered client lasts about 90 days; reuse it for the same portal
	if sess.ClientID == "" || sess.StartURL != c.StartURL || sess.Region != c.SSORegion || !m.now().Add(time.Hour).Before(sess.ClientExpiresAt) {
		reg, err := cl.RegisterClient(ctx, &ssooidc.RegisterClientInput{
			ClientName: aws.String("nimbai"),
			ClientType: aws.String("public"),
			Scopes:     []string{"sso:account:access"},
		})
		if err != nil {
			return nil, fmt.Errorf("cannot register with IAM Identity Center in %s: %w", c.SSORegion, err)
		}
		sess = ssoSession{
			StartURL: c.StartURL, Region: c.SSORegion,
			ClientID: aws.ToString(reg.ClientId), ClientSecret: aws.ToString(reg.ClientSecret),
			ClientExpiresAt: time.Unix(reg.ClientSecretExpiresAt, 0),
		}
	}
	da, err := cl.StartDeviceAuthorization(ctx, &ssooidc.StartDeviceAuthorizationInput{
		ClientId: aws.String(sess.ClientID), ClientSecret: aws.String(sess.ClientSecret), StartUrl: aws.String(c.StartURL),
	})
	if err != nil {
		return nil, fmt.Errorf("cannot start the sign-in (is the start URL right?): %w", err)
	}
	iv := time.Duration(da.Interval) * time.Second
	if iv <= 0 {
		iv = m.poll
	}
	url := aws.ToString(da.VerificationUriComplete)
	if url == "" {
		url = aws.ToString(da.VerificationUri)
	}
	return &DeviceLogin{
		Name: name, URL: url, Code: aws.ToString(da.UserCode),
		ExpiresAt: m.now().Add(time.Duration(da.ExpiresIn) * time.Second),
		m:         m, conn: c, sess: sess, deviceCode: aws.ToString(da.DeviceCode), interval: iv,
	}, nil
}

// Wait polls until the user approves, refuses, or the code expires, and then
// saves the session.
func (d *DeviceLogin) Wait(ctx context.Context) error {
	cl := d.m.oidc(d.conn.SSORegion)
	iv := d.interval
	for {
		if d.m.now().After(d.ExpiresAt) {
			return fmt.Errorf("the sign-in code expired before it was approved; start again")
		}
		out, err := cl.CreateToken(ctx, &ssooidc.CreateTokenInput{
			ClientId: aws.String(d.sess.ClientID), ClientSecret: aws.String(d.sess.ClientSecret),
			GrantType:  aws.String("urn:ietf:params:oauth:grant-type:device_code"),
			DeviceCode: aws.String(d.deviceCode),
		})
		var pending *oidctypes.AuthorizationPendingException
		var slow *oidctypes.SlowDownException
		switch {
		case err == nil:
			s := d.sess
			s.AccessToken = aws.ToString(out.AccessToken)
			s.RefreshToken = aws.ToString(out.RefreshToken)
			s.ExpiresAt = d.m.now().Add(time.Duration(out.ExpiresIn) * time.Second)
			if err := d.m.writeSession(d.Name, s); err != nil {
				return err
			}
			d.m.forget(d.Name)
			return nil
		case errors.As(err, &pending):
		case errors.As(err, &slow):
			iv += 5 * time.Second
		default:
			var denied *oidctypes.AccessDeniedException
			if errors.As(err, &denied) {
				return fmt.Errorf("the sign-in was refused in the browser")
			}
			return fmt.Errorf("sign-in failed: %w", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(iv):
		}
	}
}

// token returns a valid access token, renewing it with the refresh token
// when it has expired.
func (m *Manager) token(ctx context.Context, c Connection) (string, error) {
	s, err := m.readSession(c.Name)
	if err != nil || s.AccessToken == "" || s.StartURL != c.StartURL {
		return "", fmt.Errorf("connection %q: %w (no SSO session yet)", c.Name, ErrSignInNeeded)
	}
	if m.now().Add(time.Minute).Before(s.ExpiresAt) {
		return s.AccessToken, nil
	}
	if s.RefreshToken == "" || !m.now().Before(s.ClientExpiresAt) {
		return "", fmt.Errorf("connection %q: %w (the SSO session expired)", c.Name, ErrSignInNeeded)
	}
	out, err := m.oidc(c.SSORegion).CreateToken(ctx, &ssooidc.CreateTokenInput{
		ClientId: aws.String(s.ClientID), ClientSecret: aws.String(s.ClientSecret),
		GrantType: aws.String("refresh_token"), RefreshToken: aws.String(s.RefreshToken),
	})
	if err != nil {
		return "", fmt.Errorf("connection %q: %w (the SSO session could not be renewed: %v)", c.Name, ErrSignInNeeded, err)
	}
	s.AccessToken = aws.ToString(out.AccessToken)
	if rt := aws.ToString(out.RefreshToken); rt != "" {
		s.RefreshToken = rt
	}
	s.ExpiresAt = m.now().Add(time.Duration(out.ExpiresIn) * time.Second)
	if err := m.writeSession(c.Name, s); err != nil {
		return "", err
	}
	return s.AccessToken, nil
}

// SignedIn reports whether an SSO connection has a session that is still
// valid or can be renewed without the browser.
func (m *Manager) SignedIn(name string) bool {
	s, err := m.readSession(name)
	if err != nil || s.AccessToken == "" {
		return false
	}
	now := m.now()
	return now.Before(s.ExpiresAt) || (s.RefreshToken != "" && now.Before(s.ClientExpiresAt))
}

func (m *Manager) ssoRoleCredentials(ctx context.Context, c Connection) (aws.Credentials, error) {
	tok, err := m.token(ctx, c)
	if err != nil {
		return aws.Credentials{}, err
	}
	out, err := m.portal(c.SSORegion).GetRoleCredentials(ctx, &sso.GetRoleCredentialsInput{
		AccessToken: aws.String(tok), AccountId: aws.String(c.AccountID), RoleName: aws.String(c.RoleName),
	})
	if err != nil {
		return aws.Credentials{}, fmt.Errorf("connection %q: role %s in account %s: %w", c.Name, c.RoleName, c.AccountID, err)
	}
	rc := out.RoleCredentials
	return aws.Credentials{
		AccessKeyID: aws.ToString(rc.AccessKeyId), SecretAccessKey: aws.ToString(rc.SecretAccessKey),
		SessionToken: aws.ToString(rc.SessionToken), Source: "nimbai SSO " + c.Name,
		CanExpire: true, Expires: time.UnixMilli(rc.Expiration),
	}, nil
}

// Account is one account the signed-in user may open, with its roles.
type Account struct {
	ID    string   `json:"id"`
	Name  string   `json:"name"`
	Email string   `json:"email,omitempty"`
	Roles []string `json:"roles"`
}

// Accounts lists what the SSO session can reach, so the user can pick an
// account and a role after signing in.
func (m *Manager) Accounts(ctx context.Context, name string) ([]Account, error) {
	c, ok, err := m.Get(name)
	if err != nil {
		return nil, err
	}
	if !ok || c.Method != MethodSSO {
		return nil, fmt.Errorf("%q is not an SSO connection", name)
	}
	tok, err := m.token(ctx, c)
	if err != nil {
		return nil, err
	}
	cl := m.portal(c.SSORegion)
	var out []Account
	var next *string
	for {
		page, err := cl.ListAccounts(ctx, &sso.ListAccountsInput{AccessToken: aws.String(tok), NextToken: next})
		if err != nil {
			return nil, err
		}
		for _, a := range page.AccountList {
			out = append(out, Account{ID: aws.ToString(a.AccountId), Name: aws.ToString(a.AccountName), Email: aws.ToString(a.EmailAddress)})
		}
		if next = page.NextToken; next == nil || *next == "" || len(out) > 2000 {
			break
		}
	}
	for i := range out {
		var rn *string
		for {
			page, err := cl.ListAccountRoles(ctx, &sso.ListAccountRolesInput{AccessToken: aws.String(tok), AccountId: aws.String(out[i].ID), NextToken: rn})
			if err != nil {
				return nil, err
			}
			for _, r := range page.RoleList {
				out[i].Roles = append(out[i].Roles, aws.ToString(r.RoleName))
			}
			if rn = page.NextToken; rn == nil || *rn == "" {
				break
			}
		}
	}
	return out, nil
}

// Login starts a browser sign-in and returns what to show the user and a
// function that waits for the approval. It is StartLogin in a shape that is
// easy to replace in tests of the web app.
func (m *Manager) Login(ctx context.Context, name string) (url, code string, expires time.Time, wait func(context.Context) error, err error) {
	dl, err := m.StartLogin(ctx, name)
	if err != nil {
		return "", "", time.Time{}, nil, err
	}
	return dl.URL, dl.Code, dl.ExpiresAt, dl.Wait, nil
}
