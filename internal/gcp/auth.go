package gcp

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	tokenURL = "https://oauth2.googleapis.com/token"
	// Google has no read-only scope that every API accepts; what the
	// credentials may do is set by the roles of the identity (viewer roles
	// only), and the guard refuses every write before it is sent.
	scopeCloud = "https://www.googleapis.com/auth/cloud-platform"
)

// TokenSource gives a bearer token, refreshing it when needed.
type TokenSource interface {
	Token(ctx context.Context) (string, error)
}

// Identity is who the credentials act as, for messages and settings.
type Identity struct {
	Kind    string // service_account | authorized_user | impersonated
	Email   string // the service account, when known
	Project string // the project the key belongs to, when known
	// QuotaProject is sent as X-Goog-User-Project: user credentials need it
	// for APIs such as Cloud Asset Inventory.
	QuotaProject string
}

type cached struct {
	mu    sync.Mutex
	tok   string
	exp   time.Time
	fetch func(ctx context.Context) (string, time.Time, error)
}

func (c *cached) Token(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.tok != "" && time.Until(c.exp) > time.Minute {
		return c.tok, nil
	}
	t, exp, err := c.fetch(ctx)
	if err != nil {
		return "", err
	}
	c.tok, c.exp = t, exp
	return t, nil
}

type keyFile struct {
	Type         string `json:"type"`
	ProjectID    string `json:"project_id"`
	PrivateKey   string `json:"private_key"`
	ClientEmail  string `json:"client_email"`
	TokenURI     string `json:"token_uri"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	RefreshToken string `json:"refresh_token"`
	QuotaProject string `json:"quota_project_id"`
	// impersonated_service_account, as gcloud writes it
	ImpersonationURL string          `json:"service_account_impersonation_url"`
	Source           json.RawMessage `json:"source_credentials"`
}

// FromJSON reads a service account key or a gcloud application-default
// credentials file. hc must be the guarded client.
func FromJSON(hc *http.Client, b []byte) (TokenSource, Identity, error) {
	var k keyFile
	if err := json.Unmarshal(b, &k); err != nil {
		return nil, Identity{}, fmt.Errorf("not a Google credentials file: %w", err)
	}
	switch k.Type {
	case "service_account":
		key, err := parseRSAKey(k.PrivateKey)
		if err != nil {
			return nil, Identity{}, err
		}
		if k.ClientEmail == "" {
			return nil, Identity{}, errors.New("the key has no client_email")
		}
		ts := &cached{fetch: func(ctx context.Context) (string, time.Time, error) {
			a, err := signJWT(key, k.ClientEmail, tokenURL, time.Now())
			if err != nil {
				return "", time.Time{}, err
			}
			return postToken(ctx, hc, url.Values{
				"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
				"assertion":  {a},
			})
		}}
		return ts, Identity{Kind: "service_account", Email: k.ClientEmail, Project: k.ProjectID}, nil
	case "authorized_user":
		if k.RefreshToken == "" {
			return nil, Identity{}, errors.New("the credentials have no refresh token; run `gcloud auth application-default login` again")
		}
		ts := &cached{fetch: func(ctx context.Context) (string, time.Time, error) {
			return postToken(ctx, hc, url.Values{
				"grant_type":    {"refresh_token"},
				"refresh_token": {k.RefreshToken},
				"client_id":     {k.ClientID},
				"client_secret": {k.ClientSecret},
			})
		}}
		return ts, Identity{Kind: "authorized_user", QuotaProject: k.QuotaProject}, nil
	case "impersonated_service_account":
		src, id, err := FromJSON(hc, k.Source)
		if err != nil {
			return nil, Identity{}, fmt.Errorf("source credentials: %w", err)
		}
		email := saFromImpersonationURL(k.ImpersonationURL)
		if email == "" {
			return nil, Identity{}, errors.New("cannot read the service account from service_account_impersonation_url")
		}
		ts := Impersonate(hc, src, email, id.QuotaProject)
		return ts, Identity{Kind: "impersonated", Email: email, QuotaProject: id.QuotaProject}, nil
	}
	return nil, Identity{}, fmt.Errorf("credentials of type %q are not supported", k.Type)
}

// ADCPath is where gcloud keeps application-default credentials.
func ADCPath() string {
	if p := os.Getenv("GOOGLE_APPLICATION_CREDENTIALS"); p != "" {
		return p
	}
	if d := os.Getenv("CLOUDSDK_CONFIG"); d != "" {
		return filepath.Join(d, "application_default_credentials.json")
	}
	if a := os.Getenv("APPDATA"); a != "" {
		if p := filepath.Join(a, "gcloud", "application_default_credentials.json"); fileExists(p) {
			return p
		}
	}
	h, _ := os.UserHomeDir()
	return filepath.Join(h, ".config", "gcloud", "application_default_credentials.json")
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

// Impersonate gives tokens for a service account, obtained with the source
// credentials (the person's own login). No key of the account is needed.
// quota is the project the person's own call is accounted to; a gcloud login
// without one would be accounted to gcloud's project and refused.
func Impersonate(hc *http.Client, src TokenSource, email, quota string) TokenSource {
	return &cached{fetch: func(ctx context.Context) (string, time.Time, error) {
		st, err := src.Token(ctx)
		if err != nil {
			return "", time.Time{}, err
		}
		body, _ := json.Marshal(map[string]any{"scope": []string{scopeCloud}, "lifetime": "3600s"})
		u := "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/" + url.PathEscape(email) + ":generateAccessToken"
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+st)
		req.Header.Set("Content-Type", "application/json")
		if quota != "" {
			req.Header.Set("X-Goog-User-Project", quota)
		}
		resp, err := hc.Do(req)
		if err != nil {
			return "", time.Time{}, err
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if resp.StatusCode != 200 {
			return "", time.Time{}, fmt.Errorf("acting as %s: %w", email, apiError(resp.StatusCode, b))
		}
		var out struct {
			AccessToken string    `json:"accessToken"`
			ExpireTime  time.Time `json:"expireTime"`
		}
		if err := json.Unmarshal(b, &out); err != nil || out.AccessToken == "" {
			return "", time.Time{}, fmt.Errorf("acting as %s: unexpected answer", email)
		}
		return out.AccessToken, out.ExpireTime, nil
	}}
}

func saFromImpersonationURL(u string) string {
	i := strings.Index(u, "/serviceAccounts/")
	if i < 0 {
		return ""
	}
	s := u[i+len("/serviceAccounts/"):]
	s, _, _ = strings.Cut(s, ":")
	return s
}

func postToken(ctx context.Context, hc *http.Client, v url.Values) (string, time.Time, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(v.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := hc.Do(req)
	if err != nil {
		return "", time.Time{}, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != 200 {
		var e struct {
			Error string `json:"error"`
			Desc  string `json:"error_description"`
		}
		_ = json.Unmarshal(b, &e)
		if e.Error == "invalid_grant" {
			return "", time.Time{}, errors.New("Google refused the login (invalid_grant): the key was deleted or the login has expired")
		}
		return "", time.Time{}, fmt.Errorf("getting a token: %d %s %s", resp.StatusCode, e.Error, e.Desc)
	}
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(b, &out); err != nil || out.AccessToken == "" {
		return "", time.Time{}, errors.New("getting a token: unexpected answer")
	}
	return out.AccessToken, time.Now().Add(time.Duration(out.ExpiresIn) * time.Second), nil
}

func parseRSAKey(p string) (*rsa.PrivateKey, error) {
	blk, _ := pem.Decode([]byte(p))
	if blk == nil {
		return nil, errors.New("the key file has no private key")
	}
	if k, err := x509.ParsePKCS8PrivateKey(blk.Bytes); err == nil {
		if r, ok := k.(*rsa.PrivateKey); ok {
			return r, nil
		}
		return nil, errors.New("the private key is not RSA")
	}
	return x509.ParsePKCS1PrivateKey(blk.Bytes)
}

func signJWT(key *rsa.PrivateKey, email, aud string, now time.Time) (string, error) {
	enc := base64.RawURLEncoding
	h, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT"})
	c, _ := json.Marshal(map[string]any{
		"iss": email, "scope": scopeCloud, "aud": aud,
		"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
	})
	unsigned := enc.EncodeToString(h) + "." + enc.EncodeToString(c)
	sum := sha256.Sum256([]byte(unsigned))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return unsigned + "." + enc.EncodeToString(sig), nil
}
