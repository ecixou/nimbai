package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"nimbai/internal/app"
	"nimbai/internal/gcp"
	"nimbai/internal/settings"
)

// gcpApp gives the app its Google Cloud connections. They are the same ones
// `nimbai connect gcp` saves (gcp.json, no secrets in it); a key pasted into
// the app goes to the encrypted store and the connection names it as
// secret:gcp-key-NAME.
type gcpApp struct{ base string }

func gcpKeySecret(name string) string { return "gcp-key-" + name }

func (g gcpApp) store() *gcp.Connections { return gcp.NewConnections(g.base) }

func gcpView(c gcp.Connection) app.GCPConn {
	login := "gcloud"
	switch {
	case strings.HasPrefix(c.Credentials, "secret:"):
		login = "key"
	case c.Credentials != "":
		login = "file"
	}
	return app.GCPConn{Name: c.Name, Project: c.Project, ActAs: c.ActAs, Login: login,
		ProjectNumber: c.ProjectNumber, ProjectName: c.ProjectName}
}

func (g gcpApp) List() ([]app.GCPConn, error) {
	cs, err := g.store().List()
	if err != nil {
		return nil, err
	}
	out := make([]app.GCPConn, 0, len(cs))
	for _, c := range cs {
		out = append(out, gcpView(c))
	}
	return out, nil
}

// Login reads only the type and the address in the gcloud file; the tokens
// in it stay where they are.
func (g gcpApp) Login() app.GCPLogin {
	l := app.GCPLogin{Path: gcp.ADCPath()}
	b, err := os.ReadFile(l.Path)
	if err != nil {
		return l
	}
	var f struct {
		Type  string `json:"type"`
		Email string `json:"client_email"`
		URL   string `json:"service_account_impersonation_url"`
	}
	if json.Unmarshal(b, &f) != nil || f.Type == "" {
		return l
	}
	l.Found, l.Kind, l.Email = true, f.Type, f.Email
	if f.URL != "" {
		// .../serviceAccounts/EMAIL:generateAccessToken
		if i := strings.LastIndex(f.URL, "/"); i >= 0 {
			l.Email, _, _ = strings.Cut(f.URL[i+1:], ":")
		}
	}
	return l
}

func (g gcpApp) Save(ctx context.Context, v app.GCPConn, keyJSON string) (app.GCPConn, error) {
	c := gcp.Connection{Name: v.Name, Project: v.Project, ActAs: v.ActAs}
	old, had, err := g.store().Find(v.Name)
	if err != nil {
		return app.GCPConn{}, err
	}
	had = had && old.Name == v.Name
	var creds []byte
	switch {
	case keyJSON != "":
		creds = []byte(keyJSON)
	case v.Login == "key" && had && strings.HasPrefix(old.Credentials, "secret:"):
		// keep the key stored before
		c.Credentials = old.Credentials
	case v.Login == "file" && had:
		c.Credentials = old.Credentials
	case v.Login == "key":
		return app.GCPConn{}, fmt.Errorf("paste the service account key")
	}
	if creds == nil {
		if creds, err = gcpCredentials(g.base, c.Credentials); err != nil {
			return app.GCPConn{}, err
		}
	}
	info, err := testGCPWith(ctx, creds, c)
	if err != nil {
		return app.GCPConn{}, err
	}
	c.ProjectNumber, c.ProjectName = info.Number, info.Name
	st := settings.NewStore(g.base)
	if keyJSON != "" {
		if err := st.SetSecret(gcpKeySecret(c.Name), keyJSON); err != nil {
			return app.GCPConn{}, fmt.Errorf("storing the key: %w", err)
		}
		c.Credentials = "secret:" + gcpKeySecret(c.Name)
	} else if had && strings.HasPrefix(old.Credentials, "secret:") && c.Credentials == "" {
		// moved from a pasted key to the gcloud login: the key goes
		_ = st.SetSecret(gcpKeySecret(c.Name), "")
	}
	if err := g.store().Save(c); err != nil {
		return app.GCPConn{}, err
	}
	return gcpView(c), nil
}

func (g gcpApp) Test(ctx context.Context, name string) (app.GCPConn, error) {
	c, ok, err := g.store().Find(name)
	if err != nil {
		return app.GCPConn{}, err
	}
	if !ok || c.Name != name {
		return app.GCPConn{}, fmt.Errorf("no Google Cloud connection named %q", name)
	}
	info, err := testGCP(ctx, g.base, c)
	if err != nil {
		return app.GCPConn{}, err
	}
	if info.Number != c.ProjectNumber || info.Name != c.ProjectName {
		c.ProjectNumber, c.ProjectName = info.Number, info.Name
		_ = g.store().Save(c)
	}
	return gcpView(c), nil
}

// Remove forgets the connection and a key stored for it.
func (g gcpApp) Remove(name string) error {
	if err := g.store().Remove(name); err != nil {
		return err
	}
	st := settings.NewStore(g.base)
	if st.HasSecret(gcpKeySecret(name)) {
		return st.SetSecret(gcpKeySecret(name), "")
	}
	return nil
}
