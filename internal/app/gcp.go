package app

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"time"
)

// Google Cloud connections in the app. The work (logging in, testing,
// storing a pasted key encrypted) is done by package main; this side only
// checks what the browser sends and never returns a key.

// GCPConn is one saved way into a Google Cloud project, as the page sees it.
type GCPConn struct {
	Name    string `json:"name"`
	Project string `json:"project"`
	ActAs   string `json:"act_as,omitempty"`
	// Login is "gcloud" (the application-default login on this machine),
	// "key" (a service account key stored encrypted) or "file".
	Login         string `json:"login"`
	ProjectNumber string `json:"project_number,omitempty"`
	ProjectName   string `json:"project_name,omitempty"`
}

// GCPLogin describes the gcloud login on this machine, if there is one.
type GCPLogin struct {
	Found bool   `json:"found"`
	Kind  string `json:"kind,omitempty"`  // authorized_user | service_account | impersonated_service_account
	Email string `json:"email,omitempty"` // when the file names one
	Path  string `json:"path"`
}

// GCP manages Google Cloud connections.
type GCP interface {
	List() ([]GCPConn, error)
	Login() GCPLogin
	// Save tests first and stores nothing when the test fails. keyJSON is a
	// service account key to keep encrypted; empty keeps the login as it is.
	Save(ctx context.Context, c GCPConn, keyJSON string) (GCPConn, error)
	Test(ctx context.Context, name string) (GCPConn, error)
	Remove(name string) error
}

var (
	gcpName    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	gcpProject = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
	gcpSA      = regexp.MustCompile(`^[a-z0-9-]{6,30}@[a-z0-9.-]+\.iam\.gserviceaccount\.com$`)
)

func (s *Server) gcpList() []GCPConn {
	if s.cfg.GCP == nil {
		return nil
	}
	cs, _ := s.cfg.GCP.List()
	return cs
}

func (s *Server) getGCP(w http.ResponseWriter, r *http.Request) {
	if s.cfg.GCP == nil {
		fail(w, 501, "Google Cloud is not available in this build")
		return
	}
	cs, err := s.cfg.GCP.List()
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	if cs == nil {
		cs = []GCPConn{}
	}
	writeJSON(w, 200, map[string]any{"connections": cs, "login": s.cfg.GCP.Login()})
}

func (s *Server) saveGCP(w http.ResponseWriter, r *http.Request) {
	if s.cfg.GCP == nil {
		fail(w, 501, "Google Cloud is not available in this build")
		return
	}
	var q struct {
		GCPConn
		Key string `json:"key"` // service account key JSON
	}
	if err := readJSON(r, &q); err != nil {
		fail(w, 400, "bad request")
		return
	}
	switch {
	case !gcpName.MatchString(q.Name):
		fail(w, 400, "the name: letters, digits, dot, dash or underscore, up to 64")
		return
	case !gcpProject.MatchString(q.Project):
		fail(w, 400, "the project ID: 6 to 30 lowercase letters, digits and dashes (the ID, not the name or number)")
		return
	case q.ActAs != "" && !gcpSA.MatchString(q.ActAs):
		fail(w, 400, "the service account: an address like nimbai-reader@PROJECT.iam.gserviceaccount.com")
		return
	}
	if q.Key != "" {
		var k struct {
			Type  string `json:"type"`
			Email string `json:"client_email"`
		}
		if json.Unmarshal([]byte(q.Key), &k) != nil || k.Type != "service_account" || k.Email == "" {
			fail(w, 400, "the key is not a service account key (the JSON file Google gives when a key is made)")
			return
		}
		q.Login = "key"
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	c, err := s.cfg.GCP.Save(ctx, q.GCPConn, q.Key)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, c)
}

func (s *Server) testGCP(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if s.cfg.GCP == nil || !gcpName.MatchString(name) {
		fail(w, 400, "no such connection")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	c, err := s.cfg.GCP.Test(ctx, name)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, c)
}

func (s *Server) deleteGCP(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if s.cfg.GCP == nil || !gcpName.MatchString(name) {
		fail(w, 400, "no such connection")
		return
	}
	if err := s.cfg.GCP.Remove(name); err != nil {
		fail(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"removed": true})
}
