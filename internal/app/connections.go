package app

import (
	"context"
	"net/http"
	"strings"
	"time"

	"nimbai/internal/awsauth"
)

// Connections is what the web app needs to add and sign in to AWS
// connections (awsauth.Manager). Nil means the screens are not offered.
type Connections interface {
	List() ([]awsauth.Connection, error)
	Save(c awsauth.Connection, secret string) error
	Remove(name string) error
	Test(ctx context.Context, name string) (awsauth.Identity, error)
	SignedIn(name string) bool
	Login(ctx context.Context, name string) (url, code string, expires time.Time, wait func(context.Context) error, err error)
	Accounts(ctx context.Context, name string) ([]awsauth.Account, error)
}

// TemplateRequest asks for the CloudFormation template of a read-only role.
type TemplateRequest struct {
	TrustedAccount string `json:"trusted_account"`
	Source         string `json:"source"` // profile or connection to read the trusted account from
	ExternalID     string `json:"external_id"`
	Watch          bool   `json:"watch"`
	// HostChecks also lets Nimbai run its fixed read-only check inside servers.
	HostChecks bool `json:"host_checks"`
}

// TemplateResult is the template with the values it was made for.
type TemplateResult struct {
	Template       string `json:"template"`
	TrustedAccount string `json:"trusted_account"`
	ExternalID     string `json:"external_id"`
	// CloudShell is the same role as one block to paste into AWS CloudShell.
	CloudShell string `json:"cloudshell,omitempty"`
}

// connView is a connection as the browser sees it: no secret reference.
type connView struct {
	awsauth.Connection
	SecretRef string `json:"secret_ref,omitempty"` // shadows the embedded field; always empty
	SignedIn  bool   `json:"signed_in,omitempty"`
	HasSecret bool   `json:"has_secret,omitempty"`
}

// loginState is a browser sign-in the web app started.
type loginState struct {
	URL     string    `json:"url"`
	Code    string    `json:"code"`
	Expires time.Time `json:"expires_at"`
	State   string    `json:"state"` // pending | done | failed
	Error   string    `json:"error,omitempty"`
}

func (s *Server) conns(w http.ResponseWriter) Connections {
	if s.cfg.Connections == nil {
		fail(w, 501, "connections are not available")
	}
	return s.cfg.Connections
}

func (s *Server) connName(w http.ResponseWriter, r *http.Request) (string, bool) {
	n := r.PathValue("name")
	if !awsauth.ValidName(n) {
		fail(w, 400, "bad connection name")
		return "", false
	}
	return n, true
}

func (s *Server) listConnections(w http.ResponseWriter, r *http.Request) {
	cm := s.conns(w)
	if cm == nil {
		return
	}
	cs, err := cm.List()
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	out := make([]connView, 0, len(cs))
	for _, c := range cs {
		v := connView{Connection: c, HasSecret: c.SecretRef != ""}
		if c.Method == awsauth.MethodSSO {
			v.SignedIn = cm.SignedIn(c.Name)
		}
		out = append(out, v)
	}
	var profiles []string
	if s.cfg.Hooks.CLIProfiles != nil {
		profiles, _ = s.cfg.Hooks.CLIProfiles()
	}
	writeJSON(w, 200, map[string]any{"connections": out, "profiles": profiles})
}

type saveConnReq struct {
	awsauth.Connection
	Secret string `json:"secret_access_key"`
}

func (s *Server) saveConnection(w http.ResponseWriter, r *http.Request) {
	cm := s.conns(w)
	if cm == nil {
		return
	}
	var q saveConnReq
	if err := readJSON(r, &q); err != nil {
		fail(w, 400, "bad request")
		return
	}
	c := q.Connection
	c.Name, c.StartURL = strings.TrimSpace(c.Name), strings.TrimRight(strings.TrimSpace(c.StartURL), "/")
	c.AccessKeyID, c.RoleARN, c.ExternalID = strings.TrimSpace(c.AccessKeyID), strings.TrimSpace(c.RoleARN), strings.TrimSpace(c.ExternalID)
	// the browser cannot point a key at an arbitrary secret or variable
	c.SecretRef = ""
	if c.Method == awsauth.MethodKeys && q.Secret == "" {
		old, _ := cm.List()
		for _, o := range old {
			if o.Name == c.Name && o.Method == awsauth.MethodKeys {
				c.SecretRef = o.SecretRef
			}
		}
	}
	if err := cm.Save(c, q.Secret); err != nil {
		fail(w, 400, err.Error())
		return
	}
	s.mu.Lock()
	delete(s.logins, c.Name)
	s.mu.Unlock()
	s.listConnections(w, r)
}

func (s *Server) deleteConnection(w http.ResponseWriter, r *http.Request) {
	cm := s.conns(w)
	if cm == nil {
		return
	}
	n, ok := s.connName(w, r)
	if !ok {
		return
	}
	if err := cm.Remove(n); err != nil {
		fail(w, 400, err.Error())
		return
	}
	s.listConnections(w, r)
}

func (s *Server) testConnection(w http.ResponseWriter, r *http.Request) {
	cm := s.conns(w)
	if cm == nil {
		return
	}
	n, ok := s.connName(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	id, err := cm.Test(ctx, n)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, id)
}

// startLogin begins a browser sign-in. The approval is awaited in the
// background; the page polls getLogin.
func (s *Server) startLogin(w http.ResponseWriter, r *http.Request) {
	cm := s.conns(w)
	if cm == nil {
		return
	}
	n, ok := s.connName(w, r)
	if !ok {
		return
	}
	url, code, exp, wait, err := cm.Login(r.Context(), n)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	st := &loginState{URL: url, Code: code, Expires: exp, State: "pending"}
	s.mu.Lock()
	if s.logins == nil {
		s.logins = map[string]*loginState{}
	}
	s.logins[n] = st
	s.mu.Unlock()
	go func() {
		ctx, cancel := context.WithDeadline(context.Background(), exp.Add(5*time.Second))
		defer cancel()
		err := wait(ctx)
		s.mu.Lock()
		defer s.mu.Unlock()
		if err != nil {
			st.State, st.Error = "failed", err.Error()
		} else {
			st.State = "done"
		}
	}()
	writeJSON(w, 200, st)
}

func (s *Server) getLogin(w http.ResponseWriter, r *http.Request) {
	n, ok := s.connName(w, r)
	if !ok {
		return
	}
	s.mu.Lock()
	st := s.logins[n]
	var cp loginState
	if st != nil {
		cp = *st
	}
	s.mu.Unlock()
	if st == nil {
		fail(w, 404, "no sign-in in progress")
		return
	}
	writeJSON(w, 200, cp)
}

func (s *Server) connAccounts(w http.ResponseWriter, r *http.Request) {
	cm := s.conns(w)
	if cm == nil {
		return
	}
	n, ok := s.connName(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	as, err := cm.Accounts(ctx, n)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"accounts": as})
}

func (s *Server) roleTemplate(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Hooks.RoleTemplate == nil {
		fail(w, 501, "templates are not available")
		return
	}
	var q TemplateRequest
	if err := readJSON(r, &q); err != nil {
		fail(w, 400, "bad request")
		return
	}
	if q.Source != "" && !safeProfile.MatchString(q.Source) {
		fail(w, 400, "bad source")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	res, err := s.cfg.Hooks.RoleTemplate(ctx, q)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, res)
}
