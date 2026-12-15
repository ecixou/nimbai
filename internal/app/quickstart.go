package app

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"nimbai/internal/awsauth"
	"nimbai/internal/gcp"
)

// Quick start: for someone with a cloud account and nothing else. They paste
// one block into the cloud's own browser terminal (AWS CloudShell, Google
// Cloud Shell); it makes read-only access and prints one line; the line is
// pasted here and becomes a connection, tested before the page says yes.

func (s *Server) getQuickStart(w http.ResponseWriter, r *http.Request) {
	out := map[string]string{"gcp": gcp.SetupScript(r.URL.Query().Get("project"), true)}
	if s.cfg.Hooks.QuickStartAWS == nil {
		out["aws_error"] = "not available in this build"
	} else if sc, err := s.cfg.Hooks.QuickStartAWS(r.Context(), r.URL.Query().Get("host") != "0"); err != nil {
		out["aws_error"] = err.Error()
	} else {
		out["aws"] = sc
	}
	writeJSON(w, 200, out)
}

// getGCPScript is the block for the gcloud-login way (no key).
func (s *Server) getGCPScript(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]string{"script": gcp.SetupScript(r.URL.Query().Get("project"), false)})
}

var awsAccountRe = regexp.MustCompile(`^\d{12}$`)

// decodeCode reads a pasted line. Cloud Shell terminals may wrap it, so any
// whitespace inside is dropped.
func decodeCode(code, prefix string, v any) error {
	code = strings.Join(strings.Fields(code), "")
	b, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(code, prefix))
	if err != nil {
		return errors.New("the line is cut or changed: copy it again, whole")
	}
	if err := json.Unmarshal(b, v); err != nil {
		return errors.New("the line is cut or changed: copy it again, whole")
	}
	return nil
}

func (s *Server) postQuickConnect(w http.ResponseWriter, r *http.Request) {
	var q struct {
		Code string `json:"code"`
	}
	if err := readJSON(r, &q); err != nil {
		fail(w, 400, "bad request")
		return
	}
	code := strings.TrimSpace(q.Code)
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	switch {
	case strings.HasPrefix(code, awsauth.CodePrefix):
		s.quickAWS(ctx, w, code)
	case strings.HasPrefix(code, gcp.CodePrefix):
		s.quickGCP(ctx, w, code)
	default:
		fail(w, 400, "paste the line that starts with nimbai:aws: or nimbai:gcp: (the script prints it at the end)")
	}
}

func (s *Server) quickAWS(ctx context.Context, w http.ResponseWriter, code string) {
	if s.cfg.Connections == nil {
		fail(w, 501, "AWS connections are not available")
		return
	}
	var c awsauth.QuickCode
	if err := decodeCode(code, awsauth.CodePrefix, &c); err != nil {
		fail(w, 400, err.Error())
		return
	}
	if !awsAccountRe.MatchString(c.Account) || c.Secret == "" {
		fail(w, 400, "the line is cut or changed: copy it again, whole")
		return
	}
	// two connections, as by hand: the runner's key, and the role it assumes
	name := "aws-" + c.Account
	keys := awsauth.Connection{Name: name + "-key", Method: "keys", AccessKeyID: c.KeyID, Region: c.Region}
	role := awsauth.Connection{Name: name, Method: "role", RoleARN: c.Role, ExternalID: c.Ext, Source: keys.Name, Region: c.Region}
	// Save checks every field (key ID, role ARN, external ID) as for a
	// connection made by hand
	if err := s.cfg.Connections.Save(keys, c.Secret); err != nil {
		fail(w, 400, err.Error())
		return
	}
	if err := s.cfg.Connections.Save(role, ""); err != nil {
		_ = s.cfg.Connections.Remove(keys.Name)
		fail(w, 400, err.Error())
		return
	}
	// A new IAM key takes some seconds to work everywhere.
	var id awsauth.Identity
	var err error
	for i := 0; i < 6; i++ {
		if id, err = s.cfg.Connections.Test(ctx, name); err == nil {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(5 * time.Second):
			continue
		}
		break
	}
	if err != nil {
		writeJSON(w, 200, map[string]any{"cloud": "aws", "name": name, "ok": false,
			"error": fmt.Sprintf("saved as %s, but the test failed: %s. Wait a minute and press Test under Setup, AWS.", name, err)})
		return
	}
	writeJSON(w, 200, map[string]any{"cloud": "aws", "name": name, "ok": true, "account": id.Account})
}

func (s *Server) quickGCP(ctx context.Context, w http.ResponseWriter, code string) {
	if s.cfg.GCP == nil {
		fail(w, 501, "Google Cloud is not available in this build")
		return
	}
	var c gcp.QuickCode
	if err := decodeCode(code, gcp.CodePrefix, &c); err != nil {
		fail(w, 400, err.Error())
		return
	}
	if !gcpProject.MatchString(c.Project) || len(c.Key) == 0 {
		fail(w, 400, "the line is cut or changed: copy it again, whole")
		return
	}
	name := c.Project
	if len(name) > 64 {
		name = name[:64]
	}
	var conn GCPConn
	var err error
	// a new key, too, needs a moment
	for i := 0; i < 6; i++ {
		if conn, err = s.cfg.GCP.Save(ctx, GCPConn{Name: name, Project: c.Project, Login: "key"}, string(c.Key)); err == nil {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(5 * time.Second):
			continue
		}
		break
	}
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"cloud": "gcp", "name": conn.Name, "ok": true, "project": conn.Project})
}
