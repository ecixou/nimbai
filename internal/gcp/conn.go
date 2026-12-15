package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Connection is a saved way into one project. It holds no secret: the login
// is the gcloud application-default file (or a key file named by path), and
// ActAs is the viewer-only service account used through it.
type Connection struct {
	Name        string `json:"name"`
	Project     string `json:"project"`
	ActAs       string `json:"act_as,omitempty"`
	Credentials string `json:"credentials,omitempty"` // path; empty = gcloud application-default login
	// filled by a successful test
	ProjectNumber string `json:"project_number,omitempty"`
	ProjectName   string `json:"project_name,omitempty"`
}

// Connections lives in DIR/gcp.json, mode 0600.
type Connections struct{ path string }

func NewConnections(dir string) *Connections {
	return &Connections{path: filepath.Join(dir, "gcp.json")}
}

func (s *Connections) List() ([]Connection, error) {
	b, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var cs []Connection
	if err := json.Unmarshal(b, &cs); err != nil {
		return nil, fmt.Errorf("%s: %w", s.path, err)
	}
	return cs, nil
}

// Find returns the connection with this name, or else for this project.
func (s *Connections) Find(nameOrProject string) (Connection, bool, error) {
	cs, err := s.List()
	if err != nil {
		return Connection{}, false, err
	}
	for _, c := range cs {
		if c.Name == nameOrProject {
			return c, true, nil
		}
	}
	for _, c := range cs {
		if c.Project == nameOrProject {
			return c, true, nil
		}
	}
	return Connection{}, false, nil
}

func (s *Connections) write(cs []Connection) error {
	sort.Slice(cs, func(i, j int) bool { return cs[i].Name < cs[j].Name })
	b, _ := json.MarshalIndent(cs, "", "  ")
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// Save adds or replaces a connection by name.
func (s *Connections) Save(c Connection) error {
	if c.Name == "" || c.Project == "" {
		return errors.New("a connection needs a name and a project")
	}
	if c.ActAs != "" && !strings.Contains(c.ActAs, "@") {
		return fmt.Errorf("%q is not a service account address", c.ActAs)
	}
	cs, err := s.List()
	if err != nil {
		return err
	}
	out := cs[:0]
	for _, x := range cs {
		if x.Name != c.Name {
			out = append(out, x)
		}
	}
	return s.write(append(out, c))
}

func (s *Connections) Remove(name string) error {
	cs, err := s.List()
	if err != nil {
		return err
	}
	out := cs[:0]
	found := false
	for _, x := range cs {
		if x.Name == name {
			found = true
			continue
		}
		out = append(out, x)
	}
	if !found {
		return fmt.Errorf("no Google Cloud connection named %q", name)
	}
	return s.write(out)
}

// ProjectInfo is what Resource Manager says about a project.
type ProjectInfo struct {
	ID, Number, Name, State string
}

// Project reads the project itself: the cheapest proof that the login,
// acting as the account, and the viewer roles all work.
func (c *Client) Project(ctx context.Context, project string) (ProjectInfo, error) {
	var p struct {
		ID     string `json:"projectId"`
		Number string `json:"projectNumber"`
		Name   string `json:"name"`
		State  string `json:"lifecycleState"`
	}
	if err := c.get(ctx, "cloudresourcemanager", "/v1/projects/"+project, nil, &p); err != nil {
		return ProjectInfo{}, err
	}
	return ProjectInfo{ID: p.ID, Number: p.Number, Name: p.Name, State: p.State}, nil
}
