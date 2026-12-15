package gcp

import (
	"os"
	"path/filepath"
	"testing"
)

func TestConnections(t *testing.T) {
	dir := t.TempDir()
	s := NewConnections(dir)
	if cs, err := s.List(); err != nil || len(cs) != 0 {
		t.Fatalf("empty store: %v %v", cs, err)
	}
	if err := s.Save(Connection{Name: "lab", Project: "nimbai-lab", ActAs: "nimbai-reader@nimbai-lab.iam.gserviceaccount.com"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(Connection{Name: "prod", Project: "acme-prod"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(Connection{Name: "bad", Project: "p", ActAs: "not-an-account"}); err == nil {
		t.Fatal("a service account without @ was accepted")
	}
	if c, ok, _ := s.Find("lab"); !ok || c.Project != "nimbai-lab" {
		t.Fatalf("by name: %+v", c)
	}
	if c, ok, _ := s.Find("acme-prod"); !ok || c.Name != "prod" {
		t.Fatalf("by project: %+v", c)
	}
	if err := s.Save(Connection{Name: "lab", Project: "nimbai-lab-2"}); err != nil {
		t.Fatal(err)
	}
	if cs, _ := s.List(); len(cs) != 2 {
		t.Fatalf("replace by name made %d entries", len(cs))
	}
	if err := s.Remove("prod"); err != nil {
		t.Fatal(err)
	}
	if err := s.Remove("prod"); err == nil {
		t.Fatal("removing twice")
	}
	fi, err := os.Stat(filepath.Join(dir, "gcp.json"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("file mode %v %v", fi.Mode(), err)
	}
}
