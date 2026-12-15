package main

import (
	"testing"

	"nimbai/internal/gcp"
	"nimbai/internal/settings"
)

func TestGCPAppListsLoginsAndRemoveForgetsTheKey(t *testing.T) {
	dir := t.TempDir()
	g := gcpApp{base: dir}
	st := settings.NewStore(dir)
	if err := st.SetSecret(gcpKeySecret("k"), `{"type":"service_account"}`); err != nil {
		t.Fatal(err)
	}
	cs := gcp.NewConnections(dir)
	for _, c := range []gcp.Connection{
		{Name: "k", Project: "proj-one", Credentials: "secret:" + gcpKeySecret("k")},
		{Name: "g", Project: "proj-two", ActAs: "r@proj-two.iam.gserviceaccount.com"},
		{Name: "f", Project: "proj-three", Credentials: "/keys/x.json"},
	} {
		if err := cs.Save(c); err != nil {
			t.Fatal(err)
		}
	}
	list, err := g.List()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"k": "key", "g": "gcloud", "f": "file"}
	for _, c := range list {
		if c.Login != want[c.Name] {
			t.Errorf("%s: login %q, want %q", c.Name, c.Login, want[c.Name])
		}
	}
	// the stored key is read back for a scan, and goes with the connection
	if b, err := gcpCredentials(dir, "secret:"+gcpKeySecret("k")); err != nil || string(b) != `{"type":"service_account"}` {
		t.Fatalf("credentials: %q %v", b, err)
	}
	if err := g.Remove("k"); err != nil {
		t.Fatal(err)
	}
	if st.HasSecret(gcpKeySecret("k")) {
		t.Fatal("the key stayed after the connection was removed")
	}
	if _, ok, _ := cs.Find("k"); ok {
		t.Fatal("connection stayed")
	}
}
