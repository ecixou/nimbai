package app

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"nimbai/internal/awsauth"
	"nimbai/internal/gcp"
)

func TestQuickStartLineBecomesConnections(t *testing.T) {
	fc, _, call := newConnServer(t)
	for _, bad := range []string{"", "hello", awsauth.CodePrefix + "!!!", awsauth.CodePrefix + base64.StdEncoding.EncodeToString([]byte(`{"account":"1"}`))} {
		if code, _ := call("POST", "/api/quickstart/connect", toJSON(map[string]string{"code": bad})); code != 400 {
			t.Errorf("%q accepted: %d", bad, code)
		}
	}
	q := awsauth.QuickCode{Account: "111122223333", Region: "eu-north-1", Role: "arn:aws:iam::111122223333:role/nimbai-readonly-Role-ABC",
		Ext: "nimbai-abc", KeyID: "AKIANEW0000000000000", Secret: "sec/ret+KEY="}
	b, _ := json.Marshal(q)
	enc := base64.StdEncoding.EncodeToString(b)
	// a terminal may wrap the line: spaces and line breaks inside are dropped
	pasted := awsauth.CodePrefix + enc[:20] + "\n  " + enc[20:]
	code, m := call("POST", "/api/quickstart/connect", toJSON(map[string]string{"code": pasted}))
	if code != 200 || m["ok"] != true || m["name"] != "aws-111122223333" {
		t.Fatalf("aws: %d %v", code, m)
	}
	if strings.Contains(toJSON(m), "sec/ret") {
		t.Fatal("the secret came back")
	}
	role, ok, _ := fc.Get("aws-111122223333")
	key, ok2, _ := fc.Get("aws-111122223333-key")
	if !ok || !ok2 || role.Source != key.Name || role.ExternalID != "nimbai-abc" || key.AccessKeyID != q.KeyID || key.SecretRef == "" {
		t.Fatalf("saved: %+v / %+v", role, key)
	}
}

func TestQuickStartGoogleLine(t *testing.T) {
	g := &fakeGCP{}
	ts := newGCPServer(t, g, Hooks{})
	key := `{"type":"service_account","client_email":"nimbai-reader@my-project-1.iam.gserviceaccount.com","private_key":"K"}`
	b, _ := json.Marshal(map[string]any{"project": "my-project-1", "key": json.RawMessage(key)})
	body := toJSON(map[string]string{"code": gcp.CodePrefix + base64.StdEncoding.EncodeToString(b)})
	r := do(t, ts, "POST", "/api/quickstart/connect", body, nil)
	if r.StatusCode != 200 || len(g.conns) != 1 || g.conns[0].Project != "my-project-1" || g.conns[0].Login != "key" || g.key != key {
		t.Fatalf("%d %+v key %q", r.StatusCode, g.conns, g.key)
	}
	// both blocks come from the server
	r = do(t, ts, "GET", "/api/quickstart?project=my-project-1", "", nil)
	var q map[string]string
	_ = json.NewDecoder(r.Body).Decode(&q)
	if !strings.Contains(q["gcp"], "bash nimbai-access.sh my-project-1") || q["aws_error"] == "" {
		t.Fatalf("quickstart: %v", q)
	}
}
