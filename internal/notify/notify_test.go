package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSendIsReadableByChatServicesAndSigned(t *testing.T) {
	var got map[string]any
	var sig, ts string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &got)
		sig, ts = r.Header.Get("X-Nimbai-Signature"), r.Header.Get("X-Nimbai-Timestamp")
		if want := "sha256=" + Sign("k3y", ts, b); sig != want {
			t.Errorf("signature %q, want %q", sig, want)
		}
	}))
	defer srv.Close()
	e := Event{Type: "incident.opened", Profile: "lab", Account: "123456789012", Severity: "critical", Title: "RDS instance unavailable", Resource: "orders-db"}
	if err := (Sender{}).Send(context.Background(), srv.URL, "k3y", e); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"text", "content"} {
		if s, _ := got[k].(string); !strings.Contains(s, "CRITICAL: RDS instance unavailable (orders-db)") {
			t.Errorf("%s = %q", k, s)
		}
	}
	if got["type"] != "incident.opened" || got["source"] != "nimbai" || got["time"] == "" {
		t.Errorf("%v", got)
	}
}

func TestSendReportsTheReceiversAnswer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Nimbai-Signature") != "" {
			t.Error("signed without a key")
		}
		http.Error(w, "invalid_token", http.StatusForbidden)
	}))
	defer srv.Close()
	err := (Sender{}).Send(context.Background(), srv.URL, "", Event{Type: "test", Title: "t"})
	if err == nil || !strings.Contains(err.Error(), "403") || !strings.Contains(err.Error(), "invalid_token") {
		t.Fatalf("err = %v", err)
	}
}

func TestResolvedText(t *testing.T) {
	e := Event{Type: "incident.resolved", Severity: "warn", Title: "CPU high, lasted 25m", Resource: "web-1", Link: "https://console.aws.amazon.com/ec2/"}
	if got := e.Text(); got != "Nimbai RESOLVED: CPU high, lasted 25m (web-1) https://console.aws.amazon.com/ec2/" {
		t.Errorf("%q", got)
	}
	e.Link = "javascript:alert(1)"
	if strings.Contains(e.Text(), "javascript") {
		t.Error("a non-https link is in the text")
	}
}

func TestCheckURL(t *testing.T) {
	for _, u := range []string{"https://hooks.slack.com/services/T/B/X", "http://10.0.0.5:8080/hook"} {
		if _, err := CheckURL(u); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
	for _, u := range []string{"", "ftp://x", "file:///etc/passwd", "https://user:pw@example.com/", "hooks.slack.com/x"} {
		if _, err := CheckURL(u); err == nil {
			t.Errorf("accepted %q", u)
		}
	}
}
