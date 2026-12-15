// Package gcp reads a Google Cloud project: inventory, the map, findings.
// It talks to the REST APIs directly over one guarded HTTP transport, so
// there is a single place that decides what may leave the program.
package gcp

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// ErrBlocked is returned for any request the guard does not let through.
type ErrBlocked struct{ Method, URL string }

func (e *ErrBlocked) Error() string {
	return "blocked by the read-only guard: " + e.Method + " " + e.URL
}

// writeAllowed are the only non-GET requests: getting a token. Nothing in
// them changes the project.
func writeAllowed(r *http.Request) bool {
	if r.Method != http.MethodPost {
		return false
	}
	switch r.URL.Host {
	case "oauth2.googleapis.com":
		return r.URL.Path == "/token"
	case "iamcredentials.googleapis.com":
		return strings.HasSuffix(r.URL.Path, ":generateAccessToken")
	}
	return false
}

// Allowed says whether the guard lets a request through: reads (GET) to
// Google APIs, and the token requests above. Everything else, including any
// other host, is refused before it is sent.
func Allowed(r *http.Request) bool {
	if r.URL.Scheme != "https" || !strings.HasSuffix(r.URL.Host, ".googleapis.com") {
		return false
	}
	return r.Method == http.MethodGet || writeAllowed(r)
}

// Guard is the transport every GCP call goes through.
type Guard struct {
	Base http.RoundTripper
	Log  *APILog
}

func (g *Guard) RoundTrip(r *http.Request) (*http.Response, error) {
	if !Allowed(r) {
		g.Log.record(r, 0, true)
		return nil, &ErrBlocked{Method: r.Method, URL: r.URL.Host + r.URL.Path}
	}
	base := g.Base
	if base == nil {
		base = http.DefaultTransport
	}
	resp, err := base.RoundTrip(r)
	status := 0
	if resp != nil {
		status = resp.StatusCode
	}
	g.Log.record(r, status, false)
	return resp, err
}

// APILog counts calls and, with a writer, keeps one JSON line per call:
// method, host and path only (no query, no body, no token).
type APILog struct {
	mu      sync.Mutex
	w       io.Writer
	calls   int
	blocked int
	Profile string
}

func NewAPILog(w io.Writer, profile string) *APILog { return &APILog{w: w, Profile: profile} }

func (l *APILog) record(r *http.Request, status int, blocked bool) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if blocked {
		l.blocked++
	} else {
		l.calls++
	}
	if l.w == nil {
		return
	}
	b, _ := json.Marshal(map[string]any{
		"time": time.Now().UTC().Format(time.RFC3339Nano), "profile": l.Profile, "cloud": "gcp",
		"method": r.Method, "service": strings.TrimSuffix(r.URL.Host, ".googleapis.com"),
		"path": r.URL.Path, "status": status, "blocked": blocked,
	})
	fmt.Fprintf(l.w, "%s\n", b)
}

// Counts returns the calls made and the calls refused.
func (l *APILog) Counts() (int, int) {
	if l == nil {
		return 0, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.calls, l.blocked
}
