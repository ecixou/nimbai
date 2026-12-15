// Package notify sends events to a webhook. One JSON body serves the common
// receivers: Slack, Mattermost and Rocket.Chat read "text", Discord reads
// "content", anything else reads the structured fields. When a signing
// secret is set, the body is signed so the receiver can tell it came from
// this Nimbai.
package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Event is one notification.
type Event struct {
	Type     string    `json:"type"` // test | incident.opened | incident.resolved
	Time     time.Time `json:"time"`
	Account  string    `json:"account,omitempty"`
	Profile  string    `json:"profile,omitempty"`
	Severity string    `json:"severity,omitempty"`
	Title    string    `json:"title"`
	Resource string    `json:"resource,omitempty"`
	Region   string    `json:"region,omitempty"`
	Detail   string    `json:"detail,omitempty"`
	Link     string    `json:"link,omitempty"` // where to look next (the cloud console)
	// Key identifies the problem, the same in its opened and resolved events,
	// so a receiver can pair them (empty for a summary of several).
	Key   string    `json:"key,omitempty"`
	Since time.Time `json:"since,omitempty"`
}

type body struct {
	Event
	Source  string `json:"source"`
	Text    string `json:"text"`
	Content string `json:"content"`
}

// Text is the one-line form chat services show.
func (e Event) Text() string {
	var b strings.Builder
	b.WriteString("Nimbai")
	if e.Profile != "" || e.Account != "" {
		b.WriteString(" [" + strings.TrimSpace(e.Profile+" "+e.Account) + "]")
	}
	switch {
	case e.Type == "incident.resolved":
		b.WriteString(" RESOLVED")
	case e.Severity != "":
		b.WriteString(" " + strings.ToUpper(e.Severity))
	}
	b.WriteString(": " + e.Title)
	if e.Resource != "" {
		b.WriteString(" (" + e.Resource + ")")
	}
	if e.Detail != "" {
		b.WriteString(" - " + e.Detail)
	}
	if strings.HasPrefix(e.Link, "https://") {
		b.WriteString(" " + e.Link)
	}
	return b.String()
}

// CheckURL accepts http(s) addresses only. Plain http is allowed (a receiver
// on the local network) but the caller should say it is unencrypted.
func CheckURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, fmt.Errorf("the webhook address must start with https:// (or http://)")
	}
	if u.User != nil {
		return nil, fmt.Errorf("put credentials in the signing secret, not in the address")
	}
	return u, nil
}

// Sender posts events.
type Sender struct {
	Client *http.Client // nil: a client with a 10 s timeout
}

// Send posts one event. signingKey may be empty.
func (s Sender) Send(ctx context.Context, rawURL, signingKey string, e Event) error {
	u, err := CheckURL(rawURL)
	if err != nil {
		return err
	}
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	t := e.Text()
	b, _ := json.Marshal(body{Event: e, Source: "nimbai", Text: t, Content: t})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "nimbai-webhook/1")
	if signingKey != "" {
		ts := strconv.FormatInt(e.Time.Unix(), 10)
		req.Header.Set("X-Nimbai-Timestamp", ts)
		req.Header.Set("X-Nimbai-Signature", "sha256="+Sign(signingKey, ts, b))
	}
	c := s.Client
	if c == nil {
		c = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := c.Do(req)
	if err != nil {
		return fmt.Errorf("the webhook did not answer: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
		return fmt.Errorf("the webhook answered %s: %s", resp.Status, strings.TrimSpace(string(snippet)))
	}
	return nil
}

// Sign is the hex HMAC-SHA256 of "timestamp.body", as a receiver recomputes
// it to check X-Nimbai-Signature (the timestamp guards against replay).
func Sign(key, timestamp string, b []byte) string {
	m := hmac.New(sha256.New, []byte(key))
	m.Write([]byte(timestamp + "."))
	m.Write(b)
	return hex.EncodeToString(m.Sum(nil))
}
