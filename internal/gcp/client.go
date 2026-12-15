package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// Client makes read calls to Google APIs as one identity.
type Client struct {
	hc      *http.Client
	tok     TokenSource
	ID      Identity
	Log     *APILog
	BaseURL func(service string) string // tests point services at a fake
}

// NewHTTP returns the guarded HTTP client that tokens and calls must share.
func NewHTTP(log *APILog, base http.RoundTripper) *http.Client {
	return &http.Client{Transport: &Guard{Base: base, Log: log}}
}

func NewClient(hc *http.Client, ts TokenSource, id Identity, log *APILog) *Client {
	return &Client{hc: hc, tok: ts, ID: id, Log: log}
}

func (c *Client) url(service, path string) string {
	if c.BaseURL != nil {
		return c.BaseURL(service) + path
	}
	return "https://" + service + ".googleapis.com" + path
}

// APIError is a Google API error with the parts a person can act on.
type APIError struct {
	Code    int
	Status  string // PERMISSION_DENIED, NOT_FOUND, ...
	Reason  string // SERVICE_DISABLED, IAM_PERMISSION_DENIED, ...
	Service string // the API it is about, from the error details
	Message string
}

func (e *APIError) Error() string {
	s := fmt.Sprintf("%d %s", e.Code, e.Status)
	if e.Reason != "" {
		s += " (" + e.Reason + ")"
	}
	if e.Message != "" {
		s += ": " + firstLine(e.Message)
	}
	return s
}

func firstLine(s string) string {
	s, _, _ = strings.Cut(s, "\n")
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
}

func apiError(code int, body []byte) *APIError {
	var e struct {
		Error struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
			Status  string `json:"status"`
			Details []struct {
				Type     string            `json:"@type"`
				Reason   string            `json:"reason"`
				Metadata map[string]string `json:"metadata"`
			} `json:"details"`
		} `json:"error"`
	}
	_ = json.Unmarshal(body, &e)
	out := &APIError{Code: code, Status: e.Error.Status, Message: e.Error.Message}
	for _, d := range e.Error.Details {
		if strings.HasSuffix(d.Type, "google.rpc.ErrorInfo") {
			out.Reason = d.Reason
			out.Service = d.Metadata["service"]
		}
	}
	if out.Message == "" {
		out.Message = strings.TrimSpace(string(body))
	}
	return out
}

// ServiceDisabled says whether err is "this API is not enabled in the project".
func ServiceDisabled(err error) (string, bool) {
	var e *APIError
	if errors.As(err, &e) && (e.Reason == "SERVICE_DISABLED" || strings.Contains(e.Message, "has not been used in project")) {
		return e.Service, true
	}
	return "", false
}

// Denied says whether err is a missing permission.
func Denied(err error) bool {
	var e *APIError
	return errors.As(err, &e) && e.Code == 403 && e.Reason != "SERVICE_DISABLED"
}

// Check gets a token once, so a login problem is one clear error before any
// scanning starts.
func (c *Client) Check(ctx context.Context) error {
	_, err := c.tok.Token(ctx)
	if err == nil {
		return nil
	}
	var e *APIError
	if errors.As(err, &e) && strings.Contains(e.Message, "iam.serviceAccounts.getAccessToken") {
		return fmt.Errorf("you may not act as %s (yet): it needs the Service Account Token Creator role for your login; a new grant takes a few minutes to apply", c.ID.Email)
	}
	return err
}

// Describe turns an error into one line with what to do about it.
func Describe(err error, project string) string {
	if svc, ok := ServiceDisabled(err); ok {
		if svc == "" {
			svc = "the API"
		}
		return fmt.Sprintf("%s is not enabled in %s (gcloud services enable %s --project %s)", svc, project, svc, project)
	}
	var b *ErrBlocked
	if errors.As(err, &b) {
		return b.Error()
	}
	if Denied(err) {
		return "access denied: " + err.Error()
	}
	return err.Error()
}

// get reads one JSON answer.
func (c *Client) get(ctx context.Context, service, path string, q url.Values, out any) error {
	u := c.url(service, path)
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	tok, err := c.tok.Token(ctx)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	if c.ID.QuotaProject != "" {
		req.Header.Set("X-Goog-User-Project", c.ID.QuotaProject)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != 200 {
		return apiError(resp.StatusCode, b)
	}
	return json.Unmarshal(b, out)
}

// pages calls get until there is no nextPageToken.
func (c *Client) pages(ctx context.Context, service, path string, q url.Values, each func(raw json.RawMessage) error) error {
	if q == nil {
		q = url.Values{}
	}
	for i := 0; i < 1000; i++ {
		var page json.RawMessage
		if err := c.get(ctx, service, path, q, &page); err != nil {
			return err
		}
		if err := each(page); err != nil {
			return err
		}
		var next struct {
			Token string `json:"nextPageToken"`
		}
		_ = json.Unmarshal(page, &next)
		if next.Token == "" {
			return nil
		}
		q.Set("pageToken", next.Token)
	}
	return errors.New("too many pages")
}
