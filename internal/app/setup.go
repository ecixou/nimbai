package app

import (
	"context"
	"net/http"
	"strings"
	"time"

	"nimbai/internal/notify"
	"nimbai/internal/settings"
	"nimbai/internal/sshx"
	"nimbai/internal/watch"
)

// The first-run setup: AWS access, the language model, SSH and a webhook,
// each with a test. Secrets entered here go to the encrypted store; the
// answers never repeat them, they only say whether one is stored.

const (
	sshKeySecret     = "ssh-key"
	webhookURLSecret = "webhook-url"
	webhookSigSecret = "webhook-signing"
)

type setupView struct {
	Done        bool        `json:"done"`
	Profiles    []string    `json:"profiles"` // everything a scan can use
	LLM         llmView     `json:"llm"`
	SSH         sshView     `json:"ssh"`
	Webhook     webhookView `json:"webhook"`
	SecretsMode string      `json:"secrets_mode"` // keyfile | passphrase | ""
}

type sshView struct {
	Host        string `json:"host,omitempty"`
	Port        int    `json:"port,omitempty"`
	User        string `json:"user,omitempty"`
	Bastion     bool   `json:"bastion,omitempty"`
	HasKey      bool   `json:"has_key"`
	Fingerprint string `json:"fingerprint,omitempty"` // of the pinned server key
}

type webhookView struct {
	Host        string    `json:"host,omitempty"`
	HasURL      bool      `json:"has_url"`
	HasSigning  bool      `json:"has_signing"`
	MinSeverity string    `json:"min_severity,omitempty"`
	QuietFrom   string    `json:"quiet_from,omitempty"`
	QuietTo     string    `json:"quiet_to,omitempty"`
	LastSent    time.Time `json:"last_sent,omitempty"`
	LastError   string    `json:"last_error,omitempty"`
	Open        int       `json:"open"` // problems announced and not yet resolved
}

func (s *Server) setupView() setupView {
	st, _ := s.cfg.Store.Load()
	v := setupView{Done: st.SetupDone, LLM: s.llmView(), SecretsMode: s.cfg.Store.SecretsMode()}
	if s.cfg.Hooks.Profiles != nil {
		v.Profiles, _ = s.cfg.Hooks.Profiles()
	}
	v.SSH = sshView{Host: st.SSH.Host, Port: st.SSH.Port, User: st.SSH.User, Bastion: st.SSH.Bastion, HasKey: s.cfg.Store.HasSecret(sshKeySecret)}
	if st.SSH.HostKey != "" {
		v.SSH.Fingerprint = fingerprint(st.SSH.HostKey)
	}
	v.Webhook = webhookView{Host: st.Webhook.Host, HasURL: s.cfg.Store.HasSecret(webhookURLSecret), HasSigning: s.cfg.Store.HasSecret(webhookSigSecret),
		MinSeverity: st.Webhook.MinSeverity, QuietFrom: st.Webhook.QuietFrom, QuietTo: st.Webhook.QuietTo}
	v.Webhook.LastSent, v.Webhook.LastError, v.Webhook.Open = s.alertStatus()
	return v
}

// NeedsSetup is true on a first run: setup not finished and nothing to scan.
func (s *Server) NeedsSetup() bool {
	v := s.setupView()
	return !v.Done && len(v.Profiles) == 0 && len(s.gcpList()) == 0
}

func (s *Server) getSetup(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.setupView())
}

func (s *Server) setupDone(w http.ResponseWriter, r *http.Request) {
	var q struct {
		Done bool `json:"done"`
	}
	if err := readJSON(r, &q); err != nil {
		fail(w, 400, "bad request")
		return
	}
	st, err := s.cfg.Store.Load()
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	st.SetupDone = q.Done
	if err := s.cfg.Store.Save(st); err != nil {
		fail(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, s.setupView())
}

// testAccess checks any profile or connection by name.
func (s *Server) testAccess(w http.ResponseWriter, r *http.Request) {
	var q struct {
		Name string `json:"name"`
	}
	if err := readJSON(r, &q); err != nil || q.Name == "" || !safeProfile.MatchString(q.Name) || strings.Contains(q.Name, ",") {
		fail(w, 400, "choose a profile or connection")
		return
	}
	if s.cfg.Hooks.TestAccess == nil {
		fail(w, 501, "not available")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	acct, arn, err := s.cfg.Hooks.TestAccess(ctx, q.Name)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]string{"account": acct, "arn": arn})
}

type sshReq struct {
	Host    string `json:"host"`
	Port    int    `json:"port"`
	User    string `json:"user"`
	Bastion bool   `json:"bastion"`
	Key     string `json:"key"` // a new private key; empty keeps the stored one
	Clear   bool   `json:"clear"`
}

func (s *Server) putSSH(w http.ResponseWriter, r *http.Request) {
	var q sshReq
	if err := readJSON(r, &q); err != nil {
		fail(w, 400, "bad request")
		return
	}
	st, err := s.cfg.Store.Load()
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	if q.Clear {
		st.SSH = settings.SSH{}
		_ = s.cfg.Store.SetSecret(sshKeySecret, "")
	} else {
		c := sshx.Config{Host: strings.TrimSpace(q.Host), Port: q.Port, User: strings.TrimSpace(q.User), Key: []byte("x")}
		if err := c.Validate(); err != nil {
			fail(w, 400, err.Error())
			return
		}
		if q.Key != "" {
			if _, err := sshx.ParseKey([]byte(q.Key)); err != nil {
				fail(w, 400, err.Error())
				return
			}
			if err := s.cfg.Store.SetSecret(sshKeySecret, strings.TrimSpace(q.Key)+"\n"); err != nil {
				fail(w, 500, err.Error())
				return
			}
		}
		if !s.cfg.Store.HasSecret(sshKeySecret) {
			fail(w, 400, "a private key is needed")
			return
		}
		// another machine: the key seen before no longer applies (the keys of
		// instances behind a jump host stay: they are the same machines)
		if c.Host != st.SSH.Host || c.Port != st.SSH.Port {
			st.SSH.HostKey = ""
		}
		st.SSH.Host, st.SSH.Port, st.SSH.User, st.SSH.Bastion = c.Host, c.Port, c.User, q.Bastion
		st.SSH.KeyRef = "secret:" + sshKeySecret
	}
	if err := s.cfg.Store.Save(st); err != nil {
		fail(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, s.setupView().SSH)
}

// testSSH connects with the stored settings. On first contact the server's
// key is pinned; later a different key is refused.
func (s *Server) testSSH(w http.ResponseWriter, r *http.Request) {
	var q struct {
		Forget bool `json:"forget_host_key"`
	}
	_ = readJSON(r, &q)
	st, err := s.cfg.Store.Load()
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	if st.SSH.Host == "" {
		fail(w, 400, "save the SSH settings first")
		return
	}
	key, err := s.cfg.Store.Resolve(st.SSH.KeyRef)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	if q.Forget {
		st.SSH.HostKey = ""
	}
	probe := s.cfg.SSHProbe
	if probe == nil {
		probe = sshx.Probe
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	res, err := probe(ctx, sshx.Config{Host: st.SSH.Host, Port: st.SSH.Port, User: st.SSH.User, Key: []byte(key), HostKey: st.SSH.HostKey})
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	if res.FirstSeen || q.Forget {
		st.SSH.HostKey = res.HostKey
		if err := s.cfg.Store.Save(st); err != nil {
			fail(w, 500, err.Error())
			return
		}
	}
	writeJSON(w, 200, res)
}

type webhookReq struct {
	URL     string `json:"url"`     // empty keeps the stored one
	Signing string `json:"signing"` // empty keeps the stored one
	Clear   bool   `json:"clear"`
	// what to send; these are replaced on every save
	MinSeverity string `json:"min_severity"` // "" | crit
	QuietFrom   string `json:"quiet_from"`
	QuietTo     string `json:"quiet_to"`
}

func (s *Server) putWebhook(w http.ResponseWriter, r *http.Request) {
	var q webhookReq
	if err := readJSON(r, &q); err != nil {
		fail(w, 400, "bad request")
		return
	}
	st, err := s.cfg.Store.Load()
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	if q.Clear {
		st.Webhook = settings.Webhook{}
		_ = s.cfg.Store.SetSecret(webhookURLSecret, "")
		_ = s.cfg.Store.SetSecret(webhookSigSecret, "")
	} else {
		if q.MinSeverity != "" && q.MinSeverity != string(watch.SevCrit) {
			fail(w, 400, "send everything, or critical problems only")
			return
		}
		q.QuietFrom, q.QuietTo = strings.TrimSpace(q.QuietFrom), strings.TrimSpace(q.QuietTo)
		if (q.QuietFrom == "") != (q.QuietTo == "") {
			fail(w, 400, "quiet hours need both a start and an end")
			return
		}
		for _, c := range []string{q.QuietFrom, q.QuietTo} {
			if _, err := watch.ParseClock(c); c != "" && err != nil {
				fail(w, 400, err.Error())
				return
			}
		}
		st.Webhook.MinSeverity, st.Webhook.QuietFrom, st.Webhook.QuietTo = q.MinSeverity, q.QuietFrom, q.QuietTo
		if q.URL != "" {
			u, err := notify.CheckURL(q.URL)
			if err != nil {
				fail(w, 400, err.Error())
				return
			}
			if err := s.cfg.Store.SetSecret(webhookURLSecret, u.String()); err != nil {
				fail(w, 500, err.Error())
				return
			}
			st.Webhook.URLRef, st.Webhook.Host = "secret:"+webhookURLSecret, u.Scheme+"://"+u.Host
		}
		if q.Signing != "" {
			if err := s.cfg.Store.SetSecret(webhookSigSecret, strings.TrimSpace(q.Signing)); err != nil {
				fail(w, 500, err.Error())
				return
			}
			st.Webhook.SigningRef = "secret:" + webhookSigSecret
		}
		if st.Webhook.URLRef == "" {
			fail(w, 400, "enter the webhook address")
			return
		}
	}
	if err := s.cfg.Store.Save(st); err != nil {
		fail(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, s.setupView().Webhook)
}

func (s *Server) testWebhook(w http.ResponseWriter, r *http.Request) {
	st, err := s.cfg.Store.Load()
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	if st.Webhook.URLRef == "" {
		fail(w, 400, "save the webhook address first")
		return
	}
	u, err := s.cfg.Store.Resolve(st.Webhook.URLRef)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	sig := ""
	if st.Webhook.SigningRef != "" {
		if sig, err = s.cfg.Store.Resolve(st.Webhook.SigningRef); err != nil {
			fail(w, 400, err.Error())
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	e := notify.Event{Type: "test", Title: "test message: notifications from Nimbai reach this place"}
	if err := (notify.Sender{}).Send(ctx, u, sig, e); err != nil {
		fail(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]string{"sent": e.Text()})
}

func fingerprint(authorizedKey string) string {
	return sshx.Fingerprint(authorizedKey)
}
