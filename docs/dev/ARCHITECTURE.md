# Nimbai internals

For whoever changes the code. The README is for users; this file is how the
pieces fit and which rules they keep.

## Shape

One Go binary. `nimbai` with no arguments starts the local web app on
`127.0.0.1:8765` and opens the browser; every other command (`scan`, `policy`,
`connect`, `monitor`, `demo`, …) is the same code without the browser.

```
main.go, serve.go, connect.go, monitor.go     commands and the wiring between packages
internal/
  aws/        read-only discovery: one file per service family, the API guard,
              policy generation, doctor (explains denials), cost
  awsauth/    connections: browser SSO (OIDC device flow), access keys, assumed
              roles with External ID, the CloudFormation role template
  awswatch/   the monitor's AWS collectors (alarms, Health, ECS, ELB, RDS, SQS, host checks over SSM)
  watch/      the cloud-agnostic monitor: tracker (hysteresis), incidents,
              budget for metered calls, alerts (what to tell people)
  engine/     the graph, findings, posture, pricing, owner notes, diff
  report/     the HTML report and the map (cytoscape)
  app/        the web app: HTTP API, Settings, monitors, notifications
  settings/   settings.json and the encrypted secret store
  notify/     webhook delivery (Slack/Discord-readable body, HMAC signature)
  sshx/       SSH with host-key pinning: Probe runs nothing, RunHostCheck runs only hostcheck.Script
  llm/, ai/   optional language model (local or remote), with masking
  history/    saved scans per account
  cleanup/, iac/, importer/, demo/
```

Only `aws/`, `awsauth/` and `awswatch/` know AWS. A second cloud is a sibling
of those three that produces the same `engine` graph and `watch` collectors.

## Rules that are not optional

- **Read-only.** `aws/guard.go` lets through only `Describe*`, `List*`, `Get*`
  and the few credential-flow calls; anything else fails before it is sent.
  Scans print how many calls were made and how many were blocked.
- **Loopback and a token.** The web app listens on loopback only, checks the
  Host header, wants the token cookie on every request and `X-Nimbai: 1` on
  writes. The page has a strict CSP: no inline scripts, ever.
  A non-loopback `--addr` is refused with the SSH-tunnel hint; real server
  mode is on the roadmap.
- **Secrets never come back.** Secrets are AES-256-GCM in `secrets.enc`; the key
  is `secret.key` or derived from `NIMBAI_PASSPHRASE` (PBKDF2-SHA256, 600k).
  `settings.json` holds only `secret:NAME` or `env:NAME` references. API answers
  say whether a secret is stored, never what it is.
- **Quiet by design.** The monitor shows only what is wrong. A problem needs
  several sightings to appear and several clean polls to go; silence from a
  failed collector is not recovery.

## The data directory (`~/.nimbai`, mode 0700, files 0600)

| File | What |
|---|---|
| `settings.json` | model, SSH, webhook settings; secret references only |
| `secrets.enc`, `secret.key` | the encrypted secrets and their key (no key file with a passphrase) |
| `connections.json`, `sso/NAME.json` | AWS connections; SSO sessions with refresh tokens |
| `history/ACCOUNT/…` | saved scans |
| `context.json` | owner notes (silence a known problem, name an owner) |
| `monitors.json` | monitors to restart with the app |
| `alerts.json` | problems already announced, so a restart does not repeat them |
| `serve.token`, `serve.addr` | the running app's token and address (`nimbai open` reads them) |

## Notifications

`watch.Alerter` decides; `app/alerts.go` delivers every 30 s.

- One message when a problem reaches the board, one when it has been gone for
  10 minutes (flapping is silent). Getting worse (warning → critical) is news.
- Standing (72 h+) and owner-silenced problems are still open: no "resolved".
- After a start nothing is called resolved for 20 minutes, while the monitor
  sees everything again.
- Quiet hours hold warnings (dropped if they clear by morning); critical goes out.
- More than three of a kind in one round become one summary message.
- A failed delivery is put back and tried next round; Settings shows the error.
- Demo monitors and monitors that failed to start are never announced.

## Testing

`make test` runs vet and all tests; nothing needs network or AWS. Fakes stand
in for OIDC, the SSO portal, STS, SSH servers and webhooks.

For the real thing there is a test account and a lab stack: see
[`scripts/lab/README.md`](../../scripts/lab/README.md). The account is on the
AWS free plan, whose SCP allows only eu-north-1 and blocks GuardDuty, Security
Hub, Savings Plans, Compute Optimizer and Trusted Advisor; `doctor` reports
those as organization-policy denials, and regions that are denied entirely are
folded into one line.

The browser flow is checked with Playwright driving Edge against a fresh
`HOME` (first run → Settings, theme, scan → map).

## Building and committing

Remotes, identity and the working rules are in [`CLAUDE.md`](../../CLAUDE.md);
setting up another machine is in [MACHINES.md](MACHINES.md).
