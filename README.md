# Nimbai

**See what runs in your cloud, what it costs and what is wrong, without giving
anything the right to change it.** Nimbai is a read-only map, audit and live
problem monitor for **AWS** and **Google Cloud**. It runs on your own computer,
in your browser.

![The map of an account, with its findings (example data)](docs/img/guide/04-map.png)

## Start in three steps

1. **Download** Nimbai for your system from
   [Releases](https://github.com/ecixou/nimbai/releases/latest) (Windows, macOS,
   Linux), unpack it and start it. It opens in your browser and puts a Nimbai
   icon in your menu and on your desktop for next time.
2. **Quick start**: copy one block, paste it into your cloud's own terminal in
   the browser (AWS CloudShell or Google Cloud Shell). It makes an access that
   can only read, and prints one line.
3. **Paste that line into Nimbai**, press Connect, then Scan. The map opens.

No AWS CLI, no gcloud, no keys to make by hand. The picture guide shows every
step: **[Nimbai in pictures](docs/GUIDE.md)**.

> The downloads are not signed yet. Windows may say "Windows protected your
> PC": choose *More info*, then *Run anyway*. On macOS, open it once with
> right-click, *Open* (or allow it under System Settings, Privacy & Security).

## Why it is safe to try

* **It can only read.** Every call is checked in code before it leaves your
  computer: on AWS only Describe, List and Get calls can run, on Google Cloud
  only reads. The access the Quick start makes is read-only as well, so even
  a bug could not change anything.
* **Nothing leaves your computer** except those calls to your own cloud. Keys
  are kept encrypted on your machine. The AI explanation is optional and shows
  you exactly what would be sent before anything is.
* **Easy to undo.** The Quick start block ends with the one command that
  removes everything it made.

## What you get

| | |
|---|---|
| ![Quick start](docs/img/guide/01-quick-start.png) | ![A finding on the map](docs/img/guide/06-finding.png) |
| Quick start: one block in your cloud's terminal, one line back. | A finding: what it is, what to do, what it affects. |
| ![Problem Monitor](docs/img/guide/07-problems.png) | ![The client document](docs/img/guide/13-audit.png) |
| Problem Monitor: only what is wrong right now. | A report to hand to the owner of the account. |

All screenshots use the built-in example (`nimbai demo`), not a real account.

> **Status: early.** Exercised on real AWS and Google Cloud accounts and on
> synthetic data, not on a wide range of setups yet. Expect false positives on
> setups it has not seen, and please [report them](../../issues): every one
> becomes a test. Read-only access is enforced in code and tested, so the risk
> is a wrong finding, not a changed account.

> **Want it done for you?** A fixed-price audit of your cloud, read-only
> access, written report in 5-7 working days: [ecix.ee/audit](https://ecix.ee/audit/).
> See also [aiheal](https://github.com/ecixou/aiheal) — open-source self-healing CI with AI triage and a human approval gate, built by [ECIX](https://ecix.ee/).

## For the terminal

```
nimbai                          # the app in your browser (the same as the icon)
nimbai demo --out demo          # a finished example, no cloud needed
nimbai scan --profile prod      # scan one AWS account from the terminal
nimbai scan --gcp lab           # scan a saved Google Cloud connection
nimbai audit --profile prod --client "ACME" --out acme/   # client-ready pack
nimbai shortcut --remove        # take the menu and desktop icon away
```

It looks at an account in three layers and joins them: **infrastructure**
(what exists, how it is connected, who owns it, whether it is in Terraform or
CloudFormation), **cost** (what each part really costs, taken from the bill
and not from a price list) and **security** (a thin layer of own checks plus
whatever AWS Security Hub, Trusted Advisor and Prowler already found). A
language model can then explain the result; it never produces numbers.

## Problem Monitor (live)

A screen for a second monitor that shows **only what is wrong, right now**:
nothing healthy is drawn, so an empty screen means quiet. Open it from the app
(the `Problems` tab, with a count badge visible from every tab) or at `/live` for a second screen; `nimbai serve --monitor PROFILE` starts it
at once, and `--demo-live` shows scripted example problems without AWS.

![Problems: incidents with the metric that caused them, what changed, and what is connected](docs/img/guide/07-problems.png)

It asks AWS cheap, read-only questions every 30-60 seconds: CloudWatch alarms
in ALARM, ECS services below their desired count or with a failed deployment
(with why tasks stopped), unhealthy load-balancer targets, RDS/Aurora in a
broken state, dead-letter queues that are not empty, and open AWS Health
issues. A problem has to persist for a few polls before it is shown, and it
needs a few clean polls to clear, so it does not flicker. Alarms that only
drive Auto Scaling are ignored (on a busy account they outnumber real alarms a
hundred to one), and problems that have stood for days, or dead-letter queues
that are not growing, are listed under "standing" instead of drawn as fires. Problems that touch
each other are grouped into one incident, with what they are connected to
(from your last scan), the owner and the cost.

* Everything it calls is free. Metered CloudWatch metric calls (coming) have a
  hard budget of $0.50 a day, shown on the screen, and polling slows down
  instead of overspending.
* It is not an APM: it sees AWS infrastructure state, not what happens inside
  your applications. For the disk and memory of EC2 instances, see
  [Inside servers](#inside-servers).
* If it cannot see (expired credentials, an API that does not answer) it says
  so in red, instead of showing a calm screen.
* An owner note silences a live problem only if it names a rule starting with
  `live.`, for example `{"match": {"name": "orders-*", "rule": "live.rds.bad-status"},
  "note": "failover drill", "until": "2026-11-01"}`.
* `nimbai policy --watch` prints the extra read-only permissions it needs.

### Notifications

With a webhook in Setup, Notifications (Slack, Mattermost, Discord or your own receiver),
each problem on the board is posted **once** when it appears and once when it
has stayed away for ten minutes; a problem that flaps in between says nothing.
You can send only critical problems, and set quiet hours in which warnings wait
for the morning (and are dropped if they clear by then) while critical ones go
out at once. Many problems at once arrive as one summary. Standing and
owner-silenced problems are never announced as resolved. The messages carry
`type` (`incident.opened` / `incident.resolved`), `key`, `severity`, `resource`
and `link`; with a signing secret, `X-Nimbai-Signature` is
`sha256=HMAC(secret, timestamp + "." + body)` and the timestamp comes in
`X-Nimbai-Timestamp`.

## Inside servers

`nimbai scan --host-checks` also looks inside running Linux instances: disks
and inodes filling up, memory running out, processes killed for lack of
memory, overload, failed systemd services, a burst of errors in the system log,
and updates waiting for a reboot. What it finds becomes findings on the
instance. On the map, the instance's panel lists them under Problems, with an
"Inside the server" summary (disks, memory, load, failed services, uptime).

The monitor runs the same check every five minutes, so a disk filling up or a
service that died shows on the Problems screen without a new scan. It needs no
switch: once the access stack has the document, the monitor uses it. Without
the document it sets the source aside and does not call itself blind.

It works through SSM Run Command, so it needs no open port, key or password.
The instance only needs the SSM agent and an instance role that lets SSM in,
which is the default on Amazon Linux and Ubuntu AMIs with
`AmazonSSMManagedInstanceCore`. Running a command on someone's machines is not
something to take lightly, so it is fenced off three times:

1. **A fixed script.** Every line of what runs is in
   [`internal/hostcheck`](internal/hostcheck/hostcheck.go). It reads `/proc`, `df`,
   `systemctl list-units` and `journalctl`, writes nothing, and takes no input.
2. **The client's own document.** The access stack (`nimbai connect template
   --host-checks`, or `nimbai connect cloudshell --host-checks`) creates the
   SSM document `NimbaiHostChecks` holding that script. The role may run that
   document and no other. It cannot use `AWS-RunShellScript`, start a session
   or pass parameters.
3. **The guard.** Nimbai refuses to send any other document, parameters, other
   versions, targets by tag, or output to S3 or CloudWatch, before the call
   leaves the machine.

It is off unless asked for, and each run shows in the client's SSM command
history as "Nimbai read-only host check". SSM documents are regional, so the
document exists where the stack was deployed. In other regions the scan says
it could not check.

### Over SSH

Servers SSM does not reach (no agent, no instance role) can be checked over
SSH. Enter it in Setup → AWS → Inside servers over SSH: either one server, which Nimbai matches to its
instance by address, or a bastion, through which Nimbai reaches every such
instance at its private address as the same user with the same key. The scan
(`--host-checks`) and the monitor both use it, after SSM. The fences:

1. **The same fixed script**, sent to `sh -s` on stdin. The SSH code has no way
   to run anything else: there is no "run this command" function in it.
2. **Pinned server keys.** Each server's key, and the bastion's, is remembered
   on first contact. A server that later shows another key is refused, and the
   map and the monitor say so. Nothing runs on the bastion itself.
3. **A key made for Nimbai**, kept in the secret store, without a passphrase,
   for a separate user that needs no sudo. Without access to the system
   journal that one section reads "could not read"; the rest works.

## Install

Download a binary for Linux or macOS from the [Releases page](../../releases)
(checksums in `SHA256SUMS`), or build it from source (next section).

## Build

```
make build            # CGO_ENABLED=0 go build -trimpath -o nimbai .
make test
VERSION=1.0.0 make release     # linux/macOS amd64+arm64 tarballs and SHA256SUMS in dist/
```

Pure Go, one static binary, no runtime dependencies.

## Connecting to AWS

Any profile in `~/.aws/config` works as it is (`--profile NAME`, or the list in
the web app). Without the AWS CLI, or for someone else's account, Nimbai keeps
its own **connections**; a connection name is used exactly like a profile name.

```
# browser sign-in to IAM Identity Center (SSO). Approve on any device, so it
# also works on a server without a browser. Renews itself for weeks.
nimbai connect sso work --start-url https://my-org.awsapps.com/start --sso-region eu-north-1

# a client's account: print a CloudFormation template for a read-only role
# that only your account may assume, with a fresh external ID ...
nimbai connect template --out nimbai-role.json
# ... they create the stack and send back the RoleArn output
nimbai connect role acme --role-arn arn:aws:iam::123456789012:role/... --external-id nimbai-...

# an IAM user's access key (least preferred: it never expires). The secret is
# asked for without echo, or read from standard input.
nimbai connect keys lab --access-key-id AKIA...

nimbai connect list            # connections and CLI profiles, and which need a sign-in
nimbai connect test acme       # who these credentials are (sts:GetCallerIdentity)
nimbai scan --profile acme
```

A role can be assumed with a CLI profile, another connection (`--source`) or
the default credential chain. Secrets never go into `connections.json`: an
access key's secret part is in the encrypted `~/.nimbai/secrets.enc` and an SSO session in
`~/.nimbai/sso/NAME.json`, both mode 0600. The sign-in talks to the Identity
Center endpoints, not to the audited account.

## Google Cloud (early)

```sh
gcloud auth application-default login        # your own Google login, once
nimbai connect gcp lab --project PROJECT_ID --as nimbai-reader@PROJECT_ID.iam.gserviceaccount.com
nimbai scan --gcp lab
```

`connect gcp` tests the access and saves it in `~/.nimbai/gcp.json` (no
secrets in it); `--gcp` also takes a project ID with `--gcp-as` directly.

Nimbai acts as a service account that has only viewer roles, using your own
login: no key is ever made or stored. It reads the whole project in one call
to Cloud Asset Inventory, then the Compute details (networks, disks,
addresses, firewall rules). Scans go into the same history, diff, report and
map as AWS; resource types use the Terraform names (`google_compute_instance`).
Only reads leave the program: every request goes through one transport that
lets through GET and the token exchange, nothing else.

`scripts/lab/gcp/nimbai-lab-gcp.sh up` in Cloud Shell makes the reader account
(and lets you act as it) plus a small lab to find things in; `down` removes
the lab. Checks so far:

- Network: SSH/RDP open to the internet, the default network.
- Access: anything open to `allUsers`/`allAuthenticatedUsers` (public
  buckets), Editor on the project (the default service account above all),
  service accounts as Owner, project-wide rights to act as any service
  account, user-managed service account keys (older than 90 days: high).
- VMs on the default service account with full API access.
- Cloud SQL: open to 0.0.0.0/0, public address without SSL, no backups, no
  deletion protection. GKE: public control plane, legacy ABAC, nodes on the
  default account, no release channel. These are read only when the
  inventory lists such resources.
- Money: unattached disks, unused static IPs, list-price estimates, and
  Google's own Recommender advice (idle VMs, disks and addresses, machine
  sizes) with the saving per month.

The Problem Monitor watches a project too (`nimbai serve --monitor gcp:lab`):
VMs that stopped or vanished, CPU above 90% for 15 minutes, disk and memory
from the Ops Agent (nothing is run on the machine), uptime checks failing
from most locations, Google incidents that touch the project (Personalized
Service Health), Cloud SQL not runnable or its disk full, Pub/Sub messages
waiting over an hour. Every call is a free read. A source the project does
not use (no agent, no uptime checks) is "not available", not blindness.

In the app: Setup, Google Cloud. Use your gcloud login (Nimbai acts as a
read-only service account; the page gives a Cloud Shell block that makes one),
or paste a service account key, which is kept encrypted. The project is then
in the list under Scan next to the AWS accounts, and the Problem Monitor can
watch it once it has been scanned.

Not yet: billing.

## Commands

| Command | What it does |
|---|---|
| `nimbai` (or `serve`) | The app on `127.0.0.1:8765`, opened in the browser. The menu on the left: Setup (AWS with SSH, Google Cloud, AI model, notifications, exceptions; each with a test), then Scan, Map, Problems, Report, AI analysis. A first run opens Setup. Then: pick an account or project, scan, and the map opens. Day/night colours in the header. Started twice, it opens the running one. |
| `open [--print]` | Open the running app in a browser on this machine (or print the one-time link, for a browser at the other end of an SSH tunnel). |
| `shortcut` | Create (or `--remove`) a launcher for `serve`: a menu entry and, with `--desktop`, an icon on Linux; `~/Applications/Nimbai.command` on macOS. Run it from the place where the binary will stay. |
| `llm show\|set\|test` | Choose the language model and where its key comes from (environment variable or a private file). |
| `ai SCAN.json [--ask "…"]` | A validated plain-language reading of a saved scan, or an answer to a question about it. |
| `connect` | Connections besides CLI profiles: `sso` (browser sign-in), `role` (AssumeRole with an external ID), `keys`, `template` (CloudFormation for the read-only role), `list`, `test`, `login`, `remove`. |
| `scan` | Scan one or more profiles (`--profile a,b`, `--all-profiles`). Writes `report.html`, optional JSON, keeps history and diffs against the last scan. |
| `audit` | Scan (or `--from scan.json`) and write a pack: `audit.html` (the document, by pillar), `findings.csv`, and unless `--anonymize` the interactive `report.html` and `scan.json`. `--ai-reading` adds a model-written reading, marked as such. |
| `report SCAN.json OUT.html` | Rebuild the interactive report from a saved scan; `--context` applies owner notes. |
| `explain SCAN.json NAME` | Why a resource got its verdict, what it was based on, what the check cannot see. |
| `cleanup SCAN.json --out DIR` | Generate reviewable cleanup scripts. Nothing is run. |
| `progress OLD.json NEW.json` | Before/after document: what was resolved, what is still open, what is new. |
| `diff OLD.json NEW.json` | Text comparison of two scans. |
| `policy` | Print the minimal read-only IAM policy for the selected checks. |
| `doctor` | Check which checks will work with the credentials at hand, before the engagement. |
| `checks` | List the checks. |
| `demo`, `version` | Synthetic example; version. |

Exit codes: `0` ok, `1` error (also if one of several accounts failed), `2` usage, `3` a policy threshold was exceeded (`--fail-on-waste`, `--fail-on-new-waste`) or `doctor` found a problem.

## Safety model

* **Read-only is enforced in code.** Every SDK call passes a guard that refuses
  any operation not named `Describe*`, `List*` or `Get*` (plus the SDK's own
  token refresh and role assumption). A bug cannot change an account. The one
  exception is opt-in: with `--host-checks`, SSM `SendCommand` may run Nimbai's
  own read-only document, and only that one (see below). The guard checks it
  field by field, and the role allows nothing else.
* `--api-log FILE` writes every call as JSON lines so a client can see exactly
  what ran. A scan prints `N read-only API calls, 0 blocked`.
* `nimbai policy` gives the exact IAM actions needed; nothing is asked for
  that is not used. `--services` narrows it. `nimbai connect template` puts
  the same actions in a role that only your account can assume, and only with
  the external ID.
* History, scans and the output of `audit` are written with mode 0600/0700:
  they contain an inventory of the account.
* `--anonymize` replaces names, IDs and the account number (including inside
  evidence text) and then does **not** write the raw report or scan into the
  output directory.
* Cleanup scripts are text. By default a script prints what it would do and
  changes nothing; see below.
* Nothing leaves the machine unless you configure a language model and agree.
  The facts sent to it are findings and totals with names, account numbers,
  ARNs and e-mail shapes removed; the payload is shown first and a remote
  model needs your yes (`--yes` in scripts, a checkbox in the web app). A local
  model (Ollama on loopback) is not asked. API keys live in
  `~/.nimbai/secrets.enc` (AES-256-GCM, mode 0600) or in an environment variable, never
  in settings, scans, reports or logs.
* The web app listens on loopback only and refuses any other address (it has
  no login of its own yet; on a server, reach it through `ssh -L`). Every
  request needs a one-time token (exchanged for a `SameSite=Strict` cookie), a
  loopback `Host` (DNS-rebinding guard), and writes need a same-origin
  `Origin` and a custom header. Pages are served with a strict CSP; the report
  may not use the network at all.
* Terraform state contains secrets. It is read only when you name it
  (`--tfstate`), only an allow-list of attributes is kept (ids, names,
  sizes), everything else is dropped in memory, and tests prove a planted
  secret never reaches a scan, a report or a prompt.

## An engagement, step by step

```
nimbai policy --services rds,ec2,... > policy.json     # give this to the client
nimbai doctor --profile client-audit                    # confirm access works
nimbai audit --profile client-audit --client "ACME" --consultant "Me" \
        --logo logo.png --api-log acme-api.log --out acme/
$EDITOR context.json                                       # what the owner tells you
nimbai audit --from acme/scan.json --context context.json --client "ACME" --out acme/
nimbai cleanup acme/scan.json --context context.json --out acme/cleanup
# ... the client acts ...
nimbai audit --profile client-audit --client "ACME" --out acme-2/
nimbai progress acme/scan.json acme-2/scan.json --client "ACME" --out acme/progress.html
```

## What it checks

Each check is one file that registers itself. `nimbai checks` lists them.

| Area | Checks | Typical verdicts |
|---|---|---|
| Compute | EC2, ECS (Fargate Spot blended), Lambda | cost from size and usage; idle functions are clutter, not savings |
| Data | RDS/Aurora, OpenSearch, Redshift, MemoryDB, ElastiCache, DynamoDB, Kinesis, S3 | no connections / no consumption in the window; Aurora readers and replication-group members are never judged idle |
| Network | NAT (traffic and processing cost), load balancers, Elastic IPs, VPC endpoints | no traffic; no targets; unassociated |
| Storage | EBS volumes, snapshots, CloudWatch log groups | unattached; orphaned; never expiring |
| Messaging, edge | SQS, Firehose, CloudFront | request/ingest cost from metrics |
| Commitments | reservations, coverage, Savings Plans | facts and conditional suggestions; never "loss" |

Waste candidates get a **blast radius** lookup: Route53 records and CloudFront
origins pointing at a balancer, route tables through a NAT, Lambda and fan-out
consumers of a stream, snapshots of a volume, cluster siblings. A dependent
lowers confidence; the lookups that ran are recorded so "none found" means
"looked".

## Layers, findings and money

Everything is a **finding** with a pillar (cost, security, reliability,
performance, IaC, operations), a source, evidence and "what this cannot see".
Sources: the tool's own checks and, when the account has them, Trusted
Advisor, Cost Optimization Hub, Compute Optimizer and Security Hub (read, not
re-implemented), plus `--prowler-json`. Duplicates are merged and a claim made
by one source is cross-checked against what the inventory shows (for example
"idle RDS" against an Aurora reader). Services that are not enabled are
listed, never enabled for you.

Each money figure carries a basis:

| Basis | Meaning |
|---|---|
| allocated | last month's Cost Explorer amount for a usage type, divided over the resources by a measured driver (hours, GB, vCPU-hours…) |
| estimated | list price from size and observed use; used where the bill cannot be tied to the resource |
| n/a | cannot be priced from the API; stated, not guessed |

The ledger lists what the bill contains and what could not be tied to a
resource, with the reason. The header states two numbers on purpose: how much
of the bill is tied to resources and how much of it has a check.

IaC coverage is exact where state is available: resources are joined to
Terraform state and CloudFormation stacks by id/ARN, and the report lists
resources outside code, state entries without a resource, resources in state
twice, and attribute drift for the types where those attributes are collected
(it says for how many of how many).

## Reading the numbers

* Where the bill cannot be tied to a resource, costs are list-price
  **estimates** from sizes, storage and observed traffic. Savings Plans and
  reservations bought elsewhere are invisible from a member account, so an
  estimate can be several times the invoice (the report offers a "by bill"
  view that apportions the invoice instead).
* "Idle" is evidence of non-use inside a window (default 14 days), not proof.
  Longer cycles are invisible. Young resources get lower confidence.
* "No IaC marker" is a tag heuristic, not proof of how something was created.
* Coverage is stated: the billed share the checks account for, and what is
  not checked.

## Language model

Optional, off until configured: `nimbai llm set --provider ollama --model llama3.1`
(providers: gemini, openai, anthropic, ollama, openai-compatible, bedrock via
your AWS profile). The model writes prose around facts that were already
computed. Its output is validated: a finding id it did not receive is dropped,
and a sentence with an amount that is not in the facts is removed; the count
of removed statements is shown. It is a reading aid, not a detector.

## Owner notes: `--context`

What you know and the scan cannot:

```json
{ "notes": [
  {"match": {"service": "Amazon OpenSearch Service"},
   "note": "moving to on-prem Elastic; reservations will lapse", "until": "2027-06-30"},
  {"match": {"type": "aws_kinesis_stream", "name": "acme-feed-*"},
   "note": "low traffic by design"}
]}
```

Match on `id`, `name` (glob), `type`, `service`, `region`. An acknowledged
finding is shown with its note and is not counted. A note stops applying after
`until`; a note that matches nothing is reported.

## Cleanup scripts

One script per candidate, `NN-<type>-<name>.sh`, plus `index.csv` and a README.
A script checks the account first and then works in stages:

1. `bash NN-...sh` — dry run, prints commands (the default).
2. `DRY_RUN=0 bash NN-...sh` — **quarantine**: backup (snapshot, definition
   dump), tag, and where reversible a stop.
3. `DRY_RUN=0 STAGE=delete CONFIRM=<exact resource id> bash NN-...sh` — removal.

Each script has a `rollback` function that says how to come back, or states
plainly that it cannot be undone. Resource names are shell-quoted and comments
are stripped of control characters; the test suite runs the scripts against a
stub `aws` to prove the defaults are safe.

## What a scan costs

A scan only reads. Most calls are free; Cost Explorer requests are billed by
AWS (about $0.01 each, a scan makes a handful) and `--no-allocate` skips them.
Security Hub, Trusted Advisor and similar sources are read only if the account
already pays for them. `--api-log` records every call so a client can check.

## Thresholds

`--config thresholds.json` overrides rules (unknown keys are rejected):
`idle_window_days`, `nat_idle_bytes`, `snapshot_min_age_days`,
`kinesis_near_idle_bytes`, `log_min_cost`, `log_min_stored_gb`,
`s3_no_lifecycle_gb`.

## History and CI

Scans are kept in `~/.nimbai/history/<account>/` (last 100) and each new
scan is compared with the previous one: new, gone, changed, new waste. Only
resource types covered by both scans are compared.

```
nimbai scan --profile prod --fail-on-waste 500 --fail-on-new-waste 50
```

## Developing

```
go vet ./... && go test ./...
```

A new service is one file that calls `register(Scanner{...})` (see
`internal/aws/registry.go`) and an entry in `scannerActions` (the test fails
until it exists). Decision logic should be reachable through a small interface
so it can be tested with canned API responses, as in
`internal/aws/scanners_test.go`. Every false positive found in the field gets
a regression test.

How the packages fit and the rules they keep: [docs/dev/ARCHITECTURE.md](docs/dev/ARCHITECTURE.md).
What comes next: [docs/dev/ROADMAP.md](docs/dev/ROADMAP.md). Real resources
to test against: [scripts/lab/](scripts/lab/README.md).

## Security

See `SECURITY.md` for what the tool does and does not do, and how to report a
problem.

## How this was built

Nimbai was written with an AI coding assistant under close human direction:
about 17,500 lines of Go, 6,300 lines of tests (209 test functions; coverage
runs from about 55% to 100% per package, not 100% everywhere) and about 2,900
lines of JS/HTML/CSS. It is validated on one real production account plus
synthetic data. Treat it the way you would any young tool.

What the assistant got wrong along the way, and the tests that now catch it
(this is the part worth reading if you wonder how far to trust AI-written
systems code):

* It tuned detectors to fit the author's own account instead of to general
  behaviour. The author spotted it; the estate is now only a regression check.
* A join with Terraform state silently overwrote the confidence of a waste
  verdict. A regression test pins it.
* The "anonymised" audit leaked an account number through a note about Terraform
  state, found only by grepping a real output. A test plants identifiers and
  checks they never appear.
* The first live run of the Problem Monitor showed 161 "problems", nearly all
  Auto Scaling housekeeping. It is now recognised and ignored, with tests.

Read-only access is not left to the model's good behaviour: every SDK call
passes a guard that refuses anything but Describe/List/Get, and a test keeps
the list of permissions in step with the code.

## Licence

Apache License 2.0 (see `LICENSE`). Components it embeds or links, and their
licences, are listed in `THIRD_PARTY.md`.

Maintained by [ECIX](https://ecix.ee/), DevSecOps consulting.
