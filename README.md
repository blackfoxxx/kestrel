<div align="center">

<img src="logo.png" width="150" alt="logo">

# KESTREL

### Agentic penetration-testing platform

> An autonomous, multi-agent offensive-security platform: a Go backend and a
> Next.js frontend over PostgreSQL. Recon, exploitation, intranet pivoting,
> evidence capture and reporting run as one closed loop, with scope enforcement
> and a hash-chained audit ledger around every action.

Go · Next.js · PostgreSQL · AGPL-3.0

</div>

> **Provenance.** KESTREL is an updated, heavily modified version of the ARTEX
> project (AGPL-3.0), with no ARTEX identity left in the build. The ARTEX core —
> the planner/worker engine, the exploration and asset graphs, the approval flow
> and traffic capture — is the foundation. Everything around it was added or
> rewritten here: per-target egress with Mullvad and a netguard, automatic
> leaked-credential discovery and validation, intranet operations (sessions,
> tunnels, staging, credential store), the autonomous-loop brakes and verifier,
> the hash-chained audit ledger, 92 skills, the English UI and the deployment
> tooling. The subsystem-by-subsystem diff is in [COMPARISON.md](COMPARISON.md).
>
> The name is still yours to change: one command, see
> [Renaming the platform](#renaming-the-platform).

---

## How it differs from the upstream release

This tree is a superset of the last public release of the project it descends
from (`v0.5.1`): nothing was removed, and the identity was changed so it inherits
no third-party signature.

| | 0.5.1 | this build |
|---|---|---|
| Bundled skills | 10 | 92 |
| PostgreSQL tables | 53 | 63 |
| Authenticated HTTP routes | 257 | 320 |
| Go source | 368 files · 98k lines | 554 files · 142k lines |
| New screens | — | Intranet, VPN, Audit |
| New subsystems | — | leak-corpus discovery, per-target VPN egress, intranet pivoting, hash-chained audit ledger |

The interesting part is not the counts but the loop they close: leaked
credentials are discovered automatically and validated without the password
reaching the model, target traffic can be pinned to a Mullvad exit per target
while Tailscale keeps working, footholds become sessions, tunnels and staged
payloads, every action lands in a verifiable audit chain, and findings are
re-checked by a falsification agent before anyone writes them up.

Subsystem by subsystem, with the files, routes and tools involved, plus what was
deliberately left out and the limits of the comparison:
**[COMPARISON.md](COMPARISON.md)**.

## Screens

Captured from the built-in demo dataset (`NEXT_PUBLIC_MOCK=1`), so nothing here
is a real engagement.

| Overview | Tasks |
|---|---|
| ![Overview](screenshots/dashboard.png) | ![Tasks](screenshots/tasks.png) |

| Task workspace | Exploration graph |
|---|---|
| ![Task workspace](screenshots/task-detail.png) | ![Exploration graph](screenshots/graph.png) |

| Asset coverage | Findings |
|---|---|
| ![Asset coverage](screenshots/coverage.png) | ![Findings](screenshots/findings.png) |

| Traffic | Chat |
|---|---|
| ![Traffic](screenshots/traffic.png) | ![Chat](screenshots/chat.png) |

| Agents | LLM profiles |
|---|---|
| ![Agents](screenshots/agents.png) | ![LLM profiles](screenshots/llm.png) |

| VPN egress | Command interception |
|---|---|
| ![VPN egress](screenshots/vpn.png) | ![Command interception](screenshots/intercept.png) |

| System logs | |
|---|---|
| ![System logs](screenshots/logs.png) | |

## Example findings

Real results from authorized engagements, with every identifier removed:
hostnames, domains, IPs, accounts, secrets and customer data are replaced. The
severity and the mechanism are as recorded; the wording is paraphrased. The
common thread is the one that matters after the first shell — what a single
weak host gives an operator next.

**Critical — unauthenticated command injection on an internet-facing appliance.**
A parameter on the appliance's check endpoint ran shell commands as the web user,
unauthenticated, and returned stdout. Proof was `id` plus a read of the local
application database: an entry point with no credentials at all.

**High — service account with `sudo NOPASSWD` on the VPN hub.**
Reached through an unauthenticated command injection in the hub's management
service, an unprivileged service account could run `/bin/cat` as root: a
file-read primitive over the whole filesystem, including the root SSH key and
`/etc/shadow`. A command injection on one host became root on the hop that every
peer trusts.

**High — credentials harvested from shared hosting.**
From the same low-privilege shell, credentials in co-hosted tenants' `config.php`
files opened the local MySQL server: 17 merchant databases, roughly 167k orders
and payment-gateway secrets, readable from one weak account.

**High — unauthenticated Elasticsearch with cleartext credentials.**
An internal log store answered anonymous queries: 180 indices, about 110 million
documents, including cleartext service credentials. A log archive is a
credential mine for the next hop.

**High — weak root credential on a virtualization API.**
An internet-exposed hypervisor API accepted a weak root password and returned a
ticket with clone, backup and snapshot rights: one API call away from every guest
on the node.

**Medium — debug console leaking plaintext portal credentials.**
A framework debug console was publicly reachable and its data API returned
request/response telemetry, including plaintext portal credentials and the user
directory.

Each was recorded with reproducible evidence (the request or command, its output,
and the affected asset) and kept in the finding, asset and exploration graphs, so
the next round starts from the last confirmed hop instead of rediscovering it.

## Approval record details

The global "Approval Records", the in-task "Interception Approvals", and the approval cards in conversations all support expanding to view details. The display structure references the
[AegisHook approval details component](https://github.com/RuoJi6/AegisHook/blob/main/web/src/components/CallDetail.vue), reusing this platform's components and theme:


## Traffic capture browser extension

The bundled browser extension (`extension/`) turns your own browsing into agent-visible evidence: log into an authenticated target once (captchas, email OTP and 2FA included), and the captured requests/responses land in the platform's traffic store like proxy-recorded traffic, ready to search and bind to findings:

- Load the unpacked extension from `extension/` (Chrome/Edge, Developer Mode → Load unpacked);
- In the popup, set the platform URL and token, then press **Start capture** on the tab you are browsing;
- Use the site normally; text requests/responses are batched to `POST /api/traffic/ingest` (authenticated). Binary bodies (images, fonts) are skipped, bodies are truncated at 256 KiB, batches are capped at 50 entries;
- Press **Stop** when done. Everything stays in your local traffic store.

## Asset sync (ScopeSentry)

Sync asset data directly from a **ScopeSentry** instance (MCP integration), avoiding duplicate collection:

- On the "**Asset Sync**" page, enter the ScopeSentry address and API Key to connect the data source;
- Choose the targets and asset types to sync by **project** or **task** (domains / subdomains / IPs / ports / sites / endpoints…);
- One-click import, merged by company asset scope, straight into the platform's asset graph for agents to explore.

---

## Installation

> Requires a **PostgreSQL** database; exploration requires an **LLM** — set one key
> (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `OPENROUTER_API_KEY`, `DEEPSEEK_API_KEY`,
> `ORCAROUTER_API_KEY`, `REFUSELESS_API_KEY`, …) or configure a profile in the UI.
> See [LLM providers](#llm-providers) for the built-in presets.

### Option 1: one command (recommended)

```bash
curl -fsSL https://raw.githubusercontent.com/blackfoxxx/kestrel/main/install.sh | bash
```

The script does not need a checkout: it clones `blackfoxxx/kestrel` into
`./kestrel` (or `--dir`), writes `.env`, and brings the stack up. On a fork or a
mirror, pass the repository explicitly:

```bash
curl -fsSL .../install.sh | bash -s -- --repo blackfoxxx/kestrel
```

Options: `--method docker|release|local|image`, `--dir PATH`, `--version vX.Y.Z`,
`-y` for unattended runs. Two of them skip building entirely:

- `--method release` downloads the prebuilt binary for this OS/arch from the
  latest release.
- `--method image` pulls the multi-arch container image published to
  `ghcr.io/blackfoxxx/kestrel` on every tag and starts it with compose. No Go, Node or
  C compiler on the host — just Docker. The image is built on GitHub's runners,
  so it does not depend on anyone's machine or tailnet.

What the two main methods do:

- **docker** (default): detect or install Docker → generate a random Postgres
  password into `.env` → `docker compose up -d --build`. The image is built from
  the cloned source, so no toolchain is needed on the host beyond Docker.
- **local**: choose a database (existing, or start a Postgres container) →
  generate `config.json` → `npm` builds the frontend → `go` builds the embedded
  single binary → runs it in the foreground.

Once installed, open **http://localhost:8787** (first visit goes to `/setup`).
`/setup` asks for a one-time setup token: while no password is set, the backend
prints it at startup (`docker compose logs server | grep "Setup token"`, or the
terminal running `./start.sh`).

The UI binds `127.0.0.1` by default. To reach it from another machine — or from
Windows when the platform runs inside WSL — set `KESTREL_BIND_ADDR=0.0.0.0` in
`.env` (the setup token still protects the first-run claim), or keep loopback and
use a reverse proxy or an SSH tunnel.

### Option 2: from a checkout

```bash
git clone https://github.com/blackfoxxx/kestrel.git kestrel
cd kestrel
./install.sh                 # asks: docker / release / local
```

Everything the piped installer does also works here, and `docker compose` can be
driven by hand:

```bash
cp .env.example .env         # set POSTGRES_PASSWORD (and optionally a key)
docker compose up -d --build
```

> By default the image is built locally from this checkout. A tagged release also
> publishes `ghcr.io/blackfoxxx/kestrel` (amd64 + arm64); `./install.sh --method image`
> pulls that instead.

The image already includes common tooling (ripgrep/curl/vim/npm/nmap…); `./skills`
and `./data` are bind-mounted so they survive a container rebuild.

### Option 3: prebuilt binary from a release

Every tagged release publishes `kestrel-<version>-<os>-<arch>.zip` plus three
stable aliases (`kestrel-linux-amd64.zip`, `kestrel-linux-arm64.zip`,
`kestrel-windows-amd64.zip`, …) that the installer uses. Unpacking gives
`kestrel` + `start.sh` (`start.bat` on Windows) + `skills/` + `config.example.json`:

```bash
curl -fLO https://github.com/blackfoxxx/kestrel/releases/latest/download/kestrel-linux-amd64.zip
unzip kestrel-linux-amd64.zip && cd kestrel-*/
cp config.example.json config.json   # fill in the database connection
./start.sh                           # → http://localhost:8787
```

> Start with `start.sh` / `start.bat` rather than `./kestrel`. It is a supervisor:
> if the process crashes it restarts it after a backoff, and the in-page
> one-click update relies on it. Background it with
> `nohup ./start.sh >kestrel.log 2>&1 &`.

### Option 4: build the single binary from source

```bash
# 1) frontend static export
cd web && npm ci && npm run build:static && cd ..
# 2) copy into the embed directory
cp -r web/out server/webui/dist
# 3) build (only -tags embedui embeds the frontend)
CGO_ENABLED=0 go build -tags embedui -o kestrel ./cmd/kestrel
./start.sh
```

### Option 5: build cross-platform release archives

`build.sh` first builds and embeds the frontend, then strips debug info via the Go linker, and compresses the release files into zips. Release mode generates zips for Linux amd64/arm64, macOS amd64/arm64, and Windows amd64 by default:

```bash
./build.sh --release
# output: dist/kestrel-0.3.3-*.zip
```

UPX self-extracting binaries may be incompatible with some Linux kernels, virtualization environments, or security policies, so they are disabled by default. Use `KESTREL_TARGETS` to customize the targets; when you have confirmed the target runtime is compatible, explicitly pass `--upx` to further shrink the binary:

```bash
KESTREL_TARGETS=linux/amd64,windows/amd64 ./build.sh --release
./build.sh --target linux/amd64 --upx
```

---

## LLM providers

An LLM is required for exploration. Every provider below is wired in as a preset:
one environment variable plus a key is enough, and the **Settings → LLM** page
lists them as one-click fills (it reads the same table from
`GET /api/llm/presets`, so the UI and the server cannot disagree).

| Provider | `KESTREL_LLM_PROVIDER` | Format | Base URL | Default model | Key variable |
|---|---|---|---|---|---|
| Anthropic | `anthropic` (default) | Messages API | `https://api.anthropic.com` | `claude-opus-4-8` | `ANTHROPIC_API_KEY` |
| OpenAI | `openai` | Chat Completions | `https://api.openai.com/v1` | `gpt-4o` | `OPENAI_API_KEY` |
| OpenAI (Responses) | `openai-responses` | Responses API | `https://api.openai.com/v1` | `gpt-5` | `OPENAI_API_KEY` |
| DeepSeek | `deepseek` | Chat Completions | `https://api.deepseek.com/v1` | `deepseek-chat` | `DEEPSEEK_API_KEY` |
| OpenRouter | `openrouter` | Chat Completions | `https://openrouter.ai/api/v1` | `openrouter/auto` | `OPENROUTER_API_KEY` |
| OrcaRouter | `orca` (`orcarouter`) | Chat Completions | `https://api.orcarouter.ai/v1` | `orcarouter/auto` | `ORCAROUTER_API_KEY` |
| Refuseless | `refuseless` | Chat Completions | `https://api.refuseless.com/v1` | `glm-5.3-abliterated` | `REFUSELESS_API_KEY` |
| Ollama (local) | `ollama` | Chat Completions | `http://127.0.0.1:11434/v1` | `llama3.2` | none (keyless) |

![Provider presets in the add-profile drawer](screenshots/llm-presets.png)

```bash
# any hosted gateway: one variable + its key
export KESTREL_LLM_PROVIDER=openrouter
export OPENROUTER_API_KEY=sk-or-...
export KESTREL_LLM_MODEL=anthropic/claude-sonnet-4.5   # optional; openrouter/auto is the default

# DeepSeek: native API, reasoning model also available
export KESTREL_LLM_PROVIDER=deepseek DEEPSEEK_API_KEY=sk-...
export KESTREL_LLM_MODEL=deepseek-reasoner             # optional

# OrcaRouter: adaptive routing across models
export KESTREL_LLM_PROVIDER=orca ORCAROUTER_API_KEY=...

# Refuseless: hosted abliterated open weights (no refusal behaviour in the weights)
export KESTREL_LLM_PROVIDER=refuseless REFUSELESS_API_KEY=...
```

Notes that matter in practice:

- **Every hosted gateway above speaks the OpenAI wire protocol**, so a private
  endpoint, a self-hosted router or a corporate gateway is configured with
  format `openai` + its own base URL — no code change. `KESTREL_LLM_BASE_URL`
  always overrides a preset.
- **Key inference.** With no `KESTREL_LLM_PROVIDER` set, a lone
  `OPENROUTER_API_KEY` / `DEEPSEEK_API_KEY` / `ORCAROUTER_API_KEY` /
  `REFUSELESS_API_KEY` selects that provider (and its base URL and default
  model). `ANTHROPIC_API_KEY` and `OPENAI_API_KEY` win over the gateways when
  both are present.
- **Refuseless** answers the OpenAI wire protocol at
  `https://api.refuseless.com/v1` and the Anthropic Messages API on the same
  host (`https://api.refuseless.com` with format `anthropic`), so either profile
  format works. `GET /v1/models` is public, and the Model field's refresh
  button loads the current lineup with your key.
- **Per-provider tuning** lives on the LLM page and in the profile API: rate
  limits, context window (compaction), output cap and its field name, thinking
  switch/effort, per-profile proxy, session header, cost prices, and retry
  overrides. Profiles form one failover pool, so e.g. DeepSeek primary with an
  OpenRouter fallback is a supported configuration.
- **Cost and egress.** Prices are per profile, and the cost ledger is only as
  accurate as what you enter. LLM traffic does **not** pass through the Mullvad
  egress used for scanning unless you set that profile's proxy — provider APIs
  see your real IP by default.
- **Vetting and policy.** OrcaRouter's cyber-tier models require business
  verification. Refuseless sells abliterated weights, so refusal is gone at the
  model level — that is a licence to be careful, not a substitute for scope.
  The platform sends whatever you configure — read each provider's data-retention
  terms before pointing it at client data.
- Aliases are accepted (`orcarouter`, `open-router`, `refusal-free`, `claude`,
  `local`, and `refuesless` for the one-letter typo), so a misspelling in the
  docs rarely strands a config.

---

## Backups

`scripts/backup.sh` dumps the Postgres database (and optionally the data
directory) with timestamped output and rotation:

```bash
scripts/backup.sh --with-data          # db dump + data/ archive, keep 14
scripts/backup.sh --keep 7             # db only, keep 7
```

Restore a dump into a running stack:

```bash
gunzip -c backups/kestrel-<db>-<timestamp>.sql.gz | docker compose exec -T postgres \
  psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"
```

Daily cron example (03:20, operator crontab):

```
20 3 * * * cd /path/to/kestrel && scripts/backup.sh --with-data >> backups/backup.log 2>&1
```

## Audit log and cost budget

Two operator-facing guards ship with the platform. Both are configured in
**System → Settings** and both are meant for engagements you have to account for
afterwards.

**Audit log** (**System → Audit Log**). An append-only ledger of every action
against a target: each agent tool call (including MCP and skill tools), tunnel
deploy/teardown, finding disposition changes, task pause/resume, and every login
attempt. Entries are hash-chained — `GET /api/audit-log/verify` walks the chain and
names the first broken link, so a row deleted or rewritten out of band is visible
rather than silent. Argument excerpts are redacted (`password`, bearer tokens,
`--password`, SSH keys, LM:NT hashes) and carry a SHA-256 of the raw call, which
makes the ledger safe to export:

```bash
curl -b kestrel_token=$TOKEN http://127.0.0.1:8787/api/audit-log/export > engagement-audit.csv
```

`kestrel doctor` reports the ledger size and chain status as part of preflight.
Retention is deliberate: `DELETE`/`UPDATE`/`TRUNCATE` are rejected by a database
trigger unless the deleting transaction sets `kestrel.audit_purge = 'on'`, so a
purge is always an explicit act.

**Per-task cost budget.** `task_cost_budget_eur` sets a ceiling on what one task
may spend on LLM calls; `task_cost_budget_action` decides what happens at the
ceiling — `warn` records a notice in the task trace and keeps going, `pause`
stops the task the same way a manual pause does (nothing is lost; resuming
continues where it left off, and raising the budget clears the latch). Spend is
priced from the per-profile prices on the LLM page and read from the always-on
`llm_usage` ledger, so the check covers every lane — planner, worker, main agent —
not just the turn that happened to cross the line. It runs once a minute; a
profile without prices is reported as "real spend is higher", never as free.

## Task timeout, auto-resume and Continue

Every task carries a wall-clock budget (`timeout_seconds`, set when the task is
created; 4 hours is the usual choice). The clock starts when the task is
**admitted to run** — not at creation and not while it waits in the concurrency
queue or sits paused, so none of that time is charged to the budget. Pause
intervals are credited back onto the deadline, and a restart (automatic or manual)
stamps a fresh full window the moment the task is admitted again.

When the deadline arrives, the engine runs a settle sequence instead of cutting
the workers off: in-flight workers wrap up and write back what they have, one
final planner round judges the goals, and the task becomes `done` if the goals are
met or `timeout` otherwise. Nothing is lost — the graph, facts, findings, intents
and sessions all stay attached to the same task.

**Automatic restart.** A timed-out task is normally parked until someone notices.
`timeout_auto_resume` (on by default) restarts it with a fresh full budget instead:

| Setting | Default | Meaning |
|---|---|---|
| `timeout_auto_resume` | `true` | restart a task that hits its deadline |
| `timeout_auto_resume_max` | `3` | automatic restarts per task; `0` = unlimited |
| `timeout_auto_resume_delay` | `60` | cool-down in seconds before the restart |

The restart is deliberately bounded, because a task that times out on a target
that blocks everything would otherwise burn budget forever. Once the allowance is
spent the task stays `timeout`, and the trace records
`automatic-restart budget spent (3/3)`. The guards are: the switch, the per-task
cap, at least one open goal, and the operator's own actions — pausing, continuing
or deleting the task during the cool-down cancels the pending restart.

**Continue.** The task page shows a **Continue** button for a `timeout` or
`failed` task (a `done` task is reopened by adding a goal instead). It revives the
task with a fresh budget and resets the automatic-restart allowance, so you get
the full auto-resume allowance back:

```bash
curl -X POST -b kestrel_token=$TOKEN http://127.0.0.1:8787/api/tasks/4/continue
# {"id":"4","status":"running","queued":false,"timeout_seconds":14400,"auto_resume_count":0}
```

Both paths go through the same admission code as a normal start, so the
concurrency cap and FIFO queue still apply, and the action is written to the audit
ledger (`task.auto_resume` / `task.continue`). The task header shows
`auto-restarted N×` once the automatic path has been used.

## Scope enforcement (RoE)

`roe_enforcement` decides what happens when a tool call targets a host outside
the task's registered scope (`task_scope`). It is read on every tool call, so a
change applies to running tasks immediately.

| Mode | Behavior | Use when |
|---|---|---|
| `warn` (default) | Logs an out-of-scope target in the task trace and allows it | You are supervising and want the audit trail |
| `deny` | Blocks the call immediately with the reason; no approval round-trip | Unattended runs — the agent is told "no" in the same turn |
| `strict` | Routes the call through manual approval | You are at the keyboard and want to decide case by case |
| `off` | Disables the check | The scope is not modeled (e.g. a single-host lab) |

`deny` exists because `strict` is a poor fit for an autonomous task: with nobody
watching, an approval request sits until it times out, which is both a blocked
call and five wasted minutes. `deny` is deterministic.

**Tooling egress allowlist.** `roe_allow_hosts` lists host suffixes that are
never treated as engagement targets — package mirrors, code hosts, the VPN
probe. Fetching a public wordlist is not wandering out of scope, and treating it
as such teaches the agent to hunt for CORS proxies and temp mail instead of
testing the target. Entries match on a dot boundary (`github.com` covers
`api.github.com`, not `evilgithub.com`), and a bare label such as `com` is
ignored so a typo cannot widen the allowlist to a whole TLD. Proxies and
throwaway-inbox services do not belong here; if the target is unreachable, fix
the egress (see [Mullvad egress](#mullvad-egress-vpn)) rather than routing
around it through a third party.

Both settings live in **System → Settings → Scope enforcement (RoE)** and via
`PUT /api/settings` (`roe_enforcement`, `roe_allow_hosts`).

The gate covers **autonomous runs** — planner and worker tool calls. A main-agent
chat turn carries no task run info, so it is not gated: when a human types the
command, the human is the approval. That is deliberate; the failure mode this
guards against is an unattended task wandering, not an operator testing an
egress path by hand.

## Engagement posture and 0-day hunting

`offense_level` selects how hard the planner and worker prompts push:
`standard` probes, confirms and moves on; `aggressive` (the default in this
build) treats an edge refusal as a routing problem first, runs 2-3 materially
different probes per intent, chains confirmed entry points in the same round,
and prioritizes the bug classes a scanner cannot see.

The setting is a **code-owned tail** appended to the system prompt after the RoE,
untrusted-data and honeypot rules. It is read per planning round, so a change
applies to running tasks without a restart, and editing the prompt body in the
database cannot remove it. The boundaries are unchanged: the same scope check,
the same non-destructive defaults, the same evidence standard.

What "aggressive" changes in practice:

| Behavior | Standard | Aggressive |
|---|---|---|
| Edge block (WAF page, captcha, 403/503) | note it and move on | `vpn_rotate`, then retry the same request |
| Rate limit (429) | note it and move on | pause and cut the request rate first; rotate only if it persists |
| Probes per intent | one, then decide | 2-3 materially different variants, stop at conclusive evidence |
| A confirmed entry point | filed as a fact | the next step is dispatched in the same round |
| Bug classes | whatever the tooling finds | state machines, parser differentials, races, client-trusted values |

Two tools support it and both stay inside the authorized host:

- **`http_variant_matrix`** sends one URL through a fixed matrix of routing and
  parser variants — trailing dot, double slash, `%2e`, `;suffix`, `/..;/`, null
  byte, case, `X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-For/Host`, method
  and content-type swaps — and returns a normalized diff. Only the path and
  headers change, never the host. A variant that returns a different status than
  the baseline is a strong access-control or parser lead.
- **`race_burst`** fires one request N times in parallel (default 20, max 50)
  and groups the outcomes. More than one distinct outcome on a single-use
  operation (coupon, credit, order, payout) is a race candidate; confirm it with
  a second burst plus a before/after state read.

Three skills carry the method: `zeroday-hunting` (model → class → probe →
triage), `differential-testing` (routing/parser disagreements) and
`state-machine-abuse` (step skipping, replay, concurrency).

Set it in **System → Settings → Engagement posture** or via `PUT /api/settings`
(`offense_level`).

## Mullvad egress (VPN)

**System → VPN Egress** puts the platform's target traffic behind a Mullvad
WireGuard tunnel without touching the host's routing. The shape is the one that
has proven reliable in practice: the tunnel lives in a container, the platform
only ever sees it as a localhost proxy.

```
agents / curl / Bash ──> global_proxy ──> sing-box :7890 (per-target rules)
                                                  :7891 (force everything)
                                                    │
                                                    └──> gluetun :8888 ──> Mullvad
browser MCP ──────────────────────────────────────────┘  (TLS untouched, one exit IP)
```

- **Fail-closed, host-safe.** Nothing on the host is re-routed: no TUN device, no
  route changes, no DNS hijack. If the tunnel dies, target traffic fails instead
  of silently leaking from your own address, and the desktop's network keeps
  working.
- **Per-target egress.** A target that binds a session or an allow-list to your
  own IP can stay `direct` while everything else exits via Mullvad. Private
  ranges are always direct — they are the engagement's own addresses and the
  platform's local services.
- **The browser is never MITM'd.** HSTS, certificate pinning and captcha systems
  treat a re-signed chain as an attack, and a page that loads assets from several
  hosts must leave from one IP. Browser egress therefore defaults to the
  force-VPN listener with TLS end-to-end, not the recording proxy.
- **Measured, not assumed.** The card reports the exit IP from a request sent
  *through* the proxy, and reads the WireGuard endpoint back from the container
  log to confirm the country you asked for is the country you got. "Connected",
  "not actually Mullvad" and "wrong country" are three different states.
- **Survives the browser.** Connect and country switch return immediately and the
  page polls a job: recreating the container takes 20–40 s, and a request held
  open that long gets dropped mid-flight.

### Setup

1. Mount the Docker socket (already in the shipped `docker-compose.yml`), so the
   card can create and recreate the tunnel container:

   ```yaml
   volumes:
     - /var/run/docker.sock:/var/run/docker.sock
   ```

   Without it the card still works read-only: it reports status, probes egress and
   verifies proxies, but connect/switch stay manual.
2. Open **System → VPN Egress**, paste your 16-digit Mullvad account number, and
   keep "Register a WireGuard key now" on. The account number is stored AES-GCM
   encrypted with a key derived from this installation's `jwt.key`; it is never
   returned to the browser and there is no plaintext fallback.
3. Pick an exit country (the list comes from Mullvad's public relay API and is
   ordered by measured RTT from this host), choose the scope — *only per-target
   rules* or *everything through the VPN* — and press **Connect**.

Registration follows the flow the official client uses: the account number is
exchanged for a short-lived access token at `auth/v1/token`, and the token
authorises one device creation at `accounts/v1/devices`. The account number is
**not** accepted as a bearer token by that API any more — posting it there answers
`INVALID_ACCESS_TOKEN`, and the older `/app/v1/accounts/...` and
`/www/accounts/...` paths answer a generic `{"code":"NOT_FOUND"}`, which is the
error to expect if an old script is reused. The created device is recorded, so
rotating the key or forgetting the account deletes it and frees the slot instead
of quietly burning one of the five.

If you already have a WireGuard config rather than an account number, expand
"Already have a WireGuard config?" and paste the private key and tunnel address.
`PUT /api/vpn/key` is the same path.

### Things worth knowing

- The private key reaches the container through `WIREGUARD_PRIVATE_KEY`, which
  means `docker inspect kestrel-vpn` shows it. That is the same exposure any
  gluetun deployment has; the container is local and single-user. If that is not
  acceptable, mount a secret file instead (`WIREGUARD_PRIVATE_KEY_SECRETFILE`).
- The router owns `:7890` / `:7891` and gluetun publishes `:8888`, all on
  loopback. Two stacks cannot both own those ports — if you are already running
  the standalone `~/sentinel-vpn` setup, either stop it before connecting here, or
  move KESTREL's stack aside with `KESTREL_VPN_HTTP_PORT` / `KESTREL_VPN_RULES_PORT` /
  `KESTREL_VPN_FORCE_PORT` and point `global_proxy` at the new router. You can also
  keep Sentinel entirely and just use **Verify an egress path** with
  `http://127.0.0.1:8888` to prove that proxy really is Mullvad without handing
  KESTREL the tunnel.
- `kestrel doctor` reports the configured mode and whether a key is present, so a
  half-configured tunnel is visible in preflight instead of at connect time.
- Turning the VPN off restores whatever `global_proxy` was in place before the
  first connect; it does not leave traffic pointed at a dead listener.

### Adaptive exit rotation

A tunnel is only useful while its exit is not burned. When an edge has seen an
address it keeps answering with a challenge or a rate limit, and re-engineering
every request is slower and noisier than moving to a fresh exit. Rotation moves
the tunnel to a different country and keeps the WireGuard key and device, so it
costs 20-40 s and no account device slot.

Two paths drive it:

- **Automatic.** Every MITM instance (the global recorder and each per-task
  instance) classifies responses on the way out. It therefore needs traffic
  capture to be on: with no recorder nothing classifies a response, and a
  process without a recorder never installs the observer. The explicit path
  (`vpn_rotate`, `POST /api/vpn/rotate`) works regardless. A WAF/challenge page, a captcha
  wall, a 429/503 or a Cloudflare 52x counts as a block signal. Three signals for
  one host inside five minutes start a rotation, subject to a cooldown (default
  600 s) and an hourly budget (default 6, shared with explicit rotations). Only
  hosts that actually leave through the tunnel are counted: loopback, private
  ranges and the tailnet are always direct, so a lab target cannot rotate the
  exit.
- **Explicit.** The `vpn_rotate` agent tool and `POST /api/vpn/rotate` move the
  exit on request, for a block the proxy could not classify. The tool waits for
  the switch, so the agent gets the new exit IP in the same turn instead of
  guessing.

The status card exposes the policy, the last rotations (from → to, actor, host,
reason, new IP) and the current per-host block counters. `PUT /api/vpn/rotation`
updates `auto`, `cooldown_seconds` and `max_per_hour`.

Only the tunnel's exit changes. Host routing, DNS and the tailnet are untouched,
and a rotation is recorded in the audit ledger (`vpn.rotate`) with the reason and
the actor.

A rotation that cannot bring the new exit up is rolled back to the previous
country. If the rollback fails too, the tunnel is dropped and the previous egress
proxy is restored rather than leaving a container in a restart loop behind a live
router. The router itself is owned by its config path, not only by the process
handle: a failed rotation cannot leave a stray `sing-box` holding `7990`/`7991`
(the next connect would fail with `bind: address already in use`, and requests
pointed at those ports would be accepted and reset), and a start with the VPN off
removes one if it is found.

### Tailscale and other host VPN clients

KESTREL's tunnel is container-scoped: gluetun runs in its own network namespace,
the router listens on loopback, and only traffic that goes through that proxy is
tunnelled. **No host route, DNS setting or firewall rule is changed**, so a host
Tailscale (or WireGuard) interface keeps working while the card says connected —
verified on a host running both, with `tailscale netcheck` still reporting UDP and
DERP while target traffic exited in Sweden.

The reverse is not true. A host-level Mullvad client (the desktop app) takes over
the host's routing and firewall, and Tailscale's unmarked traffic gets pulled into
that tunnel or dropped by its killswitch: `tailscale netcheck` then reports
`UDP: false` and no DERP, so peers and relays stop answering even though the
Tailscale daemon still says "running". If you need both, either leave the host app
disconnected and use this card for target traffic (recommended, and the only mode
that leaves the rest of the machine alone), or fix the host app's split tunnelling
so `tailscaled` is excluded — on this host the app's `mullvad-exclude` wrapper did
not take effect under cgroup v2, so verify before relying on it.

The router also sends Tailscale's address space (`100.64.0.0/10`,
`fd7a:115c:a1e0::/48`) direct, above the force listener, so a broad "everything
through the VPN" rule can never swallow a tailnet peer.

## Updating and upgrading

> Upgrading only swaps the program and never touches data: the Postgres volume `pgdata`, `./data` (SQLite, task files, etc.), `./keys` (jwt.key), and `./skills` are all preserved. **No manual database migration is needed**: the binary idempotently re-runs `schema.sql` on every start (with `ADD COLUMN` / `CREATE INDEX IF NOT EXISTS`), i.e. "restart equals migrate". It is still recommended to back up `./data` and the database before upgrading.

### Upgrading from a clone made before 2026-10-23

The repository history was rewritten that day to drop a personal email address from the commit metadata. A clone made before then cannot fast-forward, and `./update.sh` now stops instead of silently rebuilding stale code. Recover once, then upgrade normally:

```bash
git stash                 # only if you have local changes
git fetch origin
git reset --hard origin/main
git stash pop             # only if you stashed
```

Your data is not affected: `./data`, the `pgdata` volume and `./skills` are not part of the git history.

### Option 1: one-click update script

```bash
cd kestrel
./update.sh
```

The script first optionally `git pull`s the latest code, then lets you choose **① Docker update** or **② local build update** (matching `install.sh`):

- **① Docker**: rebuilds the image from this checkout → `docker compose build server` → `docker compose up -d server` (restarting migrates the schema automatically).
- **② Local**: rebuild the frontend static assets → recompile `./kestrel` (restart the process for it to take effect).

### Option 2: Docker Compose (manual)

```bash
cd kestrel
git pull                       # update compose / scripts
docker compose build server  # rebuild the image from this checkout
docker compose up -d server  # recreate the container → schema migrates automatically
docker image prune -f          # clean up old images (optional)
```

### Option 3: prebuilt binaries (Releases)

Build the new version with `./build.sh`, stop the old process, then overwrite `kestrel` and `skills/` (keep your `config.json` and `data/`), and restart:

```bash
cp -r <extracted dir>/skills ./ && cp <extracted dir>/kestrel ./
./start.sh
```

### Option 4: build from source

```bash
git pull
cd web && npm ci && npm run build:static && cd ..
cp -r web/out server/webui/dist
CGO_ENABLED=0 go build -tags embedui -o kestrel ./cmd/kestrel
# restart ./start.sh
```

---

## Configuration

**Database** (`config.json`, or override with the `KESTREL_PG_DSN` environment variable):

```json
{
  "database": {
    "host": "127.0.0.1", "port": 5432,
    "user": "kestrel", "password": "yourpass",
    "dbname": "kestrel", "sslmode": "disable"
  }
}
```

**LLM**: `export ANTHROPIC_API_KEY=sk-...`, or any provider from [LLM providers](#llm-providers) (`openrouter`, `deepseek`, `orca`, `refuseless`, `openai`, `ollama`, …). Everything can also be done on the UI's "LLM Configuration" page, including a keyless local Ollama server.
Optional: `KESTREL_LLM_PROVIDER` / `KESTREL_LLM_MODEL` / `KESTREL_LLM_BASE_URL` / `KESTREL_LLM_PROXY` / `KESTREL_LLM_STREAM`.

**Concurrency**: the number of work agents per task is configured in "System Settings" (default 3).

**Common flags**: `./start.sh -addr :8787 -proxy :8788` (`-addr` frontend+API, `-proxy` traffic recording proxy). The startup script passes arguments through to `kestrel` verbatim.

### Reverse proxy deployment (HTTPS / only exposing 443)

The frontend and API/SSE are served by the same backend port (8787; the binary listens on `127.0.0.1:8787` by default, the Docker container on `:8787` published on `127.0.0.1`), and the realtime activity stream uses the **same-origin** address by default, so **there is no need to configure `NEXT_PUBLIC_SSE_BASE`**: just expose 443 publicly and keep 8787 on the internal network.

SSE is a long-lived connection with continuous pushes, so the reverse proxy **must disable buffering**, otherwise the browser connects but never receives events (the activity stream spins forever). Nginx example:

```nginx
server {
    listen 443 ssl;
    server_name your.domain.com;
    # ssl_certificate / ssl_certificate_key ...

    location / {
        proxy_pass http://127.0.0.1:8787;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;

        # SSE essentials: buffering off, long timeouts, HTTP/1.1
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 3600s;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
    }
}
```

**Login rate limit behind a proxy**: login allows 10 attempts per minute per client IP. Behind a proxy every request comes from the proxy's address, so without further setup all users share one budget and an attacker who fails 10 logins blocks everyone, admin included, for up to 15 minutes. To avoid that, keep the `X-Forwarded-For` line above and set `KESTREL_TRUSTED_PROXIES` (comma-separated CIDRs, empty by default) to the address APP sees the proxy connect from:

- **nginx and APP both on the host** (binary, `./start.sh`): the peer is `127.0.0.1`. Start APP with `KESTREL_TRUSTED_PROXIES=127.0.0.1/32`.
- **nginx on the host, APP in Docker** (`docker-compose.yml`): the connection reaches the container from the Docker bridge gateway (a `172.x` address), not from `127.0.0.1`. Find it with `docker network inspect app_default --format '{{(index .IPAM.Config 0).Gateway}}'` (the network is `<project directory>_default`; `docker network ls` lists it), put `KESTREL_TRUSTED_PROXIES=<gateway>/32` in `.env`, and run `docker compose up -d`.

For a peer in that list, the backend reads `X-Forwarded-For` from the right and takes the first address that is not a trusted proxy; from any other peer the header is ignored. Trust only addresses of proxies you run: a trusted peer can claim any client address.

> Only when SSE needs a different origin from the page (e.g. a dedicated subdomain) should you set `NEXT_PUBLIC_SSE_BASE` **at build time** (this variable is baked into the static bundle during `next build`; setting it at container runtime has no effect).

---



## Development

### Manual vulnerability retesting

The "Retest" tab on the task details page lets you page through the task's vulnerabilities, review past conclusions and evidence, and manually start a retest. After starting, the current tab keeps its place and shows a spinner with "Retesting"; once the fix is confirmed, the vulnerability status is updated accordingly.

Click "Retest" in the actions area of any row in the vulnerability list, or click "Start Retest" in the "Vulnerability Retest" area of the vulnerability details; fill in the optional fixed version, test conditions, or limits, and the system creates an independent retest agent session while keeping the current page. The flat list, group-by-task, and asset views all support this entry point; while a retest is running, a spinner and "Retesting" are shown: click to enter the corresponding session to watch, and it reverts to "Retest" when finished. Retesting does not require restarting the original scan task; conclusions are "Still reproducible", "Fixed", or "Cannot confirm", and each conclusion, evidence, and session link is saved in the vulnerability details.

On first start, the new backend pre-creates an editable "Vulnerability Retest" (`retester`) agent; you can configure its prompt, LLM, run budget, and tools in Agent management. It uses its bound LLM by default, or the global active configuration when unbound. When a retest session completes successfully with a "Fixed" conclusion, the system automatically sets the vulnerability's handling status to "Fixed"; running, failed, stopped, or other conclusions keep the original status. Original evidence and reports are always preserved. You can also manually select "Fixed" from the status dropdown. While the same vulnerability is being retested, the existing session is reused; after a stop, failure, or service restart, you can start it again.

In this version, history is viewed via vulnerability details and sessions; it is not yet included in vulnerability report exports or task archive packages, and is not automatically linked to traffic captures. Demo mode only generates clearly labeled simulated records and never requests real targets.

### Running and testing locally

```bash
./dev.sh    # backend(:8787) + traffic proxy(:8788) + frontend next dev(:5173) → http://localhost:5173
```

- Backend: `go run ./cmd/kestrel` (without `-tags embedui`, the frontend is not embedded)
- Frontend: `cd web && npm run dev` (`/api` is reverse-proxied to the backend, with hot reload)
- Tests: `go test ./...`
- Mock preview (no backend): `cd web && NEXT_PUBLIC_MOCK=1 npm run dev`

---

## System architecture

This is an **LLM multi-agent-driven autonomous penetration testing system**: a Go monolithic backend (with embedded Next.js frontend) + PostgreSQL; agent capabilities are provided by the [`norma`](https://github.com/Autumn-27/norma) SDK (`agentcore` / `tool` / `permission` / `harness` / `memory` / `transcript`). At its core is a **dual-graph architecture**, plus two autonomy mechanisms built around it: **process-level information exchange between workers** and the **planner's multi-round shared todolist that stabilizes attack chains**.

### Overall layering

```mermaid
flowchart TB
  subgraph FE["Frontend Next.js (go:embed embedded single binary)"]
    UI["Dashboard · Tasks · Assets · Coverage graph · Traffic · Workspace · System settings"]
  end
  subgraph SRV["server (Go net/http)"]
    API["REST /api/*  JWT auth  SSE"]
    ENG["engine scheduling loop"]
    MGR["Manager  task/engine/store lifecycle"]
  end
  subgraph AG["agent (norma SDK)"]
    GO["goals  goal decomposition + scope extraction"]
    PL["planner  the planner (sole intent generator)"]
    WK["worker  executor ×N"]
    MA["mainagent  human-in-the-loop"]
  end
  subgraph DB["PostgreSQL"]
    AGRAPH["Asset graph  assets / companies / task_scope"]
    EGRAPH["Exploration graph  exploration_nodes / anchors / activity"]
  end
  subgraph SUB["Supporting subsystems"]
    PROXY["Traffic recording proxy  MITM + CA tracing"]
    GUARD["guard / intercept  tool approval gate"]
    ENR["enrich  DNS / HTTP async enrichment"]
    EXT["MCP · skills · memory · report"]
  end

  UI -->|HTTP| API
  API --> MGR --> ENG
  ENG --> PL
  ENG --> WK
  API --> MA
  API --> GO
  PL --> DB
  WK --> DB
  MA --> DB
  GO --> DB
  WK -->|"Bash / HTTP fully traced"| PROXY
  WK --> GUARD
  WK --> ENR
  PL -.-> EXT
  WK -.-> EXT
  MA -.-> EXT
```

| Layer | Responsibility |
| --- | --- |
| **Frontend** | Next.js static export, embedded into the single binary via `go:embed`; visualizes tasks/assets/exploration graph/coverage graph, human-in-the-loop chat |
| **server** | `net/http` routing + JWT auth + SSE; `Manager` owns the lifecycle of tasks, engines, and DB stores |
| **engine** | One `plannerLoop` + N worker goroutines per task; intent claiming, timeout/pause/drain |
| **agent** | goals / planner / worker / mainagent; `ToolSet` exposes the dual graphs as LLM tools |
| **db** | Postgres persistence of the dual graphs (pgx); the schema is embedded via `go:embed` and idempotently applied on every start |
| **Supporting** | Recording MITM proxy, approval gate, async enrichment, MCP/skills/memory/report |

### Dual-graph architecture: exploration graph + asset graph

The system splits "**what the goals are**" and "**how far testing has progressed**" into two mutually independent graphs linked by anchors:

- **Asset Graph (globally shared)**: a single source of truth for assets shared across tasks. Nodes are `root_domain / subdomain / ip / service / app / endpoint`, owned by companies; the parent-child relationships domain→subdomain→service→endpoint and the dedup keys are all computed by the program: agents only submit raw information.
- **Exploration Graph (per-task)**: the "thinking and advancing" process of one task. Nodes are `goal` / `intent` / `fact` / `finding (vulnerability)` / `hint`, connected by edges like `spawns / derived_from / yields / proves` into a **lineage chain**, answering "which directions derive from which facts, and what they produced".
- **The two graphs are linked by anchors**: `exploration_anchors(node_id, asset_id)` anchors intents/facts/vulnerabilities to concrete assets: so you can see which assets an exploration direction hits, and conversely look up from a given asset which intents tested it in this task and which facts were derived. This also powers **asset test coverage** and the **asset coverage graph** (in-scope assets + tested highlights).

```mermaid
flowchart LR
  subgraph EG["Exploration graph (per-task · advance chain)"]
    direction TB
    G["goal"]
    I1["intent A"]
    F1["fact"]
    I2["intent B"]
    FD["finding (vulnerability)"]
    G -->|spawns| I1
    I1 -->|yields| F1
    F1 -->|derived_from| I2
    I2 -->|proves| FD
  end
  subgraph AG["Asset graph (globally shared · source of truth)"]
    direction TB
    RD["root_domain"]
    SD["subdomain"]
    SV["service"]
    EP["endpoint"]
    RD --> SD --> SV --> EP
  end
  I1 -. anchor .-> SD
  F1 -. anchor .-> SV
  I2 -. anchor .-> EP
  FD -. anchor .-> EP
```

> Division of labor: the **planner** reads the exploration graph's situation, judges goals, and dispatches **intents** into the frontier only when there are uncovered new directions; a **worker** claims **one intent**, executes with real tools, writes new assets/facts/vulnerabilities back into both graphs, then stops. The asset graph is shared facts; the exploration graph is the per-task advance chain.

### Engine and intent lifecycle (the closed loop of one exploration)

The engine is an **event-driven** closed loop: any graph change wakes the planner, the planner dispatches intents, workers claim and execute intents and write back, and the write-back triggers the next round, until the goal is proven (`prove_goal`).

Two rules keep the loop fed rather than merely busy:

- **Quiet mode refills an empty frontier.** An edge wake-up is skipped only when
  the open-goal set is unchanged **and** at least one intent is still queued.
  "A worker is busy" is not enough: when every intent has been claimed, the
  planner is the only thing that can refill the queue, so it plans immediately
  instead of waiting for the 10-minute heartbeat.
- **A burn streak changes the approach class.** `graph_overview` carries
  `burn_warning` when eight or more intents have ended badly (exhausted or
  blocked) since the last finding. The warning tells the planner to change the
  approach class — a different egress path, entry surface or technique — or to
  fix the shared blocking dependency (WAF 403, auth wall, dead proxy) before
  dispatching another variant. `stagnation_warning` still covers the narrower
  case of the same direction repeated verbatim.

```mermaid
sequenceDiagram
  autonumber
  participant EV as graph-change debounce
  participant P as planner
  participant FR as frontier intent queue
  participant W as worker
  participant PX as recording proxy
  participant DB as dual graphs + activity

  EV-->>P: wake up
  P->>DB: read situation (graph_overview prefetch + coverage/scope)
  P->>FR: dispatch 0..N intents (with asset_ids)
  Note over P,FR: most wake-ups dispatch 0 (no new direction means done)
  W->>FR: claimNext claims one intent
  W->>DB: fetch the raw assets of the intent's asset_ids as initial information
  W->>PX: real tool execution (Kali / Bash / HTTP)
  PX-->>W: response (fully traced + CA verified)
  W->>DB: write back fact / asset / finding + per-step activity
  DB-->>EV: graph change
  EV-->>P: wake again (closed loop)
```

### Process-level information exchange between workers

During a deep exploration, many valuable observations (an error, a response snippet, a hidden parameter) appear in a worker's **execution process** but may never be written as formal facts. To avoid duplicate work and let workers on the chain stand on each other's shoulders, workers can **search processes across works**:

- `search_all_worker_traces(q)`: keyword-search the **execution processes of other works in this task** (automatically excluding the steps of your own intent); hits carry `intent_id`;
- `list_worker_traces` / `get_worker_trace(intent_id, step_ids=[…])`: first see which works have run, then fetch the full content of specific steps of a given work for detailed exchange.

This way, even before a corresponding fact exists on the exploration graph, later workers can reuse observations from others' processes: **information flows between workers at "execution process" granularity**, while the boundary stays the same (each worker still only works on the intent it claimed).

```mermaid
flowchart LR
  WA["worker A (intent #12)"] -->|"per-step activity"| ACT[("exploration graph · activity process store")]
  WB["worker B (intent #34)"] -->|"per-step activity"| ACT
  WC["worker C (intent #56)"] ==>|"1) search_all_worker_traces(q)"| ACT
  ACT ==>|"2) hits on A/B steps (self excluded)"| WC
  WC ==>|"3) get_worker_trace(id, step_ids)"| ACT
  ACT ==>|"4) returns full process content"| WC
```

### The planner's multi-round shared todolist → stable attack chains

Real attack chains are usually **multi-step sequences with dependencies** (e.g.: find an injection point → obtain credentials → move laterally → escalate privileges); dispatching them all in parallel at once would only cause chaos. The planner therefore keeps a **planning todolist that is retained per task and shared across wake-ups**:

- The planner is event-driven, woken on every graph change, but **each wake-up is a brand-new session**; the shared todolist lets it **record a serial exploitation chain once**, then **dispatch intents step by step by dependency** over subsequent rounds, instead of pre-expanding the whole chain in a single round;
- Each round only dispatches intents for next steps whose "prerequisite steps are complete and the facts they depend on exist", and updates the list as progress happens (marking steps satisfied by facts as done).

```mermaid
flowchart TB
  subgraph TODO["Shared todolist (retained per task · persists across wake-ups)"]
    direction LR
    T1["1 injection point  [done]"]
    T2["2 get credentials  [in progress]"]
    T3["3 lateral movement  [pending prerequisite]"]
    T4["4 privilege escalation  [pending prerequisite]"]
    T1 -.prerequisite met.-> T2 -.-> T3 -.-> T4
  end
  R1["round 1 wake-up  dispatch intent ①"] --> T1
  R2["round 2 (① produced a fact)  dispatch intent ②"] --> T2
  R3["round 3 (② produced a fact)  dispatch intent ③"] --> T3
```

Thus, even in an "event-driven + stateless session" environment, the attack chain still **advances steadily, without repetition or reordering**: this is the key to the platform autonomously completing multi-step exploitation chains.

---

## Renaming the platform

The tree ships with a neutral identity so that it carries no third-party
signature. Two tokens cover the whole build:

| Token | Where it appears |
|---|---|
| `kestrel` | Go module path (`module kestrel`) and every import, the binary and `cmd/kestrel`, the cookie (`kestrel_token`), temp prefixes (`/tmp/.kestrel-*`), HMAC labels, user agent, the VPN container (`kestrel-vpn`), the netguard unit and its state paths, the compose project and Postgres volume, package names, the systemd unit |
| `KESTREL` | environment-variable prefix (`KESTREL_PG_DSN`, `KESTREL_GATE`, …), display strings |

A third token, `kestrel`, is only the *visible* brand: the page title, the logo
alt text, the login user name and the copyright line. It has no build
dependencies, so it is the safe one to change by hand.

`scripts/rebrand.py` swaps a token across every text file **and** renames the
files and directories that carry it. It is re-runnable, and it is deliberately
not a `sed`:

* it will not touch English words that merely contain the token;
* it will not touch the places where the same letters mean something else. The
  shipped token is chosen to make that list short, but if you rename *to* a
  common word, check `PROTECTED` / `PROTECTED_PATHS` at the top of the script
  first (the Next.js `src/app` tree, the `"app"` asset-type value used by the
  ScopeSentry integration and the mobile-reversing skills are the known
  collisions).

```bash
# 1. preview: --show-lines prints every line it would change
./scripts/rebrand.py --from kestrel --to acme --prefix-from KESTREL --prefix-to ACME --dry-run --show-lines

# 2. apply
./scripts/rebrand.py --from kestrel --to acme --prefix-from KESTREL --prefix-to ACME

# 3. the visible brand
./scripts/rebrand.py --from kestrel --to acme --prefix-from KESTREL --prefix-to ACME
```

Then rebuild everything, because a stale artifact keeps the old name:

```bash
rm -rf server/webui/dist web/out          # generated, both git-ignored
npm --prefix web run build:static
./build.sh                                 # binary with -tags embedui
go test ./...                              # needs KESTREL_PG_DSN=<postgres dsn>
```

Binary files (images, compiled shells, archives) are skipped by design: if one
embeds the old name it has to be regenerated, not patched. `screenshots/` and
`web/media/` show the old UI, so regenerate them after branding.

## Publishing this repository

This tree is published at `blackfoxxx/kestrel`, and the values below are already
set. To publish a copy under another account or brand, change them once:

| Placeholder | Where |
|---|---|
| `blackfoxxx/kestrel` | `install.sh` (`KESTREL_REPO` default) and the install/update commands in this README |
| `KESTREL` | the visible brand: page title, logo alt text, login user name, copyright line |
| `kestrel` | the internal identity (module, binary, cookie, env prefix); optional, see below |

```bash
# 1. one-time: set the repository the installer should clone
sed -i 's|^KESTREL_REPO=.*|KESTREL_REPO="blackfoxxx/kestrel"|' install.sh

# 2. one-time: brand it (see "Renaming the platform")
./scripts/rebrand.py --from kestrel --to yourbrand --prefix-from KESTREL --prefix-to YOURBRAND
./scripts/brand-assets.py --text YOURBRAND      # regenerate the placeholder logo

# 3. rebuild what embeds the UI, then commit
rm -rf web/out server/webui/dist
npm --prefix web run build:static && ./build.sh
git add -A && git commit -m "branding"

# 4. push
git remote add origin git@github.com:blackfoxxx/kestrel.git
git push -u origin main

# 5. cut a release (the workflow builds and uploads the archives)
git tag v1.0.0 && git push origin v1.0.0
```

After step 5 the one-line install works:

```bash
curl -fsSL https://raw.githubusercontent.com/blackfoxxx/kestrel/main/install.sh | bash
```

Repo settings worth setting by hand: a description and topics
(`pentest`, `ai-agents`, `security-automation`, `golang`, `nextjs`), and private
vulnerability reporting under **Settings → Security**.

## References

The exploration model follows the blackboard pattern popularised for this problem
by [Cairn](https://github.com/oritera/Cairn) (AGPL-3.0): a shared board of
confirmed **facts**, declared **intents** and human **hints** that workers extend
as they go, instead of fixed agent roles and workflows. This is a conceptual
acknowledgement — no Cairn code is used or vendored (Cairn is Python; this
platform is Go). The exploration graph, the asset graph and the todolist that
carries an attack chain across stateless wake-ups are this project's own
implementation, inherited from the core described above.


## License and disclaimer

### Open source license

This project is licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)**; see the [LICENSE](LICENSE) file in the repository root for the full terms.

This means anyone may freely use, modify, and distribute this project, but **derivative works must also be open-sourced under AGPL-3.0**; in particular, **if you modify this project and provide it to users over a network (e.g. deployed as an online service), you must also make the corresponding complete source code available to those users**.

> ⚠️ **Important**: the open source license itself does not restrict how the software is used. The "Usage restrictions" and "Disclaimer" below are additional terms and a solemn statement from the maintainers to users, so please abide by them.

**This platform is an offensive-security tool. Use it only against systems you own, or that you are explicitly authorized to test (your own lab, your organization's assets, or a bug bounty / vulnerability disclosure program's targets within its published scope and rules of engagement). Any use without authorization is a violation of these terms.**

### Permitted use

- **Read, learn, and study this project's source code**;
- Run it against **systems you own** or in **isolated lab environments**;
- Run it against **authorized bug bounty / vulnerability disclosure program targets**, within their published scope and rules of engagement;
- Academic research and code review.

### Prohibited actions

- **It is strictly forbidden to scan, probe, exploit, or attack any website, online service, or networked system without the explicit authorization of its owner**;
- It is strictly forbidden to test outside a program's published scope, or in violation of its rules of engagement;
- It is strictly forbidden to use this tool for illegal intrusion, data theft, extortion, denial of service, or any destructive or criminal activity;
- It is strictly forbidden to use this tool for anything that violates the laws and regulations of your country/region.

### Compliance responsibility

Users must comply with all laws and regulations of their country/region regarding cybersecurity, data protection, and computer crime. **All legal liability and consequences arising from the use of this tool are borne by the user.**

### Disclaimer

This project is provided "as is", without any express or implied warranty. The authors and contributors are not liable for any direct or indirect loss, data loss, system damage, or legal disputes caused by the use of this tool (whether used properly or not). **Downloading, installing, or using this project means you have read, understood, and agreed to all of the above terms.**
