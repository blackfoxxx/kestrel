# This build vs. the upstream release

**Baseline.** The project this tree descends from last published a release as
`v0.5.1` (2026-11-05). Everything below is measured against the source of that
tag — not against a running installation, which can hold extra skills in
`skills/` because skills are read from disk. The original Chinese repository is
no longer public; `v0.5.1` is the English-language fork, and it is the last
public baseline that exists.

This tree is a **superset** in behaviour: no Go source file and no bundled
skill of `v0.5.1` was removed, and every route and table still exists. The only
things not carried over are the upstream screenshots (replaced, see below) and
its `docs/` working notes, which are git-ignored here by design.

---

## At a glance

Measured with `find`, `grep` and `wc` on both trees (see
[Reproducing this](#reproducing-this)).

| | 0.5.1 | this build |
|---|---|---|
| Go source | 368 files · 98,137 lines · 16 packages | 554 files · 141,659 lines · 24 packages |
| Go test files | 184 | 282 |
| Bundled skills | 10 | 92 |
| PostgreSQL tables | 53 | 63 |
| Authenticated HTTP routes | 257 | 321 |
| React components (`.tsx`) | 151 | 160 |
| Top-level UI screens | — | + Intranet, VPN, Audit |
| New Go packages | — | `recon`, `session`, `stage`, `tunnel`, `tools`, `honeydetect`, `agent/chainskel` |

Identity is the other visible difference: the upstream name, environment prefix,
module path, binary, cookie, container and volume names are gone. Only `NOTICE`
and this file name the upstream project, as the AGPL requires.

---

## 1. Leaked-credential discovery (new)

The largest new subsystem. Upstream has no leak-corpus integration at all.

- **Automatic, not manual.** A recon-phase sweep derives the registrable domains
  a task is actually about — from its own assets first, from the goal text only
  while a task has no domain assets — then searches every leak category, free,
  at most once per rescan window per domain. The operator never types a domain
  or presses "search".
- **Budgeted unlocking.** Unlocks run under a per-task point budget, so a task
  cannot burn the account's quota on its first sweep. The remaining budget is
  visible before anything is spent.
- **Deterministic login validation.** `leakradar_test_account` makes the server
  decrypt the password, substitute `{{username}}`/`{{password}}`/`{{basic}}`
  into the agent's request, send it through **that task's egress**, check a
  success marker and record the verdict. The plaintext never enters the model
  context, and the URL host must be the account's own domain or one of the
  task's assets, so a password cannot be replayed at a third party.
- **Credentials, not notes.** A working account is promoted to a verified
  credential automatically, which then feeds the credential store and the reuse
  planner described in §3.

Tools: `leakradar_domain_report`, `leakradar_accounts`,
`leakradar_fetch_accounts`, `leakradar_unlock_accounts`,
`leakradar_mark_account`, `leakradar_test_account`,
`leakradar_reveal_account` (browser-only logins).

Code: `server/leakradar.go`, `server/leakradar_auto.go`, `db/leakradar.go`,
tables `leakradar_domains` and `leaked_accounts`. The API
key is stored encrypted (`gcm1:` envelope) in settings, not in the environment.

## 2. Egress control (new)

Upstream has one global proxy setting. This build decides egress **per target**.

- **Mullvad for scan and attack traffic only.** A WireGuard exit is applied to
  target traffic through a local sing-box router (`:7890`), with a separate
  forced-VPN listener (`:7891`) for the browser. The platform's own LLM and API
  traffic is not tunnelled, and the `vpn_rotate` tool moves the exit to another
  country when the current one is blocked or fingerprinted — preferred over
  public proxy lists, which are out of scope.
- **Per-target choice.** Each target can be pinned to the VPN or left direct;
  the choice is stored with the target and applied by the router, not by the
  agent remembering a flag.
- **Netguard.** `scripts/netguard.sh` (systemd unit `kestrel-netguard`) repairs
  the host-VPN/tailnet race: when the tunnel comes up, `tailscaled` loses its
  control connection and does not re-dial by itself. The timer restarts it, at
  most once per cool-down, so **Tailscale keeps working** while target traffic
  is on the VPN. `scripts/bootcheck.sh` runs the same check after a reboot.
- **Disguise gate.** Requests that fail the gate learn nothing: no SPA, no
  `/api/*`, no SSE — every path gets a byte-identical fake nginx welcome page.
  It is wrapped outside authentication (the JWT layer stays where it was) and is
  on by default off-loopback. It defeats automated fingerprint matching, not a
  targeted attacker, and the code says so.
- **Port audit.** Startup records the host's pre-existing listeners as a
  baseline and reports foreign listeners that appear later, so a service the
  platform did not start is visible instead of silently assumed to be ours.

Code: `server/vpn.go`, `server/vpn_http.go`, `server/vpn_rotate.go`,
`server/gate.go`, `server/portaudit.go`, `scripts/netguard.sh`,
`scripts/install-netguard.sh`, `scripts/systemd/kestrel-netguard.service`.
UI: **System → VPN**.

## 3. Intranet operations (new)

Upstream stops at "a finding exists". This build carries the pivot phase through
to a working tunnel, a shell and a credential store.

- **Sessions and shells.** `register_session`, `session_exec`, `session_read`,
  `session_write`, `session_recon` manage footholds through the approval gate;
  the web shell layer includes a `disable_functions` bypass (LD_PRELOAD, with the
  payload generated by `session/ldpreloadgen`) and an encrypted HTTP shell.
- **Reverse shells.** `reverse_listen` starts a managed **penelope** process over
  its MCP interface (token-authenticated, auto PTY upgrade, session log on disk)
  and mirrors the session into the ledger, so `session_exec`/`session_read` work
  against it like any other foothold.
- **Tunnels.** `tunnel_deploy`, `tunnel_probe`, `tunnel_list`,
  `tunnel_teardown` drive **chisel** (reverse SOCKS5 / single-port forward) and
  **suo5** (HTTP tunnel through a web shell when the target has no outbound
  access). Deployment stages the client binary through the file-staging service
  so nothing is fetched from the internet from inside the target.
- **File staging.** `stage_share` publishes a generated payload at
  `/s/<24-byte-token>/<name>` with a hard TTL (15 min default, 2 h cap),
  one-shot download and no directory listing.
- **Credential store.** `add_credential`, `list_credentials`,
  `credential_reuse_plan` keep hashes, plaintexts and validated logins with a
  scoring pass (`db/credential_score.go`) that ranks reuse candidates by reach.
- **Topology.** `recon/` parses passive intranet output (routes, ARP, sessions,
  services) into the asset graph; the **Intranet** screen puts sessions,
  tunnels, credentials and the topology on one page for the operator.

Code: `session/`, `tunnel/`, `stage/`, `recon/`, `server/session*.go`,
`server/reverse.go`, `server/tunnel.go`, `server/credentials.go`,
`server/intranet.go`.

## 4. The autonomous loop (hardened)

Upstream's planner can grind: one measured goal absorbed 357 of 993 intents
(36% of a task) while the planner kept minting paraphrases of the same dead
approach. This build puts brakes and recovery around the loop.

- **Goal budget and dedup** (`agent/goal_budget.go`, `agent/intent_dedup.go`):
  a per-goal intent budget, a near-duplicate guard and a `park_goal` path.
- **Stuck detection and anti-trap** (`agent/stuck.go`, `agent/antitrap.go`):
  repeated failures stop being retried as if they were new information.
- **Honeypot scoring** (`agent/honeypot.go`, `honeydetect/`): static signatures
  over banners, titles, bodies and TLS certificates produce a 0–1 confidence
  score with evidence; the planner gets fixed handling rules for scored assets.
- **Untrusted content** (`agent/untrusted.go`): target output is data, not
  instructions, and the prompt structure says so explicitly.
- **Independent verification** (`agent/verifier.go`, `server/finding_checks.go`):
  a finding is re-checked in a separate session whose default stance is
  falsification — replay the PoC, compare against a control request, reject
  scanner-signature "evidence". The verdict is `verified`, `false_positive` or
  `inconclusive`, recorded with this run's evidence; only `verified` promotes
  the finding to confirmed.
- **Worker auto-resume** (`server/worker_resume.go`): a run that ends `blocked`
  (provider jitter, tool blow-up, shutdown mid-run) is re-queued — bounded per
  intent, with a cool-down, never for a terminal task.
- **Planner failover** (`server/llm_breaker.go`): two consecutive transport
  failures move the task's LLM chain cursor, and a per-(task, profile) sliding
  window cools off a profile that keeps dying.
- **Checkpoints** (`agent/checkpoint.go`) and timeout coordination
  (`server/timeout_resume.go`, `server/engine_timeout*.go`).

## 5. Evidence, reporting, audit

- **Hash-chained audit ledger** (new). `operator_audit` is append-only and
  chained; `GET /api/audit` queries it, `/api/audit/verify` walks the chain and
  reports the first broken link, `/api/audit/export` streams CSV in id-cursor
  pages, `kestrel doctor` checks it, and **System → Audit** shows it.
- **Finding merge and checks** (`db/finding_merge.go`, `db/finding_checks.go`):
  evidence for the same entry point collapses into one finding instead of N
  copies, with a history of each verification round.
- **Report writer** (`agent/promptcatalog.go`): a dedicated agent that writes the
  report for one confirmed finding and saves it back to that finding.
- **Task deletion is structural** (new): the leak domain and leaked-account
  tables cascade from `tasks` by foreign key, and an in-flight sweep re-checks
  the live registry, so deleting a task mid-sweep cannot leave orphans.

## 6. Skills and agents

- **92 skills instead of 10**, classified by kind (`target` / `method` / `tool` /
  `report` / `platform` / `knowledge`) and bound to the agents that may use them
  (`db/skill_defaults.go`), with a budgeted catalogue so the listing never
  clips.
- **Skill auto-load** (`agent/skillmatch.go`): when one skill is the clear
  winner for an intent it is loaded and recorded before the first tool call.
- **Chains** (`agent/chainskel/`): L2/L3 distilled decision skeletons for nine
  categories (web, ad, app, priv, pwn, recon, rev, pivot, meta), embedded in the
  binary and routed by code — the model is not asked to choose its own
  methodology.
- **English-only surface enforced by a test** (`tools/cjk_lint_test.go`): any
  CJK rune in a user-visible string literal (tool descriptions, schemas,
  prompts, API errors) fails the test suite unless annotated; Chinese used as
  *matching data* (matcher keywords, vendor names) carries a `cjk-allow` reason.
  Comments are out of scope by design.

## 7. Operations and distribution

- **Shutdown drain** (new): `SIGTERM` stops claiming intents, stops planning and
  waits `KESTREL_SHUTDOWN_DRAIN` (90 s default) for runs in flight to persist;
  compose sets `stop_grace_period: 120s` so Docker does not kill it mid-drain.
- **Backups and reboot survival**: `scripts/backup.sh`, `backup-db.sh`,
  `restore.sh`, `bootcheck.sh` plus the netguard timer.
- **`kestrel doctor`**: read-only preflight (database, LLM profile, audit chain,
  VPN egress, data dir, tool manifest, tunnel tools, disguise gate, callback
  address) with OK/WARN/FAIL/SKIP and an exit code.
- **Installer**: works as `curl … | bash` with no checkout, `--method
  docker|release|local`, `--repo/--dir/--version`, `-y`, and no prompts when
  stdin is not a TTY.
- **Release artifacts**: versioned archives plus stable
  `kestrel-<os>-<arch>.zip` aliases, checksums, and `packaging/` shipped so
  `doctor` works from an unpacked archive.
- **Neutral deployment**: compose project `kestrel`, ports 8787/8788/5432,
  volumes `kestrel_pgdata`, VPN container `kestrel-vpn`, systemd unit
  `kestrel.service` — none of it collides with an existing installation.
- **Provider presets** (new): OpenRouter, DeepSeek, OrcaRouter and
  norefusal.ai join Anthropic, OpenAI and Ollama as first-class defaults, with
  base URL, starting model and key variable in one table
  (`agent/presets.go`). `KESTREL_LLM_PROVIDER=openrouter` plus
  `OPENROUTER_API_KEY` is enough, a lone gateway key is inferred when the
  variable is unset, and the UI fetches the same table from
  `GET /api/llm/presets` instead of keeping its own copy of the base URLs.

---

## Behaviour changes worth knowing

- The startup banner is the platform's own name, not the upstream ASCII art.
- Task deletion cascades (upstream left leak/session rows behind).
- The planner request carries a bounded digest instead of the full history;
  state of play is derived from the database, so it is identical before and
  after a restart.
- Failover audit wording names the real cause (kept failing / quota exhausted /
  empty turns) instead of a fixed string.
- An orphaned sing-box router is now owned by its config path and swept from
  `/proc` on startup.

## What was deliberately not carried over

- **The upstream identity** — name, module path, environment prefix, binary,
  cookie, temp paths, user agent, container/volume names. It survives only in
  `NOTICE` (AGPL §5/§13) and in this comparison.
- **The screenshot gallery** — the images were the upstream UI; a new install
  should show its own.
- **One skill** (`platform`-category auth/RCE walkthrough) that existed in the
  merged working tree but not in `v0.5.1`. It is recoverable from history if
  needed.

## Limits of this comparison

- It compares source trees, not behaviour under a specific engagement. Where a
  number is given, it is a file/table/route count, reproducible with the
  commands below.
- **External tools are not bundled.** `suo5`, `suo5-payloads`, `chisel`,
  `gogo`, `fscan`, `naabu`, `ligolo`, `nxc`, `impacket`, `mimikatz`,
  `pypykatz`, `laZagne`, `peass`, `penelope` are separate programs installed by
  the operator. `kestrel doctor` lists what is missing; the platform runs
  without them, but the tunnel and post-exploitation tools that need them fail
  with a clear message.
- The leak-corpus features need a LeakRadar key and a plan with points; without
  the key the sweep is skipped and says so.
- The VPN features need a Mullvad account and the host's Docker socket; without
  them the VPN card is read-only status.

## Reproducing this

```bash
# baseline: the last public release
git clone --branch v0.5.1 <upstream-url> /tmp/upstream

# counts
find /tmp/upstream -name '*.go' | wc -l
find /tmp/upstream -name '*_test.go' | wc -l
grep -c 'CREATE TABLE IF NOT EXISTS' /tmp/upstream/db/schema.sql
ls -1 /tmp/upstream/skills | wc -l
grep -rn 'HandleFunc\|mux.Handle' /tmp/upstream/server/*.go | wc -l

# and the same against this tree
```

Routes are counted as route registrations, so a route that gained a method or a
second handler in this build counts twice; the shape of the difference is what
matters, not the last digit.
