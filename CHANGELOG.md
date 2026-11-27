# Changelog

All notable changes to this project are documented in this file. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

This tree is a superset of the upstream `0.5.1` release; the
subsystem-by-subsystem comparison, including what was deliberately not carried
over, is in [COMPARISON.md](COMPARISON.md).

## [Unreleased]

### Added

- **Provider presets for hosted LLM gateways.** OpenRouter, DeepSeek,
  OrcaRouter and Refuseless join Anthropic, OpenAI and Ollama
  as defaults: one env var plus a key (`KESTREL_LLM_PROVIDER=openrouter`,
  `OPENROUTER_API_KEY=…`) and the format, base URL and starting model come from
  one table (`agent/presets.go`). A lone gateway key is inferred when the
  provider variable is unset, spellings (`orcarouter`, `open-router`,
  `refusal-free`) are aliased, and explicit `KESTREL_LLM_BASE_URL` /
  `KESTREL_LLM_MODEL` still win. The Settings → LLM form offers the same table
  as one-click fills, served by `GET /api/llm/presets` so the UI and the server
  share one definition.
- **Automatic leaked-credential discovery.** A recon-phase sweep derives each
  task's target domains from its goal (assets corroborate, and stand alone only
  when the goal names no domain at all), searches the leak corpus for free once
  per rescan window, unlocks within a per-task point budget, and hands the
  accounts to a worker that tries the login. `leakradar_test_account` performs
  the login deterministically: the server decrypts the password, substitutes it
  into the request, sends it through the task's own egress, checks a success
  marker, records the verdict with evidence and promotes a working account to a
  verified credential. The password never enters the model context, and the URL
  host must be the account's own domain or a task asset.
- **Worker auto-resume.** A run that ends blocked, or stopped by something
  outside the intent, is re-queued automatically — bounded per intent, with a
  cool-down, and never for a terminal task.
- **Planner transport failover.** Two consecutive rounds lost to a transport
  failure move the task's LLM chain cursor, so a dead endpoint stops costing
  rounds. A per-(task, profile) breaker adds a sliding-window cool-off.
- **Skills: exhaustive agent mapping.** Every shipped skill is classified
  (`target` / `method` / `tool` / `report` / `platform` / `knowledge`) and bound
  to the agents that can use it; the catalogue is budgeted so it never clips.
- **Skill auto-load.** When a skill is the clear winner for an intent, it is
  loaded and recorded, so the procedure is in context before the first tool call.
- **Goal-loop brake.** A per-goal intent budget, a near-duplicate guard and a
  `park_goal` path stop a planner from grinding one direction forever.
- **Reboot survival.** Snapshot/restore scripts, a boot check, and a root-level
  netguard timer that heals the host-VPN/tailnet race.
- **Audit ledger.** An append-only, hash-chained `operator_audit` table with
  export and chain verification, plus a doctor check.

### Changed

- **Shutdown drain.** `SIGTERM` stops claiming work and waits
  (`KESTREL_SHUTDOWN_DRAIN`, default 90s) for runs in flight to reach a persistence
  point; compose sets `stop_grace_period: 120s`.
- **Planner context diet.** The planner request carries a bounded digest instead
  of the full history, which is what made long engagements affordable.
- **State of play is derived, not written by a model**, so it cannot drift and is
  identical before and after a restart.

### Fixed

- The arm64 container image failed to build: bbot's `gowitness` module needs
  Google Chrome, and Google ships no linux-arm64 Chrome, so its setup error
  tripped the build's smoke-test guard. The guard now drops that one module on
  arm64 (amd64 still proves it), so `docker compose up --build` and the
  published multi-arch image build on both architectures.
- A planner round that failed at the transport layer was retried with the same
  profile; it now moves the chain cursor.
- Failover audit wording now names the real cause (kept failing / quota
  exhausted / empty turns) instead of a fixed string.
- An orphaned sing-box router survived a restart; the router is now owned by its
  config path and swept from `/proc` on startup.
- The task-detail tab strip clipped its last tabs (a fixed-height, hidden-scroll
  row); it now wraps, so every tab is reachable.
- Deleting a task while a leak sweep was in flight left orphaned rows; both
  tables now cascade from `tasks`, and the sweep re-checks the live registry
  before every write.

## [1.0.0]

First release of this build: a single merged platform with a Go backend, an
embedded Next.js frontend and PostgreSQL, covering:

- autonomous recon and exploitation driven by an exploration graph, with an
  asset graph beside it for scope and coverage;
- footholds and lateral movement: sessions, reverse shell, layered tunnels
  (chisel / suo5) with per-task MITM hot-swap, intranet topology, credentials;
- evidence: recording traffic proxy, browser-extension capture, findings with
  merged duplicates and confidence-scored facts;
- scope enforcement: rules of engagement, egress screening, tarpit, time-boxed
  auto-allow, staged scope approval, and an append-only audit ledger;
- egress control: per-target choice of direct or Mullvad VPN, with adaptive exit
  rotation and a router that keeps the tailnet reachable;
- operations: `kestrel doctor`, port audit, freeze detection, a P0 watchdog, a user
  agent pool, database backup/restore and a boot check.
