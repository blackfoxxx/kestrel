package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/agent"
	"kestrel/db"
	"kestrel/guard"
	actool "github.com/Autumn-27/norma/tool"
)

// TestAgentWiringLive is an opt-in integration check: it connects the real
// database, spawns every MCP server an agent is bound to, loads its skills and
// reports what the model would actually see. Unlike the unit tests it proves the
// wiring end to end — a green run means "this agent has these tools right now".
//
//	KESTREL_WIRING_TEST=1 KESTREL_WIRING_DSN=... go test -run TestAgentWiringLive ./server/
//
// It is skipped by default because it needs reachable MCP endpoints (the browser
// server is stdio and needs node on PATH, which a plain Go image does not have).
//
// The DSN comes from KESTREL_WIRING_DSN rather than KESTREL_PG_DSN on purpose:
// TestMain calls db.SuffixTestDatabase("server"), which appends "_server" to the
// configured database so parallel packages cannot collide. That isolation database
// is freshly seeded, so pointing this test at KESTREL_PG_DSN would audit an empty
// schema instead of the deployment under test.
func TestAgentWiringLive(t *testing.T) {
	if os.Getenv("KESTREL_WIRING_TEST") != "1" {
		t.Skip("set KESTREL_WIRING_TEST=1 to run the live wiring check")
	}
	if real := os.Getenv("KESTREL_WIRING_DSN"); real != "" {
		if err := os.Setenv("KESTREL_PG_DSN", real); err != nil {
			t.Fatal(err)
		}
	}
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatalf("manager: %v", err)
	}
	defer m.Close()

	skillDir, err := filepath.Abs("../skills")
	if err != nil {
		t.Fatal(err)
	}
	// hostTools is what actually instantiates traffic/orchestration/retest/check/
	// platform/custom tools; passing nil would leave out exactly the tools this test
	// is meant to catch.
	srv := New(context.Background(), m, t.TempDir(), t.TempDir(), t.TempDir(), WithNoBackgroundRuntimes())
	wireAgentAugment(m.pg, skillDir, srv.hostTools)
	// Resolve is where the tools table filter, description/schema overrides, usage
	// metering and the audit ledger attach. Wiring it here means the checks below
	// look at the same tool instances an agent actually receives.
	wireTools(m.pg, buildDomainReg(m.Assets())) // same registry the server assembles

	agents, err := m.pg.ListAgents()
	if err != nil {
		t.Fatalf("list agents: %v", err)
	}
	if len(agents) == 0 {
		t.Fatal("no agents in the database")
	}

	ctx := context.Background()
	for _, a := range agents {
		// Assistant conversations run on norma's DefaultTools (read/write/edit/bash/…)
		// plus the agent's skills and MCP servers; worker/planner/goals build their own
		// code-owned base inside their runners, so only the assistant base is modelled
		// here — it is the one the UI chats to.
		base := actool.DefaultTools()
		extra, def, cleanup := agent.AugmentTools(ctx, a.Key, base)
		names := make([]string, 0, len(extra))
		var skillTool, bash bool
		perServer := map[string]int{}
		for _, tl := range extra {
			n := tl.Name()
			names = append(names, n)
			switch n {
			case "Skill":
				skillTool = true
			case "Bash":
				bash = true
			}
			if strings.HasPrefix(n, "mcp__") {
				parts := strings.SplitN(n, "__", 3)
				if len(parts) == 3 {
					perServer[parts[1]]++
				}
			}
		}
		cleanup()

		// Every tool the agent can finally call must pass through the audit wrapper:
		// a tool that bypasses it is an action against a target with no evidence.
		resolved := agent.ToolResolve(
			agent.WithRunInfo(ctx, agent.RunInfo{TaskID: 1, IntentID: 1}),
			a.Key, append(append([]actool.CoreTool{}, base...), extra...))
		var unaudited []string
		for _, tl := range resolved {
			if _, ok := tl.(*auditedTool); !ok {
				unaudited = append(unaudited, tl.Name())
			}
		}
		if len(unaudited) > 0 {
			t.Errorf("%s: %d resolved tool(s) bypass the audit ledger: %v", a.Key, len(unaudited), unaudited)
		}
		if len(resolved) == 0 {
			t.Errorf("%s: ToolResolve returned no tools", a.Key)
		}

		if !bash {
			// Both the verifier and the retester are told to replay a PoC; that is only
			// honest if they can actually run commands.
			t.Errorf("%s: no Bash tool — an agent told to replay a PoC cannot execute", a.Key)
		}
		// The Skill meta-tool must appear exactly when the agent has a visible
		// skill. The expectation comes from the database, not a hardcoded list:
		// visibility is operator-editable, and a test that pins one agent's default
		// fails the moment someone toggles a skill in the UI.
		visible, _ := m.pg.AgentSkillNames(a.ID)
		wantSkill := len(visible) > 0
		if skillTool != wantSkill {
			t.Errorf("%s: Skill meta-tool present=%v but %d visible skill(s) in agent_skill_visibility", a.Key, skillTool, len(visible))
		}
		if a.Key != "verifier" && len(def.Deferred) == 0 && len(perServer) == 0 {
			t.Errorf("%s: bound MCP servers produced no tools and nothing deferred", a.Key)
		}

		// A row in the tools table is only a binding/filter — the tool must also be
		// instantiated by the runner. For an assistant conversation that means every
		// bound builtin has to appear in its resolved set, or the agent is told (in the
		// UI and by its own prompt) that it can do something it has no tool for. This
		// is the check that caught the verifier having zero verification tools.
		//
		// Excluded on purpose: non-assistant roles (worker/planner/goals build their own
		// domains tool set inside their runners) and the traffic_* family, which the
		// manager only instantiates while traffic capture is running.
		if a.Role == "assistant" {
			if rows, err := m.pg.ListTools(); err == nil {
				have := map[string]bool{}
				for _, n := range names {
					have[n] = true
				}
				var nowhere []string
				for _, tl := range rows {
					if !tl.Enabled || tl.Kind != "builtin" || strings.HasPrefix(tl.Key, "traffic_") {
						continue
					}
					for _, k := range tl.Agents {
						if k == a.Key && !have[tl.Key] {
							nowhere = append(nowhere, tl.Key)
						}
					}
				}
				if len(nowhere) > 0 {
					t.Errorf("%s: %d bound builtin tool(s) not instantiated by the runner: %v", a.Key, len(nowhere), nowhere)
				}
			}
		}
		t.Logf("%-10s tools=%3d skill=%-5v deferred=%3d global=%3d servers=%v",
			a.Key, len(extra), skillTool, len(def.Deferred), len(def.GlobalNames), perServer)
	}
}

// TestRoEDenyLive proves the deployed settings actually gate an autonomous run:
// with roe_enforcement=deny, a worker-context Bash call to a host outside the
// task's registered scope is blocked in the same turn, while a host on the
// declared tooling-egress allowlist still goes through. Opt-in for the same
// reason as TestAgentWiringLive (needs the deployment's database).
//
//	KESTREL_WIRING_TEST=1 KESTREL_WIRING_DSN=postgres://... go test -run TestRoEDenyLive ./server/
func TestRoEDenyLive(t *testing.T) {
	if os.Getenv("KESTREL_WIRING_TEST") != "1" {
		t.Skip("set KESTREL_WIRING_TEST=1 to run the live RoE check")
	}
	if real := os.Getenv("KESTREL_WIRING_DSN"); real != "" {
		if err := os.Setenv("KESTREL_PG_DSN", real); err != nil {
			t.Fatal(err)
		}
	}
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatalf("manager: %v", err)
	}
	defer m.Close()

	cfg := newRoEConfig(m.pg)
	mode := cfg.Mode()
	if mode != "deny" && mode != "strict" {
		t.Skipf("live roe_enforcement is %q; set it to deny (or strict) to exercise the gate", mode)
	}
	var taskID int64
	if err := m.pg.QueryRow(`SELECT task_id FROM task_scope ORDER BY task_id LIMIT 1`).Scan(&taskID); err != nil {
		t.Skipf("no registered task scope in this database: %v", err)
	}
	g := guard.New()
	g.SetRoE(cfg)
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskID})

	run := func(cmd string) (bool, string) {
		input, _ := json.Marshal(map[string]string{"command": cmd})
		blocked, msg, _ := g.Hooks().PreToolUse(ctx, "Bash", input)
		return blocked, msg
	}
	if blocked, msg := run(`curl -sS -m 5 https://example.com/`); !blocked {
		t.Fatalf("task %d: out-of-scope host was not blocked in mode %s: %s", taskID, mode, msg)
	}
	allow := cfg.Allow()
	if len(allow) == 0 {
		t.Fatal("no tooling-egress allowlist is configured; the check would flag the agent's own tooling")
	}
	if blocked, msg := run(`curl -sS -m 5 https://raw.githubusercontent.com/templates/x`); blocked {
		t.Fatalf("allowlisted tooling egress was blocked: %s", msg)
	}
}

// TestVPNRotateToolLive proves the agent-facing rotation tool is wired and that
// its validation runs before the container is touched: an unknown country must
// come back as an error with the tunnel still up. Opt-in, same env as the other
// live tests.
//
//	KESTREL_WIRING_TEST=1 KESTREL_WIRING_DSN=... go test -run TestVPNRotateToolLive ./server/
func TestVPNRotateToolLive(t *testing.T) {
	if os.Getenv("KESTREL_WIRING_TEST") != "1" {
		t.Skip("set KESTREL_WIRING_TEST=1 to run the live VPN tool check")
	}
	if real := os.Getenv("KESTREL_WIRING_DSN"); real != "" {
		_ = os.Setenv("KESTREL_PG_DSN", real)
	}
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatalf("manager: %v", err)
	}
	defer m.Close()
	srv := New(context.Background(), m, t.TempDir(), t.TempDir(), t.TempDir(), WithNoBackgroundRuntimes())
	if srv.vpn == nil {
		t.Fatal("vpn subsystem not initialised")
	}

	var tool actool.CoreTool
	host, _ := srv.hostTools()
	for _, tl := range host {
		if tl.Name() == "vpn_rotate" {
			tool = tl
		}
	}
	if tool == nil {
		t.Fatal("vpn_rotate is not in the runtime tool set")
	}
	before, _, _ := m.pg.GetSetting(db.SettingVPNCountry)
	raw, _ := json.Marshal(map[string]any{"country": "Atlantis", "reason": "live wiring test"})
	res, err := tool.Call(agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 1}), raw, &actool.ToolContext{AgentID: "worker"})
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "relay list") {
		t.Fatalf("expected the relay-list refusal, got error=%v %s", res.IsError, res.Flatten())
	}
	after, _, _ := m.pg.GetSetting(db.SettingVPNCountry)
	if before != after {
		t.Fatalf("a rejected rotation changed the country: %q -> %q", before, after)
	}
}
