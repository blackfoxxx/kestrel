package server

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/agent"
)

// A tools-table row is only a binding/filter: a tool the runner never instantiates
// exists in the UI and in the agent's prompt but cannot be called.
// TestAgentWiringLive proves that for assistant roles; the leakradar tools are host
// tools bound to worker/pentest/mainagent, so this pins the other half — every
// leakradar row bound to one of those agents must also be instantiated by
// hostTools() and survive ToolResolve for that agent.
//
// Opt-in like the wiring test: it needs the deployment's database and skills tree.
func TestLeakradarToolsResolveLive(t *testing.T) {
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
	srv := New(context.Background(), m, t.TempDir(), t.TempDir(), t.TempDir(), WithNoBackgroundRuntimes())
	wireAgentAugment(m.pg, skillDir, srv.hostTools)
	wireTools(m.pg, buildDomainReg(m.Assets()))

	// What the runner can actually hand out, before the DB filter.
	hostTools, _ := srv.hostTools()
	instantiated := map[string]bool{}
	for _, tl := range hostTools {
		instantiated[tl.Name()] = true
	}
	want := []string{
		"leakradar_domain_report", "leakradar_fetch_accounts", "leakradar_unlock_accounts",
		"leakradar_accounts", "leakradar_mark_account",
	}
	rows, err := m.pg.ListTools()
	if err != nil {
		t.Fatal(err)
	}
	byKey := map[string][]string{}
	for _, r := range rows {
		byKey[r.Key] = r.Agents
	}
	agents, err := m.pg.ListAgents()
	if err != nil {
		t.Fatal(err)
	}
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 1, IntentID: 1})
	checked := 0
	for _, a := range agents {
		if a.Key != "worker" && a.Key != "pentest" && a.Key != "mainagent" {
			continue
		}
		checked++
		resolved := map[string]bool{}
		for _, tl := range agent.ToolResolve(ctx, a.Key, hostTools) {
			resolved[tl.Name()] = true
		}
		n := 0
		for _, k := range want {
			bindings, ok := byKey[k]
			if !ok {
				t.Errorf("%s: no tools row for %s", a.Key, k)
				continue
			}
			if !instantiated[k] {
				t.Errorf("%s: %s has a tools row but hostTools() never instantiates it", a.Key, k)
			}
			if !resolved[k] {
				t.Errorf("%s: %s did not survive ToolResolve", a.Key, k)
			}
			if !strings.Contains(strings.Join(bindings, ","), a.Key) {
				t.Errorf("%s: %s is not bound to this agent (bindings: %v)", a.Key, k, bindings)
			}
			if resolved[k] {
				n++
			}
		}
		t.Logf("%-9s leakradar tools resolved %d/%d", a.Key, n, len(want))
	}
	if checked != 3 {
		t.Errorf("checked %d agents, want worker/pentest/mainagent", checked)
	}
}
