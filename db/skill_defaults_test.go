package db

import (
	"os"
	"path/filepath"
	"sort"
	"testing"
)

// knownAgentKeys is the built-in agent set. A skill bound to a key that does not
// exist is silently invisible (the seed joins on agents.key), so the map is checked
// against this list rather than trusted.
var knownAgentKeys = map[string]bool{
	"goals": true, "planner": true, "mainagent": true, "worker": true,
	"auto": true, "pentest": true, "reporter": true, "verifier": true, "retester": true,
}

// Every skill directory must declare who may use it. Three skills shipped on disk
// with no visibility row at all — present in the repository, absent from every
// model's toolbox, which is indistinguishable from not shipping them.
func TestEveryShippedSkillHasDefaultVisibility(t *testing.T) {
	entries, err := os.ReadDir("../skills")
	if err != nil {
		t.Skipf("no ../skills: %v", err)
	}
	var onDisk []string
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if _, err := os.Stat(filepath.Join("../skills", e.Name(), "SKILL.md")); err != nil {
			continue
		}
		onDisk = append(onDisk, e.Name())
	}
	if len(onDisk) < 50 {
		t.Fatalf("expected the shipped tree, found %d skills", len(onDisk))
	}

	effective := effectiveSkillVisibility()
	var missing, unmapped, unknownAgent []string
	for _, name := range onDisk {
		agents, ok := effective[name]
		if !ok {
			missing = append(missing, name)
			continue
		}
		if len(agents) == 0 {
			unmapped = append(unmapped, name)
		}
		for _, a := range agents {
			if !knownAgentKeys[a] {
				unknownAgent = append(unknownAgent, name+"→"+a)
			}
		}
		if _, ok := skillClasses[name]; !ok {
			t.Errorf("%s has no class in skillClasses", name)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		t.Fatalf("%d skill(s) on disk with no default visibility: %v", len(missing), missing)
	}
	if len(unmapped) > 0 {
		t.Fatalf("%d skill(s) bound to no agent: %v", len(unmapped), unmapped)
	}
	if len(unknownAgent) > 0 {
		t.Fatalf("unknown agent key(s): %v", unknownAgent)
	}
	t.Logf("%d skills, all bound (effective rows: %d)", len(onDisk), countBindings(effective))
}

// A class an agent refers to must exist, or the agent silently loses the skills it
// was supposed to get.
func TestAgentSkillClassesUseRealClasses(t *testing.T) {
	classes := map[string]bool{}
	for _, c := range skillClasses {
		classes[c] = true
	}
	if len(agentSkillClasses) != len(knownAgentKeys) {
		t.Errorf("%d agents mapped, %d built-in agents exist", len(agentSkillClasses), len(knownAgentKeys))
	}
	for agent, list := range agentSkillClasses {
		if !knownAgentKeys[agent] {
			t.Errorf("unknown agent %q", agent)
		}
		if len(list) == 0 {
			t.Errorf("%q declares no classes, so it sees no skills", agent)
		}
		for _, c := range list {
			if !classes[c] {
				t.Errorf("agent %q names unknown class %q", agent, c)
			}
		}
	}
}

func countBindings(m map[string][]string) int {
	n := 0
	for _, v := range m {
		n += len(v)
	}
	return n
}
