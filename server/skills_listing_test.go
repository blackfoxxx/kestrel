package server

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/skill"
)

// The Skill tool advertises every visible skill in one string that is capped by
// norma (maxSkillListingChars = 8000). Once the budget runs out the remaining
// skills are listed name-only, i.e. the model sees a bare identifier with no
// statement of what the skill is for, and it will stop reaching for them.
//
// This test pins the invariant: every shipped skill keeps its description in the
// listing. If it fails, shorten descriptions in skills/*/SKILL.md — do not raise
// the cap, it exists to bound the cost of every single model call.
func TestSkillListingKeepsEveryDescription(t *testing.T) {
	dir, err := filepath.Abs("../skills")
	if err != nil {
		t.Fatal(err)
	}
	reg, err := skill.LoadDir(dir)
	if err != nil {
		t.Fatalf("LoadDir: %v", err)
	}
	list := reg.List()
	if len(list) == 0 {
		t.Fatal("no skills loaded — wrong path?")
	}
	prompt := reg.Tool().Prompt()

	// A described entry looks like "\n- name: description"; a name-only entry is
	// "\n- name" with nothing after it.
	descRe := regexp.MustCompile(`(?m)^- ([a-z0-9-]+): \S`)
	described := map[string]bool{}
	for _, m := range descRe.FindAllStringSubmatch(prompt, -1) {
		described[m[1]] = true
	}

	var missing []string
	for _, s := range list {
		name := strings.TrimSpace(s.Name)
		if name == "" {
			name = filepath.Base(s.Dir)
		}
		if !described[name] {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		t.Fatalf("%d/%d skills fell off the listing budget (name-only, no description):\n  %s\nlisting length=%d bytes; shorten descriptions in skills/*/SKILL.md",
			len(missing), len(list), strings.Join(missing, "\n  "), len(prompt))
	}
	t.Logf("%d skills listed with descriptions (%d bytes)", len(list), len(prompt))
}

// Skills must also be discoverable from disk: a directory without a parseable
// SKILL.md silently disappears from the agent's toolbox.
func TestEveryShippedSkillParses(t *testing.T) {
	entries, err := os.ReadDir("../skills")
	if err != nil {
		t.Fatal(err)
	}
	dirs := 0
	for _, e := range entries {
		if e.IsDir() {
			dirs++
		}
	}
	reg, err := skill.LoadDir("../skills")
	if err != nil {
		t.Fatalf("LoadDir: %v", err)
	}
	if got := len(reg.List()); got != dirs {
		t.Fatalf("%d skill directories on disk but %d parsed — a SKILL.md is broken", dirs, got)
	}
}
