package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/skill"
)

// shippedCatalog loads the real skills tree, so the matcher is tested against the
// descriptions that actually ship rather than a fixture that can drift from them.
func shippedCatalog(t *testing.T) []SkillMeta {
	t.Helper()
	dir, err := filepath.Abs("../skills")
	if err != nil {
		t.Skipf("no ../skills: %v", err)
	}
	if _, err := os.Stat(dir); err != nil {
		t.Skipf("no skills tree at %s", dir)
	}
	reg, err := skill.LoadDir(dir)
	if err != nil || reg == nil {
		t.Skipf("load skills: %v", err)
	}
	out := make([]SkillMeta, 0, 84)
	for _, s := range reg.List() {
		name := s.Name
		if s.Dir != "" {
			name = filepath.Base(s.Dir)
		}
		out = append(out, SkillMeta{Name: name, Description: s.Description, Dir: s.Dir, Body: s.Instructions})
	}
	return out
}

// The three intents below are the shapes task 10 actually produced: a web chain, an
// AD collection, and a pure-egress step that must match nothing.
func TestShippedCatalogMatching(t *testing.T) {
	cat := shippedCatalog(t)
	if len(cat) < 50 {
		t.Fatalf("expected the shipped tree, got %d skills", len(cat))
	}
	SetSkillCatalog(func(string) []SkillMeta { return cat })
	t.Cleanup(func() { SetSkillCatalog(func(string) []SkillMeta { return nil }) })
	SetSkillAutoLoad(func() bool { return true })
	t.Cleanup(func() { SetSkillAutoLoad(func() bool { return true }) })

	t.Run("sqli intent names the web chain", func(t *testing.T) {
		block, _ := intentSkillBlockFor(intentPayload(
			"Confirm SQL injection in the search parameter and extract the schema",
			"Union and blind payloads; a WAF blocks obvious payloads, so find an encoding that passes.",
			"web-sqli"), "worker")
		// Either the broad web chain or the dedicated SQLi skill is acceptable; what
		// matters is that a SQL-flavoured procedure is put in front of the model.
		if !strings.Contains(block, "chains-web") && !strings.Contains(block, "sql-injection-testing") {
			t.Fatalf("no SQL skill recommended:\n%s", block)
		}
	})

	t.Run("bloodhound intent auto-loads", func(t *testing.T) {
		block, _ := intentSkillBlockFor(intentPayload(
			"Collect BloodHound data from the domain and read the attack paths",
			"SharpHound is staged on the foothold."), "worker")
		if !strings.Contains(block, "Skill auto-loaded: bloodhound-enum") {
			t.Fatalf("expected bloodhound-enum auto-load:\n%s", block)
		}
	})

	// The CVE knowledge base ships as one skill per category, so the assertion is on
	// the family, not a single name: the right category must win, and no category may
	// be pulled in for work that is not a CVE.
	t.Run("cve intent loads the matching category", func(t *testing.T) {
		block, auto := intentSkillBlockFor(intentPayload(
			"Exploit WebLogic T3 deserialization on 7001 to obtain code execution",
			"The console banner reports 12.2.1.0 and no CPU has been applied."), "worker")
		if auto != "kb-java-deser" {
			t.Fatalf("WebLogic deserialization auto-loaded %q, want kb-java-deser:\n%s", auto, block)
		}
	})

	t.Run("appliance intent loads the appliance category", func(t *testing.T) {
		_, auto := intentSkillBlockFor(intentPayload(
			"Check whether the Citrix ADC is vulnerable to the path traversal",
			"Read /vpn/../vpns/cfg/smb.conf without authentication."), "worker")
		if auto != "kb-edge-device" {
			t.Fatalf("Citrix ADC intent auto-loaded %q, want kb-edge-device", auto)
		}
	})

	t.Run("plain recon intent does not auto-load a knowledge category", func(t *testing.T) {
		block, auto := intentSkillBlockFor(intentPayload(
			"Enumerate subdomains and open ports for the target domain",
			"Passive sources first, then a light port scan of the resolved hosts."), "worker")
		if strings.HasPrefix(auto, "kb-") {
			t.Fatalf("recon intent auto-loaded %s:\n%s", auto, block)
		}
	})

	t.Run("egress intent matches nothing", func(t *testing.T) {
		block, _ := intentSkillBlockFor(intentPayload(
			"Rotate the VPN exit to a Polish relay and retry the blocked request",
			"The edge returns 403 for the current exit."), "worker")
		if block != "" {
			t.Fatalf("unrelated intent must not pull a skill:\n%s", block)
		}
	})
}
