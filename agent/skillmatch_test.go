package agent

import (
	"strings"
	"testing"
)

func testCatalog() []SkillMeta {
	return []SkillMeta{
		{Name: "chains-web", Description: "Web chains: SQLi, upload, SSRF, SSTI, auth bypass, to-shell",
			Body: "CHAIN WEB BODY", Dir: "/skills/chains-web"},
		{Name: "waf-bypass-methodology", Description: "WAF bypass: locate the layer, encoding, HTTP/param tricks",
			Body: "WAF BODY"},
		{Name: "bloodhound-enum", Description: "BloodHound/SharpHound collection and AD attack-path reading",
			Body: "BH BODY"},
		{Name: "api-security", Description: "API security: authn/authz, rate limits, mass assignment, BOLA",
			Body: "API BODY"},
		{Name: "scopesentry", Description: "ScopeSentry: asset mapping, scan tasks, exposed-service discovery",
			Body: "SS BODY"},
	}
}

func intentPayload(summary, desc string, tags ...string) []byte {
	q := func(s string) string { return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"` }
	t := make([]string, 0, len(tags))
	for _, tag := range tags {
		t = append(t, q(tag))
	}
	return []byte(`{"summary":` + q(summary) + `,"description":` + q(desc) +
		`,"chain_tags":[` + strings.Join(t, ",") + `]}`)
}

// The regression this file exists for: skills were never invoked because nothing
// matched them to the work. A SQLi intent must name the web chain.
func TestIntentSkillBlockRecommendsTheMatchingChain(t *testing.T) {
	SetSkillCatalog(func(string) []SkillMeta { return testCatalog() })
	t.Cleanup(func() { SetSkillCatalog(func(string) []SkillMeta { return nil }) })
	SetSkillAutoLoad(func() bool { return false })
	t.Cleanup(func() { SetSkillAutoLoad(func() bool { return true }) })

	block, _ := intentSkillBlockFor(intentPayload(
		"Confirm SQL injection in the filter parameter of /api/items",
		"Union-based and blind payloads are blocked by a WAF; find an encoding that passes.",
		"web-sqli", "web-waf-bypass"), "worker")

	if block == "" {
		t.Fatal("no skill block for a SQLi+WAF intent")
	}
	if !strings.Contains(block, "waf-bypass-methodology") {
		t.Errorf("waf-bypass-methodology not recommended:\n%s", block)
	}
	if strings.Contains(block, "bloodhound-enum") {
		t.Errorf("unrelated skill recommended:\n%s", block)
	}
	if strings.Contains(block, "Skill auto-loaded") {
		t.Errorf("auto-load must stay off when the setting is off:\n%s", block)
	}
}

func TestIntentSkillBlockAutoLoadsAStrongMatch(t *testing.T) {
	SetSkillCatalog(func(string) []SkillMeta { return testCatalog() })
	t.Cleanup(func() { SetSkillCatalog(func(string) []SkillMeta { return nil }) })
	SetSkillAutoLoad(func() bool { return true })
	t.Cleanup(func() { SetSkillAutoLoad(func() bool { return true }) })

	// Two distinctive tokens (bloodhound, sharphound) → specific >= 2.
	block, _ := intentSkillBlockFor(intentPayload(
		"Run a BloodHound collection against the domain and read attack paths",
		"SharpHound is already staged; collect then analyse."), "worker")

	if !strings.Contains(block, "Skill auto-loaded: bloodhound-enum") {
		t.Fatalf("expected bloodhound-enum to be auto-loaded:\n%s", block)
	}
	if !strings.Contains(block, "BH BODY") {
		t.Errorf("auto-loaded body missing:\n%s", block)
	}
	if !strings.Contains(block, "do not load it again") {
		t.Errorf("auto-load must tell the model not to re-load it:\n%s", block)
	}
}

// An unrelated intent must pay nothing: no block, no tokens.
func TestIntentSkillBlockIsSilentWithoutAMatch(t *testing.T) {
	SetSkillCatalog(func(string) []SkillMeta { return testCatalog() })
	t.Cleanup(func() { SetSkillCatalog(func(string) []SkillMeta { return nil }) })

	for _, p := range [][]byte{
		intentPayload("Rotate the VPN exit and re-test the login page", "The edge blocks this IP."),
		intentPayload("", ""),
		{},
	} {
		if block, _ := intentSkillBlockFor(p, "worker"); block != "" {
			t.Errorf("unexpected block for %s:\n%s", p, block)
		}
	}
}

// Generic vocabulary alone ("web", "api", "test") must never auto-load a body:
// the procedure would ride in the system prompt of every unrelated run.
func TestGenericTokensDoNotAutoLoad(t *testing.T) {
	SetSkillCatalog(func(string) []SkillMeta { return testCatalog() })
	t.Cleanup(func() { SetSkillCatalog(func(string) []SkillMeta { return nil }) })
	SetSkillAutoLoad(func() bool { return true })
	t.Cleanup(func() { SetSkillAutoLoad(func() bool { return true }) })

	block, _ := intentSkillBlockFor(intentPayload(
		"Test the web app and the API endpoints", "Standard web app security test."), "worker")
	if strings.Contains(block, "Skill auto-loaded") {
		t.Fatalf("generic vocabulary must not auto-load a body:\n%s", block)
	}
}

func TestSkillCatalogIsPerAgent(t *testing.T) {
	SetSkillCatalog(func(key string) []SkillMeta {
		if key == "worker" {
			return testCatalog()
		}
		return nil
	})
	t.Cleanup(func() { SetSkillCatalog(func(string) []SkillMeta { return nil }) })

	p := intentPayload("BloodHound collection", "SharpHound")
	if got, _ := intentSkillBlockFor(p, "worker"); got == "" {
		t.Error("worker should see its catalog")
	}
	if got, _ := intentSkillBlockFor(p, "reporter"); got != "" {
		t.Errorf("reporter has no such skill and must get nothing: %s", got)
	}
}

// matchSkills ranks the specific hit above the generic one.
func TestMatchSkillsPrefersSpecificTokens(t *testing.T) {
	hits := matchSkills("BloodHound collection over LDAP", testCatalog(), 3)
	if len(hits) == 0 || hits[0].meta.Name != "bloodhound-enum" {
		t.Fatalf("expected bloodhound-enum first, got %+v", hits)
	}
	if hits[0].specific < 1 {
		t.Errorf("bloodhound-enum should be a specific hit: %+v", hits[0])
	}
}

// The worker needs to know *which* skill it injected so the host can write the
// ledger row (skill_usage.auto=true) without re-parsing the block.
func TestAutoLoadNameIsReturned(t *testing.T) {
	SetSkillCatalog(func(string) []SkillMeta { return testCatalog() })
	t.Cleanup(func() { SetSkillCatalog(func(string) []SkillMeta { return nil }) })
	SetSkillAutoLoad(func() bool { return true })
	t.Cleanup(func() { SetSkillAutoLoad(func() bool { return true }) })

	_, auto := intentSkillBlockFor(intentPayload(
		"Run BloodHound collection against the domain", "SharpHound is staged."), "worker")
	if auto != "bloodhound-enum" {
		t.Fatalf("auto-loaded = %q, want bloodhound-enum", auto)
	}

	_, auto = intentSkillBlockFor(intentPayload(
		"Rotate the VPN exit and retry", "The edge blocks this IP."), "worker")
	if auto != "" {
		t.Fatalf("unrelated intent auto-loaded %q", auto)
	}
}

// Two specific description tokens with a decisive lead are enough; a tie is not.
func TestWantsAutoLoadMargin(t *testing.T) {
	if wantsAutoLoad(nil) {
		t.Error("nil hits must not auto-load")
	}
	tied := []skillHit{{score: 6, specific: 2}, {score: 6, specific: 2}}
	if wantsAutoLoad(tied) {
		t.Error("a tie must not auto-load")
	}
	clear := []skillHit{{score: 8, specific: 2}, {score: 3, specific: 1}}
	if !wantsAutoLoad(clear) {
		t.Error("a decisive lead should auto-load")
	}
	nameHit := []skillHit{{score: 3, specific: 1, nameHits: 2}}
	if !wantsAutoLoad(nameHit) {
		t.Error("two name tokens should auto-load")
	}
}
