package agent

import (
	"encoding/json"
	"sort"
	"strings"
)

// Skills were never being invoked: over two weeks the ledger held two calls, both
// from one intent. The cause is visible in the raw request — the Skill tool and its
// list are sent, but nothing in any agent's instructions ever says to use them, and
// a small local model does not pick a meta-tool on its own. The fix is three layers:
//
//   1. a code-owned prompt tail (skillFirstRule) that tells every worker/planner to
//      load a procedure before inventing one;
//   2. a per-intent recommendation computed here and pinned next to the intent in
//      the system prompt — deterministic, so it does not depend on the model
//      noticing a tool description;
//   3. optional auto-load of the single best match, because the reliable way to get
//      a procedure followed is to put it in front of the model.
//
// The block lives in the system prompt (rebuilt every run, never compacted), so a
// long run cannot lose it.

// SkillMeta is the subset of a skill the matcher needs. Body is the SKILL.md text
// (with ${SKILL_DIR} still unresolved) and is only used for auto-load.
type SkillMeta struct {
	Name        string
	Description string
	Dir         string
	Body        string
}

// skillCatalogFn returns the skills an agent may see. The server wires it to the
// filesystem catalog filtered by agent_skill_visibility.
var skillCatalogFn = func(string) []SkillMeta { return nil }

// skillAutoLoadFn reports whether the strongest match is injected in full.
var skillAutoLoadFn = func() bool { return true }

// SetSkillCatalog installs the per-agent skill reader.
func SetSkillCatalog(fn func(agentKey string) []SkillMeta) {
	if fn != nil {
		skillCatalogFn = fn
	}
}

// SetSkillAutoLoad installs the live setting reader for full-body injection.
func SetSkillAutoLoad(fn func() bool) {
	if fn != nil {
		skillAutoLoadFn = fn
	}
}

// skillAutoLoadHook reports an injection to the host so it lands in the skill
// ledger (skill_usage.auto=true) and the run is auditable. Nil-safe.
var skillAutoLoadHook func(agentKey, skill string, ri RunInfo)

// SetSkillAutoLoadHook installs the host reporter.
func SetSkillAutoLoadHook(fn func(agentKey, skill string, ri RunInfo)) {
	skillAutoLoadHook = fn
}

// maxAutoLoadBytes caps an injected skill body. The median SKILL.md is ~6 KB; the
// largest reference-style skill is 37 KB, which is too much to force into every run.
const maxAutoLoadBytes = 14000

// genericSkillTokens are words that appear across so many skills that a match on
// them says nothing. They still count (weight 1) but never justify an auto-load.
var genericSkillTokens = map[string]bool{
	"web": true, "app": true, "api": true, "cloud": true, "code": true,
	"test": true, "testing": true, "pentest": true, "security": true,
	"vuln": true, "vulnerability": true, "vulnerabilities": true,
	"server": true, "service": true, "services": true, "target": true,
	"targets": true, "endpoint": true, "endpoints": true, "request": true,
	"response": true, "http": true, "https": true, "url": true, "user": true,
	"users": true, "data": true, "file": true, "files": true, "path": true,
	"paths": true, "host": true, "hosts": true, "port": true, "ports": true,
	"scan": true, "scanning": true, "recon": true, "enum": true, "shell": true,
	"auth": true, "login": true, "admin": true, "source": true, "review": true,
	"chain": true, "chains": true, "decision": true, "decisions": true,
	"mobile": true, "network": true, "value": true, "values": true,
	"check": true, "checklist": true, "detect": true, "detection": true,
	"bypass": true, "abuse": true, "attack": true, "proof": true, "prove": true,
	"access": true, "token": true, "tokens": true, "list": true, "storage": true,
	"asset": true, "assets": true, "task": true, "tasks": true, "config": true,
	"configuration": true, "container": true, "containers": true, "policy": true,
	"policies": true, "log": true, "logs": true, "mode": true, "format": true,
}

// stopSkillTokens is English glue. Without it "and" matched "BloodHound ... and
// AD attack-path reading" and every intent looked like a skill match.
var stopSkillTokens = map[string]bool{
	"the": true, "and": true, "for": true, "with": true, "from": true,
	"that": true, "this": true, "these": true, "those": true, "are": true,
	"was": true, "were": true, "has": true, "have": true, "had": true,
	"not": true, "but": true, "can": true, "may": true, "must": true,
	"will": true, "would": true, "should": true, "could": true, "you": true,
	"your": true, "our": true, "its": true, "their": true, "his": true,
	"her": true, "they": true, "them": true, "then": true, "than": true,
	"when": true, "where": true, "which": true, "while": true, "after": true,
	"before": true, "into": true, "onto": true, "over": true, "under": true,
	"about": true, "also": true, "only": true, "just": true, "more": true,
	"most": true, "some": true, "such": true, "each": true, "both": true,
	"all": true, "any": true, "one": true, "two": true, "three": true,
	"use": true, "using": true, "used": true, "run": true, "runs": true,
	"get": true, "gets": true, "got": true, "set": true, "sets": true,
	"add": true, "adds": true, "new": true, "old": true, "via": true,
	"per": true, "out": true, "off": true, "how": true, "why": true,
	"what": true, "who": true, "already": true, "still": true,
	// Action verbs. They are near-unique in a small catalog, so document frequency
	// alone would rate them "specific" and match every skill that happens to say
	// "confirm" or "find" ("zeroday-hunting: model, differential, confirm" matched a
	// SQLi intent on the verb alone).
	"confirm": true, "verify": true, "find": true, "extract": true,
	"collect": true, "gather": true, "identify": true, "discover": true,
	"probe": true, "exploit": true, "report": true, "record": true,
	"write": true, "read": true, "open": true, "close": true, "send": true,
	"receive": true, "parse": true, "build": true, "create": true,
	"make": true, "move": true, "copy": true, "delete": true, "remove": true,
	"install": true, "deploy": true, "launch": true, "start": true,
	"stop": true, "wait": true, "retry": true, "retest": true, "repeat": true,
	"inspect": true, "analyse": true, "analyze": true, "assess": true,
	"determine": true, "locate": true, "follow": true, "obtain": true,
	"ensure": true, "allow": true, "enable": true, "disable": true,
	"need": true, "needs": true, "want": true, "look": true, "keep": true,
	"give": true, "take": true, "know": true, "think": true, "work": true,
	"works": true, "like": true, "same": true, "other": true,
}

// skillTokens lowercases and splits on anything that is not a letter or digit.
// Tokens shorter than 3 characters are dropped ("to", "of"; "ad" survives the
// length rule and is meaningful for Active Directory).
func skillTokens(s string) []string {
	fields := strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9')
	})
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if len(f) >= 3 && !stopSkillTokens[f] {
			out = append(out, f)
		}
	}
	return out
}

func skillTokenSet(s string) map[string]bool {
	set := make(map[string]bool, 16)
	for _, t := range skillTokens(s) {
		set[t] = true
	}
	return set
}

// skillHit is one scored match.
type skillHit struct {
	meta     SkillMeta
	score    int      // weighted total, for ranking
	specific int      // hits on tokens that only a few skills use
	nameHits int      // hits on the skill's own name tokens
	longName int      // name hits on tokens of 6+ chars that only this skill uses
	matched  []string // the tokens that matched, for the "why" line
}

// matchSkills scores catalog entries against the intent text. Specificity is
// computed from the catalog itself (document frequency), so "frida" or "kerberoast"
// weigh more than "web" without a hand-maintained keyword list.
func matchSkills(intentText string, catalog []SkillMeta, max int) []skillHit {
	if len(catalog) == 0 {
		return nil
	}
	intent := skillTokenSet(intentText)
	if len(intent) == 0 {
		return nil
	}
	normIntent := normalizeWords(intentText)

	// Document frequency across the catalog: a token used by three or fewer skills
	// is a signal; one used by half the catalog is noise.
	docFreq := make(map[string]int, 256)
	perSkill := make([]map[string]bool, len(catalog))
	for i, s := range catalog {
		set := skillTokenSet(s.Name + " " + s.Description)
		perSkill[i] = set
		for t := range set {
			docFreq[t]++
		}
	}

	hits := make([]skillHit, 0, len(catalog))
	for i, s := range catalog {
		// Skills that describe this platform's own code (kestrel-*) are not target
		// procedures; recommending them for target work is pure noise. They remain
		// available through the Skill tool and load when named explicitly.
		if isPlatformSkill(s.Name) && !(len(s.Name) >= 5 && mentionsName(normIntent, s.Name)) {
			continue
		}
		h := skillHit{meta: s}
		nameTokens := make(map[string]bool, 6)
		for _, nt := range skillTokens(s.Name) {
			nameTokens[nt] = true
		}
		seen := make(map[string]bool, 8)
		for t := range intent {
			if !perSkill[i][t] || seen[t] {
				continue
			}
			seen[t] = true
			specific := docFreq[t] <= 3 && !genericSkillTokens[t]
			if specific {
				h.score += 3
				h.specific++
			} else {
				h.score++
			}
			if nameTokens[t] && !genericSkillTokens[t] {
				h.nameHits++
				if docFreq[t] == 1 && len(t) >= 6 {
					h.longName++
				}
			}
			h.matched = append(h.matched, t)
		}
		// The whole skill name spelled out in the intent ("use chains-web") is
		// decisive. Token-boundary matched, not substring: the skill "rea" is a
		// substring of "read", "create", "already", and a plain Contains() made it
		// match every intent in the task.
		if len(s.Name) >= 5 && mentionsName(normIntent, s.Name) {
			h.score += 8
			h.specific += 8
			h.nameHits += 2
			h.longName++
		}
		if h.score > 0 {
			sort.Strings(h.matched)
			hits = append(hits, h)
		}
	}

	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].specific != hits[j].specific {
			return hits[i].specific > hits[j].specific
		}
		if hits[i].score != hits[j].score {
			return hits[i].score > hits[j].score
		}
		return hits[i].meta.Name < hits[j].meta.Name
	})

	// Keep only matches worth showing: at least one specific token, or enough
	// generic agreement to be a plausible recommendation.
	kept := hits[:0]
	for _, h := range hits {
		if h.specific >= 2 || h.score >= 6 {
			kept = append(kept, h)
		}
	}
	if max > 0 && len(kept) > max {
		kept = kept[:max]
	}
	return kept
}

// wantsAutoLoad decides whether the best hit is strong enough to inject in full.
// Deliberately conservative, and deliberately name-driven: measured against the
// real catalog, description-only matches pulled wrong procedures into the prompt
// (an "access ... data" pair loaded mqtt-iov into a panel-read intent; "rce" loaded
// a skill about this platform's own login, into a FastCGI intent).
// A wrong procedure survives compaction and steers the whole run, so the bar is:
//
//   - two of the skill's own name tokens, or
//   - one distinctive long name token used by exactly one skill ("bloodhound"), or
//   - the skill's full name spelled out.
//
// Description-only matches still appear in the recommendation list; they just do
// not get injected.
func wantsAutoLoad(hits []skillHit) bool {
	if len(hits) == 0 {
		return false
	}
	best := hits[0]
	if best.nameHits >= 2 || best.longName >= 1 {
		return true
	}
	// A clear winner with real evidence also counts: two specific tokens and either
	// no runner-up or a decisive lead. Without the margin rule, "sql"/"jwt" alone
	// could tie with a generic skill and both look plausible.
	if best.specific >= 2 && (len(hits) == 1 || best.score >= 2*hits[1].score) {
		return true
	}
	return false
}

// intentSkillBlockFor builds the block from the intent's payload JSON. The second
// return value is the skill whose body was injected (empty when none), so the
// caller can record it in the ledger.
func intentSkillBlockFor(payload []byte, agentKey string) (string, string) {
	if len(payload) == 0 {
		return "", ""
	}
	// The payload is JSON; its string values are what the planner wrote. Decoding
	// it lets us drop JSON punctuation and ids, which tokenise into noise.
	text := payloadText(payload)
	if strings.TrimSpace(text) == "" {
		return "", ""
	}
	catalog := skillCatalogFn(agentKey)
	hits := matchSkills(text, catalog, 3)
	if len(hits) == 0 {
		return "", ""
	}

	var b strings.Builder
	b.WriteString("\n\n[Skills for this intent (code-owned block, computed from the skill catalog)]\n")
	b.WriteString("These procedures already exist on this platform. `Skill` returns the full text; ")
	b.WriteString("load one before you invent a method, and follow it unless the target contradicts it.\n")
	for _, h := range hits {
		why := ""
		if len(h.matched) > 0 {
			why = " (matched: " + strings.Join(h.matched, ", ") + ")"
		}
		b.WriteString("- " + h.meta.Name + why + ": " + oneLine(h.meta.Description) + "\n")
	}

	autoLoaded := ""
	if skillAutoLoadFn() && wantsAutoLoad(hits) && strings.TrimSpace(hits[0].meta.Body) != "" {
		autoLoaded = hits[0].meta.Name
		body := hits[0].meta.Body
		if hits[0].meta.Dir != "" {
			body = strings.ReplaceAll(body, "${SKILL_DIR}", hits[0].meta.Dir)
		}
		if len(body) > maxAutoLoadBytes {
			body = body[:maxAutoLoadBytes] + "\n\n[…skill truncated; call Skill(\"" + hits[0].meta.Name + "\") for the rest]"
		}
		b.WriteString("\n[Skill auto-loaded: " + hits[0].meta.Name +
			" — this is your procedure for this intent. Follow it; do not load it again.]\n\n")
		b.WriteString(body)
		b.WriteString("\n")
	}
	return b.String(), autoLoaded
}

// payloadText extracts the human-written strings from an intent payload, falling
// back to the raw JSON when it does not decode.
func payloadText(payload []byte) string {
	var v any
	if err := json.Unmarshal(payload, &v); err != nil {
		return string(payload)
	}
	var parts []string
	var walk func(any)
	walk = func(x any) {
		switch t := x.(type) {
		case string:
			parts = append(parts, t)
		case []any:
			for _, e := range t {
				walk(e)
			}
		case map[string]any:
			keys := make([]string, 0, len(t))
			for k := range t {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				walk(t[k])
			}
		}
	}
	walk(v)
	return strings.Join(parts, " ")
}

// isPlatformSkill marks skills about this platform itself rather than a target.
func isPlatformSkill(name string) bool {
	return strings.HasPrefix(strings.ToLower(name), "kestrel-")
}

// normalizeWords lowercases and turns every non-alphanumeric run into a single
// space, padded with spaces so a name can be matched on token boundaries.
func normalizeWords(s string) string {
	fields := strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9')
	})
	return " " + strings.Join(fields, " ") + " "
}

// mentionsName reports whether the normalized text contains the skill name on a
// token boundary ("chains-web" matches " chains web ").
func mentionsName(normText, name string) bool {
	n := strings.Join(strings.FieldsFunc(strings.ToLower(name), func(r rune) bool {
		return !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9')
	}), " ")
	if n == "" {
		return false
	}
	return strings.Contains(normText, " "+n+" ")
}

func oneLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 220 {
		s = s[:220] + "…"
	}
	return s
}

// skillFirstRule is the code-owned tail. It is static text, so it does not break
// prompt caching, and a DB prompt edit cannot remove it.
const skillFirstRule = `

**Skills are the platform's procedures (code-owned tail).**
The ` + "`Skill`" + ` tool returns the org's playbook for a class of work — web chains, AD paths, privesc, tunnels, cloud audits, source review, exploit research. Before you invent a method, check the skill list in that tool and load the matching one; its steps are what already worked here, and following them keeps you consistent across long runs. The block above (when present) already names the matches for this intent. If a skill's steps contradict what you observe on the target, the target wins — record the divergence as a fact instead of silently abandoning the procedure.`
