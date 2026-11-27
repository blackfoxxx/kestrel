package chainskel

import (
	"strconv"
	"strings"
)

// verifier counter-evidence checklist (chains L4 → the verifier's judgement layer):
// code constants distilled from the "criterion" column of the skeleton library,
// injected wholesale when the server builds the verifier context snapshot, so the
// verifier disproves each item instead of handing down verified/false_positive by
// impression.
//
// Normalization follows db.NormalizeVulnClass (alias/keyword hit after folding), but
// this package keeps its own table: chainskel is a low-level package, and depending
// on db the other way round would invert the layering / create an import cycle.

// verifierClassRule maps folded vulnclass text to a specialised criterion group. The
// first hit in table order wins, so more specific keywords (sql/xss/ssrf) come before
// broad ones (injection/leak), and sqli anchors on "sql" rather than "injection" so
// it does not swallow "command injection".
var verifierClassRules = []struct {
	class    string
	keywords []string
}{
	{"cmdi", []string{"commandinjection", "commandexecution", "codeexecution", "cmdi", "rce", "命令注入", "命令执行", "代码执行"}}, // before sqli: keeps "command injection" from being caught by the injection family
	{"sqli", []string{"sql"}},
	{"xss", []string{"xss", "跨站"}},
	{"ssrf", []string{"ssrf"}},
	{"upload", []string{"fileupload", "upload", "webshell", "文件上传", "上传"}},
	{"auth-bypass", []string{"authbypass", "authorizationbypass", "privilegeescalation", "brokenaccesscontrol", "idor", "bypass", "logic", "越权", "未授权", "认证绕过", "鉴权", "逻辑漏洞"}},
	{"info-leak", []string{"infoleak", "informationdisclosure", "sensitiveinformation", "leak", "disclosure", "信息泄露", "敏感信息", "泄露"}},
}

// verifierGeneralChecks is the universal counter-evidence layer: every class
// (including unrecognised ones) walks all of them.
var verifierGeneralChecks = []string{
	"200 ≠ it works: a WAF/block page fakes 200. Run a benign/malicious control first; only a differential response counts as a signal, and a 200 without a control is not evidence.",
	"Anchor the expected marker: a conclusion must be tied to a marker that only appears on success (unique data / linear delay / callback / file landing). A response that \"looks normal\" or \"didn't error\" is not evidence.",
	"Negative ≠ no bug: before deciding false_positive, rule out environment/protection/timing factors; when you can neither reproduce nor rule them out, answer inconclusive — do not force a verdict.",
}

// verifierClassChecks holds the per-class counter-evidence criteria (distilled from
// the "criterion" column of the matching skeleton).
var verifierClassChecks = map[string][]string{
	"sqli": {
		"A true/false fork is the core criterion: boolean blind injection needs a reproducible, stable difference for the same request under true/false conditions; a single error only means the syntax reached the parser, not that it is controllable.",
		"Time-based blind injection needs a baseline control: measure response time without a payload first, and the delay must clearly exceed the baseline and repeat stably at least twice.",
		"Error output must land on controllable output: it only holds if a value you constructed (e.g. version(), a literal) appears in the response.",
	},
	"xss": {
		"Echo ≠ executable: confirm the context the payload echoes into (HTML body/attribute/JS string/URL) and that the key characters are neither encoded nor escaped.",
		"Stored variants must prove the reader triggers them: after writing, re-read from an independent session/page and confirm it landed and renders as expected.",
		"Reflected variants must not be judged verified when there is no echo and only scanner signatures hit.",
	},
	"ssrf": {
		"The callback's source IP must be confirmed as the target server's egress (compare against the target's public IP/egress range); rule out CDN nodes and browser-side rendering causing a false SSRF.",
		"Proving outbound connectivity is not the same as proving SSRF impact: further verify reach into the intranet/metadata/state-changing endpoints, or rate it after explicitly noting the impact surface.",
	},
	"cmdi": {
		"A sleep delay must correspond linearly to the configured value (3s→3s, 7s→7s) to rule out network jitter; a single delay or a non-linear delay cannot be judged.",
		"Echo/out-of-band evidence outranks time-blind: when there is a callback or command output echo, trust that; time-blind is only a fallback.",
	},
	"upload": {
		"Landing + parsing must both be verified: the file must be reachable at a known on-disk path AND executed as a script when accessed; returning source code or downloading it directly means it was not parsed.",
		"With a random name/path and no echo, do not judge verified before the landing point and parsing behaviour are confirmed.",
	},
	"auth-bypass": {
		"Two-account comparison is the hard criterion: session B must reach private resources where session A planted a unique marker; \"escalation\" over public data/public endpoints is a false positive.",
		"Verify read and write separately: being able to read does not mean being able to modify; reading only public/shared data must not be judged verified.",
	},
	"info-leak": {
		"Data authenticity first: the sample must contain real data unique to the target (traceable to the target's assets/users); default pages, test data and public information are not a leak.",
		"Grade by sensitivity: paths/version numbers/banners alone are low-sensitivity and must not be graded high.",
	},
}

// normalizeVerifierClass folds vulnclass (lowercase, strip spaces/hyphens/underscores)
// and returns the specialised criterion group of the first hit in verifierClassRules;
// no hit returns "".
func normalizeVerifierClass(v string) string {
	key := strings.ToLower(v)
	for _, r := range []string{" ", "\t", "　", "-", "_", "/", "、", ":", "："} {
		key = strings.ReplaceAll(key, r, "")
	}
	if key == "" {
		return ""
	}
	for _, rule := range verifierClassRules {
		for _, kw := range rule.keywords {
			if strings.Contains(key, kw) {
				return rule.class
			}
		}
	}
	return ""
}

// VerifierChecklist builds the verifier's counter-evidence checklist for a vulnclass:
// the universal layer is always included, and a matched class appends its specialised
// criteria. The result is a fixed text block ready to inject into the context.
func VerifierChecklist(vulnclass string) string {
	var b strings.Builder
	b.WriteString("[Counter-evidence checklist (platform built-in; walk every item to disprove the finding)]\nUniversal criteria (apply to any class):\n")
	for i, c := range verifierGeneralChecks {
		b.WriteString(strconv.Itoa(i+1) + ". " + c + "\n")
	}
	if class := normalizeVerifierClass(vulnclass); class != "" {
		b.WriteString("Class-specific criteria (vulnclass=\"" + strings.TrimSpace(vulnclass) + "\" → " + class + "):\n")
		for i, c := range verifierClassChecks[class] {
			b.WriteString(strconv.Itoa(i+1) + ". " + c + "\n")
		}
	}
	return strings.TrimRight(b.String(), "\n")
}
