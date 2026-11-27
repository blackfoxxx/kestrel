package db

import "sort"

// Which agents may see which shipped skill.
//
// The skill FILES live on the filesystem (SkillDir, loaded by norma at runtime); the
// DB only carries this visibility binding, and seedBuiltinSkillVisibility inserts it
// if absent, so a user's later toggle-off is never resurrected on restart.
//
// This map is exhaustive on purpose. Three skills (differential-testing,
// state-machine-abuse, zeroday-hunting) shipped on disk but were bound to no agent,
// which made them invisible to every model — indistinguishable from not shipping
// them. TestEveryShippedSkillHasDefaultVisibility fails if a directory under skills/
// is added without deciding who may use it.
//
// The mapping is expressed as skill → class, then agent → classes, because that is
// how the question is actually asked: "who needs a target procedure" is a class
// question, not a per-skill one.

// Skill classes.
const (
	// classTarget: a procedure that acts on a target (recon, exploitation, privesc).
	classTarget = "target"
	// classMethod: how to decide what to do next (chains, triage, evidence grading).
	classMethod = "method"
	// classTool: one specific tool's usage.
	classTool = "tool"
	// classReport: writing a deliverable, or a defensive write-up.
	classReport = "report"
	// classPlatform: operating this platform or its integrations.
	classPlatform = "platform"
	// classKnowledge: the CVE reference set.
	classKnowledge = "knowledge"
)

var skillClasses = map[string]string{
	// target
	"android-app-pentesting":        "target",
	"api-recon":                     "target",
	"api-security":                  "target",
	"api-security-testing":          "target",
	"aws-iam-privesc":               "target",
	"aws-pentesting":                "target",
	"business-logic-testing":        "target",
	"cloud-iam-audit":               "target",
	"cloud-metadata":                "target",
	"cloud-security-audit":          "target",
	"codeaudit":                     "target",
	"command-injection-testing":     "target",
	"container-security-testing":    "target",
	"cors-misconfiguration":         "target",
	"csrf-testing":                  "target",
	"deserialization-testing":       "target",
	"differential-testing":          "target",
	"docker-pentesting":             "target",
	"edr-bypass-re":                 "target",
	"file-upload-testing":           "target",
	"http-smuggling-advanced":       "target",
	"idor-testing":                  "target",
	"ios-exploiting":                "target",
	"ios-pentesting":                "target",
	"iot-protocols":                 "target",
	"jwt-attack-methodology":        "target",
	"k8s-container-escape":          "target",
	"ldap-injection-testing":        "target",
	"mqtt-iov":                      "target",
	"network-penetration-testing":   "target",
	"oss-bucket-exploit":            "target",
	"php2shell":                     "target",
	"post-exploit-linux":            "target",
	"post-exploit-windows":          "target",
	"race-condition-exploit":        "target",
	"satcom-recon":                  "target",
	"secure-code-review":            "target",
	"serverless-attack":             "target",
	"sql-injection-testing":         "target",
	"ssrf-testing":                  "target",
	"ssti-methodology":              "target",
	"state-machine-abuse":           "target",
	"wechat-miniprogram-pentesting": "target",
	"xpath-injection-testing":       "target",
	"xss-testing":                   "target",
	"xxe-testing":                   "target",
	// method
	"bugbounty":                   "method",
	"chains-ad":                   "method",
	"chains-app":                  "method",
	"chains-meta":                 "method",
	"chains-pivot":                "method",
	"chains-priv":                 "method",
	"chains-pwn":                  "method",
	"chains-recon":                "method",
	"chains-rev":                  "method",
	"chains-web":                  "method",
	"exploit-researcher":          "method",
	"mobile-app-security-testing": "method",
	"patch-diff":                  "method",
	"rea":                         "method",
	"thinking-red-team":           "method",
	"vulnerability-assessment":    "method",
	"waf-bypass-methodology":      "method",
	"zeroday-hunting":             "method",
	// tool
	"bbot-recon":       "tool",
	"bloodhound-enum":  "tool",
	"dalfox-xss":       "tool",
	"ffuf-fuzz":        "tool",
	"fscan-scan":       "tool",
	"hashcat-crack":    "tool",
	"hydra-brute":      "tool",
	"impacket-toolkit": "tool",
	"john-crack":       "tool",
	"nuclei-scan":      "tool",
	"nxc-cme":          "tool",
	"playwright-cli":   "tool",
	"sqlmap-advanced":  "tool",
	// report
	"incident-response":           "report",
	"pentest-report":              "report",
	"report-generation":           "report",
	"security-awareness-training": "report",
	// platform
	"scopesentry":         "platform",
	"security-automation": "platform",
	// knowledge
	"kb-cloud-container": "knowledge",
	"kb-edge-device":     "knowledge",
	"kb-exchange-ad":     "knowledge",
	"kb-gray-market":     "knowledge",
	"kb-java-deser":      "knowledge",
	"kb-java-web":        "knowledge",
	"kb-linux-priv":      "knowledge",
	"kb-triage":          "knowledge",
	"kb-web-cms":         "knowledge",
}

// agentSkillClasses is the audience for each built-in agent.
//
//	auto and mainagent are both chat surfaces and both get the full breadth: auto is
//	the UI's default chat agent, and a front door that cannot discuss how to approach
//	a target is not a front door. worker/pentest are execution agents; planner chooses
//	technique; goals writes sub-goals; reporter writes the deliverable; verifier and
//	retester replay someone else's PoC and therefore need the same procedures the
//	worker used rather than a curated subset.
var agentSkillClasses = map[string][]string{
	"worker":    {"target", "method", "tool", "knowledge"},
	"pentest":   {"target", "method", "tool", "report", "knowledge"},
	"mainagent": {"target", "method", "tool", "report", "platform", "knowledge"},
	"auto":      {"target", "method", "tool", "report", "platform", "knowledge"},
	"planner":   {"method", "knowledge"},
	"goals":     {"method"},
	"reporter":  {"report", "method"},
	"verifier":  {"target", "method", "tool"},
	"retester":  {"target", "method", "tool"},
}

// effectiveSkillVisibility inverts the two maps into skill → agents, deduplicated and
// in a stable order so the seed is deterministic.
func effectiveSkillVisibility() map[string][]string {
	out := make(map[string][]string, len(skillClasses))
	for agent, classes := range agentSkillClasses {
		for _, class := range classes {
			for skill, sc := range skillClasses {
				if sc != class {
					continue
				}
				out[skill] = append(out[skill], agent)
			}
		}
	}
	for skill := range out {
		sort.Strings(out[skill])
	}
	return out
}
