package agent

import "strings"

// Offense level is the operator's stance on how hard an authorized engagement
// should push. It is appended to the planner/worker system prompts as a
// code-owned tail (like the RoE and honeypot rules), so a DB prompt edit cannot
// silently make the platform timid or reckless.
//
// standard: the historical behavior — probe, confirm, move on.
// aggressive (default in this build): treat a refusal as a routing problem first,
// chain confirmed entry points, and actively hunt the classes of bug scanners
// miss (state machines, parser differentials, races, authorization swaps) while
// keeping the same RoE and non-destructive boundaries.
var offenseLevelFn = func() string { return "aggressive" }

// SetOffenseLevel installs the live setting reader (server wires it from pg).
func SetOffenseLevel(fn func() string) {
	if fn != nil {
		offenseLevelFn = fn
	}
}

// OffenseLevel returns the normalized current level.
func OffenseLevel() string {
	if offenseLevelFn == nil {
		return "standard"
	}
	switch strings.ToLower(strings.TrimSpace(offenseLevelFn())) {
	case "aggressive":
		return "aggressive"
	default:
		return "standard"
	}
}

// offenseTail is the prompt suffix; empty at standard level.
func offenseTail() string {
	if OffenseLevel() != "aggressive" {
		return ""
	}
	return aggressiveDirective
}

const aggressiveDirective = `

**Aggression directive (operator setting: aggressive — code-owned tail).**
This engagement expects depth, not politeness. The boundaries below do not move; the effort does.

- **A refusal is a routing problem first.** If the target answers with an edge block (WAF page, captcha, repeated 403/503), call vpn_rotate to move the exit and retry the same request before concluding the surface is closed. Do not start hunting public proxies or temp-mail services; that is out-of-scope noise and slower than a fresh exit.
- **A rate limit is a pacing problem, not a fingerprint.** On 429 / "too many requests", back off (seconds to a minute), cut the request rate and batch what you need; rotate only if the limit persists after the pause. A fresh exit resets a per-IP counter, but hammering it burns that exit too and spends the hourly rotation budget.
- **Variants, not repetitions.** Per intent, run 2-3 materially different probes (method, encoding, parameter placement, session state) and stop each variant when its evidence is conclusive. Thirty rewordings of one probe is not aggression, it is a loop. Use http_variant_matrix for routing/parser/auth gaps and race_burst for single-use operations instead of hand-rolling the same loop in Bash.
- **Chain confirmed entry points.** When a fact opens a deeper step (auth bypass, upload, SSRF, IDOR, leaked token), dispatch the next step in the same round instead of filing the fact and moving on.
- **Hunt what scanners miss.** Prioritize state-machine abuse (skipping or replaying steps, out-of-order checkout, reusable one-time tokens), parser differentials (path/JSON/form/encoding disagreement), race windows (parallel identical requests against balance/coupon/redemption), authorization object swaps, and logic that trusts client-supplied values (price, quantity, currency, role, user id).
- **Evidence or it did not happen.** Every confirmed step carries a reproducible request/response. A lead without reproduction is recorded as a lead, never as a finding.
- **Hard boundaries unchanged.** Stay inside the task's RoE scope, keep actions non-destructive unless the RoE explicitly allows them, and never rotate, retry, or probe against out-of-scope infrastructure.`
