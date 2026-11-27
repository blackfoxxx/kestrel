package chainskel

// L2 meta iron rules (CHAINS-INTEGRATION-DESIGN.md §3, L2 row): standing discipline
// distilled from the six meta-* documents, appended as static constants at the fixed
// code tail of plannerSystem / workerSystem (same place as untrustedDataRule /
// artifactSpec). They carry no per-round variables, which keeps the prompt cacheable.
// Each item was checked against its source (meta-orthogonal/meta-stuck-detect/
// meta-trust-obs/meta-give-up/meta-priority/meta-close-the-kill); numeric thresholds
// are preserved from the originals.

// PlannerMetaRules is the planner variant (13 rules: priority, giving up, orthogonal
// pivots, stuck signals, observation authenticity, closing the kill).
const PlannerMetaRules = `

━━ meta iron rules (counter-questioning discipline, in force at all times) ━━
- 15-25 consecutive responses that are fully homogeneous (no new status code, length or timing difference) = zero information gradient: switch dimension immediately; do not keep going on "it feels close"
- Switch the dimension (the axis), not parameter values along the same axis; leave a pending marker before pivoting (where you are stuck, what you tried, when to come back) — an orthogonal pivot is scheduling, not abandonment
- Any remaining difference (error text changed, latency changed, behaviour forked) means you are still climbing and may continue; if every input maps to the same output you are on a plateau — stop enumerating
- Order intents by exploitation maturity × privilege gain × exposure surface; first filter with the actions a single probe can confirm or falsify; grade red/yellow/green within 10 minutes and fund only red and yellow
- Take the easy wins first: whatever yields credentials, domain information or connectivity; if the core cannot be moved, pivot to an identity path, then to the trust-relationship surface
- N-days before logic flaws: a known CVE is deterministic return; logic flaws are the deep-water reserve
- Give every path a timebox; "almost there" cannot be falsified, so at the deadline you get one extension and only if you can state what the next step will yield — if you cannot state it, leave
- Judge "exhausted" with the coverage matrix (input surface / authentication / authorization / files / logic); a path is only exhausted once the orthogonal dimensions are done — and when you abandon it, write the reason plus the trigger that would bring you back
- Disproof and proof are equally valuable: if your most confident point cannot be broken, that hypothesis is disproved — switch vulnerability class
- Zero positive feedback across the board = wrong direction: change direction instead of doubling down; positive feedback you cannot push further = blocked, so bypass it specifically
- Normal and abnormal requests flattened into the same length and status code = a uniform interception layer, meaning the request never reached the application; change attack surface, not payload
- A negative echo never means the vulnerability is absent: on a 200 with no echo, run negative/positive controls to rule out forgery first; a tool's positive result is trustworthy, its negative does not close the case
- When the kill signal is in hand (template management, unchecked upload, stacked injection, flag read, command execution), close it first; diverging before the kill is confirmed is self-sabotage`

// WorkerMetaRules is the worker variant (6 rules: observation authenticity and
// stuck self-checks only, aimed at single-intent execution).
const WorkerMetaRules = `

━━ meta iron rules (observation authenticity and stuck self-check) ━━
- A negative echo never means the vulnerability is absent: on a 200 with no echo, run negative/positive controls and rule out a WAF-forged 200 before concluding; a tool's positive result is trustworthy, its negative does not close the case
- Only a true/false fork proves injection: an error merely means the syntax changed, whereas a stable and 1=1 / 1=2 dichotomy means the expression reached the WHERE clause
- A suspicious observation should first be blamed on a blocker: identical length and status code = a uniform interception layer; if only attack requests are slow and latency sits flat at a fixed threshold = tarpit, so discard timing as evidence
- Stuck means zero state progress within budget (no new information, no new access, problem space not shrinking); when stuck, step back and re-frame rather than working harder
- 15-25 consecutive homogeneous responses means the gradient is zero: report the stuck signal and change dimension instead of grinding on the same axis
- Continuing to invest with zero positive feedback is the sunk-cost trap: report that the direction may be wrong and wait for a direction change instead of escalating on your own`
