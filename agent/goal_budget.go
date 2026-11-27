package agent

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// A goal is an objective, not a queue. Measured on the nordic-ms engagement: one
// open goal absorbed 357 of 993 intents (36% of the whole task) while the planner
// kept minting paraphrases of the same dead approach — "retry of intent 0, same as
// 3507/3552". Nothing in the system said "stop, you have tried this".
//
// Two code-owned brakes:
//
//   - a per-goal budget: past it, a new intent for that goal is refused unless it
//     carries a chain_tag (technique class) that has not been tried on that goal —
//     "do something different" has to be expressed, not asserted;
//   - park_goal: the planner can close a goal as unprovable with a written reason,
//     which is visible to the operator instead of being buried in 300 dead intents.
//
// Both are enforced at the add_intent path, not in the prompt, so a model that
// ignores the prompt still cannot spin.

// defaultGoalIntentBudget is deliberately generous: a hard goal legitimately takes
// a dozen angles. It is a loop brake, not a tight quota.
const defaultGoalIntentBudget = 12

// minIntentsToPark keeps park_goal from being a reflex: closing an objective needs
// at least a few honest attempts behind it.
const minIntentsToPark = 3

var goalIntentBudgetFn = func() int { return defaultGoalIntentBudget }

// SetGoalIntentBudget installs the live setting reader (server wires it from pg).
func SetGoalIntentBudget(fn func() int) {
	if fn != nil {
		goalIntentBudgetFn = fn
	}
}

// GoalIntentBudget returns the effective budget. An unset or non-positive setting
// means "use the default", NOT "clamp to the floor": the server's reader returns 0
// when the setting is absent, and treating that as 3 turned the brake into a wall
// that refused every intent on a goal with 578 attempts against it.
func GoalIntentBudget() int {
	n := goalIntentBudgetFn()
	if n <= 0 {
		n = defaultGoalIntentBudget
	}
	if n < minIntentsToPark {
		n = minIntentsToPark
	}
	return n
}

// goalBudgetVerdict returns nil when an intent aimed at a goal may be created.
// total is how many intents that goal has already consumed; triedTags are the
// technique classes already attempted; newTags are the ones this intent carries.
//
// Past the budget the only way through is a class not yet tried against this goal.
func goalBudgetVerdict(goalID int64, total int, triedTags, newTags []string) error {
	budget := GoalIntentBudget()
	if total < budget {
		return nil
	}
	tried := make(map[string]bool, len(triedTags))
	for _, t := range triedTags {
		tried[strings.TrimSpace(strings.ToLower(t))] = true
	}
	for _, t := range newTags {
		t = strings.TrimSpace(strings.ToLower(t))
		if t != "" && !tried[t] {
			return nil // a genuinely new technique class: allowed
		}
	}
	msg := fmt.Sprintf("goal %d has already consumed %d intents and is still open; "+
		"another intent in the same technique class is not a plan", goalID, total)
	if len(triedTags) > 0 {
		msg += " (classes already tried on this goal: " + strings.Join(triedTags, ", ") + ")"
	}
	msg += fmt.Sprintf(". Do one of these instead: pass chain_tags for a class not yet tried on this goal, "+
		"or call park_goal(goal_id=%d, reason=...) to close it with what was learned and spend the round elsewhere", goalID)
	return fmt.Errorf("%s", msg)
}

// goalLoopRule is the planner's code-owned tail. Static text, so it costs no cache
// churn, and a DB prompt edit cannot remove it.
const goalLoopRule = `

**Goal budget and parking (code-owned tail).**
A goal is an objective, not a queue. Intents are cheap to write and expensive to run: when a goal keeps consuming intents without moving, the answer is a different technique class or an honest close, not another paraphrase of the same attempt.
- Every intent aimed at a specific goal must carry ` + "`goal_ids`" + ` (from list_goals) and, whenever the approach has a recognisable class, ` + "`chain_tags`" + `.
- Past the per-goal budget, add_intent refuses intents in a class already tried against that goal. That refusal is information: pick a class you have not tried, or park the goal.
- park_goal closes an objective as unprovable and records why. Use it when the remaining surface genuinely cannot prove the goal — it is the honest end state, and the operator sees the reason. Do not park a goal you have not worked.
- A parked goal is not a failure to hide: write what was ruled out, what would be needed (new access, new scope, an out-of-band secret), and what evidence exists. That is what makes the engagement report defensible.
- The situation carries ` + "`state_of_play`" + ` (proven / dead / next), recomputed from the graph every round. It is derived, not remembered: read it before deciding, especially after a restart, because it is the only place the whole engagement's dead ends are stated in one list.`

// goalRefRe matches the planner's own habit of writing "Goal 746 via ..." in a
// summary. Inferring the link means the budget applies to intents written before
// goal_ids existed, instead of starting the count at zero on a goal that has
// already burned hundreds of attempts.
// The separator is optional and may be a hyphen: the planner writes "Goal 746",
// "Goal-746", "goal #12". Matching only the space form silently missed every
// "Goal-746" summary on the live task, which is exactly the history the budget
// needs to count.
var goalRefRe = regexp.MustCompile(`(?i)\bgoal[ #\-]*([0-9]{1,12})\b`)

// inferGoalIDs extracts goal ids mentioned in an intent summary, de-duplicated and
// capped so a pathological summary cannot fan out into hundreds of lookups.
func inferGoalIDs(summary string) []int64 {
	matches := goalRefRe.FindAllStringSubmatch(summary, 8)
	if len(matches) == 0 {
		return nil
	}
	seen := make(map[int64]bool, len(matches))
	out := make([]int64, 0, len(matches))
	for _, m := range matches {
		id, err := strconv.ParseInt(m[1], 10, 64)
		if err != nil || id <= 0 || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
}
