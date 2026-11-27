package agent

import (
	"encoding/json"
	"fmt"
	"strings"

	"kestrel/db"
)

// A long engagement drifts. On the nordic-ms task the planner re-derived "what is
// known / what is dead / what is left" from a 96 KB overview on every wake, and
// after a timeout resume it started the same way a fresh task does — with no
// statement that 357 intents had already been spent on one goal.
//
// The state of play fixes that, and it is DERIVED from the graph rather than
// written by a model: it costs no LLM call, it cannot go stale, it cannot
// hallucinate, and it is identical before and after a restart. "Write a checkpoint
// every N rounds" would buy a summary that drifts from the graph it describes.
//
// It is rendered into the planner's situation (the same map it already reads) and,
// in a shorter form, into a worker's system prompt so a re-dispatched intent sees
// what is already dead before it repeats it.

const (
	// Caps keep the block small enough to read every round. Everything cut here is
	// still reachable by id (node_detail / list_findings / list_facts).
	stateProvenCap    = 8
	stateDeadCap      = 6
	stateBarrenCap    = 5
	stateSummaryChars = 220
	stateReasonChars  = 300
	workerStateChars  = 1400
)

// stateOfPlay builds the compact proven/dead/next view. recentDone is the newest
// finished intents and yieldsOf maps intent → produced nodes; both are already
// loaded by graphOverviewData, so this adds queries only for goal history (one or
// two per open goal).
func (t *ToolSet) stateOfPlay(recentDone []*db.Node, yieldsOf map[int64][]int64) map[string]any {
	goals, _ := t.ts.ListByKind(db.KindGoal, 100)
	proven := make([]map[string]any, 0, stateProvenCap)
	dead := make([]map[string]any, 0, stateDeadCap)
	next := make([]map[string]any, 0, stateDeadCap)

	for _, g := range goals {
		if g == nil {
			continue
		}
		var p map[string]any
		_ = json.Unmarshal(g.Payload, &p)
		text, _ := p["text"].(string)
		switch g.State {
		case "met":
			if len(proven) < stateProvenCap {
				proven = append(proven, map[string]any{
					"goal_id": g.ID, "text": capOverviewText(text, stateSummaryChars, ""),
				})
			}
		case "abandoned", "exhausted":
			if len(dead) < stateDeadCap {
				reason, _ := p["parked_reason"].(string)
				dead = append(dead, map[string]any{
					"goal_id": g.ID,
					"why":     "parked as unprovable",
					"reason":  capOverviewText(reason, stateReasonChars, "node_detail("+fmt.Sprint(g.ID)+")"),
				})
			}
		case "open":
			spent, tried, err := t.ts.GoalIntentStats(g.ID)
			if err != nil {
				spent, tried = 0, nil
			}
			budget := GoalIntentBudget()
			entry := map[string]any{
				"goal_id": g.ID,
				"text":    capOverviewText(text, stateSummaryChars, ""),
				"spent":   spent,
				"budget":  budget,
			}
			if spent >= budget {
				// Be precise about the way through: with no recorded classes every
				// tag is new, so "pick an untried class" is trivially satisfiable —
				// saying only "budget spent" reads as a hard stop and invites
				// park_goal as the first move.
				if len(tried) == 0 {
					entry["note"] = "budget spent: tag the direction with the technique class it uses (none recorded yet, so any class you name is new), or park_goal it with a reason"
				} else {
					entry["note"] = "budget spent: only a technique class not in classes_tried can be added, or park_goal it with a reason"
				}
			}
			if len(tried) > 0 {
				entry["classes_tried"] = tried
			}
			if len(next) < stateDeadCap {
				next = append(next, entry)
			}
		}
	}

	// Barren attempts: finished intents that produced nothing. This is the shape of
	// the loop — many intents, no yields — and it is more actionable than any single
	// summary.
	barren := 0
	examples := make([]map[string]any, 0, stateBarrenCap)
	for _, n := range recentDone {
		if n == nil || len(yieldsOf[n.ID]) > 0 {
			continue
		}
		if n.State != "exhausted" && n.State != "blocked" {
			continue
		}
		barren++
		if len(examples) < stateBarrenCap {
			var p map[string]any
			_ = json.Unmarshal(n.Payload, &p)
			s, _ := p["summary"].(string)
			examples = append(examples, map[string]any{
				"intent_id": n.ID, "state": n.State,
				"summary": capOverviewText(s, 180, ""),
			})
		}
	}
	if barren > 0 {
		dead = append(dead, map[string]any{
			"kind":     "barren_attempts",
			"count":    barren,
			"examples": examples,
			"note":     "these produced no fact and no finding; a re-worded retry of one of them will be refused",
		})
	}

	out := map[string]any{
		"derived": "computed from the graph on every round — not a model-written summary, so it cannot drift or go stale",
		"proven":  proven,
		"dead":    dead,
		"next":    next,
	}
	return out
}

// goalDeadLines returns the dead-end facts a worker should see before it repeats
// one: parked goals with their reasons, the technique classes already spent on this
// intent's goal, and how many attempts produced nothing.
func goalDeadLines(ts *db.ExplorationStore, intent *db.Node) []string {
	if ts == nil || intent == nil {
		return nil
	}
	var out []string
	goals, _ := ts.ListByKind(db.KindGoal, 100)
	openByID := make(map[int64]bool, len(goals))
	for _, g := range goals {
		if g == nil {
			continue
		}
		if g.State == "open" {
			openByID[g.ID] = true
			continue
		}
		if g.State != "abandoned" && g.State != "exhausted" {
			continue
		}
		var p map[string]any
		_ = json.Unmarshal(g.Payload, &p)
		reason, _ := p["parked_reason"].(string)
		if strings.TrimSpace(reason) == "" {
			continue
		}
		out = append(out, fmt.Sprintf("goal %d was parked: %s", g.ID, capOverviewText(reason, 200, "")))
	}

	// Classes already spent on the goals this intent serves.
	var payload map[string]any
	_ = json.Unmarshal(intent.Payload, &payload)
	var goalIDs []int64
	if raw, ok := payload["goal_ids"]; ok {
		if b, err := json.Marshal(raw); err == nil {
			_ = json.Unmarshal(b, &goalIDs)
		}
	}
	if len(goalIDs) == 0 {
		if s, ok := payload["summary"].(string); ok {
			goalIDs = inferGoalIDs(s)
		}
	}
	for _, gid := range goalIDs {
		if !openByID[gid] {
			continue
		}
		spent, tried, err := ts.GoalIntentStats(gid)
		// spent counts this intent too. One means "no prior attempt", which is not a
		// dead end — telling a first attempt that the goal "already has 1 intent"
		// would train the model to ignore the block.
		if err != nil || spent <= 1 {
			continue
		}
		line := fmt.Sprintf("goal %d already has %d intents against it", gid, spent)
		if len(tried) > 0 {
			line += "; technique classes already tried: " + strings.Join(tried, ", ")
		}
		out = append(out, line)
	}
	return out
}

// workerStateBlock renders the worker-facing dead-end note. Empty when there is
// nothing to say, so a first attempt on a fresh task pays nothing.
func workerStateBlock(ts *db.ExplorationStore, intent *db.Node) string {
	lines := goalDeadLines(ts, intent)
	if len(lines) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n[What is already dead on this engagement (derived from the graph)]\n")
	for _, l := range lines {
		if b.Len() > workerStateChars {
			b.WriteString("- …(more in list_goals / node_detail)\n")
			break
		}
		b.WriteString("- " + l + "\n")
	}
	b.WriteString("Do not re-run a dead approach. If the intent above can only be done that way, say so in a fact and stop; if it can be done differently, name the difference in the fact you record.")
	return b.String()
}
