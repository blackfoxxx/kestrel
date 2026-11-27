package server

import (
	"fmt"
	"log"
	"strconv"
	"strings"

	"kestrel/agent"
	"kestrel/db"
)

// Per-task cost budget: an autonomous worker loop is the fastest way to turn a
// four-figure API bill into an eight-figure one overnight. The always-on
// llm_usage ledger already knows what each task has spent; this file turns that
// number into a guard.
//
// Two settings keys:
//
//	task_cost_budget_eur      budget in EUR (0 / unset = off)
//	task_cost_budget_action   warn (default) | pause
//
// "warn" records one activity + audit row and lets the task keep running (useful
// while calibrating a budget); "pause" stops it the same way a human pause would,
// so nothing is lost and resuming continues where it left off.
const (
	settingTaskCostBudgetEUR    = "task_cost_budget_eur"
	settingTaskCostBudgetAction = "task_cost_budget_action"
)

// CostBudget is the parsed budget policy.
type CostBudget struct {
	EUR    float64
	Action string // warn | pause
	On     bool
}

// parseCostBudget normalizes the stored settings. Invalid values fall back to
// "off"/"warn" instead of blocking enforcement: a typo must not silently disable
// the guard the operator thinks is on.
func parseCostBudget(eurRaw, actionRaw string) CostBudget {
	out := CostBudget{Action: "warn"}
	if strings.EqualFold(strings.TrimSpace(actionRaw), "pause") {
		out.Action = "pause"
	}
	v, err := strconv.ParseFloat(strings.TrimSpace(eurRaw), 64)
	if err != nil || v <= 0 {
		return out
	}
	out.EUR = v
	out.On = true
	return out
}

// costBudget reads the current policy from the settings store.
func costBudget(pg *db.DB) CostBudget {
	if pg == nil {
		return CostBudget{Action: "warn"}
	}
	eur, _, _ := pg.GetSetting(settingTaskCostBudgetEUR)
	action, _, _ := pg.GetSetting(settingTaskCostBudgetAction)
	return parseCostBudget(eur, action)
}

// budgetOutcome is the pure decision for one task: "ok", "warn" or "pause".
// Keeping it separate from the engine means the thresholds can be tested
// without a live task, and the engine only has to act on the answer.
func budgetOutcome(pol CostBudget, spend db.TaskSpend) string {
	if !pol.On || spend.CostEUR == nil {
		return "ok"
	}
	if *spend.CostEUR < pol.EUR {
		return "ok"
	}
	if pol.Action == "pause" {
		return "pause"
	}
	return "warn"
}

// enforceTaskBudget checks one task against the budget. It is called from the
// planner loop's watchdog tick, so it costs one aggregate query per minute per
// running task and covers every lane (planner, worker, main agent, judge), not
// just the worker that happens to be mid-turn.
//
// A task is acted on at most once per crossing: budgetHit remembers the task, and
// is cleared as soon as spend falls back under the budget (the operator raised it
// and resumed), so a second crossing pings again.
func (e *Engine) enforceTaskBudget(t *Task) {
	if e == nil || e.m == nil || e.m.pg == nil || t == nil {
		return
	}
	if e.IsPaused(t.ID) || isTerminalStatus(e.m.TaskStatus(t.ID)) {
		return
	}
	pol := costBudget(e.m.pg)
	if !pol.On {
		return
	}
	spend, err := e.m.pg.TaskSpend(t.ID)
	if err != nil {
		log.Printf("[budget] task %s spend query failed: %v", t.ID, err)
		return
	}
	if spend.CostEUR == nil {
		return // no priced profile spend yet: nothing to compare against
	}
	switch budgetOutcome(pol, spend) {
	case "ok":
		e.budgetHit.Delete(t.ID)
		return
	case "warn":
	default:
	}
	if _, seen := e.budgetHit.LoadOrStore(t.ID, true); seen {
		return // already reported this crossing
	}

	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	summary := fmt.Sprintf("Cost budget %s: €%.2f spent of €%.2f (task %s)", pol.Action, *spend.CostEUR, pol.EUR, t.ID)
	if spend.Unpriced {
		summary += " — note: part of this task used a profile without prices, so the real spend is higher"
	}
	e.emitActivity(t, db.Activity{
		Worker: "system", Kind: "notice", Summary: summary,
		Detail: summary,
	})
	_ = e.m.pg.InsertAudit(&db.AuditEntry{
		Actor: "system", Channel: auditChannelTask, Action: "task.budget." + pol.Action,
		TaskID: taskID, Outcome: "ok",
		Detail: auditDetail(map[string]any{
			"spent_eur": *spend.CostEUR, "budget_eur": pol.EUR,
			"calls": spend.Calls, "unpriced": spend.Unpriced,
		}),
	})

	if pol.Action != "pause" {
		log.Printf("[budget] task %s over budget: €%.2f of €%.2f (warn only)", t.ID, *spend.CostEUR, pol.EUR)
		return
	}
	log.Printf("[budget] task %s over budget: €%.2f of €%.2f → pausing", t.ID, *spend.CostEUR, pol.EUR)
	e.Pause(t.ID, agent.AbortBudgetExhausted)
	if err := e.m.ApplyTaskPause(t.ID); err != nil {
		log.Printf("[budget] task %s pause persist failed: %v", t.ID, err)
		e.Resume(t)
		e.budgetHit.Delete(t.ID)
	}
}
