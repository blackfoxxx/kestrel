package server

// Timeout auto-resume and the manual "continue" action.
//
// A task that reaches its wall-clock deadline is settled by the engine as
// "timeout" (see engine_timeout.go): the in-flight workers wrap up, one final
// planner round judges the goals, and when they are not met the task stops.
// That is the correct terminal state, but it leaves a long engagement parked
// until a human notices. This file adds the two ways out:
//
//   - auto:  after the settle, if the policy is on and the per-task budget of
//            automatic restarts is not spent, re-admit the task with a fresh
//            timeout_seconds window after a cool-down.
//   - manual: POST /api/tasks/{id}/continue revives a terminal task on demand
//            and resets the automatic-restart allowance.
//
// Both paths go through admitTask, so they inherit the concurrency cap, the FIFO
// queue and the timeout revival (ApplyTaskAdmission resets first_run_at /
// deadline_at when the previous state was "timeout").

import (
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"kestrel/db"
)

const (
	settingTimeoutAutoResume      = "timeout_auto_resume"
	settingTimeoutAutoResumeMax   = "timeout_auto_resume_max"
	settingTimeoutAutoResumeDelay = "timeout_auto_resume_delay"

	// defaultTimeoutAutoResumeMax is the number of automatic restarts one task
	// gets before it is left timed out for a human. 0 in the setting = unlimited.
	defaultTimeoutAutoResumeMax = 3
	// defaultTimeoutAutoResumeDelay is the cool-down before re-admission: it keeps
	// a rate-limited target from being hit again the instant the budget expired,
	// and gives the operator a window to stop the loop.
	defaultTimeoutAutoResumeDelay = 60 * time.Second

	maxTimeoutAutoResumeMax      = 50
	maxTimeoutAutoResumeDelaySec = 3600
)

// timeoutAutoResumePolicy reads the three settings. on defaults to true: the
// platform is meant to keep a long engagement alive without a babysitter, and the
// per-task cap is what bounds the loop.
func timeoutAutoResumePolicy(pg *db.DB) (on bool, max int, delay time.Duration) {
	if pg == nil {
		return false, defaultTimeoutAutoResumeMax, defaultTimeoutAutoResumeDelay
	}
	return pg.GetBool(settingTimeoutAutoResume, true),
		timeoutAutoResumeMax(pg),
		timeoutAutoResumeDelay(pg)
}

// timeoutAutoResumeMax returns the per-task cap (0 = unlimited).
func timeoutAutoResumeMax(pg *db.DB) int {
	v, ok, err := pg.GetSetting(settingTimeoutAutoResumeMax)
	if err != nil || !ok {
		return defaultTimeoutAutoResumeMax
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n < 0 {
		return defaultTimeoutAutoResumeMax
	}
	if n > maxTimeoutAutoResumeMax {
		return maxTimeoutAutoResumeMax
	}
	return n
}

// timeoutAutoResumeDelay returns the cool-down before the task is re-admitted.
func timeoutAutoResumeDelay(pg *db.DB) time.Duration {
	v, ok, err := pg.GetSetting(settingTimeoutAutoResumeDelay)
	if err != nil || !ok {
		return defaultTimeoutAutoResumeDelay
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n < 0 {
		return defaultTimeoutAutoResumeDelay
	}
	if n > maxTimeoutAutoResumeDelaySec {
		n = maxTimeoutAutoResumeDelaySec
	}
	return time.Duration(n) * time.Second
}

// installTimeoutAutoResume wires the engine's post-settle hook. Called once from
// New, after the engine's other callbacks. A process that must not touch the
// deployment (tests, embedding callers) skips it: the hook admits tasks, and a
// second process acting on the live database would restart the deployment's
// engagements with a key it does not hold.
func (s *Server) installTimeoutAutoResume() {
	if s.noBackgroundRuntimes {
		return
	}
	s.engine.SetTimeoutHook(s.autoResumeAfterTimeout)
}

// openGoalCount counts the task's goals still in the open state. A negative
// result means "could not tell" and never blocks a restart.
func openGoalCount(t *Task) int {
	if t == nil || t.Store == nil {
		return -1
	}
	goals, err := t.Store.ListByKind(db.KindGoal, 500)
	if err != nil {
		return -1
	}
	n := 0
	for _, g := range goals {
		if g != nil && g.State == "open" {
			n++
		}
	}
	return n
}

// humanBudget renders a timeout budget for an activity line ("4 h", "45 min").
func humanBudget(seconds int) string {
	switch {
	case seconds <= 0:
		return "unlimited"
	case seconds%3600 == 0:
		return fmt.Sprintf("%d h", seconds/3600)
	case seconds >= 60:
		return fmt.Sprintf("%d min", seconds/60)
	default:
		return fmt.Sprintf("%d s", seconds)
	}
}

// autoResumeAfterTimeout runs after a task settles as timeout. It is the only
// automatic path back into a running task, so every guard here matters: the
// policy switch, the per-task cap, the operator's terminal actions (pause,
// continue, delete), and "is there anything left to do".
func (s *Server) autoResumeAfterTimeout(taskID string) {
	on, max, delay := timeoutAutoResumePolicy(s.m.pg)
	if !on {
		log.Printf("[timeout] task %s settled as timeout; auto-resume is off", taskID)
		return
	}
	t, ok := s.m.Task(taskID)
	if !ok || t == nil {
		return
	}
	used := t.lifecycleSnapshot().AutoResumeCount
	if max > 0 && used >= max {
		log.Printf("[timeout] task %s settled as timeout; auto-resume budget spent (%d/%d)", taskID, used, max)
		s.engine.emitActivity(t, db.Activity{
			Worker: "system", Kind: "text",
			Summary: fmt.Sprintf("Timeout: automatic-restart budget spent (%d/%d). The task stays timed out until you continue it.", used, max),
		})
		return
	}

	// Cool-down. Kept short on purpose: the deadline already drained the workers,
	// and the next window is what the task needs. During the wait the operator can
	// still continue, pause or delete the task, which the re-check below honours.
	if delay > 0 {
		log.Printf("[timeout] task %s will restart automatically in %s (%d/%d)", taskID, delay, used+1, max)
		if sleepCtx(s.ctx, delay) {
			return // shutting down
		}
	}

	// Re-check after the cool-down: the state may have moved under us.
	t, ok = s.m.Task(taskID)
	if !ok || t == nil || s.engine.IsDeleting(taskID) {
		return
	}
	lc := t.lifecycleSnapshot()
	if lc.Status != "timeout" {
		log.Printf("[timeout] task %s no longer timed out (status=%s); skipping the automatic restart", taskID, lc.Status)
		return
	}
	if n := openGoalCount(t); n == 0 {
		log.Printf("[timeout] task %s settled as timeout with no open goals; not restarting", taskID)
		return
	}

	n, err := s.m.pg.BumpAutoResume(atoiDefaultInt64(t.ID))
	if err != nil {
		log.Printf("[timeout] task %s failed to record the automatic restart: %v", taskID, err)
		return
	}
	s.m.SetTaskAutoResumeCount(taskID, n)

	queued, err := s.admitTask(t, "resume")
	if err != nil {
		log.Printf("[timeout] task %s automatic restart rejected: %v", taskID, err)
		s.engine.emitActivity(t, db.Activity{
			Worker: "system", Kind: "text",
			Summary: "Timeout: automatic restart failed — " + err.Error(),
		})
		return
	}

	status := "running"
	if queued {
		status = "queued"
	}
	capLabel := "unlimited"
	if max > 0 {
		capLabel = strconv.Itoa(max)
	}
	s.engine.emitActivity(t, db.Activity{
		Worker: "system", Kind: "text",
		Summary: fmt.Sprintf("Timeout reached — restarting automatically (%d/%s) with a fresh %s budget.",
			n, capLabel, humanBudget(t.TimeoutSeconds)),
	})
	log.Printf("[timeout] task %s restarted automatically (%d/%s), status=%s", taskID, n, capLabel, status)
	s.auditWrite(&db.AuditEntry{
		Channel: auditChannelTask, Action: "task.auto_resume", Actor: "system",
		TaskID: atoiDefaultInt64(t.ID), Outcome: "ok",
		Detail: auditDetail(map[string]any{
			"status": status, "attempt": n, "max": max, "timeout_seconds": t.TimeoutSeconds,
		}),
	})
}

// continueTask revives a terminal task with a fresh timeout budget. This is the
// manual counterpart of the auto-resume policy and also the way out once the
// automatic allowance is spent. It resets auto_resume_count, so the operator's
// intervention grants a fresh automatic allowance too.
func (s *Server) continueTask(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok || t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	lc := t.lifecycleSnapshot()
	switch lc.Status {
	case "timeout", "failed":
		// Continuable: the run ended without meeting the goals.
	case "done":
		writeErr(w, 409, "task is completed; add a goal to reopen it")
		return
	default:
		writeErr(w, 409, "task is still active; use pause/resume while it runs")
		return
	}
	if s.engine.IsDeleting(t.ID) {
		writeErr(w, 409, "task is being deleted; cannot continue it")
		return
	}
	if err := s.m.pg.ResetAutoResume(atoiDefaultInt64(t.ID)); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.m.SetTaskAutoResumeCount(t.ID, 0)

	queued, err := s.admitTask(t, "resume")
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	status := "running"
	if queued {
		status = "queued"
	}
	s.engine.emitActivity(t, db.Activity{
		Worker: "system", Kind: "text",
		Summary: fmt.Sprintf("Continued by the operator: fresh %s budget; the automatic-restart allowance is reset.",
			humanBudget(t.TimeoutSeconds)),
	})
	s.auditWrite(&db.AuditEntry{
		Channel: auditChannelTask, Action: "task.continue",
		TaskID: atoiDefaultInt64(t.ID), Outcome: "ok",
		Detail: auditDetail(map[string]any{"status": status, "timeout_seconds": t.TimeoutSeconds}),
	})
	writeJSON(w, 200, map[string]any{
		"id": t.ID, "status": status, "queued": queued,
		"timeout_seconds": t.TimeoutSeconds, "auto_resume_count": 0,
	})
}

// atoiDefaultInt64 parses a task id, defaulting to 0 (the audit ledger treats a
// zero task id as "unattributed" rather than failing the write).
func atoiDefaultInt64(s string) int64 {
	if n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64); err == nil {
		return n
	}
	return 0
}
