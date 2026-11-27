package server

// Automatic worker resume.
//
// A worker run ends in one of four terminal states. Two of them are recoverable
// interruptions rather than verdicts:
//
//   - blocked: the run returned an error (provider jitter that outlived the inner
//     retries, a tool that blew up, the process shutting down mid-run). The intent
//     is tried-but-unfinished, and today it sits there until a human clicks re-run.
//   - stopped: the run was cancelled by something outside the intent (the task was
//     judged complete, or the planner killed a wrong direction). Only the second is
//     a decision; a shutdown-induced stop is an interruption.
//
// This file re-queues the interruption cases automatically, bounded per intent and
// with backoff, so a flaky night does not leave dozens of dead intents behind. The
// worker itself resumes from its transcript (agent/worker.go resumes the
// deterministic per-intent session), so a resumed intent continues instead of
// starting over.
//
// What it deliberately does NOT resume:
//   - done / exhausted: a real outcome; the planner decides what happens next.
//   - stopped because the task completed: reviving it would un-complete the task.
//   - stopped by the planner's kill_work: that is a decision, not a failure. It is
//     resumable by hand, and by the setting worker_auto_resume_killed if an operator
//     wants the two treated alike.

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"kestrel/db"
)

const (
	settingWorkerAutoResume       = "worker_auto_resume"
	settingWorkerAutoResumeMax    = "worker_auto_resume_max"
	settingWorkerAutoResumeDelay  = "worker_auto_resume_delay"
	settingWorkerAutoResumeKilled = "worker_auto_resume_killed"

	// defaultWorkerAutoResumeMax is per intent, not per task: two extra attempts
	// absorb a bad night without grinding one direction forever.
	defaultWorkerAutoResumeMax = 2
	// defaultWorkerAutoResumeDelay is the first backoff; it doubles per attempt.
	defaultWorkerAutoResumeDelay = 30 * time.Second
	// workerResumeMaxDelay caps the doubling so a slow recovery still gets retried.
	workerResumeMaxDelay = 5 * time.Minute

	maxWorkerAutoResumeMax      = 20
	maxWorkerAutoResumeDelaySec = 1800
)

// Stop reasons recorded on the intent payload. Kept short: they are matched, not
// displayed verbatim (the activity line carries the human wording).
const (
	stopReasonPlannerKill = "planner_kill"
	stopReasonTaskDone    = "task_done"
)

// workerAutoResumePolicy reads the four settings. On by default: the platform is
// meant to survive a flaky provider without a babysitter, and the per-intent cap is
// what bounds the loop.
func workerAutoResumePolicy(pg *db.DB) (on bool, max int, delay time.Duration, killed bool) {
	if pg == nil {
		return false, defaultWorkerAutoResumeMax, defaultWorkerAutoResumeDelay, false
	}
	return pg.GetBool(settingWorkerAutoResume, true),
		workerAutoResumeMax(pg),
		workerAutoResumeDelay(pg),
		pg.GetBool(settingWorkerAutoResumeKilled, false)
}

func workerAutoResumeMax(pg *db.DB) int {
	v, ok, err := pg.GetSetting(settingWorkerAutoResumeMax)
	if err != nil || !ok {
		return defaultWorkerAutoResumeMax
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n < 0 {
		return defaultWorkerAutoResumeMax
	}
	if n > maxWorkerAutoResumeMax {
		return maxWorkerAutoResumeMax
	}
	return n
}

func workerAutoResumeDelay(pg *db.DB) time.Duration {
	v, ok, err := pg.GetSetting(settingWorkerAutoResumeDelay)
	if err != nil || !ok {
		return defaultWorkerAutoResumeDelay
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n < 0 {
		return defaultWorkerAutoResumeDelay
	}
	if n > maxWorkerAutoResumeDelaySec {
		n = maxWorkerAutoResumeDelaySec
	}
	return time.Duration(n) * time.Second
}

// workerResumeBackoff is the delay before the attempt'th automatic resume (1-based).
// Doubling, capped: 30s, 60s, 120s … never longer than workerResumeMaxDelay.
func workerResumeBackoff(base time.Duration, attempt int) time.Duration {
	if base <= 0 {
		return 0
	}
	d := base
	for i := 1; i < attempt; i++ {
		d *= 2
		if d >= workerResumeMaxDelay {
			return workerResumeMaxDelay
		}
	}
	if d > workerResumeMaxDelay {
		d = workerResumeMaxDelay
	}
	return d
}

// resumableWorkerEnd decides whether a finished run should be re-queued. It is a
// pure function so the policy is testable without a database or an engine.
//
// state is the intent's terminal state; stopReason is "" unless state is "stopped";
// killedOK is the operator's choice to treat planner kills as interruptions too.
func resumableWorkerEnd(state, stopReason string, killedOK bool) (bool, string) {
	switch state {
	case "blocked":
		return true, "the run failed"
	case "stopped":
		switch stopReason {
		case stopReasonTaskDone:
			return false, "the task is complete"
		case stopReasonPlannerKill:
			if !killedOK {
				return false, "the planner stopped this direction"
			}
			return true, "the planner stopped this direction (auto-resume for killed runs is on)"
		case "":
			// Rows stopped before stop_reason existed: assume an interruption. A
			// planner kill would be re-killed on the next round anyway, so the cost
			// of guessing wrong is one round, not a loop.
			return true, "the run was stopped"
		}
		return true, "the run was stopped (" + stopReason + ")"
	}
	// done / exhausted: a real outcome. What happens next is the planner's call.
	return false, "the intent finished; the planner decides what follows"
}

// installWorkerAutoResume wires the engine's post-run hook. Called once from New,
// after the engine's other callbacks. A process that must not touch the deployment
// (tests, embedding callers) skips it: the hook re-admits tasks.
func (s *Server) installWorkerAutoResume() {
	if s.noBackgroundRuntimes {
		return
	}
	s.engine.SetWorkerResumeHook(s.autoResumeWorker)
}

// autoResumeWorker is the post-run hook. It never blocks the run that called it: the
// decision is synchronous (so the activity line is ordered right after the run), the
// wait and the re-admission happen in their own goroutine.
func (s *Server) autoResumeWorker(taskID string, intentID int64, state, stopReason string, cause error) {
	on, max, base, killedOK := workerAutoResumePolicy(s.m.pg)
	if !on {
		return
	}
	if ok, why := resumableWorkerEnd(state, stopReason, killedOK); !ok {
		_ = why // no activity: the normal run line already explains the end
		return
	}
	t, ok := s.m.Task(taskID)
	if !ok || t == nil {
		return
	}
	if s.engine.IsDeleting(taskID) || s.engine.isSettling(taskID) {
		return
	}
	if isTerminalStatus(s.m.TaskStatus(taskID)) {
		return // a finished task is not revived by a stray run end
	}
	if max == 0 {
		return // 0 = automatic resume off for this deployment
	}

	used, err := t.Store.IntentAutoResumeCount(intentID)
	if err != nil {
		log.Printf("[resume] task %s intent #%d: cannot read the resume count: %v", taskID, intentID, err)
		return
	}
	if used >= max {
		uid := intentID
		s.engine.emitActivity(t, db.Activity{
			NodeID: &uid, Worker: "system", Kind: "text",
			Summary: fmt.Sprintf("Worker did not finish this intent (%s) and its automatic-restart budget is spent (%d/%d). Use Resume to run it again by hand.", state, used, max),
		})
		return
	}

	attempt := used + 1
	wait := workerResumeBackoff(base, attempt)
	reason := state
	if stopReason != "" {
		reason = state + ":" + stopReason
	}
	uid := intentID
	summary := fmt.Sprintf("Worker ended in %s; resuming automatically in %s (%d/%d).", state, wait.Round(time.Second), attempt, max)
	if cause != nil {
		summary = fmt.Sprintf("Worker ended in %s (%s); resuming automatically in %s (%d/%d).",
			state, shortCause(cause), wait.Round(time.Second), attempt, max)
	}
	s.engine.emitActivity(t, db.Activity{NodeID: &uid, Worker: "system", Kind: "text", Summary: summary})
	log.Printf("[resume] task %s intent #%d: %s (attempt %d/%d in %s)", taskID, intentID, state, attempt, max, wait)

	go func() {
		if wait > 0 && sleepCtx(s.ctx, wait) {
			return // shutting down
		}
		// Re-check everything: the operator may have paused, deleted or continued the
		// task during the backoff, and the intent may have been moved by hand.
		t, ok := s.m.Task(taskID)
		if !ok || t == nil || s.engine.IsDeleting(taskID) || s.engine.isSettling(taskID) {
			return
		}
		if isTerminalStatus(s.m.TaskStatus(taskID)) {
			return
		}
		node, err := t.Store.GetNode(intentID)
		if err != nil || node == nil || node.Kind != db.KindIntent {
			return
		}
		if node.State != "blocked" && node.State != "stopped" {
			return // already reopened by a human, or the planner moved it
		}
		n, err := t.Store.BumpIntentAutoResume(intentID, reason)
		if err != nil {
			log.Printf("[resume] task %s intent #%d: cannot record the resume: %v", taskID, intentID, err)
			return
		}
		reopened, err := t.Store.ReopenIntent(intentID)
		if err != nil || !reopened {
			log.Printf("[resume] task %s intent #%d: reopen failed (reopened=%v): %v", taskID, intentID, reopened, err)
			return
		}
		if s.engine.IsPaused(taskID) {
			// Paused, or waiting in the concurrency queue. The intent is back in the
			// frontier, which is exactly the normal state of a parked task: it will be
			// claimed when the task runs. No admission needed, and forcing one would
			// either fail (paused) or jump the FIFO (queued).
			s.engine.emitActivity(t, db.Activity{
				NodeID: &uid, Worker: "system", Kind: "text",
				Summary: fmt.Sprintf("Worker resumed automatically (%d/%d); the intent is back in the frontier and will run when the task resumes.", n, max),
			})
			log.Printf("[resume] task %s intent #%d reopened automatically (%d/%d); task is paused/queued", taskID, intentID, n, max)
			s.auditWrite(&db.AuditEntry{
				Channel: auditChannelTask, Action: "intent.auto_resume", Actor: "system",
				TaskID: atoiDefaultInt64(taskID), IntentID: intentID, Outcome: "ok",
				Detail: json.RawMessage(fmt.Sprintf(`{"reason":%q,"attempt":%d,"max":%d,"admitted":false}`, reason, n, max)),
			})
			return
		}
		queued, err := s.admitTask(t, "resume")
		if err != nil {
			// Put the intent back where it was: an admission failure must not leave a
			// resurrected intent in a task that is not running.
			_ = t.Store.SetIntentState(intentID, node.State)
			log.Printf("[resume] task %s intent #%d: re-admission rejected: %v", taskID, intentID, err)
			return
		}
		status := "running"
		if queued {
			status = "queued"
		}
		s.engine.emitActivity(t, db.Activity{
			NodeID: &uid, Worker: "system", Kind: "text",
			Summary: fmt.Sprintf("Worker resumed automatically (%d/%d); the intent is back in the frontier and continues from its transcript (task %s).", n, max, status),
		})
		log.Printf("[resume] task %s intent #%d resumed automatically (%d/%d), status=%s", taskID, intentID, n, max, status)
		s.auditWrite(&db.AuditEntry{
			Channel: auditChannelTask, Action: "intent.auto_resume", Actor: "system",
			TaskID: atoiDefaultInt64(taskID), IntentID: intentID, Outcome: "ok",
			Detail: json.RawMessage(fmt.Sprintf(`{"reason":%q,"attempt":%d,"max":%d,"admitted":true}`, reason, n, max)),
		})
	}()
}

// shortCause is a one-line, bounded rendering of a run error for the activity line.
func shortCause(err error) string {
	if err == nil {
		return ""
	}
	msg := strings.Join(strings.Fields(err.Error()), " ")
	if len(msg) > 120 {
		msg = msg[:120] + "…"
	}
	return msg
}

// resumeStoppedIntents reopens every stopped intent whose stop was not a planner
// kill or a completed task, and revives the task. It is the bulk counterpart of the
// automatic path, used by the UI's "Resume stopped" action.
func (s *Server) resumeStoppedIntents(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "task is being deleted; cannot resume intents")
		return
	}
	defer s.engine.decInflight(t.ID)
	n, err := t.Store.ReopenStoppedIntents()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	queued := false
	if n > 0 {
		queued, err = s.admitTask(t, "resume")
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		log.Printf("[task] #%s reopened %d stopped intent(s)", t.ID, n)
	}
	writeJSON(w, 200, map[string]any{"id": t.ID, "reopened": n, "queued": queued})
}
