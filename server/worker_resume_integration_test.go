package server

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	"kestrel/agent"
	"kestrel/db"
)

// resumeTestServer is a minimal server with a LIVE context (unlike the admission
// helper, whose context is already cancelled) so the resume goroutine can run.
func resumeTestServer(t *testing.T, m *Manager) *Server {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	e := NewEngine(m)
	// No provider: the task is admitted (or queued) but no agent loop starts, which
	// is what this test wants — it asserts the intent went back to the frontier.
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return nil, nil })
	s := &Server{m: m, engine: e, ctx: ctx, chatBusy: map[string]bool{}, chatCancel: map[string]context.CancelCauseFunc{}}
	s.installWorkerAutoResume()
	return s
}

func waitIntentState(t *testing.T, store *db.ExplorationStore, id int64, want string, within time.Duration) *db.Node {
	t.Helper()
	deadline := time.Now().Add(within)
	var last *db.Node
	for time.Now().Before(deadline) {
		node, err := store.GetNode(id)
		if err == nil && node != nil {
			last = node
			if node.State == want {
				return node
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	state := "<nil>"
	if last != nil {
		state = last.State
	}
	t.Fatalf("intent %d never reached %q (last %q)", id, want, state)
	return nil
}

// workerResumeSettings pins the four settings for one test and restores whatever was
// there before it, so a test cannot leak "killed = true" (or "max = 0") into the next
// one through the shared test database.
func workerResumeSettings(t *testing.T, m *Manager, max, delay string, killed bool) {
	t.Helper()
	keys := []string{
		settingWorkerAutoResume, settingWorkerAutoResumeMax,
		settingWorkerAutoResumeDelay, settingWorkerAutoResumeKilled,
	}
	type snap struct {
		v  string
		ok bool
	}
	old := make(map[string]snap, len(keys))
	for _, k := range keys {
		v, ok, _ := m.pg.GetSetting(k)
		old[k] = snap{v, ok}
	}
	t.Cleanup(func() {
		for k, s := range old {
			if s.ok {
				_ = m.pg.SetSetting(k, s.v)
			} else {
				_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, k)
			}
		}
	})
	_ = m.pg.SetBool(settingWorkerAutoResume, true)
	_ = m.pg.SetSetting(settingWorkerAutoResumeMax, max)
	_ = m.pg.SetSetting(settingWorkerAutoResumeDelay, delay)
	_ = m.pg.SetBool(settingWorkerAutoResumeKilled, killed)
}

// The end-to-end path: a run ends blocked → the hook re-queues it after the
// backoff → the intent is open again and the attempt is recorded, so the next
// failure counts against the budget.
func TestAutoResumeWorkerRequeuesABlockedIntent(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	task, err := m.CreateTask("worker resume", "resume a failed run", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	defer func() {
		_, _ = m.pg.Exec(`UPDATE tasks SET deleted_at=NULL WHERE id=$1`, taskID)
		_, _ = m.DeleteTask(task.ID, DeleteTaskOptions{})
	}()

	intentID, err := task.Store.AddIntent(map[string]any{"summary": "an attempt that failed"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.SetIntentBlockedReason(intentID, "network_unavailable"); err != nil {
		t.Fatal(err)
	}

	// No backoff in the test; the production default is 30 s.
	workerResumeSettings(t, m, "2", "0", false)

	s := resumeTestServer(t, m)
	s.autoResumeWorker(task.ID, intentID, "blocked", "", errors.New("stream reset by peer"))

	node := waitIntentState(t, task.Store, intentID, "open", 5*time.Second)
	n, err := task.Store.IntentAutoResumeCount(intentID)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("auto_resume_count = %d, want 1", n)
	}
	if node.BlockedReason != "" {
		t.Errorf("reopened intent kept blocked_reason %q", node.BlockedReason)
	}
}

// The budget is per intent and final: once spent, the run is left where it is for
// a human, and the activity line says so.
func TestAutoResumeWorkerStopsWhenTheBudgetIsSpent(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	task, err := m.CreateTask("worker resume budget", "do not loop", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	defer func() {
		_, _ = m.pg.Exec(`UPDATE tasks SET deleted_at=NULL WHERE id=$1`, taskID)
		_, _ = m.DeleteTask(task.ID, DeleteTaskOptions{})
	}()

	intentID, err := task.Store.AddIntent(map[string]any{"summary": "fails deterministically"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.SetIntentBlockedReason(intentID, "network_unavailable"); err != nil {
		t.Fatal(err)
	}
	if _, err := task.Store.BumpIntentAutoResume(intentID, "blocked"); err != nil {
		t.Fatal(err)
	}
	if _, err := task.Store.BumpIntentAutoResume(intentID, "blocked"); err != nil {
		t.Fatal(err)
	}

	workerResumeSettings(t, m, "2", "0", false)

	s := resumeTestServer(t, m)
	s.autoResumeWorker(task.ID, intentID, "blocked", "", errors.New("boom"))

	// Give the (non-existent) goroutine time to misbehave.
	time.Sleep(300 * time.Millisecond)
	node, err := task.Store.GetNode(intentID)
	if err != nil || node == nil {
		t.Fatalf("get intent: %v", err)
	}
	if node.State != "blocked" {
		t.Fatalf("intent = %q, want it left blocked once the budget is spent", node.State)
	}
	if n, _ := task.Store.IntentAutoResumeCount(intentID); n != 2 {
		t.Fatalf("count = %d, want it unchanged at 2", n)
	}
}

// The policy refuses a completed task's stops and (by default) planner kills
// before any goroutine is spawned, so the frontier of a finished task is untouched.
func TestAutoResumeWorkerIgnoresDecisionsAndFinishedTasks(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	task, err := m.CreateTask("worker resume refusals", "leave verdicts alone", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	defer func() {
		_, _ = m.pg.Exec(`UPDATE tasks SET deleted_at=NULL WHERE id=$1`, taskID)
		_, _ = m.DeleteTask(task.ID, DeleteTaskOptions{})
	}()
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "stopped on purpose"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.SetIntentState(intentID, "stopped"); err != nil {
		t.Fatal(err)
	}
	if err := task.Store.SetIntentStopReason(intentID, stopReasonPlannerKill); err != nil {
		t.Fatal(err)
	}
	workerResumeSettings(t, m, "2", "0", false)

	s := resumeTestServer(t, m)
	s.autoResumeWorker(task.ID, intentID, "stopped", stopReasonPlannerKill, nil)
	time.Sleep(200 * time.Millisecond)
	if node, _ := task.Store.GetNode(intentID); node == nil || node.State != "stopped" {
		t.Fatalf("planner-killed intent = %+v, want it left stopped", node)
	}

	// Opting in flips exactly that case.
	_ = m.pg.SetBool(settingWorkerAutoResumeKilled, true)
	s.autoResumeWorker(task.ID, intentID, "stopped", stopReasonPlannerKill, nil)
	waitIntentState(t, task.Store, intentID, "open", 5*time.Second)
}

// A paused task must not be admitted by the hook — that would jump the pause and
// the FIFO — but the intent must still return to the frontier, which is the normal
// state of a parked task, so it is claimed the moment the task resumes.
func TestAutoResumeWorkerReopensWhilePaused(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	task, err := m.CreateTask("worker resume paused", "reopen, do not admit", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	defer func() {
		_, _ = m.pg.Exec(`UPDATE tasks SET deleted_at=NULL WHERE id=$1`, taskID)
		_, _ = m.DeleteTask(task.ID, DeleteTaskOptions{})
	}()

	intentID, err := task.Store.AddIntent(map[string]any{"summary": "fails while the task is parked"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.SetIntentBlockedReason(intentID, "network_unavailable"); err != nil {
		t.Fatal(err)
	}
	workerResumeSettings(t, m, "2", "0", false)

	s := resumeTestServer(t, m)
	s.engine.Pause(task.ID, agent.AbortPausedOnReload)
	if !s.engine.IsPaused(task.ID) {
		t.Fatal("engine did not record the pause")
	}
	s.autoResumeWorker(task.ID, intentID, "blocked", "", errors.New("stream reset"))

	node := waitIntentState(t, task.Store, intentID, "open", 5*time.Second)
	if node.BlockedReason != "" {
		t.Errorf("reopened intent kept blocked_reason %q", node.BlockedReason)
	}
	if !s.engine.IsPaused(task.ID) {
		t.Error("the hook cleared the pause barrier")
	}
	if got := m.TaskStatus(task.ID); got == "running" {
		t.Errorf("task status = %q, want it left parked", got)
	}
}
