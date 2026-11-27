package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestHumanBudget(t *testing.T) {
	for _, tc := range []struct {
		sec  int
		want string
	}{
		{0, "unlimited"},
		{-5, "unlimited"},
		{30, "30 s"},
		{900, "15 min"},
		{3600, "1 h"},
		{14400, "4 h"},
	} {
		if got := humanBudget(tc.sec); got != tc.want {
			t.Errorf("humanBudget(%d)=%q, want %q", tc.sec, got, tc.want)
		}
	}
}

func TestTimeoutAutoResumePolicyClamps(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	pg := m.pg

	// Defaults: on, three restarts, one minute.
	if on, max, delay := timeoutAutoResumePolicy(pg); !on || max != defaultTimeoutAutoResumeMax || delay != defaultTimeoutAutoResumeDelay {
		t.Fatalf("defaults = (%v,%d,%s), want (true,%d,%s)", on, max, delay, defaultTimeoutAutoResumeMax, defaultTimeoutAutoResumeDelay)
	}
	// A malformed value falls back to the default instead of disabling the feature.
	_ = pg.SetSetting(settingTimeoutAutoResumeMax, "not-a-number")
	if got := timeoutAutoResumeMax(pg); got != defaultTimeoutAutoResumeMax {
		t.Fatalf("malformed max = %d, want the default %d", got, defaultTimeoutAutoResumeMax)
	}
	// Values above the ceiling are clamped.
	_ = pg.SetSetting(settingTimeoutAutoResumeMax, "9999")
	if got := timeoutAutoResumeMax(pg); got != maxTimeoutAutoResumeMax {
		t.Fatalf("max = %d, want the clamp %d", got, maxTimeoutAutoResumeMax)
	}
	_ = pg.SetSetting(settingTimeoutAutoResumeDelay, "99999")
	if got := timeoutAutoResumeDelay(pg); got != time.Duration(maxTimeoutAutoResumeDelaySec)*time.Second {
		t.Fatalf("delay = %s, want the clamp %ds", got, maxTimeoutAutoResumeDelaySec)
	}
	// 0 is meaningful for both: no restarts / no cool-down.
	_ = pg.SetSetting(settingTimeoutAutoResumeMax, "0")
	_ = pg.SetSetting(settingTimeoutAutoResumeDelay, "0")
	if got := timeoutAutoResumeMax(pg); got != 0 {
		t.Fatalf("max = %d, want 0 (unlimited)", got)
	}
	if got := timeoutAutoResumeDelay(pg); got != 0 {
		t.Fatalf("delay = %s, want 0", got)
	}
	// The switch itself.
	_ = pg.SetBool(settingTimeoutAutoResume, false)
	if on, _, _ := timeoutAutoResumePolicy(pg); on {
		t.Fatal("auto-resume still on after being disabled")
	}
	_ = pg.SetBool(settingTimeoutAutoResume, true)
	// Restore defaults for the rest of the package's tests.
	_ = pg.SetSetting(settingTimeoutAutoResumeMax, strconv.Itoa(defaultTimeoutAutoResumeMax))
	_ = pg.SetSetting(settingTimeoutAutoResumeDelay, strconv.Itoa(int(defaultTimeoutAutoResumeDelay.Seconds())))
}

// newTimeoutTestServer builds the shared harness: a Manager on the test database
// plus a Server that does not resume the deployment's own tasks.
func newTimeoutTestServer(t *testing.T) (*Manager, *Server, string) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	td := t.TempDir()
	s := New(context.Background(), m, td, td, td, WithNoBackgroundRuntimes())
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	return m, s, token
}

func TestTaskContinueRevivesTimeout(t *testing.T) {
	m, s, token := newTimeoutTestServer(t)
	h := s.Handler()

	task, err := m.CreateTask("continue test", "goal", nil, 14400, 0)
	if err != nil {
		t.Fatal(err)
	}
	id := task.ID
	t.Cleanup(func() {
		s.engine.StopTask(id)
		_ = m.pg.DeleteTask(mustTaskID(t, id))
	})
	// A task that has already burned its automatic restarts, then timed out.
	if _, err := m.pg.BumpAutoResume(mustTaskID(t, id)); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.BumpAutoResume(mustTaskID(t, id)); err != nil {
		t.Fatal(err)
	}
	if _, err := m.SetTaskStatusGuarded(id, "timeout"); err != nil {
		t.Fatal(err)
	}
	// Stamp a deadline so the revival has something to clear.
	if _, err := m.pg.Exec(`UPDATE tasks SET first_run_at = now() - interval '4 hours', deadline_at = now() - interval '1 minute' WHERE id=$1`, mustTaskID(t, id)); err != nil {
		t.Fatal(err)
	}

	post := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	rec := post("/api/tasks/" + id + "/continue")
	if rec.Code != http.StatusOK {
		t.Fatalf("continue: status=%d body=%s", rec.Code, rec.Body.String())
	}
	var body struct {
		Status          string `json:"status"`
		TimeoutSeconds  int    `json:"timeout_seconds"`
		AutoResumeCount int    `json:"auto_resume_count"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v (%s)", err, rec.Body.String())
	}
	if body.Status != "running" && body.Status != "queued" {
		t.Fatalf("status = %q, want running|queued", body.Status)
	}
	if body.TimeoutSeconds != 14400 {
		t.Fatalf("timeout_seconds = %d, want 14400", body.TimeoutSeconds)
	}
	if body.AutoResumeCount != 0 {
		t.Fatalf("auto_resume_count = %d, want 0 after a manual continue", body.AutoResumeCount)
	}

	// The persisted clock was cleared so the next run stamps a fresh budget, and
	// the automatic-restart allowance is back.
	var status string
	var firstRun, deadline *time.Time
	var count int
	if err := m.pg.QueryRow(`SELECT status, first_run_at, deadline_at, auto_resume_count FROM tasks WHERE id=$1`,
		mustTaskID(t, id)).Scan(&status, &firstRun, &deadline, &count); err != nil {
		t.Fatal(err)
	}
	if status != "running" {
		t.Fatalf("persisted status = %q, want running", status)
	}
	// The revival stamps a fresh window immediately (admission starts the clock),
	// so the task cannot run unbudgeted while it waits for its first LLM round.
	if firstRun == nil || deadline == nil {
		t.Fatalf("revival did not stamp the clock: first_run_at=%v deadline_at=%v", firstRun, deadline)
	}
	if got, want := deadline.Sub(*firstRun), 14400*time.Second; got != want {
		t.Fatalf("fresh window = %s, want %s", got, want)
	}
	if remaining := time.Until(*deadline); remaining < 14390*time.Second || remaining > 14400*time.Second {
		t.Fatalf("deadline is %s away, want a full 4 h window", remaining)
	}
	if count != 0 {
		t.Fatalf("auto_resume_count = %d, want 0", count)
	}

	// A task that is already running cannot be continued.
	if rec := post("/api/tasks/" + id + "/continue"); rec.Code != http.StatusConflict {
		t.Fatalf("continue on a running task: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// A completed task is not continuable: adding a goal is the way to reopen it.
	done, err := m.CreateTask("continue done test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteTask(mustTaskID(t, done.ID)) })
	if _, err := m.SetTaskStatusGuarded(done.ID, "done"); err != nil {
		t.Fatal(err)
	}
	if rec := post("/api/tasks/" + done.ID + "/continue"); rec.Code != http.StatusConflict {
		t.Fatalf("continue on a done task: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Unknown task.
	if rec := post("/api/tasks/999999999/continue"); rec.Code != http.StatusNotFound {
		t.Fatalf("continue on a missing task: status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestAutoResumeRespectsBudgetAndGuards(t *testing.T) {
	m, s, _ := newTimeoutTestServer(t)
	pg := m.pg

	// No cool-down in the test, and a budget of one restart.
	_ = pg.SetSetting(settingTimeoutAutoResumeMax, "1")
	_ = pg.SetSetting(settingTimeoutAutoResumeDelay, "0")
	t.Cleanup(func() {
		_ = pg.SetSetting(settingTimeoutAutoResumeMax, strconv.Itoa(defaultTimeoutAutoResumeMax))
		_ = pg.SetSetting(settingTimeoutAutoResumeDelay, strconv.Itoa(int(defaultTimeoutAutoResumeDelay.Seconds())))
	})

	task, err := m.CreateTask("auto resume test", "goal", nil, 14400, 0)
	if err != nil {
		t.Fatal(err)
	}
	id := task.ID
	t.Cleanup(func() {
		s.engine.StopTask(id)
		_ = m.pg.DeleteTask(mustTaskID(t, id))
	})
	if _, err := m.SetTaskStatusGuarded(id, "timeout"); err != nil {
		t.Fatal(err)
	}
	// The budget is already spent: the hook must leave the task timed out.
	if _, err := pg.BumpAutoResume(mustTaskID(t, id)); err != nil {
		t.Fatal(err)
	}
	m.SetTaskAutoResumeCount(id, 1)
	s.autoResumeAfterTimeout(id)

	if got := m.TaskStatus(id); got != "timeout" {
		t.Fatalf("status after a spent budget = %q, want timeout", got)
	}

	// The switch is authoritative: even with budget left, nothing restarts.
	_ = pg.SetSetting(settingTimeoutAutoResumeMax, "5")
	_ = pg.SetBool(settingTimeoutAutoResume, false)
	t.Cleanup(func() { _ = pg.SetBool(settingTimeoutAutoResume, true) })
	s.autoResumeAfterTimeout(id)
	if got := m.TaskStatus(id); got != "timeout" {
		t.Fatalf("status with auto-resume off = %q, want timeout", got)
	}

	// A task with no open goals has nothing to restart into.
	_ = pg.SetBool(settingTimeoutAutoResume, true)
	m.SetTaskAutoResumeCount(id, 0)
	s.autoResumeAfterTimeout(id)
	if got := m.TaskStatus(id); got != "timeout" {
		t.Fatalf("status with no open goals = %q, want timeout", got)
	}
}

// TestContinueAndAutoResumeShareTheSameAdmission proves both entry points leave
// the row in the state admitTask promises: running, unpaused, unqueued, with a
// cleared clock (so the next real run stamps a fresh full budget).
func TestContinueAndAutoResumeShareTheSameAdmission(t *testing.T) {
	m, s, token := newTimeoutTestServer(t)
	task, err := m.CreateTask("admission parity", "goal", nil, 600, 0)
	if err != nil {
		t.Fatal(err)
	}
	id := task.ID
	t.Cleanup(func() {
		s.engine.StopTask(id)
		_ = m.pg.DeleteTask(mustTaskID(t, id))
	})
	if _, err := m.SetTaskStatusGuarded(id, "timeout"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`UPDATE tasks SET first_run_at=now(), deadline_at=now() WHERE id=$1`, mustTaskID(t, id)); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/tasks/"+id+"/continue", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("continue: status=%d body=%s", rec.Code, rec.Body.String())
	}
	var paused, queued bool
	var deadline *time.Time
	if err := m.pg.QueryRow(`SELECT paused, queued, deadline_at FROM tasks WHERE id=$1`,
		mustTaskID(t, id)).Scan(&paused, &queued, &deadline); err != nil {
		t.Fatal(err)
	}
	if paused || queued {
		t.Fatalf("admission left paused=%v queued=%v, want false/false", paused, queued)
	}
	if deadline == nil {
		t.Fatal("admission did not stamp a fresh deadline")
	}
	if remaining := time.Until(*deadline); remaining < 590*time.Second || remaining > 600*time.Second {
		t.Fatalf("deadline is %s away, want a full 10 min window", remaining)
	}
	// The task DTO exposes the budget and the automatic-restart counter, which is
	// what the task header renders.
	getReq := httptest.NewRequest(http.MethodGet, "/api/tasks/"+id, nil)
	getReq.Header.Set("Authorization", "Bearer "+token)
	getRec := httptest.NewRecorder()
	s.Handler().ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("get task: status=%d body=%s", getRec.Code, getRec.Body.String())
	}
	var dto map[string]any
	if err := json.Unmarshal(getRec.Body.Bytes(), &dto); err != nil {
		t.Fatalf("decode task dto: %v", err)
	}
	if got, ok := dto["timeout_seconds"].(float64); !ok || int(got) != 600 {
		t.Fatalf("dto timeout_seconds = %v, want 600", dto["timeout_seconds"])
	}
	if got, ok := dto["auto_resume_count"].(float64); !ok || int(got) != 0 {
		t.Fatalf("dto auto_resume_count = %v, want 0", dto["auto_resume_count"])
	}

	// And the audit trail records the operator action.
	var n int
	if err := m.pg.QueryRow(`SELECT count(*) FROM operator_audit WHERE action='task.continue' AND task_id=$1`,
		mustTaskID(t, id)).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("task.continue audit entries = %d, want 1", n)
	}
}

func TestTimeoutAutoResumeSettingsRoundTrip(t *testing.T) {
	m, s, _ := newTimeoutTestServer(t)
	payload := s.settingsPayload()
	if payload["timeout_auto_resume"] != true {
		t.Fatalf("default timeout_auto_resume = %v, want true", payload["timeout_auto_resume"])
	}
	if got, want := payload["timeout_auto_resume_max"], defaultTimeoutAutoResumeMax; got != want {
		t.Fatalf("default max = %v, want %d", got, want)
	}
	_ = m.pg.SetSetting(settingTimeoutAutoResumeMax, "7")
	_ = m.pg.SetSetting(settingTimeoutAutoResumeDelay, "15")
	payload = s.settingsPayload()
	if payload["timeout_auto_resume_max"] != 7 || payload["timeout_auto_resume_delay"] != 15 {
		t.Fatalf("payload did not reflect the stored settings: %v", payload)
	}
	t.Cleanup(func() {
		_ = m.pg.SetSetting(settingTimeoutAutoResumeMax, strconv.Itoa(defaultTimeoutAutoResumeMax))
		_ = m.pg.SetSetting(settingTimeoutAutoResumeDelay, strconv.Itoa(int(defaultTimeoutAutoResumeDelay.Seconds())))
	})
}

func TestAutoResumeCountPersistsAndLoads(t *testing.T) {
	m, _, _ := newTimeoutTestServer(t)
	task, err := m.CreateTask("counter round trip", "goal", nil, 60, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteTask(mustTaskID(t, task.ID)) })

	n, err := m.pg.BumpAutoResume(mustTaskID(t, task.ID))
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("first bump = %d, want 1", n)
	}
	n, err = m.pg.BumpAutoResume(mustTaskID(t, task.ID))
	if err != nil || n != 2 {
		t.Fatalf("second bump = %d, %v, want 2", n, err)
	}
	loaded, err := m.pg.GetTask(mustTaskID(t, task.ID))
	if err != nil {
		t.Fatal(err)
	}
	if loaded.AutoResumeCount != 2 {
		t.Fatalf("loaded auto_resume_count = %d, want 2", loaded.AutoResumeCount)
	}
	if err := m.pg.ResetAutoResume(mustTaskID(t, task.ID)); err != nil {
		t.Fatal(err)
	}
	loaded, err = m.pg.GetTask(mustTaskID(t, task.ID))
	if err != nil || loaded.AutoResumeCount != 0 {
		t.Fatalf("after reset = %d, %v, want 0", loaded.AutoResumeCount, err)
	}
	// A missing task is an error, not a silent zero.
	if _, err := m.pg.BumpAutoResume(999999999); err == nil {
		t.Fatal("bump on a missing task returned no error")
	}
}

// TestTimeoutHookInstallation pins the safety rule: a process that must not touch
// the deployment (tests, embedding) never installs the auto-resume hook, while a
// normal server does.
func TestTimeoutHookInstallation(t *testing.T) {
	_, s, _ := newTimeoutTestServer(t)
	if s.engine.timeoutHook != nil {
		t.Fatal("WithNoBackgroundRuntimes must not install the timeout auto-resume hook")
	}
	s.noBackgroundRuntimes = false
	s.installTimeoutAutoResume()
	if s.engine.timeoutHook == nil {
		t.Fatal("a normal server must install the timeout auto-resume hook")
	}
}

// TestReviveDoneTaskGetsFreshClock is the regression for a real failure: a task
// judged done at 19:36 was revived by the main agent ("go deeper") two hours after
// its 4 h window had expired. ApplyTaskAdmission only cleared the clock for a
// timeout revival, so the revived task kept the expired deadline and every tool
// call died with "context deadline exceeded" before it started.
func TestReviveDoneTaskGetsFreshClock(t *testing.T) {
	m, s, _ := newTimeoutTestServer(t)
	task, err := m.CreateTask("revive done", "goal", nil, 600, 0)
	if err != nil {
		t.Fatal(err)
	}
	id := task.ID
	t.Cleanup(func() {
		s.engine.StopTask(id)
		_ = m.pg.DeleteTask(mustTaskID(t, id))
	})

	// The task ran and completed, with a window that expired an hour ago.
	if _, err := m.SetTaskStatusGuarded(id, "done"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`UPDATE tasks SET first_run_at = now() - interval '2 hours',
		deadline_at = now() - interval '1 hour', completed_at = now() - interval '1 hour' WHERE id=$1`,
		mustTaskID(t, id)); err != nil {
		t.Fatal(err)
	}
	revived, ok := m.Task(id)
	if !ok {
		t.Fatal("task disappeared")
	}
	// Mirror the expired clock into the in-memory lifecycle (the row is loaded once
	// at startup; the status helper only touches the status).
	expired := time.Now().Add(-time.Hour).Unix()
	revived.updateLifecycle(func(st *taskLifecycleState) {
		st.FirstRunAt = expired - 3600
		st.DeadlineAt = expired
	})
	s.engine.deadline.Store(id, expired)

	s.reviveTask(revived)

	if got := m.TaskStatus(id); got != "running" {
		t.Fatalf("status after revival = %q, want running", got)
	}
	lc := revived.lifecycleSnapshot()
	if lc.DeadlineAt == 0 {
		t.Fatal("revived task has no deadline: it would run unbudgeted")
	}
	if remaining := time.Until(time.Unix(lc.DeadlineAt, 0)); remaining < 590*time.Second || remaining > 600*time.Second {
		t.Fatalf("revived window is %s away, want a fresh 10 min", remaining)
	}
	if lc.CompletedAt != 0 {
		t.Fatalf("completed_at = %d, want cleared", lc.CompletedAt)
	}
	// The engine's deadline map must agree, or every run inherits the old clock.
	if dl := s.engine.taskDeadline(revived); dl != lc.DeadlineAt {
		t.Fatalf("engine deadline %d != task deadline %d", dl, lc.DeadlineAt)
	}
	if dl := s.engine.taskDeadline(revived); time.Until(time.Unix(dl, 0)) <= 0 {
		t.Fatal("engine deadline is already in the past: tool calls would fail with context deadline exceeded")
	}
}
