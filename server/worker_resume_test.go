package server

import (
	"strings"
	"testing"
	"time"
)

// The decision table is the whole policy: which ends are interruptions worth
// re-queuing, and which are verdicts that must stand.
func TestResumableWorkerEnd(t *testing.T) {
	for _, tc := range []struct {
		state      string
		stopReason string
		killedOK   bool
		want       bool
	}{
		// A failure is an interruption, not a verdict.
		{"blocked", "", false, true},
		{"blocked", "", true, true},
		// A completed task's stops are consequences, not failures.
		{"stopped", stopReasonTaskDone, false, false},
		{"stopped", stopReasonTaskDone, true, false},
		// A planner kill is a decision unless the operator says otherwise.
		{"stopped", stopReasonPlannerKill, false, false},
		{"stopped", stopReasonPlannerKill, true, true},
		// Rows stopped before stop_reason existed: assume interruption (a wrong
		// guess costs one round, because the planner re-kills).
		{"stopped", "", false, true},
		// Real outcomes are never auto-resumed.
		{"done", "", true, false},
		{"exhausted", "", true, false},
		{"running", "", true, false},
		{"open", "", true, false},
	} {
		got, why := resumableWorkerEnd(tc.state, tc.stopReason, tc.killedOK)
		if got != tc.want {
			t.Errorf("resumableWorkerEnd(%q,%q,killed=%v) = %v (%s), want %v",
				tc.state, tc.stopReason, tc.killedOK, got, why, tc.want)
		}
	}
}

// The refusal must carry a reason for the log, not an empty string.
func TestResumableWorkerEndExplainsRefusals(t *testing.T) {
	for _, tc := range [][2]string{
		{"stopped", stopReasonTaskDone},
		{"stopped", stopReasonPlannerKill},
		{"done", ""},
		{"exhausted", ""},
	} {
		ok, why := resumableWorkerEnd(tc[0], tc[1], false)
		if ok || strings.TrimSpace(why) == "" {
			t.Errorf("%v: ok=%v why=%q, want a refusal with a reason", tc, ok, why)
		}
	}
}

func TestWorkerResumeBackoffDoublesAndCaps(t *testing.T) {
	base := 30 * time.Second
	want := []time.Duration{
		30 * time.Second,     // attempt 1
		60 * time.Second,     // 2
		120 * time.Second,    // 3
		240 * time.Second,    // 4
		workerResumeMaxDelay, // 5 → capped (480 > 300)
		workerResumeMaxDelay,
	}
	for i, w := range want {
		if got := workerResumeBackoff(base, i+1); got != w {
			t.Errorf("backoff(attempt %d) = %s, want %s", i+1, got, w)
		}
	}
	// A zero base means "resume immediately" (the operator asked for no cool-down).
	if got := workerResumeBackoff(0, 3); got != 0 {
		t.Errorf("backoff with no base = %s, want 0", got)
	}
}

// Defaults must be safe and on: the point of the feature is that nobody has to
// click re-run after a bad night.
func TestWorkerAutoResumePolicyDefaultsAndClamps(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	pg := m.pg
	// Snapshot and restore: this test writes deliberately extreme values (max = 0,
	// a clamped delay) that would silently disable the feature for every test that
	// runs after it in the same database.
	keys := []string{
		settingWorkerAutoResume, settingWorkerAutoResumeMax,
		settingWorkerAutoResumeDelay, settingWorkerAutoResumeKilled,
	}
	old := make(map[string]string, len(keys))
	existed := make(map[string]bool, len(keys))
	for _, k := range keys {
		v, ok, _ := pg.GetSetting(k)
		old[k], existed[k] = v, ok
	}
	t.Cleanup(func() {
		for _, k := range keys {
			if existed[k] {
				_ = pg.SetSetting(k, old[k])
			} else {
				_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, k)
			}
		}
	})
	for _, k := range keys {
		_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, k)
	}

	on, max, delay, killed := workerAutoResumePolicy(pg)
	if !on || max != defaultWorkerAutoResumeMax || delay != defaultWorkerAutoResumeDelay || killed {
		t.Fatalf("defaults = (%v,%d,%s,%v), want (true,%d,%s,false)",
			on, max, delay, killed, defaultWorkerAutoResumeMax, defaultWorkerAutoResumeDelay)
	}

	// A malformed value falls back to the default instead of disabling the feature.
	_ = pg.SetSetting(settingWorkerAutoResumeMax, "not-a-number")
	if got := workerAutoResumeMax(pg); got != defaultWorkerAutoResumeMax {
		t.Errorf("malformed max = %d, want the default %d", got, defaultWorkerAutoResumeMax)
	}
	// Out-of-range values are clamped, not accepted.
	_ = pg.SetSetting(settingWorkerAutoResumeMax, "999")
	if got := workerAutoResumeMax(pg); got != maxWorkerAutoResumeMax {
		t.Errorf("max = %d, want the clamp %d", got, maxWorkerAutoResumeMax)
	}
	_ = pg.SetSetting(settingWorkerAutoResumeDelay, "999999")
	if got := workerAutoResumeDelay(pg); got != time.Duration(maxWorkerAutoResumeDelaySec)*time.Second {
		t.Errorf("delay = %s, want the clamp", got)
	}
	// 0 max is a valid "off for this deployment", not a fallback to the default.
	_ = pg.SetSetting(settingWorkerAutoResumeMax, "0")
	if got := workerAutoResumeMax(pg); got != 0 {
		t.Errorf("max = %d, want 0 (off)", got)
	}
}

// A run error must reach the activity line as one bounded line, not a stack dump.
func TestShortCauseIsOneBoundedLine(t *testing.T) {
	long := strings.Repeat("model_error: connection reset\n", 40)
	got := shortCause(errString(long))
	if strings.Contains(got, "\n") {
		t.Error("shortCause must collapse newlines")
	}
	if len(got) > 130 {
		t.Errorf("shortCause is %d bytes, want <= 130", len(got))
	}
	if shortCause(nil) != "" {
		t.Error("nil cause must render empty")
	}
}

type errString string

func (e errString) Error() string { return string(e) }
