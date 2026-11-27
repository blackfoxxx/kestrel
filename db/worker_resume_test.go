package db

import (
	"strings"
	"testing"
)

// The resume policy needs three facts the state column cannot give it: why an
// intent stopped, how many times it was already resumed automatically, and a bulk
// reopen that does not resurrect a completed task.
func TestIntentStopReasonAndAutoResumeCount(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("test", "worker resume bookkeeping")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	id, err := es.AddIntent(map[string]any{"summary": "an attempt that will fail"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}

	// A fresh intent has never been resumed.
	if n, err := es.IntentAutoResumeCount(id); err != nil || n != 0 {
		t.Fatalf("fresh count = %d, %v; want 0", n, err)
	}

	// The bump is atomic and monotonic.
	for want := 1; want <= 3; want++ {
		got, err := es.BumpIntentAutoResume(id, "blocked")
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Fatalf("bump = %d, want %d", got, want)
		}
	}
	if n, _ := es.IntentAutoResumeCount(id); n != 3 {
		t.Fatalf("count = %d, want 3", n)
	}
	node, err := es.GetNode(id)
	if err != nil || node == nil {
		t.Fatalf("get node: %v", err)
	}
	if !strings.Contains(string(node.Payload), "auto_resume_reason") {
		t.Errorf("payload does not carry the resume reason: %s", node.Payload)
	}

	// A stop reason is only recorded on a stopped row, and is idempotent.
	if err := es.SetIntentStopReason(id, "planner_kill"); err != nil {
		t.Fatal(err)
	}
	node, _ = es.GetNode(id)
	if strings.Contains(string(node.Payload), "stop_reason") {
		t.Error("stop_reason must not be written to a non-stopped intent")
	}
	if err := es.SetIntentState(id, "stopped"); err != nil {
		t.Fatal(err)
	}
	if err := es.SetIntentStopReason(id, "planner_kill"); err != nil {
		t.Fatal(err)
	}
	if err := es.SetIntentStopReason(id, "planner_kill"); err != nil {
		t.Fatal(err)
	}
	node, _ = es.GetNode(id)
	if !strings.Contains(string(node.Payload), "planner_kill") {
		t.Errorf("stop reason missing: %s", node.Payload)
	}
}

// Bulk resume must skip the intents a completed task left behind, or it would
// un-complete the task by handing its frontier back to a worker.
func TestReopenStoppedIntentsSkipsCompletedTaskStops(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("test", "reopen stopped")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	mk := func(summary string, stopReason string) int64 {
		id, err := es.AddIntent(map[string]any{"summary": summary}, 5, nil, "planner")
		if err != nil {
			t.Fatal(err)
		}
		if err := es.SetIntentState(id, "stopped"); err != nil {
			t.Fatal(err)
		}
		if err := es.SetIntentStopReason(id, stopReason); err != nil {
			t.Fatal(err)
		}
		return id
	}
	killed := mk("killed by the planner", "planner_kill")
	done := mk("stopped when the task completed", "task_done")

	n, err := es.ReopenStoppedIntents()
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("reopened = %d, want 1 (the planner-killed one only)", n)
	}
	k, _ := es.GetNode(killed)
	if k.State != "open" {
		t.Errorf("planner-killed intent = %q, want open", k.State)
	}
	dn, _ := es.GetNode(done)
	if dn.State != "stopped" {
		t.Errorf("task-done intent = %q, want it left stopped", dn.State)
	}
}
