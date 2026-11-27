package server

import (
	"fmt"
	"testing"
	"time"

	"kestrel/db"
)

// A round that "finishes" with an open goal and nothing queued or running has
// bought nothing — that is what a refusing model looks like from the engine's
// side, and it must not be mistaken for a completed round. Deliberate states
// (paused, settling) are not stalls.
func TestPlannerRoundBarren(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("test postgres not configured")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()

	task, err := d.CreateTask(fmt.Sprintf("barren-%d", time.Now().UnixNano()), "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	store := d.Exploration(task.ExplorationID)
	tr := &Task{ID: fmt.Sprint(task.ID), Store: store}
	e := NewEngine(&Manager{})

	// No goals at all: nothing to advance, so not a stall.
	if e.plannerRoundBarren(tr) {
		t.Fatal("reported a stall with no open goal")
	}
	if _, err := store.AddGoal(map[string]any{"text": "recover the JWT key"}, "planner"); err != nil {
		t.Fatal(err)
	}
	if !e.plannerRoundBarren(tr) {
		t.Fatal("open goal with an empty frontier was not reported as barren")
	}

	// A queued intent means the workers have something to claim.
	intentID, err := store.AddIntent(map[string]any{"summary": "try jwt_tool"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if e.plannerRoundBarren(tr) {
		t.Fatal("reported a stall with a queued intent")
	}

	// A claimed intent is work in flight even though nothing is queued.
	if ok, err := store.ClaimIntent(intentID, "work#1"); err != nil || !ok {
		t.Fatalf("claim: ok=%v err=%v", ok, err)
	}
	if e.plannerRoundBarren(tr) {
		t.Fatal("reported a stall with a running intent")
	}

	// Deliberate states are not stalls.
	if err := store.SetIntentState(intentID, "done"); err == nil {
		if !e.plannerRoundBarren(tr) {
			t.Fatal("drained frontier with an open goal should be barren")
		}
		e.Pause(tr.ID, nil)
		if e.plannerRoundBarren(tr) {
			t.Fatal("a paused task was reported as stalled")
		}
	}
}
