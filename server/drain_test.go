package server

import "testing"

// A redeploy must not cancel work that is already running: after BeginDrain the
// loops claim nothing new, and DrainIdle is what the shutdown path polls before
// letting the process exit.
func TestEngineDrainStopsClaimingAndReportsIdle(t *testing.T) {
	e := &Engine{}
	if !e.DrainIdle() {
		t.Fatal("a fresh engine is not idle")
	}
	e.BeginDrain()
	if !e.draining.Load() {
		t.Fatal("BeginDrain did not set the flag")
	}
	if !e.beginTaskOperation("10") {
		t.Fatal("beginTaskOperation refused a live task")
	}
	if e.DrainIdle() {
		t.Fatal("reported idle while an operation was admitted")
	}
	e.decInflight("10")
	if !e.DrainIdle() {
		t.Fatal("reported busy after the operation finished")
	}
}
