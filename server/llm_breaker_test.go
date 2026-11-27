package server

import (
	"errors"
	"testing"
	"time"
)

// resetLLMBreakers clears the process-wide registry and pins the clock.
func resetLLMBreakers(t *testing.T) *time.Time {
	t.Helper()
	llmBreakers.Lock()
	llmBreakers.m = map[string]*llmBreakerEntry{}
	llmBreakers.Unlock()
	now := time.Date(2026, 11, 25, 10, 0, 0, 0, time.UTC)
	orig := llmBreakerNow
	llmBreakerNow = func() time.Time { return now }
	t.Cleanup(func() { llmBreakerNow = orig })
	return &now
}

var errReset = errors.New("read tcp 10.0.0.1:1->104.21.94.166:443: read: connection reset by peer")

// Three transport failures inside the window cool the profile; the fourth does
// not extend the window, and the window is per task.
func TestLLMBreakerTripsOnWindowAndIsPerTask(t *testing.T) {
	now := resetLLMBreakers(t)

	for i := 1; i <= 2; i++ {
		if noteLLMTransportFailure("10", 4, errReset) {
			t.Fatalf("tripped after %d failures, want %d", i, llmBreakerThreshold)
		}
		if llmProfileCooling("10", 4) {
			t.Fatalf("cooling after %d failures", i)
		}
	}
	if !noteLLMTransportFailure("10", 4, errReset) {
		t.Fatal("third failure did not trip the breaker")
	}
	if !llmProfileCooling("10", 4) {
		t.Fatal("profile not cooling after the trip")
	}
	// Another task is unaffected: the signal is about this task's chain.
	if llmProfileCooling("11", 4) {
		t.Fatal("failure leaked across tasks")
	}
	// A further failure while cooling must not extend or re-trip.
	if noteLLMTransportFailure("10", 4, errReset) {
		t.Fatal("re-tripped while already cooling")
	}
	if !llmProfileCooling("10", 4) {
		t.Fatal("cooling lost after an extra failure")
	}

	// The cool-off expires on its own and the profile is selectable again.
	*now = now.Add(llmBreakerCooling + time.Second)
	if llmProfileCooling("10", 4) {
		t.Fatal("still cooling after the window expired")
	}
}

// Failures that are old enough to fall out of the window are not evidence: a
// profile failing once every fifteen minutes never trips.
func TestLLMBreakerIgnoresStaleFailures(t *testing.T) {
	now := resetLLMBreakers(t)
	for i := 0; i < 5; i++ {
		if noteLLMTransportFailure("10", 4, errReset) {
			t.Fatal("tripped on failures spread wider than the window")
		}
		*now = now.Add(llmBreakerWindow/2 + time.Minute)
	}
	if llmProfileCooling("10", 4) {
		t.Fatal("cooling on stale failures")
	}
}

// A closed chain must keep running: when every entry is cooling the call stays on
// the current profile rather than refusing to run.
func TestPickCooledProfile(t *testing.T) {
	cooling := map[int64]bool{}
	isCooling := func(id int64) bool { return cooling[id] }

	if got := pickCooledProfile([]int64{4, 8, 5}, 4, isCooling); got != 4 {
		t.Fatalf("healthy current = %d, want 4", got)
	}
	cooling[4] = true
	if got := pickCooledProfile([]int64{4, 8, 5}, 4, isCooling); got != 8 {
		t.Fatalf("cooling head = %d, want 8", got)
	}
	cooling[8] = true
	if got := pickCooledProfile([]int64{4, 8, 5}, 4, isCooling); got != 5 {
		t.Fatalf("two cooling = %d, want 5", got)
	}
	cooling[5] = true
	if got := pickCooledProfile([]int64{4, 8, 5}, 4, isCooling); got != 4 {
		t.Fatalf("all cooling = %d, want the current 4", got)
	}
	// A profile outside the chain (agent pin, manual switch) is left alone.
	if got := pickCooledProfile([]int64{8, 5}, 4, isCooling); got != 4 {
		t.Fatalf("current outside the chain = %d, want 4", got)
	}
	if got := pickCooledProfile(nil, 4, isCooling); got != 4 {
		t.Fatalf("empty chain = %d, want 4", got)
	}
	if got := pickCooledProfile([]int64{4, 8, 5}, 0, isCooling); got != 0 {
		t.Fatalf("no current = %d, want 0", got)
	}
}
