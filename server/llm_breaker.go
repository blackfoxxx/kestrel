package server

import (
	"log"
	"strconv"
	"sync"
	"time"
)

// Transient LLM breaker: a per-(task, profile) sliding window of transport
// failures, and a time-bounded cool-off that makes the task's chain step over a
// profile that keeps dying.
//
// Why this exists alongside the chain's own escalation: `noteLLMCallFailure`
// counts CONSECUTIVE failed calls and any success resets the count. On a task
// with four workers and a planner, successes interleave with failures constantly,
// so the streak never reaches its threshold and a provider that resets one call in
// ten never loses the slot. Observed live: eleven model_error reruns over twenty
// minutes on one profile with the chain never advancing.
//
// Why it is a window and not a streak: what matters is "this endpoint is failing
// right now", not "it has never succeeded recently". Three transport failures
// inside ten minutes is that signal even when other calls in between work.
//
// Why the cool-off is time-bounded and in memory: the failure is usually the
// provider's, not the model's, so the profile must come back on its own. Nothing
// is persisted and nothing marks the profile quota-exhausted, so a restart simply
// forgets the cool-off rather than pinning the task to a fallback model forever.
const (
	llmBreakerWindow    = 10 * time.Minute
	llmBreakerThreshold = 3
	llmBreakerCooling   = 10 * time.Minute
)

type llmBreakerEntry struct {
	fails     []time.Time
	openUntil time.Time
}

var llmBreakers = struct {
	sync.Mutex
	m map[string]*llmBreakerEntry
}{m: map[string]*llmBreakerEntry{}}

// llmBreakerNow is indirect so tests can move the clock without sleeping.
var llmBreakerNow = time.Now

func llmBreakerKey(taskID string, profileID int64) string {
	return taskID + ":" + strconv.FormatInt(profileID, 10)
}

// noteLLMTransportFailure records one transport failure and reports whether it
// just put the profile into cool-off. Callers pass only failures that survived
// the same-provider retry layer, so one logical call counts once however many
// attempts it burned.
func noteLLMTransportFailure(taskID string, profileID int64, err error) bool {
	if taskID == "" || profileID <= 0 {
		return false
	}
	now := llmBreakerNow()
	key := llmBreakerKey(taskID, profileID)

	llmBreakers.Lock()
	defer llmBreakers.Unlock()
	e := llmBreakers.m[key]
	if e == nil {
		e = &llmBreakerEntry{}
		llmBreakers.m[key] = e
	}
	// A cool-off that has already expired starts a fresh window: the failures that
	// caused it are history, not evidence about the current state.
	if !e.openUntil.IsZero() && !now.Before(e.openUntil) {
		e.fails = nil
		e.openUntil = time.Time{}
	}
	if !e.openUntil.IsZero() {
		return false // already cooling; do not extend the window on every retry
	}
	kept := e.fails[:0]
	for _, at := range e.fails {
		if now.Sub(at) < llmBreakerWindow {
			kept = append(kept, at)
		}
	}
	e.fails = append(kept, now)
	if len(e.fails) < llmBreakerThreshold {
		return false
	}
	e.fails = nil
	e.openUntil = now.Add(llmBreakerCooling)
	if err != nil {
		log.Printf("[llm-breaker] task %s: profile #%d cooling for %s after %d transport failures in %s (last: %v); calls fall through to the next chain entry",
			taskID, profileID, llmBreakerCooling, llmBreakerThreshold, llmBreakerWindow, err)
	} else {
		log.Printf("[llm-breaker] task %s: profile #%d cooling for %s after %d transport failures in %s; calls fall through to the next chain entry",
			taskID, profileID, llmBreakerCooling, llmBreakerThreshold, llmBreakerWindow)
	}
	return true
}

// llmProfileCooling reports whether the profile is inside a cool-off window for
// this task.
func llmProfileCooling(taskID string, profileID int64) bool {
	if taskID == "" || profileID <= 0 {
		return false
	}
	now := llmBreakerNow()
	key := llmBreakerKey(taskID, profileID)
	llmBreakers.Lock()
	defer llmBreakers.Unlock()
	e := llmBreakers.m[key]
	if e == nil || e.openUntil.IsZero() {
		return false
	}
	if !now.Before(e.openUntil) {
		// Expired: drop the entry so the map does not grow with every task.
		e.openUntil = time.Time{}
		e.fails = nil
		return false
	}
	return true
}

// pickCooledProfile chooses the profile a call should actually run on. It keeps
// `current` unless that profile is cooling and some other chain entry is not; in
// that case the first non-cooling entry in chain order wins. When every entry is
// cooling the call stays on `current` — refusing to run at all would be worse
// than running on a profile that may recover mid-request.
func pickCooledProfile(chain []int64, current int64, cooling func(int64) bool) int64 {
	if current <= 0 || cooling == nil || !cooling(current) {
		return current
	}
	for _, id := range chain {
		if id == current || cooling(id) {
			continue
		}
		return id
	}
	return current
}
