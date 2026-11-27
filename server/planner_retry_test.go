package server

import (
	"errors"
	"testing"
	"time"
)

// A failed planning round used to wait for the next heartbeat, and the heartbeat
// floor is ten minutes. On a long engagement the planner's prompt is the largest
// request the platform makes, so a CDN reset there is common — waiting ten
// minutes for the next attempt is how a task sits idle with an empty frontier.
func TestPlannerRetryDelayBacksOffAndIsCappedByHeartbeat(t *testing.T) {
	interval := 10 * time.Minute
	cases := []struct {
		attempt int
		want    time.Duration
	}{
		{0, 30 * time.Second}, // defensive: never retry instantly
		{1, 30 * time.Second},
		{2, 60 * time.Second},
		{3, 90 * time.Second},
		{20, interval}, // 600 s == the heartbeat: the retry never outlasts the cadence it replaces
		{1000, interval},
	}
	for _, c := range cases {
		if got := plannerRetryDelay(c.attempt, interval); got != c.want {
			t.Errorf("plannerRetryDelay(%d, %v) = %v, want %v", c.attempt, interval, got, c.want)
		}
	}
	// A short interval (only reachable in tests: db raises it to 600 s) still
	// bounds the delay.
	if got := plannerRetryDelay(5, 10*time.Second); got != 10*time.Second {
		t.Errorf("cap by a short interval = %v, want 10s", got)
	}
	if got := plannerRetryDelay(1, 0); got != 30*time.Second {
		t.Errorf("zero interval must not zero the delay, got %v", got)
	}
}

// The retry is only for failures that can plausibly succeed on a second try:
// a transport reset gets a fast retry, a 401 or an over-long prompt does not
// (it would fail identically and only cost another round).
func TestPlannerRetryGateMatchesTransportErrorsOnly(t *testing.T) {
	retry := []error{
		errors.New("read tcp 192.168.0.157:59506->172.67.138.22:443: read: connection reset by peer"),
		errors.New("unexpected EOF"),
		errors.New("context deadline exceeded"),
		errors.New("status 502"),
	}
	for _, err := range retry {
		if !isRetryableStreamError(err) {
			t.Errorf("%v should be retryable", err)
		}
	}
	surface := []error{
		errors.New("status 401: invalid api key"),
		errors.New("status 404: model not found"),
		errors.New("prompt is too long: 1200000 tokens"),
	}
	for _, err := range surface {
		if isRetryableStreamError(err) {
			t.Errorf("%v must not be retried", err)
		}
	}
}

// The audit line must not say "quota exhausted" when the provider was simply
// unreachable: the two advices are opposites (check billing vs check the endpoint).
func TestLLMTransitionReasonNamesTheRealCause(t *testing.T) {
	if got := llmTransitionReason(errors.New(`Post "http://127.0.0.1:9/v1/chat/completions": dial tcp: connect: connection refused`)); got != "kept failing" {
		t.Errorf("connection refused → %q, want kept failing", got)
	}
	if got := llmTransitionReason(errors.New("status 429: insufficient_quota")); got != "quota exhausted" {
		t.Errorf("insufficient_quota → %q, want quota exhausted", got)
	}
	if got := llmTransitionReason(nil); got != "quota exhausted" {
		t.Errorf("nil cause → %q, want the quota wording", got)
	}
	// A model that answers with no tool calls at all is not a broken endpoint:
	// the transcript must not report it as "kept failing".
	if got := llmTransitionReason(errPlannerEmptyRound); got != "returned empty turns" {
		t.Errorf("empty round → %q, want returned empty turns", got)
	}
}
