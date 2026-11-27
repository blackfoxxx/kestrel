package agent

import (
	"strings"
	"testing"
)

// The overview is re-sent on every planner wake, so these caps are latency on
// every round. Measured on a live task: 96 KB of overview per round, 45 of 50
// hints transient scheduler notices, 12 recent intents carrying 21 KB of
// summaries. Each test pins one slice of that measurement.

func TestCapOverviewTextKeepsShortTextAndPointsAtTheRest(t *testing.T) {
	short := "Goal 746 via the .86 SSH channel"
	if got := capOverviewText(short, 600, "node_detail(id)"); got != short {
		t.Errorf("short text was rewritten: %q", got)
	}
	long := strings.Repeat("a", 700)
	got := capOverviewText(long, 600, "node_detail(id) for the full direction")
	if !strings.HasPrefix(got, strings.Repeat("a", 600)) {
		t.Error("the head must be preserved verbatim")
	}
	for _, want := range []string{"+100 chars", "node_detail(id)"} {
		if !strings.Contains(got, want) {
			t.Errorf("truncation marker missing %q: %q", want, got[len(got)-60:])
		}
	}
	// Rune-based, not byte-based: a CJK summary must not be cut mid-character.
	cjk := strings.Repeat("漏洞", 400) // 800 runes, 2400 bytes
	got = capOverviewText(cjk, 600, "")
	if n := len([]rune(got)); n <= 600 {
		t.Fatalf("truncated CJK is %d runes, want the marker appended", n)
	}
	if strings.ContainsRune(got, '\uFFFD') {
		t.Error("truncation split a multi-byte character")
	}
}

func TestCapIntentSummariesOnlyTouchesSummaries(t *testing.T) {
	ms := []map[string]any{
		{"id": int64(1), "state": "exhausted", "summary": strings.Repeat("x", 900), "yields": []int64{5, 6}},
		{"id": int64(2), "state": "done", "summary": "short"},
	}
	capIntentSummaries(ms, 600, "node_detail(id)")
	if s := ms[0]["summary"].(string); len([]rune(s)) <= 600 || !strings.Contains(s, "node_detail(id)") {
		t.Errorf("long summary not capped with a pointer: %q", s[len(s)-40:])
	}
	if ms[1]["summary"].(string) != "short" {
		t.Error("short summary was rewritten")
	}
	if _, ok := ms[0]["yields"]; !ok {
		t.Error("structured fields must survive the cap")
	}
	if ms[0]["id"].(int64) != 1 || ms[0]["state"].(string) != "exhausted" {
		t.Error("id/state must survive the cap")
	}
}

func TestIsSchedulerNotice(t *testing.T) {
	yes := []string{
		"[scheduler] P0 intent #3953 has waited 5 minutes without being claimed; suggest mainagent dispatch by name or manual confirmation",
		"  [scheduler] intent #1 waited",
	}
	no := []string{
		"[operator] focus on the JWT goal first",
		"Try the .86 SSH jump for the panel read",
		"",
	}
	for _, s := range yes {
		if !isSchedulerNotice(s) {
			t.Errorf("missed scheduler notice: %q", s)
		}
	}
	for _, s := range no {
		if isSchedulerNotice(s) {
			t.Errorf("operator hint classified as scheduler noise: %q", s)
		}
	}
}
