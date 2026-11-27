package agent

import (
	"encoding/json"
	"strings"
	"testing"
)

// The overview is re-read on every planner wake, so its size is latency on every
// round. This pins the three cuts against a graph shaped like the live one:
// essay-length intent summaries, a hint channel flooded with scheduler notices,
// and a long tail of finished attempts.
func TestOverviewStaysWithinItsBudget(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	expID, err := d.CreateExploration("test", "overview budget")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	// 30 finished intents with the 2 KB summaries the planner actually writes.
	for i := 0; i < 30; i++ {
		id, err := es.AddIntent(map[string]any{
			"summary": strings.Repeat("payload detail ", 130),
		}, 5, nil, "planner")
		if err != nil {
			t.Fatal(err)
		}
		if err := es.SetIntentState(id, "exhausted"); err != nil {
			t.Fatal(err)
		}
	}
	// The hint channel as the P0 watchdog leaves it: mostly notices.
	for i := 0; i < 45; i++ {
		if _, err := es.AddNode("hint", map[string]any{
			"text": "[scheduler] P0 intent #1 has waited 5 minutes without being claimed; suggest mainagent dispatch",
		}, 0, "active", "human", nil); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 5; i++ {
		if _, err := es.AddNode("hint", map[string]any{
			"text": "Operator direction: the JWT goal comes first",
		}, 0, "active", "human", nil); err != nil {
			t.Fatal(err)
		}
	}

	ov := NewToolSet(es, "planner").graphOverviewData()

	// 1. scheduler noise is a short list, operator hints keep their place
	hints, _ := ov["hints"].([]map[string]any)
	if len(hints) != 5 {
		t.Errorf("hints = %d, want the 5 operator hints", len(hints))
	}
	for _, h := range hints {
		if isSchedulerNotice(h["text"].(string)) {
			t.Error("a scheduler notice leaked into the operator hints")
		}
	}
	if sched, _ := ov["scheduler_notices"].([]map[string]any); len(sched) != overviewSchedulerCap {
		t.Errorf("scheduler_notices = %d, want %d", len(sched), overviewSchedulerCap)
	}

	// 2. recent summaries are capped and say where the rest is
	done, _ := ov["recent_done_intents"].([]map[string]any)
	if len(done) == 0 {
		t.Fatal("no recent intents in the overview")
	}
	for _, m := range done {
		s, _ := m["summary"].(string)
		if n := len([]rune(s)); n > overviewIntentSummaryCap+80 {
			t.Errorf("summary is %d runes, over the %d cap", n, overviewIntentSummaryCap)
		}
		if !strings.Contains(s, "node_detail(id)") {
			t.Error("a capped summary must point at node_detail(id)")
		}
	}

	// 3. the whole block stays small enough to send every round
	blob, err := json.Marshal(ov)
	if err != nil {
		t.Fatal(err)
	}
	const budget = 40_000
	if len(blob) > budget {
		t.Errorf("overview is %d bytes, over the %d budget", len(blob), budget)
	}
	if _, ok := ov["state_of_play"]; !ok {
		t.Error("the overview must carry the derived state of play")
	}
}
