package db

import (
	"strconv"
	"strings"
	"testing"
)

// The goal-loop brake counts attempts through two channels: the structured
// goal_ids that add_intent writes now, and the "Goal N" phrasing the planner has
// always used. The second is what makes the budget apply to history that predates
// the field (357 intents on one goal on the nordic-ms engagement).
func TestGoalIntentStatsCountsBothLinkages(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("test", "goal intent stats")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	goalID, err := es.AddGoal(map[string]any{"text": "prove the JWT weakness"}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	otherGoal, err := es.AddGoal(map[string]any{"text": "other objective"}, "planner")
	if err != nil {
		t.Fatal(err)
	}

	// structured link, with a technique class
	if _, err := es.AddIntent(map[string]any{
		"summary":    "crack the HS256 secret offline",
		"goal_ids":   []int64{goalID},
		"chain_tags": []string{"web-jwt"},
	}, 5, nil, "planner"); err != nil {
		t.Fatal(err)
	}
	// structured link, no class
	if _, err := es.AddIntent(map[string]any{
		"summary":  "try the exposed console",
		"goal_ids": []int64{goalID},
	}, 5, nil, "planner"); err != nil {
		t.Fatal(err)
	}
	// legacy textual link only
	if _, err := es.AddIntent(map[string]any{
		"summary":    "Goal " + strconv.FormatInt(goalID, 10) + " via a fresh exit",
		"chain_tags": []string{"web-waf-bypass"},
	}, 5, nil, "planner"); err != nil {
		t.Fatal(err)
	}
	// the live task's actual wording: "Goal-746" with a hyphen. The space-only
	// matcher counted 357 of the 576 real attempts; this form is why.
	if _, err := es.AddIntent(map[string]any{
		"summary": "Goal-" + strconv.FormatInt(goalID, 10) + " via the .86 SSH channel",
	}, 5, nil, "planner"); err != nil {
		t.Fatal(err)
	}
	// a different goal must not count
	if _, err := es.AddIntent(map[string]any{
		"summary":  "Goal " + strconv.FormatInt(otherGoal, 10) + " via something else",
		"goal_ids": []int64{otherGoal},
	}, 5, nil, "planner"); err != nil {
		t.Fatal(err)
	}

	total, tags, err := es.GoalIntentStats(goalID)
	if err != nil {
		t.Fatal(err)
	}
	if total != 4 {
		t.Fatalf("total = %d, want 4 (two structured + space form + hyphen form)", total)
	}
	joined := strings.Join(tags, ",")
	for _, want := range []string{"web-jwt", "web-waf-bypass"} {
		if !strings.Contains(joined, want) {
			t.Errorf("tags %v missing %q", tags, want)
		}
	}
	if strings.Contains(joined, "web-sqli") {
		t.Errorf("unexpected tag in %v", tags)
	}

	// A goal with no intents is zero, not an error.
	if n, _, err := es.GoalIntentStats(otherGoal); err != nil || n != 1 {
		t.Fatalf("other goal = %d, %v; want 1", n, err)
	}
	if n, _, err := es.GoalIntentStats(0); err != nil || n != 0 {
		t.Fatalf("zero goal = %d, %v; want 0, nil", n, err)
	}
}

func TestParkGoalClosesWithReason(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("test", "park goal")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	goalID, err := es.AddGoal(map[string]any{"text": "unprovable objective"}, "planner")
	if err != nil {
		t.Fatal(err)
	}

	if err := es.ParkGoal(goalID, ""); err == nil {
		t.Fatal("parking without a reason must fail")
	}
	reason := "Tried the panel read chain, SSH, and an offline disk read; the JWT secret is not on any reachable surface."
	if err := es.ParkGoal(goalID, reason); err != nil {
		t.Fatal(err)
	}

	n, err := es.GetNode(goalID)
	if err != nil || n == nil {
		t.Fatalf("get goal: %v", err)
	}
	if n.State != "abandoned" {
		t.Errorf("state = %q, want abandoned", n.State)
	}
	if !strings.Contains(string(n.Payload), "parked_reason") || !strings.Contains(string(n.Payload), "panel read chain") {
		t.Errorf("payload does not carry the reason: %s", n.Payload)
	}

	// Parking twice is a no-op error, not a silent overwrite of the first reason.
	if err := es.ParkGoal(goalID, "a different reason that should not replace the first one at all"); err == nil {
		t.Error("parking an already closed goal must fail")
	}

	// The goal no longer counts as open.
	if open, err := es.HasOpenGoal(); err != nil || open {
		t.Fatalf("HasOpenGoal = %v, %v; want false", open, err)
	}
}

// IntentBriefs feeds the near-duplicate guard: newest N plus anything still open.
func TestIntentBriefsWindow(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("test", "intent briefs")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	oldID, err := es.AddIntent(map[string]any{"summary": "old direction on 10.0.0.1", "chain_tags": []string{"web-sqli"}}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	// Push the first one out of the "newest 2" window while keeping it open; the
	// fillers are finished, so they only come back via the window, not via state.
	for i := 0; i < 4; i++ {
		id, err := es.AddIntent(map[string]any{"summary": "filler direction " + strconv.Itoa(i)}, 5, nil, "planner")
		if err != nil {
			t.Fatal(err)
		}
		if err := es.SetIntentState(id, "done"); err != nil {
			t.Fatal(err)
		}
	}

	briefs, err := es.IntentBriefs(2)
	if err != nil {
		t.Fatal(err)
	}
	if len(briefs) != 3 { // 2 newest + the still-open old one
		t.Fatalf("briefs = %d, want 3", len(briefs))
	}
	found := false
	for _, b := range briefs {
		if b.ID == oldID {
			found = true
			if len(b.Tags) != 1 || b.Tags[0] != "web-sqli" {
				t.Errorf("tags = %v, want [web-sqli]", b.Tags)
			}
			if b.CreatedAt.IsZero() {
				t.Error("created_at must be populated")
			}
		}
	}
	if !found {
		t.Error("an open intent outside the window must still be returned")
	}
}
