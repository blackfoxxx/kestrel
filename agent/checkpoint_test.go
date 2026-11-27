package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"kestrel/db"
)

// stateOfPlay is the answer to "what is proven, what is dead, what is left" that a
// long run re-derives on every wake. The test pins the three things a resume needs:
// a parked goal with its reason, the technique classes already spent on an open
// goal, and the count of attempts that produced nothing.
func TestStateOfPlayReportsProvenDeadAndNext(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	expID, err := d.CreateExploration("test", "state of play")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	metGoal, err := es.AddGoal(map[string]any{"text": "prove the exposed panel read"}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := es.SetNodeState(metGoal, "met"); err != nil {
		t.Fatal(err)
	}
	parkedGoal, err := es.AddGoal(map[string]any{"text": "recover the HS256 secret"}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	reason := "Panel read, SSH jump and an offline disk read all failed; the secret is not on any reachable surface."
	if err := es.ParkGoal(parkedGoal, reason); err != nil {
		t.Fatal(err)
	}
	openGoal, err := es.AddGoal(map[string]any{"text": "forge a token for a foreign subject"}, "planner")
	if err != nil {
		t.Fatal(err)
	}

	// Two attempts against the open goal, one class each.
	for _, tag := range []string{"web-sqli", "web-waf-bypass"} {
		if _, err := es.AddIntent(map[string]any{
			"summary":    "attempt via " + tag,
			"goal_ids":   []int64{openGoal},
			"chain_tags": []string{tag},
		}, 5, nil, "planner"); err != nil {
			t.Fatal(err)
		}
	}

	// A barren attempt: exhausted, no yields.
	barrenID, err := es.AddIntent(map[string]any{"summary": "retry the same panel chain one more time"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := es.SetIntentState(barrenID, "exhausted"); err != nil {
		t.Fatal(err)
	}
	barrenNode, err := es.GetNode(barrenID)
	if err != nil || barrenNode == nil {
		t.Fatalf("get barren intent: %v", err)
	}

	tsx := NewToolSet(es, "planner")
	sop := tsx.stateOfPlay([]*db.Node{barrenNode}, map[int64][]int64{})

	proven, _ := sop["proven"].([]map[string]any)
	if len(proven) != 1 || proven[0]["goal_id"] != metGoal {
		t.Fatalf("proven = %v, want the met goal %d", proven, metGoal)
	}

	dead, _ := sop["dead"].([]map[string]any)
	var parked, barren map[string]any
	for _, d := range dead {
		if d["goal_id"] == parkedGoal {
			parked = d
		}
		if d["kind"] == "barren_attempts" {
			barren = d
		}
	}
	if parked == nil {
		t.Fatalf("parked goal missing from dead: %v", dead)
	}
	if !strings.Contains(parked["reason"].(string), "offline disk read") {
		t.Errorf("parked reason lost: %v", parked["reason"])
	}
	if barren == nil || barren["count"].(int) != 1 {
		t.Fatalf("barren attempts = %v, want count 1", barren)
	}

	next, _ := sop["next"].([]map[string]any)
	if len(next) != 1 {
		t.Fatalf("next = %v, want the one open goal", next)
	}
	if next[0]["goal_id"] != openGoal || next[0]["spent"].(int) != 2 {
		t.Fatalf("next entry = %v, want goal %d spent 2", next[0], openGoal)
	}
	classes, _ := next[0]["classes_tried"].([]string)
	if len(classes) != 2 {
		t.Errorf("classes_tried = %v, want both tags", classes)
	}

	// The block must serialize: it rides inside the overview JSON.
	if _, err := json.Marshal(sop); err != nil {
		t.Fatalf("state of play does not serialize: %v", err)
	}
}

// A worker re-dispatched onto an already-spent goal must be told what is dead.
func TestWorkerStateBlockNamesDeadEnds(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	expID, err := d.CreateExploration("test", "worker state")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	goalID, err := es.AddGoal(map[string]any{"text": "recover the HS256 secret"}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := es.ParkGoal(goalID, "Every reachable surface was read; the secret is not there."); err != nil {
		t.Fatal(err)
	}
	if _, err := es.AddIntent(map[string]any{
		"summary":    "Goal " + itoa64(goalID) + " via the panel chain",
		"chain_tags": []string{"web-sqli"},
	}, 5, nil, "planner"); err != nil {
		t.Fatal(err)
	}

	intentID, err := es.AddIntent(map[string]any{"summary": "Goal " + itoa64(goalID) + " retry", "goal_ids": []int64{goalID}}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	intent, err := es.GetNode(intentID)
	if err != nil || intent == nil {
		t.Fatalf("get intent: %v", err)
	}

	block := workerStateBlock(es, intent)
	if !strings.Contains(block, "was parked") || !strings.Contains(block, "not there") {
		t.Errorf("parked goal not surfaced to the worker:\n%s", block)
	}
	if !strings.Contains(block, "Do not re-run a dead approach") {
		t.Errorf("missing the instruction:\n%s", block)
	}
	if len(block) > workerStateChars+400 {
		t.Errorf("worker block is %d bytes, over its budget", len(block))
	}

	// A fresh task with nothing dead pays nothing.
	cleanExp, err := d.CreateExploration("test", "clean")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, cleanExp)
	clean := d.Exploration(cleanExp)
	cleanGoal, err := clean.AddGoal(map[string]any{"text": "new goal"}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	cleanIntentID, err := clean.AddIntent(map[string]any{"summary": "first look", "goal_ids": []int64{cleanGoal}}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	cleanIntent, err := clean.GetNode(cleanIntentID)
	if err != nil || cleanIntent == nil {
		t.Fatalf("get clean intent: %v", err)
	}
	if got := workerStateBlock(clean, cleanIntent); got != "" {
		t.Errorf("a clean engagement must add nothing, got:\n%s", got)
	}
}

func itoa64(v int64) string {
	if v == 0 {
		return "0"
	}
	var b []byte
	for v > 0 {
		b = append([]byte{byte('0' + v%10)}, b...)
		v /= 10
	}
	return string(b)
}
