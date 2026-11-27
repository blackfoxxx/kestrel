package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"kestrel/db"
)

func intentNode(id int64, state, summary string) *db.Node {
	payload, _ := json.Marshal(map[string]any{"summary": summary})
	return &db.Node{ID: id, Kind: db.KindIntent, State: state, Payload: payload}
}

func TestDetectBurnStreak(t *testing.T) {
	// Eight intents end badly after the last finding (id 5): the class is failing
	// even though no two summaries repeat verbatim, so stagnation would stay quiet.
	var intents []*db.Node // id DESC, as ListByKind returns them
	for i := int64(13); i >= 6; i-- {
		intents = append(intents, intentNode(i, "exhausted", "probe the login wall via a different public proxy"))
	}
	findings := []*db.Node{{ID: 5, Kind: db.KindFinding}}
	got := detectBurnStreak(intents, findings)
	if got == nil {
		t.Fatal("expected a burn warning after a long exhausted streak")
	}
	if got["exhausted"] != 8 {
		t.Fatalf("exhausted=%v want 8", got["exhausted"])
	}
	if got["since_finding"] != int64(5) {
		t.Fatalf("since_finding=%v want 5", got["since_finding"])
	}
	if !strings.Contains(got["instruction"].(string), "change the approach class") {
		t.Fatalf("instruction must tell the planner to change class, got %v", got["instruction"])
	}
	if recent, _ := got["recent"].([]map[string]any); len(recent) != 6 {
		t.Fatalf("recent sample=%d want 6", len(recent))
	}
}

func TestDetectBurnStreakResetsOnFinding(t *testing.T) {
	// Intents before the last finding (id 50) do not count.
	var intents []*db.Node
	for i := int64(30); i >= 20; i-- {
		intents = append(intents, intentNode(i, "exhausted", "old burn"))
	}
	findings := []*db.Node{{ID: 50, Kind: db.KindFinding}}
	if got := detectBurnStreak(intents, findings); got != nil {
		t.Fatalf("a finding after the streak must disarm it, got %+v", got)
	}
}

func TestDetectBurnStreakThreshold(t *testing.T) {
	var intents []*db.Node
	for i := int64(7); i >= 1; i-- {
		intents = append(intents, intentNode(i, "exhausted", "short streak"))
	}
	if got := detectBurnStreak(intents, nil); got != nil {
		t.Fatalf("7 intents is below the warning threshold, got %+v", got)
	}
}
