package agent

import (
	"strings"
	"testing"
	"time"
)

func brief(id int64, summary string, tags ...string) IntentBrief {
	return IntentBrief{ID: id, Summary: summary, State: "done", Tags: tags, CreatedAt: time.Now().Add(-time.Hour)}
}

// The exact failure this guards: a re-worded version of an attempt already in the
// frontier. Task 10 wrote "retry of intent 0, same as 3507/3552" by hand; the
// guard should make the model say what is different instead.
func TestDuplicateIntentIsRefused(t *testing.T) {
	prior := []IntentBrief{
		brief(3507, "Goal 746 via the canonical panel read chain on .57 (87.106.166.57), run end-to-end", "web-sqli"),
		brief(3600, "Rotate the VPN exit to a Polish relay and retry the blocked request"),
	}
	dup, score := findDuplicateIntent(
		"Goal 746 via the canonical panel read chain on 87.106.166.57, run end to end",
		[]string{"web-sqli"}, prior, time.Time{})
	if dup == nil {
		t.Fatal("a re-worded attempt must be detected as a duplicate")
	}
	if dup.ID != 3507 {
		t.Fatalf("duplicate = %d, want 3507", dup.ID)
	}
	if score < 0.7 {
		t.Fatalf("score = %.2f, want >= 0.70", score)
	}
	err := duplicateIntentError(dup, score)
	for _, want := range []string{"repeats intent 3507", "different asset", "chain_tags"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("refusal missing %q:\n%s", want, err)
		}
	}
}

func TestDifferentVectorIsAllowed(t *testing.T) {
	prior := []IntentBrief{
		brief(3507, "Goal 746 via the canonical panel read chain on .57 (87.106.166.57), run end-to-end"),
	}
	if dup, _ := findDuplicateIntent(
		"Goal 746 via the PVE noVNC console on 10.10.20.x with the leaked br0kenmux root password",
		nil, prior, time.Time{}); dup != nil {
		t.Fatalf("a different vector was flagged as duplicate of %d", dup.ID)
	}
}

// A new technique class on the same asset is exactly what the goal budget asks for;
// it must not be blocked here.
func TestNewTechniqueClassIsAllowed(t *testing.T) {
	prior := []IntentBrief{
		brief(3507, "Goal 746 via the canonical panel read chain on 87.106.166.57", "web-sqli"),
	}
	if dup, _ := findDuplicateIntent(
		"Goal 746 via the canonical panel read chain on 87.106.166.57",
		[]string{"chains-priv"}, prior, time.Time{}); dup != nil {
		t.Fatalf("a new class was blocked as duplicate of %d", dup.ID)
	}
	// Same class again is still a duplicate.
	if dup, _ := findDuplicateIntent(
		"Goal 746 via the canonical panel read chain on 87.106.166.57",
		[]string{"web-sqli"}, prior, time.Time{}); dup == nil {
		t.Fatal("the same class must still be a duplicate")
	}
}

// Re-deriving the same words from newer evidence is legitimate.
func TestNewerEvidenceIsAllowed(t *testing.T) {
	old := brief(3507, "Goal 746 via the canonical panel read chain on 87.106.166.57")
	newer := time.Now()
	if dup, _ := findDuplicateIntent(
		"Goal 746 via the canonical panel read chain on 87.106.166.57",
		nil, []IntentBrief{old}, newer); dup != nil {
		t.Fatalf("newer evidence was blocked as duplicate of %d", dup.ID)
	}
}

func TestShortSummaryIsNotBlocked(t *testing.T) {
	prior := []IntentBrief{brief(1, "Check the login page for SQL injection")}
	if dup, _ := findDuplicateIntent("Check the login page", nil, prior, time.Time{}); dup != nil {
		t.Fatal("a fragment must not be blocked")
	}
}
