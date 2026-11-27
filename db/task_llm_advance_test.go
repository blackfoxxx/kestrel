package db

import (
	"fmt"
	"testing"
	"time"
)

// A transport failure moves the chain cursor but must not mark the profile
// exhausted: the endpoint usually recovers, and the operator has to be able to
// switch back without rebuilding the chain.
func TestAdvanceTaskLLMProfileKeepsTheLeftEntryReady(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()

	suffix := time.Now().UnixNano()
	profileIDs := make([]int64, 0, 3)
	for i := 0; i < 3; i++ {
		id, err := d.SaveProfile(&LLMProfile{
			Name: fmt.Sprintf("transport-advance-%d-%d", suffix, i), Format: "openai",
			Model: fmt.Sprintf("model-%d", i), APIKey: "test-key",
		})
		if err != nil {
			t.Fatal(err)
		}
		profileIDs = append(profileIDs, id)
	}
	task, err := d.CreateTaskWithOptions("transport advance", "goal", TaskCreateOptions{LLMProfileIDs: profileIDs})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = d.DeleteTask(task.ID)
		for _, id := range profileIDs {
			_ = d.DeleteProfile(id)
		}
	})

	before, err := d.GetTask(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	transition, err := d.AdvanceTaskLLMProfile(task.ID, profileIDs[0], profileIDs[2], "read: connection reset by peer")
	if err != nil {
		t.Fatal(err)
	}
	if !transition.Advanced || transition.Stale || transition.ChainExhausted {
		t.Fatalf("unexpected transition: %+v", transition)
	}
	if transition.NextProfileID == nil || *transition.NextProfileID != profileIDs[2] {
		t.Fatalf("next profile = %v, want %d", transition.NextProfileID, profileIDs[2])
	}

	got, err := d.GetTask(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.ActiveLLMProfileID == nil || *got.ActiveLLMProfileID != profileIDs[2] {
		t.Fatalf("cursor did not move: %+v", got)
	}
	if got.LLMChainRevision != before.LLMChainRevision+1 {
		t.Fatalf("revision = %d, want %d", got.LLMChainRevision, before.LLMChainRevision+1)
	}
	// The chain is still fully usable and the failed entry is still selectable.
	if got.LLMFailoverState != "ready" || got.LLMFailoverReason != "" {
		t.Fatalf("transport advance must not look like quota exhaustion: %+v", got)
	}
	chain, err := d.TaskLLMProfiles(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(chain) != 3 {
		t.Fatalf("chain length = %d, want 3", len(chain))
	}
	for _, entry := range chain {
		if entry.Status != "ready" {
			t.Fatalf("entry %d status = %q, want ready", entry.ProfileID, entry.Status)
		}
		if entry.ProfileID == profileIDs[0] && entry.LastError != "read: connection reset by peer" {
			t.Fatalf("left entry lost its reason: %+v", entry)
		}
	}

	// A stale caller (the cursor already moved) changes nothing.
	stale, err := d.AdvanceTaskLLMProfile(task.ID, profileIDs[0], profileIDs[1], "late reset")
	if err != nil {
		t.Fatal(err)
	}
	if !stale.Stale || stale.Advanced {
		t.Fatalf("stale advance was applied: %+v", stale)
	}
	// Backwards and exhausted entries are refused.
	back, err := d.AdvanceTaskLLMProfile(task.ID, profileIDs[2], profileIDs[0], "backwards")
	if err != nil {
		t.Fatal(err)
	}
	if !back.Stale || back.Advanced {
		t.Fatalf("backwards advance was applied: %+v", back)
	}
}
