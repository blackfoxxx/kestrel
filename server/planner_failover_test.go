package server

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"kestrel/db"
)

// A reset is usually the edge in front of a provider, so the sibling model on
// the same host will fail the same way: the cross-host entry wins even when it
// sits further down the chain. Order is the fallback, and the cursor only moves
// forward onto a ready entry.
func TestNextTransportProfilePrefersADifferentHost(t *testing.T) {
	// Positions are 0-based in task_llm_profiles: the head of the chain is 0.
	chain := []db.TaskLLMProfile{
		{ProfileID: 4, Position: 0, Status: "ready"},
		{ProfileID: 8, Position: 1, Status: "ready"},
		{ProfileID: 5, Position: 2, Status: "ready"},
	}
	hosts := map[int64]string{4: "api.refuseless.com", 8: "api.refuseless.com", 5: "openrouter.ai"}
	hostOf := func(id int64) string { return hosts[id] }

	if got, ok := nextTransportProfile(chain, 4, hostOf); !ok || got != 5 {
		t.Fatalf("same-host sibling chosen: got %d ok=%v, want 5", got, ok)
	}
	if got, ok := nextTransportProfile(chain, 8, hostOf); !ok || got != 5 {
		t.Fatalf("from the middle: got %d ok=%v, want 5", got, ok)
	}
	// The tail has nowhere to go: the chain does not wrap, so the caller keeps
	// retrying the current profile rather than moving backwards.
	if got, ok := nextTransportProfile(chain, 5, hostOf); ok {
		t.Fatalf("tail advanced to %d, want no move", got)
	}
	// An exhausted entry is never a candidate, even when its host differs.
	chain[2].Status = "quota_exhausted"
	if got, ok := nextTransportProfile(chain, 4, hostOf); !ok || got != 8 {
		t.Fatalf("exhausted entry used: got %d ok=%v, want 8", got, ok)
	}
	// Unknown host (a profile that no longer builds) is still a candidate rather
	// than a reason to stay on a failing endpoint.
	chain[2].Status = "ready"
	delete(hosts, 8)
	if got, ok := nextTransportProfile(chain, 4, hostOf); !ok || got != 8 {
		t.Fatalf("unresolvable host blocked the move: got %d ok=%v, want 8", got, ok)
	}
	// A cursor that is not in the chain is left alone.
	if got, ok := nextTransportProfile(chain, 99, hostOf); ok {
		t.Fatalf("advanced from a profile outside the chain: got %d", got)
	}
	if _, ok := nextTransportProfile(nil, 4, hostOf); ok {
		t.Fatal("advanced on an empty chain")
	}
}

// The live proof caught this: positions in task_llm_profiles are 0-based, so the
// head of the chain is position 0. Using 0 as a "not found" sentinel made the
// failover a no-op in exactly the common case. This drives the whole server path
// (chain read → host preference → persisted cursor move) against a real DB.
func TestPlannerFailoverMovesOffTheHead(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("test postgres not configured")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer pg.Close()

	stamp := time.Now().UnixNano()
	head, err := pg.SaveProfile(&db.LLMProfile{
		Name: fmt.Sprintf("transport-head-%d", stamp), Format: "openai", Model: "flaky",
		BaseURL: "https://api.refuseless.com/v1", APIKey: "k",
	})
	if err != nil {
		t.Fatal(err)
	}
	tail, err := pg.SaveProfile(&db.LLMProfile{
		Name: fmt.Sprintf("transport-tail-%d", stamp), Format: "openai", Model: "steady",
		BaseURL: "https://openrouter.ai/api/v1", APIKey: "k",
	})
	if err != nil {
		t.Fatal(err)
	}
	task, err := pg.CreateTaskWithOptions("planner failover", "goal", db.TaskCreateOptions{
		LLMProfileIDs: []int64{head, tail},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = pg.DeleteTask(task.ID)
		_ = pg.DeleteProfile(head)
		_ = pg.DeleteProfile(tail)
	})

	s := &Server{m: &Manager{pg: pg, dir: t.TempDir(), tasks: map[string]*Task{}},
		chatBusy: map[string]bool{}, chatCancel: map[string]context.CancelCauseFunc{}}
	cause := errors.New("read tcp 10.0.0.1:1->104.21.94.166:443: read: connection reset by peer")
	if !s.plannerFailover(fmt.Sprint(task.ID), cause) {
		t.Fatal("planner failover did not move off the head of the chain")
	}
	got, err := pg.GetTask(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.ActiveLLMProfileID == nil || *got.ActiveLLMProfileID != tail {
		t.Fatalf("cursor = %v, want the cross-host tail %d", got.ActiveLLMProfileID, tail)
	}
	if got.LLMFailoverState != "ready" {
		t.Fatalf("transport failover must keep the chain usable: %+v", got)
	}
	// At the tail there is nowhere forward to go; the caller keeps retrying it.
	if s.plannerFailover(fmt.Sprint(task.ID), cause) {
		t.Fatal("advanced past the tail of the chain")
	}
}
