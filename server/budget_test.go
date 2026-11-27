package server

import (
	"testing"

	"kestrel/db"
)

// The budget decision is pure, so every threshold can be pinned without a task.
func TestBudgetOutcome(t *testing.T) {
	eur := func(v float64) *float64 { return &v }
	spend := func(v float64) db.TaskSpend { return db.TaskSpend{CostEUR: eur(v)} }

	off := parseCostBudget("", "")
	if off.On {
		t.Fatal("an unset budget must be off")
	}
	if got := budgetOutcome(off, spend(100)); got != "ok" {
		t.Fatalf("off budget returned %q", got)
	}

	warn := parseCostBudget("5", "")
	if !warn.On || warn.Action != "warn" || warn.EUR != 5 {
		t.Fatalf("warn policy = %+v", warn)
	}
	if got := budgetOutcome(warn, spend(4.99)); got != "ok" {
		t.Fatalf("under budget = %q, want ok", got)
	}
	if got := budgetOutcome(warn, spend(5)); got != "warn" {
		t.Fatalf("at budget = %q, want warn", got)
	}
	if got := budgetOutcome(warn, spend(50)); got != "warn" {
		t.Fatalf("over budget with warn = %q", got)
	}

	pause := parseCostBudget("12.5", "PAUSE")
	if pause.Action != "pause" || pause.EUR != 12.5 {
		t.Fatalf("pause policy = %+v", pause)
	}
	if got := budgetOutcome(pause, spend(12.5)); got != "pause" {
		t.Fatalf("over budget with pause = %q", got)
	}

	// Unpriced spend (no price on the profile) must not be judged as free.
	if got := budgetOutcome(pause, db.TaskSpend{}); got != "ok" {
		t.Fatalf("unpriced spend = %q, want ok (nothing comparable yet)", got)
	}

	// Garbage values fall back to off/warn instead of disabling the guard silently
	// in a way the operator cannot see.
	for _, bad := range []string{"abc", "-3", "0"} {
		if pol := parseCostBudget(bad, "nonsense"); pol.On || pol.Action != "warn" {
			t.Fatalf("parseCostBudget(%q) = %+v, want off+warn", bad, pol)
		}
	}
}

// TaskSpend prices the usage ledger per task, using the same cache-aware formula
// as the global cost ledger.
func TestTaskSpendPricesUsage(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	if m.pg == nil {
		t.Skip("no postgres for this run")
	}

	const profileName = "zz-budget-spend-test"
	pid, err := m.pg.SaveProfile(&db.LLMProfile{
		Name: profileName, Format: "openai", Model: "m", APIKey: "k",
		PriceInputPerM: 2.0, PriceOutputPerM: 8.0, PriceCacheReadPerM: 0.2,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec("DELETE FROM llm_profiles WHERE id=$1", pid) })

	const taskID = "zz-budget-task"
	t.Cleanup(func() { _, _ = m.pg.Exec("DELETE FROM llm_usage WHERE task_id=$1", taskID) })
	// 1M fresh input + 2M cache-read + 0.5M output:
	// 1*2.0 + 2*0.2 + 0.5*8.0 = 6.4 EUR
	if _, err := m.pg.Exec(`INSERT INTO llm_usage(task_id, profile_name, model, input_tokens, output_tokens, cache_read, cache_write, ts)
		VALUES ($1,$2,'m',3000000,500000,2000000,0,now())`, taskID, profileName); err != nil {
		t.Fatal(err)
	}

	spend, err := m.pg.TaskSpend(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if spend.CostEUR == nil {
		t.Fatal("priced spend came back nil")
	}
	if d := *spend.CostEUR - 6.4; d > 0.001 || d < -0.001 {
		t.Fatalf("cost = %v, want 6.4", *spend.CostEUR)
	}
	if spend.Calls != 1 || spend.InputTokens != 3000000 || spend.CacheReadTokens != 2000000 {
		t.Fatalf("token buckets = %+v", spend)
	}
	if spend.Unpriced {
		t.Fatal("fully priced spend reported as unpriced")
	}

	// A second lane on an unpriced profile must flip Unpriced, so a budget check can
	// say "the real spend is higher" instead of reporting a confident number.
	if _, err := m.pg.Exec(`INSERT INTO llm_usage(task_id, profile_name, model, input_tokens, output_tokens, ts)
		VALUES ($1,'no-such-profile','x',10,10,now())`, taskID); err != nil {
		t.Fatal(err)
	}
	spend, err = m.pg.TaskSpend(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if !spend.Unpriced {
		t.Fatal("mixed priced/unpriced spend did not set Unpriced")
	}
	if _, err := m.pg.TaskSpend("zz-budget-no-such-task"); err != nil {
		t.Fatalf("empty task spend: %v", err)
	}
}
