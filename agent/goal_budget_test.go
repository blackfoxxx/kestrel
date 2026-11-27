package agent

import (
	"strings"
	"testing"
)

func TestGoalBudgetVerdictAllowsWorkUnderBudget(t *testing.T) {
	SetGoalIntentBudget(func() int { return 12 })
	t.Cleanup(func() { SetGoalIntentBudget(func() int { return defaultGoalIntentBudget }) })

	if err := goalBudgetVerdict(746, 0, nil, nil); err != nil {
		t.Fatalf("first intent refused: %v", err)
	}
	if err := goalBudgetVerdict(746, 11, []string{"web-sqli"}, nil); err != nil {
		t.Fatalf("intent under budget refused: %v", err)
	}
}

// Past the budget the brake is technique-class based: repeating a tried class is
// refused, a class not yet tried against this goal is allowed through.
func TestGoalBudgetVerdictPastBudget(t *testing.T) {
	SetGoalIntentBudget(func() int { return 3 })
	t.Cleanup(func() { SetGoalIntentBudget(func() int { return defaultGoalIntentBudget }) })

	tried := []string{"web-sqli", "web-waf-bypass"}

	err := goalBudgetVerdict(746, 357, tried, nil)
	if err == nil {
		t.Fatal("an untagged repeat past the budget must be refused")
	}
	for _, want := range []string{"357 intents", "park_goal", "web-sqli"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("refusal should mention %q:\n%s", want, err)
		}
	}

	err = goalBudgetVerdict(746, 357, tried, []string{"web-sqli"})
	if err == nil {
		t.Fatal("an already-tried class must be refused")
	}

	if err := goalBudgetVerdict(746, 357, tried, []string{"chains-priv"}); err != nil {
		t.Fatalf("a new class must be allowed past the budget: %v", err)
	}
	if err := goalBudgetVerdict(746, 357, tried, []string{"WEB-SQLI", "chains-priv"}); err != nil {
		t.Fatalf("one new class among old ones must be allowed: %v", err)
	}
}

// An absent setting must mean the default. The server's reader returns 0 when the
// row is missing; clamping that to the 3-intent floor made the brake refuse every
// intent on the live task (observed: "budget": 3, "spent": 578).
func TestGoalIntentBudgetUnsetUsesDefault(t *testing.T) {
	SetGoalIntentBudget(func() int { return 0 })
	t.Cleanup(func() { SetGoalIntentBudget(func() int { return defaultGoalIntentBudget }) })
	if got := GoalIntentBudget(); got != defaultGoalIntentBudget {
		t.Fatalf("budget = %d, want the default %d", got, defaultGoalIntentBudget)
	}
}

// The budget is a floor too: a configured 1 must not let park_goal become trivial.
func TestGoalIntentBudgetFloor(t *testing.T) {
	SetGoalIntentBudget(func() int { return 1 })
	t.Cleanup(func() { SetGoalIntentBudget(func() int { return defaultGoalIntentBudget }) })
	if got := GoalIntentBudget(); got != minIntentsToPark {
		t.Fatalf("budget = %d, want the floor %d", got, minIntentsToPark)
	}
}

// The planner must be told the rule in its prompt, or the brake is a surprise.
func TestPlannerSystemCarriesGoalLoopRule(t *testing.T) {
	sys := plannerSystem("test goal", "/data", "/data/run")
	if !strings.Contains(sys, "Goal budget and parking") {
		t.Error("planner prompt is missing the goal-budget tail")
	}
	if !strings.Contains(sys, "park_goal") {
		t.Error("planner prompt does not mention park_goal")
	}
}

func TestInferGoalIDs(t *testing.T) {
	cases := []struct {
		summary string
		want    []int64
	}{
		{"Goal 746 via a purely offline HS256 secret crack", []int64{746}},
		// The live task's actual wording. Matching only "Goal N" missed these, so the
		// budget counted zero history on a goal that had already burned 357 intents.
		{"Goal-746 via the .86 SSH direct-tcpip transport applied to .57", []int64{746}},
		{"goal#746 retry", []int64{746}},
		{"GOAL-746 via a fresh exit", []int64{746}},
		{"goal #12 retry with a fresh exit", []int64{12}},
		{"Goal 746 and Goal 749 both need the same credential", []int64{746, 749}},
		{"Goal 746 again, Goal 746 duplicate", []int64{746}},
		{"Rotate the exit and retry the request", nil},
		{"no digits here at all", nil},
	}
	for _, c := range cases {
		got := inferGoalIDs(c.summary)
		if len(got) != len(c.want) {
			t.Errorf("%q → %v, want %v", c.summary, got, c.want)
			continue
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Errorf("%q → %v, want %v", c.summary, got, c.want)
			}
		}
	}
}
