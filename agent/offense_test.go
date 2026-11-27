package agent

import (
	"strings"
	"testing"
)

// The offense level is a code-owned prompt tail: it must default to aggressive,
// normalize anything unknown, and be absent entirely at standard level.
func TestOffenseLevelNormalization(t *testing.T) {
	t.Cleanup(func() { SetOffenseLevel(func() string { return "aggressive" }) })

	if got := OffenseLevel(); got != "aggressive" {
		t.Fatalf("default level = %q, want aggressive", got)
	}

	cases := map[string]string{
		"aggressive":  "aggressive",
		"AGGRESSIVE ": "aggressive",
		"standard":    "standard",
		"nonsense":    "standard",
		"":            "standard",
	}
	for in, want := range cases {
		v := in
		SetOffenseLevel(func() string { return v })
		if got := OffenseLevel(); got != want {
			t.Fatalf("OffenseLevel(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestOffenseTail(t *testing.T) {
	t.Cleanup(func() { SetOffenseLevel(func() string { return "aggressive" }) })

	SetOffenseLevel(func() string { return "standard" })
	if got := offenseTail(); got != "" {
		t.Fatalf("standard level must add nothing, got %q", got)
	}

	SetOffenseLevel(func() string { return "aggressive" })
	tail := offenseTail()
	if !strings.Contains(tail, "vpn_rotate") {
		t.Fatalf("aggressive tail must tell the agent how to move a blocked exit")
	}
	for _, want := range []string{"Variants, not repetitions", "Chain confirmed entry points", "Hard boundaries unchanged"} {
		if !strings.Contains(tail, want) {
			t.Fatalf("aggressive tail is missing %q", want)
		}
	}
}
