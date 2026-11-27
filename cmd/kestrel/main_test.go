package main

import "testing"

// The drain is bounded by configuration, and "0"/"off" restores the immediate
// shutdown this replaced.
func TestShutdownDrainWindow(t *testing.T) {
	cases := map[string]string{
		"0":    "0s",
		"off":  "0s",
		"45s":  "45s",
		"30":   "30s",
		"nope": "1m30s",
	}
	for raw, want := range cases {
		t.Setenv("KESTREL_SHUTDOWN_DRAIN", raw)
		if got := shutdownDrainWindow(); got.String() != want {
			t.Errorf("KESTREL_SHUTDOWN_DRAIN=%q → %v, want %s", raw, got, want)
		}
	}
	t.Setenv("KESTREL_SHUTDOWN_DRAIN", "")
	if got := shutdownDrainWindow(); got.Minutes() != 1.5 {
		t.Errorf("default → %v, want 90s", got)
	}
}
