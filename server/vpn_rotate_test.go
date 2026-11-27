package server

import (
	"strings"
	"testing"
	"time"
)

func TestCountRecent(t *testing.T) {
	now := time.Now()
	ts := []time.Time{
		now.Add(-10 * time.Minute),
		now.Add(-4 * time.Minute),
		now.Add(-1 * time.Minute),
		now,
	}
	if got := countRecent(ts, now.Add(-5*time.Minute)); got != 3 {
		t.Fatalf("countRecent = %d, want 3", got)
	}
	if got := countRecent(nil, now.Add(-5*time.Minute)); got != 0 {
		t.Fatalf("countRecent(nil) = %d", got)
	}
}

// A rotation must never pick the country it is already in: that would recreate the
// container and land on the same burned exit.
func TestVPNNextCountryAvoidsCurrent(t *testing.T) {
	s := &Server{}
	for i := 0; i < 200; i++ {
		if got := s.vpnNextCountry("Sweden"); got == "Sweden" {
			t.Fatalf("picked the current country")
		}
	}
	if got := s.vpnNextCountry("sweden"); got == "Sweden" {
		t.Fatalf("case-insensitive match failed: %q", got)
	}
	// An unknown country still yields a pool member.
	if got := s.vpnNextCountry("Atlantis"); got == "" {
		t.Fatalf("empty country from an unknown current")
	}
}

// The rotation pool must only contain countries Mullvad actually has relays in;
// a typo here would make every rotation fail at the handshake.
func TestVPNRotatePoolIsSane(t *testing.T) {
	if len(vpnRotatePool) < 5 {
		t.Fatalf("pool too small: %v", vpnRotatePool)
	}
	seen := map[string]bool{}
	for _, c := range vpnRotatePool {
		if c == "" {
			t.Fatal("empty country in pool")
		}
		if seen[c] {
			t.Fatalf("duplicate %q in pool", c)
		}
		seen[c] = true
	}
}

func TestVPNIntBoolSettingsDefaults(t *testing.T) {
	// The helpers are DB-backed; without a DB the zero path must still be safe
	// (this asserts the defaults used by the gate, not the DB read).
	if vpnDefaultCooldown != 600 || vpnDefaultMaxPerHr != 6 {
		t.Fatalf("unexpected defaults: %d/%d", vpnDefaultCooldown, vpnDefaultMaxPerHr)
	}
	if vpnRotateThreshold != 3 {
		t.Fatalf("threshold = %d", vpnRotateThreshold)
	}
}

// The budget counts attempts, not just successes: a rotation that keeps failing
// still recreates the container, and excluding failures lets a burned exit retry
// forever.
func TestCountRotationAttemptsIncludesFailures(t *testing.T) {
	now := time.Now()
	entries := []vpnRotationEntry{
		{At: now.Add(-2 * time.Minute).Format(time.RFC3339), To: "Sweden", OK: false},
		{At: now.Add(-30 * time.Minute).Format(time.RFC3339), To: "Austria", OK: true},
		{At: now.Add(-90 * time.Minute).Format(time.RFC3339), To: "Norway", OK: true},
	}
	if got := countRotationAttempts(entries, now.Add(-time.Hour)); got != 2 {
		t.Fatalf("countRotationAttempts = %d, want 2 (one failure + one success in the window)", got)
	}
	want, _ := time.Parse(time.RFC3339, entries[0].At)
	if got := newestAttempt(entries); !got.Equal(want) {
		t.Fatalf("newestAttempt = %v", got)
	}
	if !newestAttempt(nil).IsZero() {
		t.Fatal("newestAttempt(nil) should be zero")
	}
}

// The pool must use the relay API's spelling. "United States" made gluetun exit
// with "the country specified is not valid", leaving the tunnel in a restart loop
// and the running task without egress.
func TestVPNRotatePoolUsesRelayNames(t *testing.T) {
	for _, c := range vpnRotatePool {
		if strings.EqualFold(c, "United States") {
			t.Fatal(`pool contains "United States"; the relay API calls it "USA"`)
		}
	}
	found := false
	for _, c := range vpnRotatePool {
		if c == "USA" {
			found = true
		}
	}
	if !found {
		t.Fatalf("pool has no USA entry: %v", vpnRotatePool)
	}
}

// The aliases people and models actually type must resolve to the relay list's
// spelling. "United States" reached gluetun unchanged and made it exit.
func TestCountryAliasesResolve(t *testing.T) {
	relays := []vpnRelay{
		{Hostname: "se1", Country: "Sweden", Code: "se"},
		{Hostname: "us1", Country: "USA", Code: "us"},
		{Hostname: "uk1", Country: "UK", Code: "gb"},
		{Hostname: "cz1", Country: "Czech Republic", Code: "cz"},
		{Hostname: "nl1", Country: "Netherlands", Code: "nl"},
	}
	cases := map[string]string{
		"United States":               "USA",
		"  united states of america ": "USA",
		"US":                          "USA",
		"united kingdom":              "UK",
		"GB":                          "UK",
		"Czechia":                     "Czech Republic",
		"Holland":                     "Netherlands",
		"Sweden":                      "Sweden",
	}
	for in, want := range cases {
		got, err := canonicalCountry(in, relays)
		if err != nil {
			t.Fatalf("canonicalCountry(%q): %v", in, err)
		}
		if got != want {
			t.Fatalf("canonicalCountry(%q) = %q, want %q", in, got, want)
		}
	}
}
