package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"kestrel/db"
)

// The chains L3 skeleton used to be distilled, embedded, translated and tested —
// but never called from the worker, so the linker dropped it and no model ever saw
// it. These tests pin the wiring so it cannot silently regress again.
func TestIntentChainsBlockInjectsSkeleton(t *testing.T) {
	intent := &db.Node{Payload: json.RawMessage(`{"summary":"sql injection in the login form","chain_tags":["web"]}`)}
	got := intentChainsBlock(intent)
	if !strings.Contains(got, "[Counter-question decision skeleton") {
		t.Fatalf("missing skeleton header:\n%s", got)
	}
	if !strings.Contains(got, "Scenario:") || !strings.Contains(got, "Pivot:") {
		t.Fatalf("skeleton body not injected:\n%s", got)
	}
	if !strings.Contains(got, "skills/chains-web/refs/") {
		t.Fatalf("missing L4 refs guide:\n%s", got)
	}
	if strings.Contains(got, "场景") || strings.Contains(got, "判据") {
		t.Fatalf("injected block still carries Chinese:\n%s", got)
	}
}

// Keyword fallback: no chain_tags, but the English summary should still route.
func TestIntentChainsBlockKeywordFallbackEnglish(t *testing.T) {
	intent := &db.Node{Payload: json.RawMessage(`{"summary":"kerberoast the domain controller"}`)}
	got := intentChainsBlock(intent)
	if !strings.Contains(got, "category=\"ad\"") {
		t.Fatalf("English summary did not route to the ad skeleton:\n%s", got)
	}
}

// No tags and no keyword hit must inject nothing (never block the worker).
func TestIntentChainsBlockEmptyWhenUnmatched(t *testing.T) {
	intent := &db.Node{Payload: json.RawMessage(`{"summary":"say hello to the client"}`)}
	if got := intentChainsBlock(intent); got != "" {
		t.Fatalf("unmatched intent must inject nothing, got:\n%s", got)
	}
	if got := intentChainsBlock(nil); got != "" {
		t.Fatalf("nil intent must inject nothing, got %q", got)
	}
}
