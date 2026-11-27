package db

import "testing"

// A masked username is consistent with a real address when its visible fragments
// appear, in order, in that address. This is what lets an unlock retire the masked
// search row instead of listing the same account twice.
func TestMaskMatches(t *testing.T) {
	for _, tc := range []struct {
		masked, real string
		want         bool
	}{
		{"a***@example.com", "alice@example.com", true},
		{"a***@example.com", "bob@example.com", false},
		{"***@example.com", "alice@example.com", true},
		{"alice@***", "alice@example.com", true},
		{"al***@example.com", "alice@example.com", true},
		{"al***@example.com", "bob@example.com", false},
		{"alice@example.com", "alice@example.com", false}, // no mask: not a placeholder
		{"AL***@EXAMPLE.COM", "alice@example.com", true},  // case-insensitive
	} {
		if got := maskMatches(tc.masked, tc.real); got != tc.want {
			t.Errorf("maskMatches(%q,%q) = %v, want %v", tc.masked, tc.real, got, tc.want)
		}
	}
}
