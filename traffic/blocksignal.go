package traffic

import (
	"bytes"
	"strconv"
	"sync/atomic"
	"time"
)

// BlockSignal reports a response that looks like the exit was refused by an edge
// (WAF / bot management / rate limiter) rather than answered by the application.
// The VPN rotation policy consumes these: an exit that keeps drawing challenges
// is burned, and rotating it is cheaper than re-engineering every request.
type BlockSignal struct {
	Host   string    `json:"host"`
	Status int       `json:"status"`
	Marker string    `json:"marker"` // the body marker or "status 429" that classified it
	At     time.Time `json:"at"`
}

// blockObserver is process-wide: every Traffic instance (the global one and each
// per-task MITM) reports into the same policy. The callback must be cheap — it
// runs on the proxy's response path; rotation work belongs on a goroutine.
var blockObserver atomic.Pointer[func(BlockSignal)]

// SetBlockObserver installs the process-wide block observer (nil disables it).
func SetBlockObserver(fn func(BlockSignal)) {
	if fn == nil {
		blockObserver.Store(nil)
		return
	}
	blockObserver.Store(&fn)
}

// blockBodyMarkers are the strings edge vendors put in a challenge/deny page.
// Matching is case-insensitive over the first 64 KiB of the body.
var blockBodyMarkers = []string{
	"just a moment",         // Cloudflare interstitial
	"attention required",    // Cloudflare block page
	"you have been blocked", // Cloudflare / generic WAF
	"cf-chl",                // Cloudflare challenge resource
	"challenge-platform",    // Cloudflare JS challenge
	"enable javascript and cookies to continue", // Cloudflare managed challenge
	"unusual traffic",                // Google / generic bot detection
	"are you a robot",                // generic bot wall
	"request blocked",                // generic WAF
	"access denied",                  // Akamai / F5 / generic
	"the requested url was rejected", // F5 ASM
	"incapsula",                      // Imperva
	"perimeterx",                     // HUMAN
	"datadome",                       // DataDome
	"px-captcha",                     // HUMAN challenge
	"hcaptcha",                       // captcha wall
	"recaptcha",                      // captcha wall
	"sgcaptcha",                      // captcha wall
	"too many requests",              // rate limiter
	"rate limit exceeded",            // rate limiter
}

// blockStatuses are statuses that mean "edge refused this exit" without needing a
// body marker. 403 is deliberately NOT here: an application's own authorization
// failure is also a 403, and rotating the exit would not fix a missing session.
var blockStatuses = map[int]bool{
	429: true,                                                                              // rate limited
	503: true,                                                                              // service unavailable (bot mitigation is a common cause)
	520: true, 521: true, 522: true, 523: true, 524: true, 525: true, 526: true, 527: true, // Cloudflare origin/edge errors
}

// detectBlockSignal classifies a response. Returns a short marker ("" = not a
// block). The marker is what the operator sees in the rotation history, so it
// names the vendor/page rather than repeating the whole body.
func detectBlockSignal(status int, body []byte) string {
	if blockStatuses[status] {
		return "status " + strconv.Itoa(status)
	}
	// 403 needs a body marker: a plain 403 is usually the application saying "log
	// in", not the edge saying "we know what you are".
	head := body
	if len(head) > 64<<10 {
		head = head[:64<<10]
	}
	lower := bytes.ToLower(head)
	for _, m := range blockBodyMarkers {
		if bytes.Contains(lower, []byte(m)) {
			return m
		}
	}
	return ""
}
