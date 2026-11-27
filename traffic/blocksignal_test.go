package traffic

import "testing"

func TestDetectBlockSignal(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{"cloudflare interstitial", 403, "<title>Just a moment...</title>", "just a moment"},
		{"cloudflare block page", 403, "<h1>Attention Required! | Cloudflare</h1>", "attention required"},
		{"cf managed challenge", 403, "<script src='/cdn-cgi/challenge-platform/h/b/orchestrate/jsch/v1'></script>", "challenge-platform"},
		{"imperva", 403, "Request unsuccessful. Incapsula incident ID: 123", "incapsula"},
		{"rate limit status", 429, "", "status 429"},
		{"cloudflare 524", 524, "", "status 524"},
		{"captcha wall", 403, "<div class='g-recaptcha'></div>", "recaptcha"},
		{"plain app 403 is not a block", 403, `{"error":"login required"}`, ""},
		{"plain app 401", 401, "unauthorized", ""},
		{"normal 200", 200, "<html>products</html>", ""},
		{"case insensitive", 403, "YOU HAVE BEEN BLOCKED", "you have been blocked"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := detectBlockSignal(tc.status, []byte(tc.body)); got != tc.want {
				t.Fatalf("detectBlockSignal(%d, %q)=%q want %q", tc.status, tc.body, got, tc.want)
			}
		})
	}
}

func TestBlockObserverIsProcessWide(t *testing.T) {
	var got []BlockSignal
	SetBlockObserver(func(s BlockSignal) { got = append(got, s) })
	t.Cleanup(func() { SetBlockObserver(nil) })
	if fn := blockObserver.Load(); fn == nil {
		t.Fatal("observer was not installed")
	}
	(*blockObserver.Load())(BlockSignal{Host: "target.example", Status: 429, Marker: "status 429"})
	if len(got) != 1 || got[0].Host != "target.example" {
		t.Fatalf("observer did not receive the signal: %+v", got)
	}
}
