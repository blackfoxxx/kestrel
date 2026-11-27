package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// buildVariantMatrix must never change the host: a variant that escapes the
// authorized target would turn a probe into out-of-scope traffic.
func TestBuildVariantMatrixStaysOnHost(t *testing.T) {
	specs, err := buildVariantMatrix("https://shop.example.com/account/1?x=1", "", map[string]string{"Cookie": "a=b"}, "")
	if err != nil {
		t.Fatalf("buildVariantMatrix: %v", err)
	}
	if len(specs) < 10 {
		t.Fatalf("expected the full matrix, got %d", len(specs))
	}
	if specs[0].Name != "baseline" || specs[0].URL != "https://shop.example.com/account/1?x=1" {
		t.Fatalf("baseline is wrong: %+v", specs[0])
	}
	for _, sp := range specs {
		if !strings.Contains(sp.URL, "shop.example.com") {
			t.Fatalf("variant %q left the target host: %s", sp.Name, sp.URL)
		}
		if strings.Contains(sp.URL, "//evil") {
			t.Fatalf("variant %q points at another host: %s", sp.Name, sp.URL)
		}
	}
	// the baseline headers are copied, not shared
	if got := specs[0].Header["Cookie"]; got != "a=b" {
		t.Fatalf("baseline headers were not copied: %v", specs[0].Header)
	}
}

func TestBuildVariantMatrixRejectsBadURL(t *testing.T) {
	for _, u := range []string{"", "/relative", "ftp://example.com/x", "not a url"} {
		if _, err := buildVariantMatrix(u, "", nil, ""); err == nil {
			t.Fatalf("buildVariantMatrix(%q) should have failed", u)
		}
	}
}

func TestBuildVariantMatrixBodyVariants(t *testing.T) {
	specs, err := buildVariantMatrix("https://example.com/api/order", "POST", nil, `{"total":1}`)
	if err != nil {
		t.Fatal(err)
	}
	var haveForm, haveJSON, haveOverride bool
	for _, sp := range specs {
		switch sp.Name {
		case "content-type: form":
			haveForm = true
		case "content-type: json":
			haveJSON = true
		case "header: method override":
			haveOverride = true
		}
	}
	if !haveForm || !haveJSON || !haveOverride {
		t.Fatalf("body variants missing (form=%v json=%v override=%v)", haveForm, haveJSON, haveOverride)
	}
}

// summarizeVariants is what the model reads: a status difference is a strong
// lead, a body difference on the same status is weaker.
func TestSummarizeVariants(t *testing.T) {
	rows := []variantResult{
		{Variant: "baseline", Status: 403, Hash: "aaaa"},
		{Variant: "path: trailing dot", Status: 200, Hash: "bbbb"},
		{Variant: "path: double slash", Status: 403, Hash: "cccc"},
		{Variant: "header: X-Forwarded-For loopback", Error: "timeout"},
	}
	sum := summarizeVariants(rows)
	statusDiffs, _ := sum["status_differences"].([]string)
	bodyDiffs, _ := sum["body_differences"].([]string)
	if len(statusDiffs) != 1 || !strings.Contains(statusDiffs[0], "403 -> 200") {
		t.Fatalf("status diff not detected: %v", statusDiffs)
	}
	if len(bodyDiffs) != 1 || bodyDiffs[0] != "path: double slash" {
		t.Fatalf("body diff not detected: %v", bodyDiffs)
	}
}

// The variant tool must actually reach the server it was pointed at and report a
// status difference, proving the probe path works end to end.
func TestHTTPVariantMatrixToolLive(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/admin", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Forwarded-For") == "127.0.0.1" {
			w.WriteHeader(200)
			_, _ = w.Write([]byte("admin panel"))
			return
		}
		w.WriteHeader(403)
		_, _ = w.Write([]byte("forbidden"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	s := &Server{}
	tool := s.httpVariantMatrixTool()
	raw, _ := json.Marshal(map[string]any{"url": srv.URL + "/admin"})
	res, err := tool.Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	var out struct {
		Baseline variantResult   `json:"baseline"`
		Variants []variantResult `json:"variants"`
		Summary  map[string]any  `json:"summary"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("decode result %q: %v", res.Flatten(), err)
	}
	if out.Baseline.Status != 403 {
		t.Fatalf("baseline status = %d, want 403 (body %q)", out.Baseline.Status, res.Flatten())
	}
	diffs, _ := out.Summary["status_differences"].([]any)
	if len(diffs) == 0 {
		t.Fatalf("expected the loopback-header variant to differ: %s", res.Flatten())
	}
}

// raceBurstTool must report distinct outcomes when a handler is not atomic.
func TestRaceBurstToolReportsDistinctOutcomes(t *testing.T) {
	var n int
	mux := http.NewServeMux()
	mux.HandleFunc("/redeem", func(w http.ResponseWriter, r *http.Request) {
		n++
		if n%2 == 0 {
			w.WriteHeader(200)
			_, _ = w.Write([]byte("redeemed"))
			return
		}
		w.WriteHeader(409)
		_, _ = w.Write([]byte("already used"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	s := &Server{}
	raw, _ := json.Marshal(map[string]any{"url": srv.URL + "/redeem", "method": "POST", "count": 20})
	res, err := s.raceBurstTool().Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	var out struct {
		Requests int `json:"requests"`
		Distinct int `json:"distinct_outcomes"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.Requests != 20 {
		t.Fatalf("requests = %d", out.Requests)
	}
	if out.Distinct < 2 {
		t.Fatalf("expected both outcomes to be reported, got %d: %s", out.Distinct, res.Flatten())
	}
}

func TestRaceBurstRejectsRelativeURL(t *testing.T) {
	s := &Server{}
	raw, _ := json.Marshal(map[string]any{"url": "/redeem"})
	res, err := s.raceBurstTool().Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if !res.IsError {
		t.Fatalf("relative url should be rejected: %s", res.Flatten())
	}
}
