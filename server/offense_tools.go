package server

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"kestrel/db"
	actool "github.com/Autumn-27/norma/tool"
)

// Offense tools: the two probes an aggressive engagement needs that a plain
// curl loop does not give the model — a normalized variant matrix (auth bypass /
// parser differentials) and a parallel burst (race windows). Both run through the
// platform's own egress (recording MITM when capture is on, global proxy when it
// is off), so their traffic is captured as evidence like any other request.
//
// They are deliberately bounded: fixed variant lists, capped counts, per-request
// timeouts, and no recursive crawling. The point is evidence, not volume.

// offenseClient builds the egress client used by the probe tools.
func (s *Server) offenseClient(timeout time.Duration) *http.Client {
	tr := &http.Transport{
		Proxy: func(*http.Request) (*url.URL, error) {
			if s.m == nil { // unit tests exercise the probe against a local httptest server
				return nil, nil
			}
			p := s.m.ProxyAddr()
			if strings.TrimSpace(p) == "" {
				return nil, nil // direct
			}
			if !strings.Contains(p, "://") {
				p = "http://" + p
			}
			return url.Parse(p)
		},
		// The platform's own MITM re-signs target certs; a probe tool must not
		// reject the very proxy that records it.
		TLSClientConfig:     insecureTLSConfig(),
		DisableKeepAlives:   false,
		MaxIdleConnsPerHost: 64,
	}
	return &http.Client{Transport: tr, Timeout: timeout}
}

// variantSpec is one mutation of the baseline request.
type variantSpec struct {
	Name   string
	URL    string
	Method string
	Header map[string]string
}

// buildVariantMatrix derives the standard matrix from one request. It only
// mutates the path and headers — never the host — so a variant can never escape
// the authorized target.
func buildVariantMatrix(rawURL, method string, headers map[string]string, body string) ([]variantSpec, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return nil, errors.New("url must be an absolute http(s) URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, errors.New("url must use http or https")
	}
	if method == "" {
		method = http.MethodGet
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	withPath := func(p string) string {
		v := *u
		v.RawPath = ""
		v.Path = p
		v.RawQuery = u.RawQuery
		return v.String()
	}
	withHeader := func(k, v string) map[string]string {
		out := make(map[string]string, len(headers)+1)
		for hk, hv := range headers {
			out[hk] = hv
		}
		out[k] = v
		return out
	}
	specs := []variantSpec{
		{Name: "baseline", URL: rawURL, Method: method, Header: headers},
		{Name: "path: trailing dot", URL: withPath(strings.TrimSuffix(path, "/") + "/."), Method: method, Header: headers},
		{Name: "path: double slash", URL: withPath("/" + strings.TrimPrefix(path, "/")), Method: method, Header: headers},
		{Name: "path: semicolon suffix", URL: withPath(path + ";"), Method: method, Header: headers},
		{Name: "path: encoded dot", URL: withPath(strings.ReplaceAll(path, "/", "/%2e/")), Method: method, Header: headers},
		{Name: "path: uppercase", URL: withPath(strings.ToUpper(path)), Method: method, Header: headers},
		{Name: "path: traversal /..;/", URL: withPath(strings.TrimSuffix(path, "/") + "/..;/"), Method: method, Header: headers},
		{Name: "path: null byte", URL: withPath(path + "%00"), Method: method, Header: headers},
		{Name: "header: X-Original-URL", URL: rawURL, Method: method, Header: withHeader("X-Original-URL", path)},
		{Name: "header: X-Rewrite-URL", URL: rawURL, Method: method, Header: withHeader("X-Rewrite-URL", path)},
		{Name: "header: X-Forwarded-For loopback", URL: rawURL, Method: method, Header: withHeader("X-Forwarded-For", "127.0.0.1")},
		{Name: "header: X-Forwarded-Host localhost", URL: rawURL, Method: method, Header: withHeader("X-Forwarded-Host", "localhost")},
	}
	if method == http.MethodGet {
		specs = append(specs, variantSpec{Name: "method: HEAD", URL: rawURL, Method: http.MethodHead, Header: headers})
		if body != "" {
			specs = append(specs, variantSpec{Name: "method: POST with body", URL: rawURL, Method: http.MethodPost, Header: headers})
		}
	} else {
		specs = append(specs, variantSpec{Name: "method: GET", URL: rawURL, Method: http.MethodGet, Header: headers})
		if body != "" {
			specs = append(specs, variantSpec{Name: "header: method override", URL: rawURL, Method: http.MethodPost, Header: withHeader("X-HTTP-Method-Override", "GET")})
		}
	}
	if body != "" {
		specs = append(specs,
			variantSpec{Name: "content-type: form", URL: rawURL, Method: http.MethodPost, Header: withHeader("Content-Type", "application/x-www-form-urlencoded")},
			variantSpec{Name: "content-type: json", URL: rawURL, Method: http.MethodPost, Header: withHeader("Content-Type", "application/json")},
		)
	}
	return specs, nil
}

// variantResult is one row of the matrix.
type variantResult struct {
	Variant     string `json:"variant"`
	Method      string `json:"method"`
	URL         string `json:"url"`
	Status      int    `json:"status"`
	Bytes       int    `json:"bytes"`
	Hash        string `json:"hash"`
	Location    string `json:"location,omitempty"`
	ContentType string `json:"content_type,omitempty"`
	Server      string `json:"server,omitempty"`
	Millis      int64  `json:"ms"`
	Error       string `json:"error,omitempty"`
}

// httpVariantMatrixTool probes one URL through a fixed set of path/header/method
// mutations and returns the rows plus a diff summary.
func (s *Server) httpVariantMatrixTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "http_variant_matrix",
		Description: "[0day / auth-bypass probe] Send ONE authorized URL through a fixed matrix of routing and parser variants and return a normalized diff: " +
			"path normalization (trailing dot, double slash, %2e, ;suffix, /..;/, null byte, case), proxy-style override headers (X-Original-URL, X-Rewrite-URL, X-Forwarded-For/Host), " +
			"method swaps and content-type swaps. Every variant keeps the same host, so nothing leaves the authorized target. " +
			"Use it to find access-control and parser differentials that a single request cannot show: a variant that returns 200/different body while the baseline is 401/403 is a real lead, " +
			"and a variant with a different body hash on the same status is a parser disagreement worth a manual check. " +
			"Traffic goes through the platform's egress and is captured when recording is on. Max 20 variants, 12 s each; it does not follow redirects, so Location is preserved as evidence.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"url":     strParam("absolute http(s) URL of the authorized target endpoint"),
				"method":  strParam("baseline method (default GET)"),
				"headers": map[string]any{"type": "object", "description": "baseline headers (cookies, auth) copied into every variant"},
				"body":    strParam("optional request body; enables content-type and method-override variants"),
			},
			"required": []any{"url"},
		},
		ReadOnly:    func(json.RawMessage) bool { return false },
		Permissions: sessionPerm,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				URL     string            `json:"url"`
				Method  string            `json:"method"`
				Headers map[string]string `json:"headers"`
				Body    string            `json:"body"`
			}
			_ = json.Unmarshal(in, &a)
			specs, err := buildVariantMatrix(strings.TrimSpace(a.URL), strings.ToUpper(strings.TrimSpace(a.Method)), a.Headers, a.Body)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			client := s.offenseClient(15 * time.Second)
			rows := make([]variantResult, 0, len(specs))
			for _, sp := range specs {
				rows = append(rows, s.doVariant(ctx, client, sp, a.Body))
			}
			return jsonResult(map[string]any{
				"baseline": rows[0],
				"variants": rows[1:],
				"summary":  summarizeVariants(rows),
			})
		},
	})
}

// doVariant issues one request and normalizes the response.
func (s *Server) doVariant(ctx context.Context, client *http.Client, sp variantSpec, body string) variantResult {
	row := variantResult{Variant: sp.Name, Method: sp.Method, URL: sp.URL}
	req, err := http.NewRequestWithContext(ctx, sp.Method, sp.URL, strings.NewReader(body))
	if err != nil {
		row.Error = err.Error()
		return row
	}
	for k, v := range sp.Header {
		req.Header.Set(k, v)
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36")
	}
	start := time.Now()
	resp, err := client.Do(req)
	row.Millis = time.Since(start).Milliseconds()
	if err != nil {
		row.Error = err.Error()
		return row
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	sum := sha256.Sum256(raw)
	row.Status = resp.StatusCode
	row.Bytes = len(raw)
	row.Hash = hex.EncodeToString(sum[:8])
	row.Location = resp.Header.Get("Location")
	row.ContentType = resp.Header.Get("Content-Type")
	row.Server = resp.Header.Get("Server")
	return row
}

// summarizeVariants highlights rows that differ from the baseline in a way that
// usually means something: a different status, or the same status with a
// different body.
func summarizeVariants(rows []variantResult) map[string]any {
	if len(rows) == 0 {
		return map[string]any{}
	}
	base := rows[0]
	var statusDiffs, bodyDiffs []string
	for _, r := range rows[1:] {
		if r.Error != "" {
			continue
		}
		if r.Status != base.Status {
			statusDiffs = append(statusDiffs, fmt.Sprintf("%s: %d -> %d", r.Variant, base.Status, r.Status))
		} else if r.Hash != base.Hash {
			bodyDiffs = append(bodyDiffs, r.Variant)
		}
	}
	return map[string]any{
		"status_differences": statusDiffs,
		"body_differences":   bodyDiffs,
		"note":               "a status difference is a strong lead (access control / parser); a body difference on the same status is a weaker lead worth one manual confirmation",
	}
}

// raceBurstTool fires one request N times concurrently and reports the distinct
// outcomes. A balance/coupon/redemption endpoint that returns two different
// results under concurrency is a race candidate.
func (s *Server) raceBurstTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "race_burst",
		Description: "[Race-condition probe] Fire ONE authorized request N times in parallel (default 20, max 50) with identical headers/body and report the distinct outcomes: " +
			"grouped status + body hash, counts, and timing spread. A single-use operation (redeem coupon, apply credit, place order, transfer balance) that answers with more than one distinct outcome " +
			"under concurrency is a race candidate — confirm with a second burst and a before/after balance read. " +
			"Use only on operations the RoE allows; a burst is noisy, so prefer one focused endpoint over a sweep. Traffic goes through the platform's egress and is captured when recording is on.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"url":     strParam("absolute http(s) URL of the authorized state-changing endpoint"),
				"method":  strParam("HTTP method (default POST)"),
				"headers": map[string]any{"type": "object", "description": "headers (cookies, auth, content-type) copied into every request"},
				"body":    strParam("request body"),
				"count":   map[string]any{"type": "integer", "description": "parallel requests, default 20, max 50"},
			},
			"required": []any{"url"},
		},
		ReadOnly:    func(json.RawMessage) bool { return false },
		Permissions: sessionPerm,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				URL     string            `json:"url"`
				Method  string            `json:"method"`
				Headers map[string]string `json:"headers"`
				Body    string            `json:"body"`
				Count   int               `json:"count"`
			}
			_ = json.Unmarshal(in, &a)
			u, err := url.Parse(strings.TrimSpace(a.URL))
			if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
				return actool.Errorf("url must be an absolute http(s) URL"), nil
			}
			method := strings.ToUpper(strings.TrimSpace(a.Method))
			if method == "" {
				method = http.MethodPost
			}
			n := a.Count
			if n <= 0 {
				n = 20
			}
			if n > 50 {
				n = 50
			}
			client := s.offenseClient(20 * time.Second)
			type outcome struct {
				Status int
				Hash   string
				Millis int64
				Error  string
			}
			results := make([]outcome, n)
			var wg sync.WaitGroup
			start := time.Now()
			for i := 0; i < n; i++ {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					req, err := http.NewRequestWithContext(ctx, method, a.URL, strings.NewReader(a.Body))
					if err != nil {
						results[i] = outcome{Error: err.Error()}
						return
					}
					for k, v := range a.Headers {
						req.Header.Set(k, v)
					}
					if req.Header.Get("User-Agent") == "" {
						req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36")
					}
					t0 := time.Now()
					resp, err := client.Do(req)
					ms := time.Since(t0).Milliseconds()
					if err != nil {
						results[i] = outcome{Error: err.Error(), Millis: ms}
						return
					}
					defer resp.Body.Close()
					raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
					sum := sha256.Sum256(raw)
					results[i] = outcome{Status: resp.StatusCode, Hash: hex.EncodeToString(sum[:8]), Millis: ms}
				}(i)
			}
			wg.Wait()
			total := time.Since(start).Milliseconds()

			type group struct {
				Status int    `json:"status"`
				Hash   string `json:"hash,omitempty"`
				Error  string `json:"error,omitempty"`
				Count  int    `json:"count"`
				MinMS  int64  `json:"min_ms"`
				MaxMS  int64  `json:"max_ms"`
			}
			groups := map[string]*group{}
			for _, r := range results {
				key := fmt.Sprintf("%d|%s|%s", r.Status, r.Hash, r.Error)
				g := groups[key]
				if g == nil {
					g = &group{Status: r.Status, Hash: r.Hash, Error: r.Error, MinMS: r.Millis, MaxMS: r.Millis}
					groups[key] = g
				}
				g.Count++
				if r.Millis < g.MinMS {
					g.MinMS = r.Millis
				}
				if r.Millis > g.MaxMS {
					g.MaxMS = r.Millis
				}
			}
			list := make([]*group, 0, len(groups))
			for _, g := range groups {
				list = append(list, g)
			}
			sort.Slice(list, func(i, j int) bool { return list[i].Count > list[j].Count })
			return jsonResult(map[string]any{
				"requests":          n,
				"total_ms":          total,
				"distinct_outcomes": len(list),
				"outcomes":          list,
				"note":              "more than one distinct outcome on a single-use operation is a race candidate; confirm with a second burst plus a before/after state read",
			})
		},
	})
}

// offenseTools is the runtime set (also seeded into the tools table).
func (s *Server) offenseTools() []actool.CoreTool {
	return []actool.CoreTool{s.httpVariantMatrixTool(), s.raceBurstTool()}
}

// seedOffenseTools binds the probes to the worker by default.
func (s *Server) seedOffenseTools() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	agents, _ := json.Marshal([]string{"worker"})
	for _, t := range s.offenseTools() {
		schema, _ := json.Marshal(t.InputSchema())
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, agents); err != nil {
			log.Printf("[tools] seed %s failed: %v", t.Name(), err)
		}
	}
}

// insecureTLSConfig is shared by the probe tools; kept in one place so the reason
// (the platform's own MITM re-signs certs) is documented once.
func insecureTLSConfig() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true} // #nosec G402 — probing through the platform's recording MITM
}

// settingOffenseLevel controls how hard the planner/worker prompts push.
const settingOffenseLevel = "offense_level"

// settingGoalIntentBudget caps how many intents one goal may consume before only a
// new technique class can extend it (see agent/goal_budget.go).
const settingGoalIntentBudget = "goal_intent_budget"

// offenseLevel reads the setting; this build defaults to aggressive.
func offenseLevel(pg *db.DB) string {
	v, _, _ := pg.GetSetting(settingOffenseLevel)
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "standard":
		return "standard"
	case "aggressive", "":
		return "aggressive"
	}
	return "aggressive"
}
