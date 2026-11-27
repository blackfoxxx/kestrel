package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// buildSingBoxConfig is the piece that decides where target traffic actually goes.
// A wrong default or a dropped rule is invisible until a request leaves from the
// wrong IP, so the routing table is asserted structurally.
func TestBuildSingBoxConfigRouting(t *testing.T) {
	rules := []vpnRule{
		{Egress: "direct", DomainSuffix: []string{"tabadul.iq"}, Note: "ip-bound session"},
		{Egress: "vpn", IPCIDR: []string{"203.0.113.0/24"}},
	}
	cases := []struct {
		name          string
		defaultEgress string
		wantFinal     string
	}{
		{"everything through the tunnel", "vpn", "vpn-proxy"},
		{"only the rules", "rules", "direct"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := buildSingBoxConfig(tc.defaultEgress, rules)
			if err != nil {
				t.Fatalf("build: %v", err)
			}
			var cfg struct {
				Inbounds []struct {
					Tag        string `json:"tag"`
					Listen     string `json:"listen"`
					ListenPort int    `json:"listen_port"`
				} `json:"inbounds"`
				Outbounds []struct {
					Tag        string `json:"tag"`
					Server     string `json:"server"`
					ServerPort int    `json:"server_port"`
				} `json:"outbounds"`
				Route struct {
					Final string `json:"final"`
					Rules []struct {
						Outbound     string   `json:"outbound"`
						Inbound      []string `json:"inbound"`
						IPIsPrivate  bool     `json:"ip_is_private"`
						DomainSuffix []string `json:"domain_suffix"`
						IPCIDR       []string `json:"ip_cidr"`
					} `json:"rules"`
				} `json:"route"`
			}
			if err := json.Unmarshal(raw, &cfg); err != nil {
				t.Fatalf("config is not valid JSON: %v\n%s", err, raw)
			}
			if cfg.Route.Final != tc.wantFinal {
				t.Errorf("final = %q, want %q", cfg.Route.Final, tc.wantFinal)
			}

			ports := map[int]string{}
			for _, in := range cfg.Inbounds {
				if in.Listen != "127.0.0.1" {
					t.Errorf("inbound %s listens on %q, want loopback only", in.Tag, in.Listen)
				}
				ports[in.ListenPort] = in.Tag
			}
			if ports[vpnRulesPort] != "mixed-in" || ports[vpnForcePort] != "vpn-only-in" {
				t.Errorf("unexpected inbound ports: %v", ports)
			}

			var glueOK bool
			for _, o := range cfg.Outbounds {
				if o.Tag == "vpn-proxy" && o.ServerPort == vpnGluePort && o.Server == "127.0.0.1" {
					glueOK = true
				}
			}
			if !glueOK {
				t.Errorf("no vpn-proxy outbound pointing at 127.0.0.1:%d: %+v", vpnGluePort, cfg.Outbounds)
			}

			// Private ranges must never enter the tunnel: they are the platform's own
			// services and the engagement's internal addresses.
			if len(cfg.Route.Rules) < 3 || !cfg.Route.Rules[0].IPIsPrivate || cfg.Route.Rules[0].Outbound != "direct" {
				t.Errorf("first route rule must send private ranges direct: %+v", cfg.Route.Rules)
			}
			// Tailscale stays direct even in force mode, and must be matched before the
			// force listener or a tailnet peer would be sent to Mullvad and never answer.
			tailscaleIdx, forceIdx := -1, -1
			for i, r := range cfg.Route.Rules {
				if r.Outbound == "direct" && len(r.IPCIDR) == 2 &&
					r.IPCIDR[0] == "100.64.0.0/10" && r.IPCIDR[1] == "fd7a:115c:a1e0::/48" {
					tailscaleIdx = i
				}
				if len(r.Inbound) == 1 && r.Inbound[0] == "vpn-only-in" {
					forceIdx = i
				}
			}
			if tailscaleIdx < 0 {
				t.Errorf("no direct route for Tailscale's address space: %+v", cfg.Route.Rules)
			} else if forceIdx >= 0 && tailscaleIdx > forceIdx {
				t.Errorf("Tailscale rule must come before the force listener (got %d vs %d)", tailscaleIdx, forceIdx)
			}
			// The force listener bypasses the rule list entirely.
			if forceIdx < 0 {
				t.Errorf("no rule pinning vpn-only-in to the tunnel: %+v", cfg.Route.Rules)
			}
			var sawDirectDomain, sawVPNAllowedCIDR, sawProbeRoute bool
			for _, r := range cfg.Route.Rules {
				if r.Outbound == "direct" && len(r.DomainSuffix) == 1 && r.DomainSuffix[0] == "tabadul.iq" {
					sawDirectDomain = true
				}
				if r.Outbound == "vpn-proxy" && len(r.IPCIDR) == 1 && r.IPCIDR[0] == "203.0.113.0/24" {
					sawVPNAllowedCIDR = true
				}
				if r.Outbound == "vpn-proxy" && len(r.DomainSuffix) == 1 && r.DomainSuffix[0] == "am.i.mullvad.net" {
					sawProbeRoute = true
				}
			}
			if !sawDirectDomain || !sawVPNAllowedCIDR {
				t.Errorf("per-target rules missing from the routing table: %+v", cfg.Route.Rules)
			}
			// The egress probe must be tunneled in BOTH modes, or "connected" can only
			// be verified when everything is forced through the VPN.
			if !sawProbeRoute {
				t.Errorf("no route sending the egress probe through the tunnel: %+v", cfg.Route.Rules)
			}
		})
	}
}

// An unknown egress value must be an error, not a silent default: a rule that
// means the opposite of what was typed routes real traffic out of the wrong IP.
func TestNormalizeVPNRules(t *testing.T) {
	ok, err := normalizeVPNRules([]vpnRule{
		{Egress: "vpn", DomainSuffix: []string{" *.ACME.com ", "acme.io"}, Note: "  main scope "},
		{Egress: "direct", IPCIDR: []string{"10.0.0.0/8"}},
	})
	if err != nil {
		t.Fatalf("valid rules rejected: %v", err)
	}
	if ok[0].DomainSuffix[0] != "acme.com" || ok[0].DomainSuffix[1] != "acme.io" {
		t.Errorf("domain suffixes not canonicalised: %v", ok[0].DomainSuffix)
	}
	if ok[0].Note != "main scope" {
		t.Errorf("note not trimmed: %q", ok[0].Note)
	}

	bad := []struct {
		name  string
		rules []vpnRule
		want  string
	}{
		{"unknown egress", []vpnRule{{Egress: "tunnel", DomainSuffix: []string{"a.com"}}}, "egress must be"},
		{"no matcher", []vpnRule{{Egress: "vpn"}}, "at least one"},
		{"bad cidr", []vpnRule{{Egress: "direct", IPCIDR: []string{"10.0.0.0/33"}}}, "not a CIDR"},
		{"url as domain", []vpnRule{{Egress: "vpn", DomainSuffix: []string{"https://a.com/x"}}}, "not a domain suffix"},
	}
	for _, tc := range bad {
		if _, err := normalizeVPNRules(tc.rules); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want one containing %q", tc.name, err, tc.want)
		}
	}
}

func TestCountryMatches(t *testing.T) {
	cases := []struct {
		requested, actual string
		want              bool
	}{
		{"Slovakia", "Slovakia", true},
		{"slovakia", "Slovakia", true},
		{"USA", "United States", false}, // different spellings are not silently accepted
		{"United States", "United States", true},
		{"", "Slovakia", false},
		{"Slo", "Slovakia", true},
	}
	for _, c := range cases {
		if got := countryMatches(c.requested, c.actual); got != c.want {
			t.Errorf("countryMatches(%q, %q) = %v, want %v", c.requested, c.actual, got, c.want)
		}
	}
}

func TestSortCountriesPutsReachableFirst(t *testing.T) {
	rows := []vpnCountryRow{
		{Country: "Zeta", LatencyOK: false},
		{Country: "Beta", LatencyOK: true, LatencyMS: 40},
		{Country: "alpha", LatencyOK: true, LatencyMS: 12},
		{Country: "Gamma", LatencyOK: true, LatencyMS: 40},
	}
	sortCountries(rows)
	got := make([]string, len(rows))
	for i, r := range rows {
		got[i] = r.Country
	}
	want := []string{"alpha", "Beta", "Gamma", "Zeta"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("order = %v, want %v", got, want)
	}
}

func TestProbeEgressRejectsBadProxy(t *testing.T) {
	e := probeEgress("not a url")
	if e.Error == "" {
		t.Fatal("a malformed proxy URL must be reported, not silently probed")
	}
	if e.IP != "" {
		t.Fatalf("unexpected exit IP %q", e.IP)
	}
}

// The status card polls, so probes are cached — but the cache must be keyed by the
// proxy, otherwise switching scope/country reports the previous path's exit IP for
// up to the TTL. That bug was observed live (mode switched 7890 -> 7891 and the
// card kept showing the old exit until the cache expired).
func TestVPNEgressCacheIsPerProxy(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ip":"203.0.113.9","country":"Sweden","city":"Stockholm","mullvad_exit_ip":true}`)
	}))
	defer srv.Close()

	oldURL := vpnProbeURL
	vpnProbeURL = "http://probe.invalid/json"
	defer func() { vpnProbeURL = oldURL }()

	s := &Server{vpn: &vpnRuntime{}}
	e := s.vpnCachedEgress(srv.URL)
	if e.Error != "" || e.IP != "203.0.113.9" || !e.Mullvad {
		t.Fatalf("probe = %+v, want the server's JSON", e)
	}
	if got := atomic.LoadInt32(&hits); got != 1 {
		t.Fatalf("probe hit %d times, want 1", got)
	}
	// Same proxy within the TTL: served from cache.
	_ = s.vpnCachedEgress(srv.URL)
	if got := atomic.LoadInt32(&hits); got != 1 {
		t.Fatalf("cached probe re-hit the proxy (%d times)", got)
	}
	// Different proxy: must measure again.
	_ = s.vpnCachedEgress(srv.URL + "/other")
	if got := atomic.LoadInt32(&hits); got != 2 {
		t.Fatalf("switching proxy did not re-probe (%d hits)", got)
	}
}

func TestVPNProxyURL(t *testing.T) {
	if got, want := vpnProxyURL("rules"), fmt.Sprintf("http://127.0.0.1:%d", vpnRulesPort); got != want {
		t.Errorf("rules mode proxy = %q, want %q (the rule-aware listener)", got, want)
	}
	if got, want := vpnProxyURL("vpn"), fmt.Sprintf("http://127.0.0.1:%d", vpnForcePort); got != want {
		t.Errorf("vpn mode proxy = %q, want %q (the force listener)", got, want)
	}
}

// Port overrides exist because a host may already run another VPN router; an
// invalid value must fall back to the default instead of producing port 0.
func TestEnvPort(t *testing.T) {
	t.Setenv("KESTREL_VPN_TEST_PORT", "8988")
	if got := envPort("KESTREL_VPN_TEST_PORT", 8888); got != 8988 {
		t.Errorf("override = %d, want 8988", got)
	}
	t.Setenv("KESTREL_VPN_TEST_PORT", "not-a-port")
	if got := envPort("KESTREL_VPN_TEST_PORT", 8888); got != 8888 {
		t.Errorf("invalid override = %d, want the default 8888", got)
	}
	if got := envPort("KESTREL_VPN_TEST_PORT_UNSET", 7890); got != 7890 {
		t.Errorf("unset override = %d, want the default 7890", got)
	}
}

// The country list is what the UI offers and what gluetun validates against, so a
// requested country must be canonicalised to the relay list's spelling.
func TestVPNCanonicalCountry(t *testing.T) {
	relays := []vpnRelay{
		{Hostname: "se-sto-wg-001", Country: "Sweden", Code: "se"},
		{Hostname: "us-nyc-wg-001", Country: "USA", Code: "us"},
	}
	for _, in := range []string{"sweden", "SE", "Sweden"} {
		got, err := canonicalCountry(in, relays)
		if err != nil || got != "Sweden" {
			t.Errorf("canonical(%q) = %q, %v; want Sweden", in, got, err)
		}
	}
	if got, err := canonicalCountry("", relays); err != nil || got != "" {
		t.Errorf("empty country must mean provider default: %q, %v", got, err)
	}
	if _, err := canonicalCountry("Narnia", relays); err == nil {
		t.Error("an unknown country was accepted")
	}
	// No relay list (offline host) must not block an explicit request.
	if got, err := canonicalCountry("Narnia", nil); err != nil || got != "Narnia" {
		t.Errorf("offline canonicalisation = %q, %v; want the request passed through", got, err)
	}
}

// The account number is no longer a bearer token: Mullvad answers
// INVALID_ACCESS_TOKEN on the accounts API and a generic NOT_FOUND on the old
// paths, which is what made registration fail. The flow is account number ->
// auth/v1/token -> Bearer token -> accounts/v1/devices, and it is asserted against
// a local server so a future API drift shows up as a failing test.
func TestMullvadTokenExchangeAndDeviceRegistration(t *testing.T) {
	var tokenCalls, deviceCalls int32
	var gotAuth, gotPubKey string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			atomic.AddInt32(&tokenCalls, 1)
			var body struct {
				AccountNumber string `json:"account_number"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body.AccountNumber != "1234567890123456" {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, `{"code":"INVALID_ACCOUNT","error":"Bad account number"}`)
				return
			}
			_, _ = io.WriteString(w, `{"access_token":"tok-`+strconv.Itoa(int(atomic.LoadInt32(&tokenCalls)))+`",`+
				`"expiry":"`+time.Now().Add(time.Hour).UTC().Format(time.RFC3339)+`"}`)
		case "/devices":
			atomic.AddInt32(&deviceCalls, 1)
			gotAuth = r.Header.Get("Authorization")
			var body struct {
				PubKey    string `json:"pubkey"`
				HijackDNS *bool  `json:"hijack_dns"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			gotPubKey = body.PubKey
			if body.HijackDNS == nil || *body.HijackDNS {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"id":"dev-1","name":"kestrel","pubkey":"`+body.PubKey+`",`+
				`"ipv4_address":"10.64.0.7/32","ipv6_address":"fc00:bbbb::7/128","hijack_dns":false}`)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"code":"NOT_FOUND"}`)
		}
	}))
	defer srv.Close()

	oldAuth, oldDevices := vpnAuthURL, vpnDevicesURL
	vpnAuthURL, vpnDevicesURL = srv.URL+"/token", srv.URL+"/devices"
	defer func() { vpnAuthURL, vpnDevicesURL = oldAuth, oldDevices }()

	s := &Server{vpn: &vpnRuntime{}}
	ctx := t.Context()

	tok, err := s.mullvadAccessToken(ctx, "1234567890123456")
	if err != nil || tok != "tok-1" {
		t.Fatalf("token = %q, %v", tok, err)
	}
	if _, err := s.mullvadAccessToken(ctx, "1234567890123456"); err != nil {
		t.Fatalf("cached token: %v", err)
	}
	if got := atomic.LoadInt32(&tokenCalls); got != 1 {
		t.Fatalf("token endpoint called %d times, want 1 (cached)", got)
	}

	dev, err := s.createMullvadDevice(ctx, tok, "PUBKEY")
	if err != nil {
		t.Fatalf("create device: %v", err)
	}
	if dev.ID != "dev-1" || dev.IPv4Address != "10.64.0.7" {
		t.Fatalf("device = %+v, want dev-1 / 10.64.0.7", dev)
	}
	if gotAuth != "Bearer tok-1" {
		t.Errorf("Authorization = %q, want the access token as bearer", gotAuth)
	}
	if gotPubKey != "PUBKEY" {
		t.Errorf("pubkey sent = %q", gotPubKey)
	}

	// A 401 must refresh the token once and succeed, not surface an auth error.
	atomic.StoreInt32(&deviceCalls, 0)
	s.invalidateMullvadToken()
	fresh, err := s.mullvadAccessToken(ctx, "1234567890123456")
	if err != nil || fresh != "tok-2" {
		t.Fatalf("refreshed token = %q, %v", fresh, err)
	}

	// An unknown account is reported with Mullvad's own code.
	if _, err := s.mullvadAccessToken(ctx, "9999999999999999"); err == nil ||
		!strings.Contains(err.Error(), "INVALID_ACCOUNT") {
		t.Fatalf("bad account error = %v, want INVALID_ACCOUNT", err)
	}
}

// A rejected token must trigger exactly one retry, not a loop, and the retry must
// use the refreshed token.
func TestMullvadDeviceRefreshesTokenOnce(t *testing.T) {
	var deviceCalls, tokenCalls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			n := atomic.AddInt32(&tokenCalls, 1)
			_, _ = io.WriteString(w, `{"access_token":"tok-`+strconv.Itoa(int(n))+`","expiry":"`+
				time.Now().Add(time.Hour).UTC().Format(time.RFC3339)+`"}`)
		case "/devices":
			n := atomic.AddInt32(&deviceCalls, 1)
			if n == 1 {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = io.WriteString(w, `{"code":"INVALID_ACCESS_TOKEN","detail":"Incorrect authentication credentials."}`)
				return
			}
			if got := r.Header.Get("Authorization"); got != "Bearer tok-2" {
				t.Errorf("retry Authorization = %q, want the refreshed token", got)
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"id":"dev-2","ipv4_address":"10.64.0.8/32"}`)
		}
	}))
	defer srv.Close()

	oldAuth, oldDevices := vpnAuthURL, vpnDevicesURL
	vpnAuthURL, vpnDevicesURL = srv.URL+"/token", srv.URL+"/devices"
	defer func() { vpnAuthURL, vpnDevicesURL = oldAuth, oldDevices }()

	s := &Server{vpn: &vpnRuntime{}}
	dev, err := s.registerMullvadKey(t.Context(), "1234567890123456", "PUB")
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	if dev.ID != "dev-2" {
		t.Fatalf("device = %+v", dev)
	}
	if got := atomic.LoadInt32(&deviceCalls); got != 2 {
		t.Errorf("device endpoint called %d times, want 2 (one retry)", got)
	}
}

func TestParseMullvadDeviceRealShape(t *testing.T) {
	raw := []byte(`{"id":"abcdef","name":"Linux desktop","pubkey":"x","ipv4_address":"10.64.0.9/32",
		"ipv6_address":"fc00:bbbb:bbbb:bb01::9/128","hijack_dns":false,"created":"2026-11-19T13:00:00Z"}`)
	dev := parseMullvadDevice(raw)
	if dev.ID != "abcdef" || dev.IPv4Address != "10.64.0.9" {
		t.Fatalf("parsed %+v, want abcdef / 10.64.0.9", dev)
	}
}

func TestMullvadErrorIsActionable(t *testing.T) {
	err := mullvadError(401, []byte(`{"code":"INVALID_ACCOUNT","detail":"Bad account number"}`))
	for _, want := range []string{"401", "INVALID_ACCOUNT", "Bad account number"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
}

// TestRouterSweepFindsAndKillsOrphanByConfigPath is the regression for a real
// outage: a rotation failed between starting sing-box and recording it, the VPN
// was then switched off, and the orphaned router kept 7990/7991 bound. The next
// connect failed with "address already in use", and every request still pointed
// at those ports was accepted and reset (code=000) because its upstream container
// no longer existed. Killing by config path is what makes the sweep independent
// of the in-memory handle.
func TestRouterSweepFindsAndKillsOrphanByConfigPath(t *testing.T) {
	if _, err := os.Stat("/proc"); err != nil {
		t.Skip("/proc unavailable on this platform")
	}
	dir := t.TempDir()
	cfg := filepath.Join(dir, "sing-box.json")
	if err := os.WriteFile(cfg, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Two commands so sh does not exec and replace its own argv: the config path
	// has to stay visible in /proc/<pid>/cmdline for the sweep to find it.
	cmd := exec.Command("/bin/sh", "-c", "sleep 30; true", cfg)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start orphan: %v", err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	})

	// Wait for exactly one match and for it to stay one: the shell forks `sleep`
	// before it execs, and for a few microseconds the child still carries the
	// parent's argv (including the config path). Sampling once caught that fork and
	// reported two pids, which is a test race, not a sweep bug — killing a fork of
	// our own router is harmless.
	deadline := time.Now().Add(5 * time.Second)
	var pids []int
	stableFor := 250 * time.Millisecond
	stableSince := time.Time{}
	for {
		now := time.Now()
		if now.After(deadline) {
			t.Fatalf("orphan with config %q never settled at one pid (last %v)", cfg, pids)
		}
		got := vpnRouterPIDs(cfg)
		if len(got) == 1 {
			if pids == nil || !samePIDs(pids, got) {
				pids, stableSince = got, now
			} else if now.Sub(stableSince) >= stableFor {
				break
			}
		} else {
			pids, stableSince = nil, time.Time{}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if len(pids) != 1 {
		t.Fatalf("pids = %v, want exactly the one we started", pids)
	}

	s := &Server{}
	if killed := s.killVPNRouterProcesses(cfg); killed == 0 {
		t.Fatal("sweep reported no process killed")
	}
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		t.Fatal("orphan survived the sweep")
	}
	if pids := vpnRouterPIDs(cfg); len(pids) != 0 {
		t.Fatalf("pids after the sweep = %v, want none", pids)
	}
	// A path nobody runs finds nothing and kills nothing.
	if pids := vpnRouterPIDs(filepath.Join(dir, "other.json")); len(pids) != 0 {
		t.Fatalf("unrelated path matched %v", pids)
	}
	if killed := s.killVPNRouterProcesses(filepath.Join(dir, "other.json")); killed != 0 {
		t.Fatalf("sweep of an unused path killed %d", killed)
	}
}

// samePIDs reports whether two pid slices are equal element-wise.
func samePIDs(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
