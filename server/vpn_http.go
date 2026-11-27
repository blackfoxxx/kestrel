package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"kestrel/db"
)

// HTTP surface of the Mullvad egress subsystem. Every handler degrades to a clear
// 503 when the database (and therefore the encrypted secret store) is not ready,
// rather than panicking on a nil runtime.
//
// The write endpoints follow the pattern Sentinel settled on: a long operation
// (container recreate + handshake) returns 202 immediately and the UI polls
// /api/vpn/job. The one exception is connect/disconnect, which are also long but
// are triggered explicitly and benefit from the final verified status in the
// response, so they return 202 with the job and the UI polls for the result.

func (s *Server) registerVPN(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/vpn/status", s.vpnHTTPStatus)
	mux.HandleFunc("GET /api/vpn/job", s.vpnHTTPJob)
	mux.HandleFunc("GET /api/vpn/countries", s.vpnHTTPCountries)
	mux.HandleFunc("POST /api/vpn/account", s.vpnHTTPAccount)
	mux.HandleFunc("DELETE /api/vpn/account", s.vpnHTTPForgetAccount)
	mux.HandleFunc("PUT /api/vpn/key", s.vpnHTTPKey)
	mux.HandleFunc("POST /api/vpn/connect", s.vpnHTTPConnect)
	mux.HandleFunc("POST /api/vpn/disconnect", s.vpnHTTPDisconnect)
	mux.HandleFunc("PUT /api/vpn/country", s.vpnHTTPCountry)
	mux.HandleFunc("PUT /api/vpn/mode", s.vpnHTTPMode)
	mux.HandleFunc("GET /api/vpn/rules", s.vpnHTTPGetRules)
	mux.HandleFunc("PUT /api/vpn/rules", s.vpnHTTPPutRules)
	mux.HandleFunc("PUT /api/vpn/browser-egress", s.vpnHTTPBrowserEgress)
	mux.HandleFunc("POST /api/vpn/probe", s.vpnHTTPProbe)
	// Adaptive exit rotation: automatic policy + explicit move.
	mux.HandleFunc("POST /api/vpn/rotate", s.vpnHTTPRotate)
	mux.HandleFunc("PUT /api/vpn/rotation", s.vpnHTTPRotationSettings)
}

func (s *Server) vpnReady(w http.ResponseWriter) bool {
	if s.vpn == nil {
		writeErr(w, http.StatusServiceUnavailable, "the VPN subsystem is unavailable (database not ready)")
		return false
	}
	return true
}

func (s *Server) vpnHTTPStatus(w http.ResponseWriter, r *http.Request) {
	if !s.vpnReady(w) {
		return
	}
	writeJSON(w, http.StatusOK, s.vpnStatusBody(r.Context()))
}

func (s *Server) vpnHTTPJob(w http.ResponseWriter, r *http.Request) {
	if !s.vpnReady(w) {
		return
	}
	writeJSON(w, http.StatusOK, s.vpnJobSnapshot())
}

// vpnCountryRow is one entry of the exit-country picker: the relay list's spelling
// (which is also what gluetun validates against), how many relays it has, and the
// best measured RTT from this host.
type vpnCountryRow struct {
	Country   string `json:"country"`
	Code      string `json:"code"`
	Relays    int    `json:"relays"`
	LatencyMS int64  `json:"latency_ms"`
	LatencyIP string `json:"latency_ip,omitempty"`
	LatencyOK bool   `json:"latency_ok"`
	Current   bool   `json:"current"`
}

func (s *Server) vpnHTTPCountries(w http.ResponseWriter, r *http.Request) {
	if !s.vpnReady(w) {
		return
	}
	refresh := r.URL.Query().Get("refresh") == "1"
	relays, note := s.vpnLoadRelays(r.Context(), refresh)
	counts := map[string]int{}
	codes := map[string]string{}
	for _, rel := range relays {
		counts[rel.Country]++
		if rel.Code != "" {
			codes[rel.Country] = rel.Code
		}
	}
	latency, latNote, err := s.measureLatency(r.Context(), refresh)
	if err != nil {
		return
	}
	if latNote != "" && note == "" {
		note = latNote
	}
	current, _, _ := s.m.pg.GetSetting(db.SettingVPNCountry)
	rows := make([]vpnCountryRow, 0, len(counts))
	for country, n := range counts {
		row := vpnCountryRow{Country: country, Code: codes[country], Relays: n,
			Current: countryMatches(current, country)}
		if l, ok := latency[country]; ok {
			row.LatencyMS, row.LatencyIP, row.LatencyOK = l.MS, l.IP, l.OK
		}
		rows = append(rows, row)
	}
	// Fastest first, unreachable last, alphabetical inside each bucket.
	sortCountries(rows)
	writeJSON(w, http.StatusOK, map[string]any{
		"current":          current,
		"countries":        rows,
		"note":             note,
		"docker_available": s.vpnDockerAvailable(),
	})
}

// sortCountries orders by reachability then latency then name. Kept separate so the
// ordering rule is testable without an HTTP request.
func sortCountries(rows []vpnCountryRow) {
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if a.LatencyOK != b.LatencyOK {
			return a.LatencyOK
		}
		if a.LatencyOK && a.LatencyMS != b.LatencyMS {
			return a.LatencyMS < b.LatencyMS
		}
		return strings.ToLower(a.Country) < strings.ToLower(b.Country)
	})
}

func (s *Server) vpnDockerAvailable() bool {
	return s.vpnDockerProbe()
}

// vpnCanonicalCountry validates a requested country against the relay list and
// returns the list's spelling, so the value that reaches gluetun is always one it
// knows. An empty request is allowed and means "provider default".
func (s *Server) vpnCanonicalCountry(ctx context.Context, requested string) (string, error) {
	relays, _ := s.vpnLoadRelays(ctx, false)
	return canonicalCountry(requested, relays)
}

// canonicalCountry resolves a country name or ISO code against the relay list and
// returns the list's spelling, so the value that reaches gluetun is always one it
// knows. Kept pure so the matching rule is testable without the network.
func canonicalCountry(requested string, relays []vpnRelay) (string, error) {
	requested = strings.TrimSpace(requested)
	if requested == "" {
		return "", nil
	}
	// People and models type "United States", "UK", "Czechia"; gluetun only
	// accepts the relay list's spelling. A wrong name makes gluetun exit and
	// restart in a loop, taking the tunnel down, so aliases are resolved here.
	if canon, ok := vpnCountryAliases[strings.ToLower(requested)]; ok {
		requested = canon
	}
	for _, r := range relays {
		if strings.EqualFold(r.Country, requested) || strings.EqualFold(r.Code, requested) {
			return r.Country, nil
		}
	}
	// A country list that could not be fetched must not block a connect the
	// operator explicitly asked for; anything else is a typo we refuse.
	if len(relays) == 0 {
		return requested, nil
	}
	return "", fmt.Errorf("%q is not in the Mullvad relay list", requested)
}

func (s *Server) vpnHTTPAccount(w http.ResponseWriter, r *http.Request) {
	if !s.vpnReady(w) {
		return
	}
	var req struct {
		Account  string `json:"account"`
		Register bool   `json:"register"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return
	}
	if err := s.vpnSetAccount(r.Context(), req.Account, req.Register); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.auditWrite(&db.AuditEntry{Channel: "vpn", Action: "vpn.account", Outcome: "ok",
		Detail: auditDetail(map[string]any{"register": req.Register})})
	writeJSON(w, http.StatusOK, s.vpnStatusBody(r.Context()))
}

func (s *Server) vpnHTTPForgetAccount(w http.ResponseWriter, r *http.Request) {
	if !s.vpnReady(w) {
		return
	}
	// Free the device slot before dropping the credentials: a forgotten account that
	// still holds a device would silently consume one of the account's slots.
	if acct, err := s.vpn.secrets.Account(); err == nil && acct != "" {
		if id, ok, _ := s.m.pg.GetSetting(db.SettingVPNDeviceID); ok && id != "" {
			if err := s.deleteMullvadDevice(r.Context(), acct, id); err != nil {
				log.Printf("[vpn] could not delete device %s: %v", id, err)
			}
		}
	}
	if err := s.vpn.secrets.SetAccount(""); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.vpn.secrets.SetPrivateKey(""); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.m.pg.SetSetting(db.SettingVPNDeviceID, "")
	_ = s.m.pg.SetSetting(db.SettingVPNTunnelAddress, "")
	s.invalidateMullvadToken()
	s.auditWrite(&db.AuditEntry{Channel: "vpn", Action: "vpn.account.forget", Outcome: "ok"})
	writeJSON(w, http.StatusOK, s.vpnStatusBody(r.Context()))
}

// vpnHTTPKey accepts a pre-registered WireGuard key. The account flow is the
// normal path; this exists so a config downloaded from the Mullvad website (or a
// device.json from the official app) can be used without the account number.
func (s *Server) vpnHTTPKey(w http.ResponseWriter, r *http.Request) {
	if !s.vpnReady(w) {
		return
	}
	var req struct {
		PrivateKey string `json:"private_key"`
		Address    string `json:"address"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return
	}
	key := strings.TrimSpace(req.PrivateKey)
	if key == "" {
		writeErr(w, http.StatusBadRequest, "private_key is required")
		return
	}
	if len(key) != 44 || !strings.HasSuffix(key, "=") {
		writeErr(w, http.StatusBadRequest, "a WireGuard private key is 44 base64 characters ending in '='")
		return
	}
	addr := strings.TrimSpace(req.Address)
	if addr == "" {
		addr = "10.64.0.2/32"
	}
	if _, _, err := net.ParseCIDR(addr); err != nil {
		writeErr(w, http.StatusBadRequest, "address must be a CIDR such as 10.64.0.2/32")
		return
	}
	if err := s.vpn.secrets.SetPrivateKey(key); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.m.pg.SetSetting(db.SettingVPNTunnelAddress, addr); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// A pasted key has no device record we can manage, so drop any stale id: it
	// would otherwise be deleted (and fail) on the next rotate.
	_ = s.m.pg.SetSetting(db.SettingVPNDeviceID, "")
	s.invalidateMullvadToken()
	s.auditWrite(&db.AuditEntry{Channel: "vpn", Action: "vpn.key", Outcome: "ok"})
	writeJSON(w, http.StatusOK, s.vpnStatusBody(r.Context()))
}

func (s *Server) vpnHTTPConnect(w http.ResponseWriter, r *http.Request) {
	if !s.vpnReady(w) {
		return
	}
	var req struct {
		Country string `json:"country"`
		Mode    string `json:"mode"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<13)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return
	}
	if req.Mode == "" {
		req.Mode = "vpn"
	}
	country, err := s.vpnCanonicalCountry(r.Context(), req.Country)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.vpnStartJob("connect", country, func(ctx context.Context) (*vpnStatusBody, error) {
		return s.vpnConnect(ctx, country, req.Mode)
	}); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, s.vpnJobSnapshot())
}

func (s *Server) vpnHTTPDisconnect(w http.ResponseWriter, r *http.Request) {
	if !s.vpnReady(w) {
		return
	}
	if err := s.vpnStartJob("disconnect", "", func(ctx context.Context) (*vpnStatusBody, error) {
		return s.vpnDisconnect(ctx)
	}); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, s.vpnJobSnapshot())
}

func (s *Server) vpnHTTPCountry(w http.ResponseWriter, r *http.Request) {
	if !s.vpnReady(w) {
		return
	}
	var req struct {
		Country string `json:"country"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<13)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return
	}
	country, err := s.vpnCanonicalCountry(r.Context(), req.Country)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if country == "" {
		writeErr(w, http.StatusBadRequest, "country is required")
		return
	}
	if !s.vpnContainerState(r.Context()).Exists {
		writeErr(w, http.StatusConflict, "the tunnel is not connected; connect first, then switch country")
		return
	}
	if err := s.vpnStartJob("country", country, func(ctx context.Context) (*vpnStatusBody, error) {
		return s.vpnSwitchCountry(ctx, country)
	}); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, s.vpnJobSnapshot())
}

// vpnHTTPMode switches between "everything through the tunnel" and "per-target
// rules" without recreating the container — the router config changes, the
// WireGuard session does not.
func (s *Server) vpnHTTPMode(w http.ResponseWriter, r *http.Request) {
	if !s.vpnReady(w) {
		return
	}
	var req struct {
		Mode string `json:"mode"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<13)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return
	}
	if req.Mode != "vpn" && req.Mode != "rules" {
		writeErr(w, http.StatusBadRequest, "mode must be vpn or rules")
		return
	}
	if err := s.vpnSetMode(r.Context(), req.Mode); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.vpnStatusBody(r.Context()))
}

func (s *Server) vpnHTTPGetRules(w http.ResponseWriter, r *http.Request) {
	if !s.vpnReady(w) {
		return
	}
	rules, err := s.vpnRules()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	mode, _, _ := s.m.pg.GetSetting(db.SettingVPNMode)
	writeJSON(w, http.StatusOK, map[string]any{"rules": rules, "mode": mode})
}

func (s *Server) vpnHTTPPutRules(w http.ResponseWriter, r *http.Request) {
	if !s.vpnReady(w) {
		return
	}
	var req struct {
		Rules []vpnRule `json:"rules"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<18)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return
	}
	rules, err := normalizeVPNRules(req.Rules)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	raw, _ := json.Marshal(rules)
	if err := s.m.pg.SetSetting(db.SettingVPNRules, string(raw)); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Apply immediately when the router is up. A failure here is reported, not
	// swallowed: a rule the operator believes is active must not silently not be.
	mode, _, _ := s.m.pg.GetSetting(db.SettingVPNMode)
	if mode == "vpn" || mode == "rules" {
		if err := s.writeVPNRouterConfig(mode, rules); err != nil {
			writeErr(w, http.StatusInternalServerError, "rules saved but the router did not reload: "+err.Error())
			return
		}
	}
	s.auditWrite(&db.AuditEntry{Channel: "vpn", Action: "vpn.rules", Outcome: "ok",
		Detail: auditDetail(map[string]any{"count": len(rules)})})
	writeJSON(w, http.StatusOK, map[string]any{"rules": rules, "mode": mode})
}

// normalizeVPNRules validates and canonicalises a rule list. Domain suffixes are
// lowercased and stripped of scheme/path/leading dot; CIDRs must parse. Unknown
// egress values are rejected rather than defaulted: a rule that quietly means the
// opposite of what was typed is worse than an error.
func normalizeVPNRules(in []vpnRule) ([]vpnRule, error) {
	if len(in) > 200 {
		return nil, errors.New("too many rules (max 200)")
	}
	out := make([]vpnRule, 0, len(in))
	for i, r := range in {
		switch r.Egress {
		case "vpn", "direct":
		default:
			return nil, fmt.Errorf("rule %d: egress must be vpn or direct", i+1)
		}
		var domains []string
		for _, d := range r.DomainSuffix {
			d = strings.ToLower(strings.TrimSpace(d))
			d = strings.TrimPrefix(d, "*")
			d = strings.TrimPrefix(d, ".")
			if d == "" {
				continue
			}
			if strings.ContainsAny(d, "/ @\t\n") {
				return nil, fmt.Errorf("rule %d: %q is not a domain suffix", i+1, d)
			}
			domains = append(domains, d)
		}
		var cidrs []string
		for _, c := range r.IPCIDR {
			c = strings.TrimSpace(c)
			if c == "" {
				continue
			}
			if _, _, err := net.ParseCIDR(c); err != nil {
				return nil, fmt.Errorf("rule %d: %q is not a CIDR", i+1, c)
			}
			cidrs = append(cidrs, c)
		}
		if len(domains) == 0 && len(cidrs) == 0 {
			return nil, fmt.Errorf("rule %d: needs at least one domain_suffix or ip_cidr", i+1)
		}
		out = append(out, vpnRule{Egress: r.Egress, DomainSuffix: domains, IPCIDR: cidrs,
			Note: strings.TrimSpace(r.Note)})
	}
	return out, nil
}

func (s *Server) vpnHTTPBrowserEgress(w http.ResponseWriter, r *http.Request) {
	if !s.vpnReady(w) {
		return
	}
	var req struct {
		Mode string `json:"mode"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<12)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return
	}
	if err := s.setBrowserEgress(req.Mode); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.vpnStatusBody(r.Context()))
}

// vpnHTTPProbe measures an egress path without changing any state. It is how an
// operator answers "is this proxy really Mullvad?" for a proxy they already run —
// the Sentinel setup in particular, whose sing-box listeners predate CHIMERA.
func (s *Server) vpnHTTPProbe(w http.ResponseWriter, r *http.Request) {
	if !s.vpnReady(w) {
		return
	}
	var req struct {
		Proxy string `json:"proxy"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<12)).Decode(&req)
	proxy := strings.TrimSpace(req.Proxy)
	if proxy == "" {
		mode, _, _ := s.m.pg.GetSetting(db.SettingVPNMode)
		if mode == "off" || mode == "" {
			writeErr(w, http.StatusBadRequest, "no proxy given and the VPN is not connected")
			return
		}
		proxy = vpnProxyURL(mode)
	}
	if !strings.Contains(proxy, "://") {
		proxy = "http://" + proxy
	}
	if _, err := url.Parse(proxy); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// A probe is an explicit measurement, so it bypasses the status cache.
	s.vpn.probeMu.Lock()
	s.vpn.probe, s.vpn.probeAt, s.vpn.probeURL = nil, time.Time{}, ""
	s.vpn.probeMu.Unlock()
	writeJSON(w, http.StatusOK, probeEgress(proxy))
}
