package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/rand"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"kestrel/db"
	"kestrel/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

// Adaptive exit rotation. The tunnel is only useful while the exit is not burned:
// an edge that has seen the address answer with a challenge or a rate limit will
// keep doing so, and re-engineering every request is both slower and noisier than
// moving to a fresh exit. Two paths drive it:
//
//   - automatic: the traffic proxy reports edge block signals; three for one host
//     inside five minutes (with a cooldown and an hourly budget) start a rotation;
//   - explicit: the vpn_rotate tool / POST /api/vpn/rotate, for an agent that can
//     see a block the proxy could not classify.
//
// Rotation recreates the gluetun container in a different country and keeps the
// WireGuard key/device, so it costs 20-40 s and no account device slot. Nothing on
// the host is re-routed; only the tunnel's exit changes.

// vpnRotationEntry is one rotation in the history (newest first, capped).
type vpnRotationEntry struct {
	At     string `json:"at"`
	From   string `json:"from,omitempty"`
	To     string `json:"to"`
	IP     string `json:"ip,omitempty"`
	Server string `json:"server,omitempty"`
	Reason string `json:"reason,omitempty"`
	Actor  string `json:"actor,omitempty"` // auto | agent | operator
	Host   string `json:"host,omitempty"`  // the target that drew the block (auto only)
	OK     bool   `json:"ok"`
	Error  string `json:"error,omitempty"`
}

// vpnRotationStatus is what the settings card renders.
type vpnRotationStatus struct {
	Auto            bool               `json:"auto"`
	CooldownSeconds int                `json:"cooldown_seconds"`
	MaxPerHour      int                `json:"max_per_hour"`
	LastAt          string             `json:"last_at,omitempty"`
	CountLastHour   int                `json:"count_last_hour"`
	Recent          []vpnRotationEntry `json:"recent,omitempty"`
	BlockedHosts    map[string]int     `json:"blocked_hosts,omitempty"` // host -> signals in the window
}

// vpnRotatePool is the set of countries a rotation may pick from. It deliberately
// stays small and boring: every entry has Mullvad relays and a working WireGuard
// endpoint, so a rotation cannot fail just because the country was exotic.
// Names here must be exactly what the Mullvad relay API and gluetun accept as
// SERVER_COUNTRIES ("USA", not "United States"). A wrong spelling does not just
// fail the rotation: gluetun exits, restarts in a loop and the tunnel stays down.
var vpnRotatePool = []string{
	"Sweden", "Netherlands", "Germany", "Switzerland", "Norway",
	"Finland", "Denmark", "Romania", "Canada", "USA",
	"France", "Austria", "Czech Republic", "Poland",
}

// vpnCountryAliases maps the names a person or a model tends to type onto the
// canonical name the relay API uses.
var vpnCountryAliases = map[string]string{
	"united states":            "USA",
	"united states of america": "USA",
	"us":                       "USA",
	"america":                  "USA",
	"united kingdom":           "UK",
	"great britain":            "UK",
	"england":                  "UK",
	"gb":                       "UK",
	"czechia":                  "Czech Republic",
	"holland":                  "Netherlands",
	"turkiye":                  "Turkey",
	"türkiye":                  "Turkey",
}

const (
	vpnRotateWindow    = 5 * time.Minute // block-signal window per host
	vpnRotateThreshold = 3               // signals that mark an exit as burned
	vpnRotateLogCap    = 20
	vpnDefaultCooldown = 600 // seconds
	vpnDefaultMaxPerHr = 6
)

func vpnIntSetting(pg *db.DB, key string, def int) int {
	v, _, _ := pg.GetSetting(key)
	if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
		return n
	}
	return def
}

func vpnBoolSetting(pg *db.DB, key string, def bool) bool {
	v, ok, _ := pg.GetSetting(key)
	if !ok || strings.TrimSpace(v) == "" {
		return def
	}
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "on", "yes":
		return true
	case "0", "false", "off", "no":
		return false
	}
	return def
}

// vpnRotationLog reads the persisted history (newest first).
func (s *Server) vpnRotationLog() []vpnRotationEntry {
	raw, _, _ := s.m.pg.GetSetting(db.SettingVPNRotateLog)
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []vpnRotationEntry
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil
	}
	return out
}

// vpnAppendRotation prepends an entry and caps the history.
func (s *Server) vpnAppendRotation(e vpnRotationEntry) {
	logEntries := append([]vpnRotationEntry{e}, s.vpnRotationLog()...)
	if len(logEntries) > vpnRotateLogCap {
		logEntries = logEntries[:vpnRotateLogCap]
	}
	raw, _ := json.Marshal(logEntries)
	if err := s.m.pg.SetSetting(db.SettingVPNRotateLog, string(raw)); err != nil {
		log.Printf("[vpn] failed to persist rotation history: %v", err)
	}
}

// vpnRotateCountLastHour counts rotation ATTEMPTS in the last rolling hour, not
// just the successful ones. A failing rotation still recreates the container and
// still costs the account a handshake, so excluding failures from the budget lets
// a burned exit retry forever — the exact loop the budget exists to stop.
func (s *Server) vpnRotateCountLastHour() int {
	return countRotationAttempts(s.vpnRotationLog(), time.Now().Add(-time.Hour))
}

// countRotationAttempts counts entries at or after cutoff, successes included and
// failures included (see the budget note above).
func countRotationAttempts(entries []vpnRotationEntry, cutoff time.Time) int {
	n := 0
	for _, e := range entries {
		if t, err := time.Parse(time.RFC3339, e.At); err == nil && t.After(cutoff) {
			n++
		}
	}
	return n
}

// vpnLastAttempt is the newest rotation attempt, successful or not. The automatic
// cooldown runs from the attempt: waiting only on success means a rotation that
// keeps failing fires again on the very next block signal.
func (s *Server) vpnLastAttempt() time.Time {
	return newestAttempt(s.vpnRotationLog())
}

// newestAttempt returns the newest entry's time (the log is newest-first).
func newestAttempt(entries []vpnRotationEntry) time.Time {
	for _, e := range entries {
		if t, err := time.Parse(time.RFC3339, e.At); err == nil {
			return t
		}
	}
	return time.Time{}
}

// vpnLastRotation is the newest successful rotation time (zero = never); the
// card shows it, while the cooldown uses vpnLastAttempt.
func (s *Server) vpnLastRotation() time.Time {
	for _, e := range s.vpnRotationLog() {
		if !e.OK {
			continue
		}
		if t, err := time.Parse(time.RFC3339, e.At); err == nil {
			return t
		}
	}
	return time.Time{}
}

// vpnRotationStatusBody assembles the card's rotation block.
func (s *Server) vpnRotationStatusBody() *vpnRotationStatus {
	st := &vpnRotationStatus{
		Auto:            vpnBoolSetting(s.m.pg, db.SettingVPNAutoRotate, true),
		CooldownSeconds: vpnIntSetting(s.m.pg, db.SettingVPNRotateCooldown, vpnDefaultCooldown),
		MaxPerHour:      vpnIntSetting(s.m.pg, db.SettingVPNRotateMaxHour, vpnDefaultMaxPerHr),
		CountLastHour:   s.vpnRotateCountLastHour(),
		Recent:          s.vpnRotationLog(),
	}
	if last := s.vpnLastRotation(); !last.IsZero() {
		st.LastAt = last.UTC().Format(time.RFC3339)
	}
	if s.vpn != nil {
		s.vpn.mu.Lock()
		if len(s.vpn.blockSeen) > 0 {
			st.BlockedHosts = make(map[string]int, len(s.vpn.blockSeen))
			for h, ts := range s.vpn.blockSeen {
				if n := countRecent(ts, time.Now().Add(-vpnRotateWindow)); n > 0 {
					st.BlockedHosts[h] = n
				}
			}
		}
		s.vpn.mu.Unlock()
	}
	return st
}

func countRecent(ts []time.Time, cutoff time.Time) int {
	n := 0
	for _, t := range ts {
		if t.After(cutoff) {
			n++
		}
	}
	return n
}

// vpnRotateGate decides whether a rotation may start. Automatic rotations respect
// the cooldown; explicit ones (agent/operator) do not, because the operator asked.
// Both respect the hourly budget, which is what protects the account and keeps a
// noisy target from turning into a rotation loop.
func (s *Server) vpnRotateGate(auto bool) (bool, string) {
	if s.vpn == nil {
		return false, "the VPN subsystem is unavailable"
	}
	mode, _, _ := s.m.pg.GetSetting(db.SettingVPNMode)
	if mode != "vpn" && mode != "rules" {
		return false, "the tunnel is not connected"
	}
	max := vpnIntSetting(s.m.pg, db.SettingVPNRotateMaxHour, vpnDefaultMaxPerHr)
	if s.vpnRotateCountLastHour() >= max {
		return false, fmt.Sprintf("rotation budget exhausted (%d per hour); keep testing on the current exit or wait", max)
	}
	if auto {
		cd := time.Duration(vpnIntSetting(s.m.pg, db.SettingVPNRotateCooldown, vpnDefaultCooldown)) * time.Second
		if last := s.vpnLastAttempt(); !last.IsZero() {
			if since := time.Since(last); since < cd {
				return false, fmt.Sprintf("cooldown: %s since the last rotation attempt (%s)", since.Round(time.Second), cd)
			}
		}
	}
	return true, ""
}

// vpnNextCountry picks a country different from the current one.
func (s *Server) vpnNextCountry(current string) string {
	cur := strings.ToLower(strings.TrimSpace(current))
	choices := make([]string, 0, len(vpnRotatePool))
	for _, c := range vpnRotatePool {
		if strings.ToLower(c) != cur {
			choices = append(choices, c)
		}
	}
	if len(choices) == 0 {
		return "Sweden"
	}
	return choices[rand.Intn(len(choices))]
}

// auditActorFor maps a rotation actor onto the ledger's actor vocabulary.
func auditActorFor(actor string) string {
	switch {
	case actor == "auto":
		return "system" // the rotation policy, not a person or a model
	case strings.HasPrefix(actor, "agent"):
		return actor // agent:<key>
	default:
		return "operator"
	}
}

// vpnRotate switches the exit and records the outcome. It is the one place a
// rotation happens, shared by the tool, the API and the automatic policy.
func (s *Server) vpnRotate(ctx context.Context, country, reason, actor string) (*vpnStatusBody, error) {
	from, _, _ := s.m.pg.GetSetting(db.SettingVPNCountry)
	auditActor := auditActorFor(actor)
	if strings.TrimSpace(country) == "" {
		country = s.vpnNextCountry(from)
	}
	norm, nerr := s.vpnCanonicalCountry(ctx, country)
	if nerr != nil {
		s.vpnAppendRotation(vpnRotationEntry{
			At: time.Now().UTC().Format(time.RFC3339), From: from, To: country,
			Reason: reason, Actor: actor, OK: false, Error: nerr.Error(),
		})
		s.auditWrite(&db.AuditEntry{Channel: "vpn", Action: "vpn.rotate", Actor: auditActorFor(actor),
			Outcome: "error", Error: nerr.Error(),
			Detail: auditDetail(map[string]any{"from": from, "to": country, "reason": reason, "actor": actor})})
		return nil, nerr
	}
	country = norm
	status, err := s.vpnSwitchCountry(ctx, country)
	if err != nil && strings.TrimSpace(from) != "" && !strings.EqualFold(from, country) && s.vpnContainerState(ctx).Health != "healthy" {
		// A failed switch leaves the container in a restart loop with the bad
		// setting. Put the previous exit back so the task keeps its egress, then
		// report the failure honestly.
		log.Printf("[vpn] rotation to %s failed (%v); restoring %s", country, err, from)
		if _, rerr := s.vpnSwitchCountry(ctx, from); rerr != nil {
			log.Printf("[vpn] rollback to %s failed too: %v", from, rerr)
			// Both exits are unusable, so the platform would otherwise keep a
			// router whose upstream is a half-started container: every request is
			// then accepted and reset instead of passing or failing cleanly. Drop
			// the tunnel and put the previous egress back — a direct connection is
			// recoverable, a poisoned proxy is not.
			if _, derr := s.vpnDisconnect(ctx); derr != nil {
				log.Printf("[vpn] could not clear the failed tunnel: %v", derr)
			}
		}
	}
	entry := vpnRotationEntry{
		At: time.Now().UTC().Format(time.RFC3339), From: from, To: country,
		Reason: reason, Actor: actor, OK: err == nil,
	}
	if err != nil {
		entry.Error = err.Error()
	} else if status != nil {
		if status.Egress != nil {
			entry.IP = status.Egress.IP
		}
		if status.Server != nil {
			entry.Server = status.Server.Hostname
		}
	}
	s.vpnAppendRotation(entry)
	if err != nil {
		s.auditWrite(&db.AuditEntry{Channel: "vpn", Action: "vpn.rotate", Actor: auditActor,
			Outcome: "error", Error: err.Error(),
			Detail: auditDetail(map[string]any{"from": from, "to": country, "reason": reason, "actor": actor})})
		return status, err
	}
	_ = s.m.pg.SetSetting(db.SettingVPNRotateLastAt, strconv.FormatInt(time.Now().Unix(), 10))
	s.auditWrite(&db.AuditEntry{Channel: "vpn", Action: "vpn.rotate", Actor: auditActor, Outcome: "ok",
		Detail: auditDetail(map[string]any{"from": from, "to": country, "ip": entry.IP, "server": entry.Server, "reason": reason, "actor": actor})})
	return status, nil
}

// vpnRotateWait runs a rotation as a job and waits for it. Used by the agent tool
// and the synchronous API path: the caller gets the new egress, not a promise.
func (s *Server) vpnRotateWait(ctx context.Context, country, reason, actor string) (*vpnStatusBody, error) {
	if ok, why := s.vpnRotateGate(false); !ok {
		return nil, errors.New(why)
	}
	if err := s.vpnStartJob("rotate", country, func(jctx context.Context) (*vpnStatusBody, error) {
		return s.vpnRotate(jctx, country, reason, actor)
	}); err != nil {
		return nil, err
	}
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ticker.C:
			j := s.vpnJobSnapshot()
			switch j.State {
			case "done":
				return j.Result, nil
			case "failed":
				return nil, errors.New(j.Error)
			}
		}
	}
}

// vpnCoversHost reports whether target traffic to host currently leaves through
// the tunnel. Private ranges and the tailnet are always direct, so a block signal
// from one of them must not rotate the exit.
func (s *Server) vpnCoversHost(host string) bool {
	mode, _, _ := s.m.pg.GetSetting(db.SettingVPNMode)
	if mode != "vpn" && mode != "rules" {
		return false
	}
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" || h == "localhost" {
		return false
	}
	if ip := net.ParseIP(h); ip != nil {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
			return false
		}
		if ip.To4() != nil && ip.To4()[0] == 100 && ip.To4()[1] >= 64 && ip.To4()[1] <= 127 {
			return false // Tailscale CGNAT range
		}
	}
	if mode == "vpn" {
		return true
	}
	rules, err := s.vpnRules()
	if err != nil {
		return false
	}
	ip := net.ParseIP(h)
	for _, r := range rules {
		if r.Egress != "vpn" {
			continue
		}
		for _, d := range r.DomainSuffix {
			d = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(d)), "*.")
			d = strings.TrimPrefix(d, ".")
			if d != "" && (h == d || strings.HasSuffix(h, "."+d)) {
				return true
			}
		}
		if ip != nil {
			for _, c := range r.IPCIDR {
				if _, n, err := net.ParseCIDR(c); err == nil && n.Contains(ip) {
					return true
				}
			}
		}
	}
	return false
}

// onEgressBlock is the traffic proxy's observer. It counts block signals per host
// and starts an automatic rotation when one host keeps drawing them. Runs on the
// proxy response path, so it only does map work; the rotation itself is a job.
func (s *Server) onEgressBlock(sig traffic.BlockSignal) {
	if s.vpn == nil || sig.Host == "" {
		return
	}
	if !vpnBoolSetting(s.m.pg, db.SettingVPNAutoRotate, true) {
		return
	}
	if !s.vpnCoversHost(sig.Host) {
		return
	}
	now := time.Now()
	cutoff := now.Add(-vpnRotateWindow)

	s.vpn.mu.Lock()
	if s.vpn.blockSeen == nil {
		s.vpn.blockSeen = map[string][]time.Time{}
	}
	kept := s.vpn.blockSeen[sig.Host][:0]
	for _, t := range s.vpn.blockSeen[sig.Host] {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	kept = append(kept, now)
	s.vpn.blockSeen[sig.Host] = kept
	count := len(kept)
	s.vpn.mu.Unlock()

	if count < vpnRotateThreshold {
		return
	}
	ok, why := s.vpnRotateGate(true)
	if !ok {
		log.Printf("[vpn] auto-rotate for %s suppressed: %s", sig.Host, why)
		return
	}
	// Clear the counter before starting: a failed rotation should not fire again on
	// the next response, and a successful one makes the old count irrelevant.
	s.vpn.mu.Lock()
	delete(s.vpn.blockSeen, sig.Host)
	s.vpn.mu.Unlock()

	country := s.vpnNextCountry("")
	reason := fmt.Sprintf("auto: %s on %s (%d signals in %s)", sig.Marker, sig.Host, count, vpnRotateWindow)
	log.Printf("[vpn] auto-rotating exit to %s — %s", country, reason)
	if err := s.vpnStartJob("rotate", country, func(ctx context.Context) (*vpnStatusBody, error) {
		return s.vpnRotate(ctx, country, reason, "auto")
	}); err != nil {
		log.Printf("[vpn] auto-rotate could not start: %v", err)
	}
}

// --- HTTP ---

// vpnHTTPRotate starts an asynchronous rotation (202) — the UI polls /api/vpn/job.
func (s *Server) vpnHTTPRotate(w http.ResponseWriter, r *http.Request) {
	if !s.vpnReady(w) {
		return
	}
	var req struct {
		Country string `json:"country"`
		Reason  string `json:"reason"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14)).Decode(&req)
	if ok, why := s.vpnRotateGate(false); !ok {
		writeErr(w, http.StatusConflict, why)
		return
	}
	country := strings.TrimSpace(req.Country)
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = "operator request"
	}
	if err := s.vpnStartJob("rotate", country, func(ctx context.Context) (*vpnStatusBody, error) {
		return s.vpnRotate(ctx, country, reason, "operator")
	}); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, s.vpnJobSnapshot())
}

// vpnHTTPRotationSettings updates the automatic-rotation policy.
func (s *Server) vpnHTTPRotationSettings(w http.ResponseWriter, r *http.Request) {
	if !s.vpnReady(w) {
		return
	}
	var req struct {
		Auto            *bool `json:"auto"`
		CooldownSeconds *int  `json:"cooldown_seconds"`
		MaxPerHour      *int  `json:"max_per_hour"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return
	}
	if req.Auto != nil {
		v := "0"
		if *req.Auto {
			v = "1"
		}
		if err := s.m.pg.SetSetting(db.SettingVPNAutoRotate, v); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if req.CooldownSeconds != nil {
		n := *req.CooldownSeconds
		if n < 60 {
			n = 60
		}
		if err := s.m.pg.SetSetting(db.SettingVPNRotateCooldown, strconv.Itoa(n)); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if req.MaxPerHour != nil {
		n := *req.MaxPerHour
		if n < 1 {
			n = 1
		}
		if n > 24 {
			n = 24
		}
		if err := s.m.pg.SetSetting(db.SettingVPNRotateMaxHour, strconv.Itoa(n)); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	writeJSON(w, http.StatusOK, s.vpnRotationStatusBody())
}

// --- agent tool ---

// vpnRotateTool lets a worker/planner move the exit when it can see that the
// target is refusing the current address. It waits for the switch, so the agent
// gets the new egress in the same turn instead of guessing whether it worked.
func (s *Server) vpnRotateTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "vpn_rotate",
		Description: "[Egress control] Move the Mullvad exit to a different country when the current exit is blocked or fingerprinted: " +
			"WAF/bot pages (Cloudflare \"Just a moment\"/\"Attention Required\", Akamai/Imperva/DataDome), repeated 403/429/503, captcha walls, or an exit that has been burned for this target. " +
			"Recreates the tunnel in another country (20-40 s, same WireGuard key, no host route changes) and returns the new exit IP/country/server. " +
			"Prefer this over hunting public proxies: a proxy list is out-of-scope noise and usually slower than a fresh Mullvad exit. " +
			"Respects the hourly rotation budget; if it returns a budget/cooldown error, continue on the current exit or change technique instead of retrying.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"country": strParam("optional country to move to (e.g. Sweden); empty = pick a different country from the pool"),
				"reason":  strParam("why the current exit is being abandoned (block page, rate limit, burned IP) — recorded in the rotation history and audit ledger"),
			},
			"required": []any{"reason"},
		},
		ReadOnly:    func(json.RawMessage) bool { return false },
		Permissions: sessionPerm,
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Country string `json:"country"`
				Reason  string `json:"reason"`
			}
			_ = json.Unmarshal(in, &a)
			if s.vpn == nil {
				return actool.Errorf("the VPN subsystem is unavailable; egress cannot be rotated"), nil
			}
			cctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
			defer cancel()
			actor := "agent"
			if tc != nil && tc.AgentID != "" {
				actor = "agent:" + tc.AgentID
			}
			status, err := s.vpnRotateWait(cctx, strings.TrimSpace(a.Country), strings.TrimSpace(a.Reason), actor)
			if err != nil {
				return actool.Errorf("rotation failed: " + err.Error()), nil
			}
			out := map[string]any{"ok": true, "country": status.Country, "mode": status.Mode}
			if status.Egress != nil {
				out["egress_ip"] = status.Egress.IP
				out["egress_city"] = status.Egress.City
				out["mullvad"] = status.Egress.Mullvad
			}
			if status.Server != nil {
				out["server"] = status.Server.Hostname
			}
			return jsonResult(out)
		},
	})
}

// seedVPNTools puts the rotation tool in the catalog (worker + planner by
// default). SeedTool is first-insert only, so an operator edit survives restarts.
func (s *Server) seedVPNTools() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	agents, _ := json.Marshal([]string{"worker", "planner"})
	t := s.vpnRotateTool()
	schema, _ := json.Marshal(t.InputSchema())
	if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, agents); err != nil {
		log.Printf("[tools] seed %s failed: %v", t.Name(), err)
	}
}
