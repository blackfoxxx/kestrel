package server

// LeakRadar, automatic pipeline.
//
// The operator should not have to type a domain, press search, pick a category,
// set a point count and then hand the results to a worker. Once an API key and a
// per-task point budget exist, everything below is automatic:
//
//	derive    which registrable domains this task is actually about
//	          (its own assets first — those are in scope by construction — and the
//	          goal text only as a fallback while a task has no domain assets yet)
//	scan      every category for free, at most once per rescan window per domain
//	unlock    spend the task's remaining budget where the locked hits are, most
//	          hits first, capped by both the per-call cap and the per-task total
//	validate  hand the unlocked accounts to a worker as one intent, which finds
//	          the real sign-in request and calls leakradar_test_account (the
//	          server decrypts the password, sends the login through the task's own
//	          egress, checks the success marker, records the verdict and promotes a
//	          working account to a verified credential)
//
// Three brakes keep this from becoming a liability: the free scan is idempotent
// and time-gated, unlocking is bounded by a per-task total (not just per call),
// and validation attempts are counted at dispatch (default one) because a wrong
// password hammered at a real login page locks accounts and trips alarms.

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"

	"kestrel/db"
)

const (
	settingLeakradarAuto            = "leakradar_auto"
	settingLeakradarAutoUnlock      = "leakradar_auto_unlock"
	settingLeakradarAutoValidate    = "leakradar_auto_validate"
	settingLeakradarAutoTaskBudget  = "leakradar_auto_task_budget"
	settingLeakradarAutoInterval    = "leakradar_auto_interval"
	settingLeakradarAutoRescanHours = "leakradar_auto_rescan_hours"

	defaultLeakradarTaskBudget  = 25
	defaultLeakradarInterval    = 300 // seconds between sweeps
	defaultLeakradarRescanHours = 24

	maxLeakradarAutoDomains       = 6
	maxLeakradarValidationBatch   = 12
	maxLeakradarValidationTries   = 2
	leakradarValidationIntentPfx  = "Test leaked credentials:"
	leakradarAutoStartDelay       = 20 * time.Second
	leakradarAutoIntentPriority   = 7
	leakradarScanRetryAfter       = time.Hour
)

// leakradarAutoPolicy is the automatic pipeline's configuration, read per sweep so
// a settings change applies without a restart.
type leakradarAutoPolicy struct {
	Enabled    bool
	Unlock     bool
	Validate   bool
	TaskBudget int
	Interval   time.Duration
	Rescan     time.Duration
}

func (s *Server) leakradarAutoPolicy() leakradarAutoPolicy {
	p := leakradarAutoPolicy{
		Enabled:    true,
		Unlock:     true,
		Validate:   true,
		TaskBudget: defaultLeakradarTaskBudget,
		Interval:   defaultLeakradarInterval * time.Second,
		Rescan:     defaultLeakradarRescanHours * time.Hour,
	}
	if s.m == nil || s.m.pg == nil {
		return p
	}
	p.Enabled = s.m.pg.GetBool(settingLeakradarAuto, true)
	p.Unlock = s.m.pg.GetBool(settingLeakradarAutoUnlock, true)
	p.Validate = s.m.pg.GetBool(settingLeakradarAutoValidate, true)
	if v, ok, _ := s.m.pg.GetSetting(settingLeakradarAutoTaskBudget); ok {
		if n, err := parseIntLoose(v); err == nil && n >= 0 {
			p.TaskBudget = min(n, maxLeakradarPoints)
		}
	}
	if v, ok, _ := s.m.pg.GetSetting(settingLeakradarAutoInterval); ok {
		if n, err := parseIntLoose(v); err == nil && n >= 60 {
			p.Interval = time.Duration(min(n, 24*3600)) * time.Second
		}
	}
	if v, ok, _ := s.m.pg.GetSetting(settingLeakradarAutoRescanHours); ok {
		if n, err := parseIntLoose(v); err == nil && n >= 1 {
			p.Rescan = time.Duration(min(n, 24*30)) * time.Hour
		}
	}
	return p
}

func parseIntLoose(raw string) (int, error) {
	var n int
	_, err := fmt.Sscanf(strings.TrimSpace(raw), "%d", &n)
	return n, err
}

// leakradarSweepMu makes a sweep single-flight: the ticker and the manual "run
// now" button must never double-spend a budget between them.
var leakradarSweepMu sync.Mutex

// runLeakradarAuto is the background loop, started once from New. It re-reads the
// interval every tick, so shortening it in Settings takes effect immediately.
func (s *Server) runLeakradarAuto(ctx context.Context) {
	delay := leakradarAutoStartDelay
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		s.sweepLeakradarAuto(ctx)
		delay = s.leakradarAutoPolicy().Interval
		if delay <= 0 {
			delay = defaultLeakradarInterval * time.Second
		}
	}
}

// leakradarTaskKickoff is the recon-phase entry point: it sweeps ONE task the
// moment it starts, and again (debounced) whenever its graph changes, so a domain
// discovered mid-recon is searched within seconds instead of at the next tick.
//
// This is what makes the feature part of recon rather than a background chore:
// the task's goal already names the target, so the leak picture exists before the
// planner's first round, and every new domain a worker finds is scanned as soon as
// it lands.
func (s *Server) leakradarTaskKickoff(t *Task) {
	if s.m == nil || s.m.pg == nil || t == nil || s.noBackgroundRuntimes {
		return
	}
	p := s.leakradarPolicy()
	if !p.Enabled || !p.KeySet {
		return
	}
	a := s.leakradarAutoPolicy()
	if !a.Enabled || !leakradarTaskLive(t) {
		return
	}
	// Blocking rather than try-lock: a kickoff that silently lost the race would
	// make "immediate" a lie. The sweep is short and this runs on its own goroutine.
	leakradarSweepMu.Lock()
	defer leakradarSweepMu.Unlock()
	parent := s.ctx
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Minute)
	defer cancel()
	s.sweepLeakradarTask(ctx, t, s.leakradarClientFor(p), p, a)
}

// sweepLeakradarAuto is one full pass over every live task. It is safe to call
// from anywhere: it is a no-op without a key, without the switch, or while
// another sweep is running.
func (s *Server) sweepLeakradarAuto(ctx context.Context) {
	if s.m == nil || s.m.pg == nil {
		return
	}
	p := s.leakradarPolicy()
	if !p.Enabled || !p.KeySet {
		return
	}
	a := s.leakradarAutoPolicy()
	if !a.Enabled {
		return
	}
	if !leakradarSweepMu.TryLock() {
		return
	}
	defer leakradarSweepMu.Unlock()
	s.leakradarSweptAt.Store(time.Now().Unix())

	c := s.leakradarClientFor(p)
	for _, t := range s.m.List() {
		if ctx.Err() != nil {
			return
		}
		if !leakradarTaskLive(t) {
			continue
		}
		s.sweepLeakradarTask(ctx, t, c, p, a)
	}
}

// leakradarTaskAlive re-checks the live task registry. Every write in a sweep is
// preceded by this: the kickoff runs on its own goroutine, so the operator can
// delete the task at any point, and a row written for a dead task is a row nothing
// can ever show again.
func (s *Server) leakradarTaskAlive(t *Task) bool {
	if s == nil || s.m == nil || t == nil {
		return false
	}
	_, ok := s.m.Task(t.ID)
	return ok
}

// leakradarTaskLive decides whether a task should be swept. A paused task must
// not spend points, and a queued or finished one has no workers to validate
// anything, so both are skipped.
func leakradarTaskLive(t *Task) bool {
	if t == nil || t.Store == nil {
		return false
	}
	st := t.lifecycleSnapshot()
	if st.Paused || st.Queued {
		return false
	}
	return !isTerminalStatus(st.Status)
}

func (s *Server) sweepLeakradarTask(ctx context.Context, t *Task, c *leakradarClient, p leakradarPolicy, a leakradarAutoPolicy) {
	taskID := atoiDefaultInt64(t.ID)
	if taskID <= 0 || t.ExpID <= 0 {
		return
	}
	// A kickoff runs on its own goroutine, so the task may have been deleted while
	// this sweep was waiting for the lock. Writing rows for a dead task would leave
	// orphans nothing can ever show.
	if !s.leakradarTaskAlive(t) {
		return
	}
	store := db.NewLeakedAccountStore(s.m.pg)
	domains := s.leakradarTaskDomains(t, taskID)
	for _, d := range domains {
		if ctx.Err() != nil {
			return
		}
		if err := store.WatchLeakDomain(ctx, taskID, t.ExpID, d.domain, d.source); err != nil {
			log.Printf("[leakradar] task %s: watch %s: %v", t.ID, d.domain, err)
			continue
		}
	}
	watched, err := store.ListLeakDomains(ctx, t.ExpID)
	if err != nil {
		log.Printf("[leakradar] task %s: list watched domains: %v", t.ID, err)
		return
	}
	for _, d := range watched {
		if ctx.Err() != nil || !s.leakradarTaskAlive(t) {
			return
		}
		if !d.Enabled {
			continue // the operator dropped this domain; do not spend anything on it
		}
		s.leakradarAutoScan(ctx, t, store, c, p, a, d)
		if a.Unlock {
			s.leakradarAutoUnlock(ctx, t, store, c, p, a, d)
		}
	}
	if a.Validate {
		s.leakradarQueueValidation(ctx, t, store)
	}
}

// leakradarAutoScan runs the free search, at most once per rescan window.
func (s *Server) leakradarAutoScan(ctx context.Context, t *Task, store *db.LeakedAccountStore, c *leakradarClient, p leakradarPolicy, a leakradarAutoPolicy, d *db.LeakDomain) {
	if d.LastScanAt != nil && time.Since(*d.LastScanAt) < a.Rescan {
		return
	}
	total := 0
	var scanErr string
	for _, leakType := range []string{db.LeakTypeEmployees, db.LeakTypeCustomers, db.LeakTypeThirdParty} {
		if ctx.Err() != nil {
			return
		}
		page, err := s.leakradarSearch(ctx, c, d.Domain, leakType, 1, p.PageSize)
		if err != nil {
			scanErr = err.Error()
			log.Printf("[leakradar] task %s: scan %s/%s: %v", t.ID, d.Domain, leakType, err)
			break
		}
		rows := leakRowsFromPage(d.Domain, leakType, page)
		if _, err := store.UpsertLeakedAccounts(ctx, d.TaskID, t.ExpID, rows); err != nil {
			if !s.leakradarTaskAlive(t) {
				// The operator deleted the task while this sweep was in flight. The
				// foreign key rejected the row; there is nothing left to report.
				log.Printf("[leakradar] task %s: deleted mid-sweep; abandoning the scan", t.ID)
				return
			}
			scanErr = err.Error()
			log.Printf("[leakradar] task %s: store %s/%s: %v", t.ID, d.Domain, leakType, err)
			break
		}
		total += page.Total
	}
	// A failed scan is retried after an hour, not after the full rescan window: a
	// transient 429 or network blip must not cost a day of coverage. It is still
	// far longer than the sweep interval, so a broken endpoint is not hammered.
	scannedAt := time.Now()
	if scanErr != "" {
		retry := min(leakradarScanRetryAfter, a.Rescan)
		scannedAt = time.Now().Add(-(a.Rescan - retry))
	}
	if err := store.RecordLeakDomainScan(ctx, t.ExpID, d.Domain, total, scanErr, scannedAt); err != nil {
		log.Printf("[leakradar] task %s: record scan %s: %v", t.ID, d.Domain, err)
	}
	outcome := "ok"
	if scanErr != "" {
		outcome = "error"
	}
	s.auditWrite(&db.AuditEntry{
		Channel: auditChannelTask, Action: "leakradar.auto.scan", Actor: "system",
		TaskID: d.TaskID, Target: d.Domain, Outcome: outcome,
		Detail: json.RawMessage(fmt.Sprintf(`{"hits":%d,"error":%q}`, total, preview(scanErr, 200))),
	})
}

// leakradarAutoUnlock spends what is left of the task's budget, most hits first.
// The per-task total is the real cap: a task cannot drift past it by sweeping
// repeatedly, and a per-call cap alone would allow exactly that.
func (s *Server) leakradarAutoUnlock(ctx context.Context, t *Task, store *db.LeakedAccountStore, c *leakradarClient, p leakradarPolicy, a leakradarAutoPolicy, d *db.LeakDomain) {
	if p.MaxPoints <= 0 || a.TaskBudget <= 0 {
		return
	}
	spent, err := store.TaskLeakPoints(ctx, t.ExpID)
	if err != nil {
		log.Printf("[leakradar] task %s: points: %v", t.ID, err)
		return
	}
	remaining := a.TaskBudget - spent
	if remaining <= 0 {
		return
	}
	locked, err := store.LockedCountsByType(ctx, t.ExpID, d.Domain)
	if err != nil || len(locked) == 0 {
		return
	}
	type bucket struct {
		leakType string
		n        int
	}
	buckets := make([]bucket, 0, len(locked))
	for lt, n := range locked {
		buckets = append(buckets, bucket{lt, n})
	}
	// Most hits first; employees win ties because a working corporate address is
	// the most useful thing a leak corpus can hand an engagement.
	sort.Slice(buckets, func(i, j int) bool {
		if buckets[i].n != buckets[j].n {
			return buckets[i].n > buckets[j].n
		}
		return leakTypeRank(buckets[i].leakType) < leakTypeRank(buckets[j].leakType)
	})
	totalUnlocked := 0
	for _, b := range buckets {
		if ctx.Err() != nil {
			return
		}
		budget := min(p.MaxPoints, remaining)
		if budget <= 0 {
			break
		}
		n, err := s.applyLeakUnlock(ctx, t, c, d.Domain, b.leakType, budget)
		if err != nil {
			if !s.leakradarTaskAlive(t) {
				log.Printf("[leakradar] task %s: deleted mid-sweep; abandoning the unlock", t.ID)
				return
			}
			log.Printf("[leakradar] task %s: auto unlock %s/%s: %v", t.ID, d.Domain, b.leakType, err)
			s.auditWrite(&db.AuditEntry{
				Channel: auditChannelTask, Action: "leakradar.auto.unlock", Actor: "system",
				TaskID: d.TaskID, Target: d.Domain, Outcome: "error",
				Detail: json.RawMessage(fmt.Sprintf(`{"leak_type":%q,"error":%q}`, b.leakType, preview(err.Error(), 200))),
			})
			continue
		}
		totalUnlocked += n
		remaining -= n
	}
	if totalUnlocked > 0 {
		s.auditWrite(&db.AuditEntry{
			Channel: auditChannelTask, Action: "leakradar.auto.unlock", Actor: "system",
			TaskID: d.TaskID, Target: d.Domain, Outcome: "ok",
			Detail: json.RawMessage(fmt.Sprintf(`{"unlocked":%d,"spent":%d,"task_budget":%d}`, totalUnlocked, totalUnlocked, a.TaskBudget)),
		})
	}
}

// leakTypeRank orders categories for equal hit counts.
func leakTypeRank(leakType string) int {
	switch leakType {
	case db.LeakTypeEmployees:
		return 0
	case db.LeakTypeCustomers:
		return 1
	case db.LeakTypeThirdParty:
		return 2
	}
	return 3
}

// leakradarQueueValidation turns "unlocked but never tried" into one worker
// direction. One intent per task at a time, and each account is charged an attempt
// when it is dispatched, so a worker that fails silently cannot cause an endless
// re-test loop against a real login page.
func (s *Server) leakradarQueueValidation(ctx context.Context, t *Task, store *db.LeakedAccountStore) {
	if !s.leakradarTaskAlive(t) {
		return
	}
	open, err := store.HasOpenValidationIntent(ctx, t.ExpID, leakradarValidationIntentPfx)
	if err != nil {
		log.Printf("[leakradar] task %s: validation dedup: %v", t.ID, err)
		return
	}
	if open {
		return
	}
	rows, err := store.LeakedAccountsForValidation(ctx, t.ExpID, maxLeakradarValidationTries, maxLeakradarValidationBatch)
	if err != nil || len(rows) == 0 {
		return
	}
	ids := make([]int64, 0, len(rows))
	names := make([]string, 0, len(rows))
	domains := map[string]struct{}{}
	for _, r := range rows {
		ids = append(ids, r.ID)
		names = append(names, fmt.Sprintf("#%d %s", r.ID, r.Email))
		domains[r.Domain] = struct{}{}
	}
	domList := make([]string, 0, len(domains))
	for d := range domains {
		domList = append(domList, d)
	}
	sort.Strings(domList)

	summary := fmt.Sprintf("%s %d unlocked leaked account(s) for %s are waiting to be tried: %s. "+
		"Find the target's real sign-in request (GET the login page, read its form/JSON fields) and call leakradar_test_account per account with that endpoint, method, body template using {{username}} and {{password}}, and the success marker — "+
		"the server decrypts the password, sends the login through this task's egress, records the verdict and promotes a working account to a verified credential. "+
		"If the login is JavaScript-only or needs a browser, use leakradar_reveal_account and log in with the browser instead, then leakradar_mark_account. "+
		"One attempt per account: never retry a rejected password, and never brute force.",
		leakradarValidationIntentPfx, len(rows), strings.Join(domList, ", "), strings.Join(names, ", "))

	id, err := t.Store.AddIntent(map[string]any{"summary": summary}, leakradarAutoIntentPriority, nil, "leakradar")
	if err != nil {
		log.Printf("[leakradar] task %s: queue validation intent: %v", t.ID, err)
		return
	}
	if origin, _ := t.Store.OriginFactID(); origin > 0 {
		_ = t.Store.Link(origin, db.RelDerivedFrom, id)
	}
	if err := store.BumpLeakTestAttempts(ctx, ids); err != nil {
		log.Printf("[leakradar] task %s: bump attempts: %v", t.ID, err)
	}
	s.auditWrite(&db.AuditEntry{
		Channel: auditChannelTask, Action: "leakradar.auto.validate", Actor: "system",
		TaskID: atoiDefaultInt64(t.ID), Target: strings.Join(domList, ","), Outcome: "ok",
		Detail: json.RawMessage(fmt.Sprintf(`{"intent_id":%d,"accounts":%d}`, id, len(rows))),
	})
	log.Printf("[leakradar] task %s: queued validation intent #%d for %d account(s)", t.ID, id, len(rows))
}

// --- domain derivation ---

type leakDomainCandidate struct {
	domain string
	source string
	weight int
}

// leakDomainPreview is the serialisable form of a candidate, so an operator can
// see what a sweep would watch before it spends anything.
type leakDomainPreview struct {
	Domain string `json:"domain"`
	Source string `json:"source"`
	Weight int    `json:"weight"`
}

// leakradarTaskDomains answers "which domains is this task actually about".
//
// The goal text wins. A task's goal is the declared scope, and it is the only
// reliable signal: after a day of recon a task's asset list is mostly third-party
// infrastructure (a hosting panel, a CDN, a payment provider), and searching or
// unlocking those would spend points on someone else's data. Assets therefore only
// add weight to a domain the goal already declared.
//
// Assets are used on their own only when the goal declares no domain at all
// (an IP-only or "[targetless]" task). Then a domain must appear on at least two
// distinct assets to count — one stray endpoint is not a target — and shared
// platform suffixes are never treated as a target.
func (s *Server) leakradarTaskDomains(t *Task, taskID int64) []leakDomainCandidate {
	goalWeight := map[string]int{}
	goalSeen := map[string]int{}
	var goalOrder []string
	for i, h := range hostnamesInText(t.Goal) {
		d := registrableLeakDomain(h)
		if d == "" || isSharedPlatformDomain(d) {
			continue
		}
		if _, ok := goalWeight[d]; !ok {
			goalOrder = append(goalOrder, d)
			goalSeen[d] = i
		}
		goalWeight[d]++
	}

	assetWeight := map[string]int{}
	var assetOrder []string
	if s.m != nil && s.m.Assets() != nil {
		if hosts, err := s.m.Assets().HostsByTask(taskID); err == nil {
			for _, h := range hosts {
				d := registrableLeakDomain(h)
				if d == "" || isSharedPlatformDomain(d) {
					continue
				}
				if _, ok := assetWeight[d]; !ok {
					assetOrder = append(assetOrder, d)
				}
				assetWeight[d]++
			}
		}
	}

	out := make([]leakDomainCandidate, 0, len(goalOrder))
	if len(goalOrder) > 0 {
		// A goal is prose: it names the target, but also the tooling and lookup
		// services used against it ("crt.sh", "debug.log"). Keep the strongest
		// declared domain (the target the assets actually belong to) plus any other
		// goal domain the task's own assets corroborate. Precision matters more than
		// recall here: every extra domain is money.
		// Ties break on where the domain first appears in the goal: a goal almost
		// always names its target before the tools it will use.
		sort.SliceStable(goalOrder, func(i, j int) bool {
			wi, wj := 3+assetWeight[goalOrder[i]], 3+assetWeight[goalOrder[j]]
			if wi != wj {
				return wi > wj
			}
			return goalSeen[goalOrder[i]] < goalSeen[goalOrder[j]]
		})
		primary := goalOrder[0]
		for _, d := range goalOrder {
			if d != primary && assetWeight[d] == 0 {
				continue
			}
			out = append(out, leakDomainCandidate{domain: d, source: "goal", weight: 3 + assetWeight[d]})
		}
	} else {
		for _, d := range assetOrder {
			if assetWeight[d] < 2 {
				continue
			}
			out = append(out, leakDomainCandidate{domain: d, source: "asset", weight: assetWeight[d]})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].weight != out[j].weight {
			return out[i].weight > out[j].weight
		}
		return out[i].domain < out[j].domain
	})
	if len(out) > maxLeakradarAutoDomains {
		out = out[:maxLeakradarAutoDomains]
	}
	return out
}

// isSharedPlatformDomain rejects hosting/CDN/PaaS suffixes where every customer
// gets their own registrable domain. Those can appear all over a task's assets
// without ever being the target, and spending points there would buy someone
// else's credentials.
func isSharedPlatformDomain(domain string) bool {
	for _, suffix := range []string{
		"azurestaticapps.net", "azurecontainerapps.io", "azurewebsites.net",
		"cloudfront.net", "amazonaws.com", "googleusercontent.com", "github.io",
		"herokuapp.com", "vercel.app", "netlify.app", "pages.dev", "workers.dev",
		"ngrok.io", "ngrok-free.app", "ts.net", "tailscale.net",
		"wixsite.com", "myshopify.com", "wordpress.com", "blogspot.com",
	} {
		if domain == suffix || strings.HasSuffix(domain, "."+suffix) {
			return true
		}
	}
	return false
}

// registrableLeakDomain reduces a host to its registrable domain (eTLD+1) and
// rejects everything that cannot be a public target: IPs, single labels, internal
// names, and hosts the public suffix list does not recognise.
func registrableLeakDomain(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	host = strings.TrimSuffix(host, ".")
	if host == "" || strings.Contains(host, " ") || strings.Contains(host, "/") {
		return ""
	}
	if strings.HasPrefix(host, "[") { // IPv6 literal
		return ""
	}
	if isIPLiteral(host) {
		return ""
	}
	if !strings.Contains(host, ".") {
		return ""
	}
	for _, suffix := range []string{".local", ".localhost", ".internal", ".intranet", ".lan", ".home.arpa", ".corp", ".test", ".invalid", ".example"} {
		if strings.HasSuffix(host, suffix) {
			return ""
		}
	}
	d, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return ""
	}
	return d
}

func isIPLiteral(host string) bool {
	if host == "" {
		return false
	}
	allDigitsDots := true
	for _, r := range host {
		if r != '.' && (r < '0' || r > '9') {
			allDigitsDots = false
			break
		}
	}
	if allDigitsDots {
		return strings.Count(host, ".") == 3
	}
	return false
}

var hostnameRe = regexp.MustCompile(`(?i)\b((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24}))\b`)

// hostnamesInText pulls host-looking tokens out of free text.
func hostnamesInText(text string) []string {
	matches := hostnameRe.FindAllString(text, 64)
	seen := map[string]struct{}{}
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		m = strings.ToLower(m)
		if _, ok := seen[m]; ok {
			continue
		}
		seen[m] = struct{}{}
		out = append(out, m)
	}
	return out
}
