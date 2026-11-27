package server

// LeakRadar: leaked-credential discovery for a task's target domain.
//
// Why the REST API and not the MCP connector: the MCP server is OAuth-only ("no
// API key to copy"), and this integration needs to persist what was found, unlock
// with an explicit point budget, and let a worker record the verdict of actually
// trying the login. The REST API is the documented, account-scoped path and gives
// exactly that; the key lives in settings and is stored encrypted.
//
// Flow (recon/OSINT phase):
//   leakradar_domain_report   counts per category — free, no points, no unlock
//   leakradar_fetch_accounts  pull masked hits for a category into the task graph
//   leakradar_unlock_accounts unlock up to N records (points, explicit cap)
//   leakradar_accounts        list what the task already has, with verdicts
//   leakradar_mark_account    record valid/invalid after trying the login; a valid
//                             account is promoted into the credential registry
//
// Guardrails: searching is free, unlocking spends the account's points. Unlock is
// refused unless leakradar_unlock_max_points is set (>0) and the request's own max
// is within it, so an agent cannot drain the balance on its own.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"kestrel/agent"
	"kestrel/db"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	settingLeakradarKey       = "leakradar_api_key_enc" // encrypted with the credential key
	settingLeakradarEnabled   = "leakradar_enabled"
	settingLeakradarMaxPoints = "leakradar_unlock_max_points"
	settingLeakradarBaseURL   = "leakradar_base_url"
	settingLeakradarPageSize  = "leakradar_page_size"

	defaultLeakradarBaseURL  = "https://api.leakradar.io"
	defaultLeakradarPageSize = 100
	maxLeakradarPageSize     = 500
	maxLeakradarPoints       = 5000
	leakradarTimeout         = 60 * time.Second
)

// leakradarClient is a thin account-scoped client. One per request is cheap; the
// key is cached by the server and invalidated when settings change.
type leakradarClient struct {
	base string
	key  string
	http *http.Client
}

func newLeakradarClient(base, key string) *leakradarClient {
	base = strings.TrimRight(strings.TrimSpace(base), "/")
	if base == "" {
		base = defaultLeakradarBaseURL
	}
	return &leakradarClient{
		base: base,
		key:  strings.TrimSpace(key),
		http: &http.Client{Timeout: leakradarTimeout},
	}
}

// leakradarError carries the HTTP status so the caller can explain 401/402/429
// instead of surfacing a bare body.
type leakradarError struct {
	Status     int
	RetryAfter string
	Message    string
}

func (e *leakradarError) Error() string {
	switch e.Status {
	case http.StatusUnauthorized:
		return "LeakRadar rejected the API key (401): check the key in Settings → LeakRadar"
	case http.StatusPaymentRequired:
		return "LeakRadar: insufficient points or GB balance for this operation (402): " + e.Message
	case http.StatusTooManyRequests:
		ra := e.RetryAfter
		if ra == "" {
			ra = "a while"
		}
		return fmt.Sprintf("LeakRadar rate limit hit (429): wait %s before retrying, and do not retry in a loop", ra)
	case http.StatusForbidden:
		return "LeakRadar refused the request for this account/plan (403): " + e.Message
	}
	return fmt.Sprintf("LeakRadar HTTP %d: %s", e.Status, e.Message)
}

func (c *leakradarClient) do(ctx context.Context, method, path string, body any, out any) error {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = strings.NewReader(string(b))
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rdr)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.key)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("LeakRadar request failed: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &leakradarError{
			Status:     resp.StatusCode,
			RetryAfter: resp.Header.Get("Retry-After"),
			Message:    strings.TrimSpace(preview(string(raw), 300)),
		}
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("LeakRadar returned an unreadable response: %w (body: %s)", err, preview(string(raw), 200))
	}
	return nil
}

// --- API payloads (only the fields this integration reads) ---

type leakDomainLight struct {
	Employees   int    `json:"employees_compromised"`
	Customers   int    `json:"customers_compromised"`
	ThirdParty  int    `json:"third_parties_compromised"`
	Blacklisted string `json:"blacklisted_value"`
	HasMatches  *bool  `json:"has_matches"`
}

type leakItem struct {
	ID               *string `json:"id"`
	URL              *string `json:"url"`
	Username         *string `json:"username"`
	UsernameMasked   *string `json:"username_masked"`
	Password         *string `json:"password"`
	PasswordStrength int     `json:"password_strength"`
	Unlocked         bool    `json:"unlocked"`
	IsEmail          *bool   `json:"is_email"`
	AddedAt          *string `json:"added_at"`
	Status           *string `json:"status"`
}

type leakPage struct {
	Items            []leakItem `json:"items"`
	Total            int        `json:"total"`
	TotalUnlocked    int        `json:"total_unlocked"`
	Page             int        `json:"page"`
	PageSize         int        `json:"page_size"`
	Blacklisted      string     `json:"blacklisted_value"`
	AutoUnlockPoints *int       `json:"auto_unlock_points_consumed"`
}

type leakUsageMetric struct {
	Used  int `json:"used"`
	Limit int `json:"limit"`
}

// leakUsage is GET /profile/usage. It carries the plan and the daily/lists caps
// but deliberately no point balance — unlocking is priced in points, and the
// balance is on /profile (leakProfile), so the two are fetched together.
type leakUsage struct {
	PlanName      string          `json:"plan_name"`
	IsPaid        bool            `json:"is_paid"`
	Requests      leakUsageMetric `json:"requests_daily"`
	UnlockedLists leakUsageMetric `json:"unlocked_lists"`
}

// leakProfile is GET /profile: the account and its point balance. Points are what
// an unlock spends, so this is the number the operator needs next to the budget.
type leakProfile struct {
	Email              string `json:"email"`
	SubscriptionPoints *int   `json:"subscription_points"`
	ExtraPoints        *int   `json:"extra_points"`
}

// points returns the spendable balance, or -1 when the API did not report it.
func (p leakProfile) points() int {
	if p.SubscriptionPoints == nil && p.ExtraPoints == nil {
		return -1
	}
	n := 0
	if p.SubscriptionPoints != nil {
		n += *p.SubscriptionPoints
	}
	if p.ExtraPoints != nil {
		n += *p.ExtraPoints
	}
	return n
}

// --- settings ---

// leakradarPolicy is the effective configuration, read per call so a settings
// change applies without a restart.
type leakradarPolicy struct {
	Enabled   bool
	KeySet    bool
	Key       string
	BaseURL   string
	MaxPoints int
	PageSize  int
}

func (s *Server) leakradarPolicy() leakradarPolicy {
	p := leakradarPolicy{BaseURL: defaultLeakradarBaseURL, PageSize: defaultLeakradarPageSize}
	if s.m == nil || s.m.pg == nil {
		return p
	}
	p.Enabled = s.m.pg.GetBool(settingLeakradarEnabled, true)
	if v, ok, _ := s.m.pg.GetSetting(settingLeakradarBaseURL); ok && strings.TrimSpace(v) != "" {
		p.BaseURL = strings.TrimSpace(v)
	}
	if v, ok, _ := s.m.pg.GetSetting(settingLeakradarPageSize); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
			p.PageSize = min(n, maxLeakradarPageSize)
		}
	}
	if v, ok, _ := s.m.pg.GetSetting(settingLeakradarMaxPoints); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 0 {
			p.MaxPoints = min(n, maxLeakradarPoints)
		}
	}
	if enc, ok, _ := s.m.pg.GetSetting(settingLeakradarKey); ok && enc != "" && s.credStore != nil {
		if plain, err := s.credStore.DecryptSecret(enc); err == nil && plain != "" {
			p.Key, p.KeySet = plain, true
		}
	}
	return p
}

func (s *Server) leakradarClientFor(p leakradarPolicy) *leakradarClient {
	return newLeakradarClient(p.BaseURL, p.Key)
}

// saveLeakradarKey encrypts and stores the API key; an empty string clears it.
func (s *Server) saveLeakradarKey(key string) error {
	key = strings.TrimSpace(key)
	if key == "" {
		return s.m.pg.SetSetting(settingLeakradarKey, "")
	}
	if s.credStore == nil {
		return fmt.Errorf("credential key is not initialised; cannot store the API key")
	}
	enc, err := s.credStore.EncryptSecret(key)
	if err != nil {
		return err
	}
	return s.m.pg.SetSetting(settingLeakradarKey, enc)
}

// --- tools ---

func (s *Server) leakradarTools() []actool.CoreTool {
	if s.m == nil || s.m.pg == nil {
		return nil
	}
	return []actool.CoreTool{
		s.leakradarDomainReportTool(),
		s.leakradarFetchAccountsTool(),
		s.leakradarUnlockTool(),
		s.leakradarAccountsTool(),
		s.leakradarTestAccountTool(),
		s.leakradarRevealAccountTool(),
		s.leakradarMarkAccountTool(),
	}
}

// seedLeakradarTools writes the catalog rows. Default bindings: the worker (it
// executes recon intents), the solo pentest agent, and the main agent (the
// operator's own chat can pull a report without dispatching an intent).
func (s *Server) seedLeakradarTools() {
	agents, _ := json.Marshal([]string{"worker", "pentest", "mainagent"})
	for _, t := range s.leakradarTools() {
		schema, _ := json.Marshal(t.InputSchema())
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, agents); err != nil {
			log.Printf("[tools] seed %s failed: %v", t.Name(), err)
		}
	}
}

// leakradarReady resolves the client for a tool call and explains a missing key
// instead of failing with a bare 401 later.
func (s *Server) leakradarReady() (*leakradarClient, leakradarPolicy, error) {
	p := s.leakradarPolicy()
	if !p.Enabled {
		return nil, p, fmt.Errorf("LeakRadar is disabled (Settings → LeakRadar → enable it)")
	}
	if !p.KeySet {
		return nil, p, fmt.Errorf("no LeakRadar API key is configured (Settings → LeakRadar); ask the operator to add it")
	}
	return s.leakradarClientFor(p), p, nil
}

func (s *Server) leakradarDomainReportTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "leakradar_domain_report",
		Description: "[Leaked credentials · recon/OSINT] Free exposure overview for a target domain from LeakRadar's leak corpus: how many employee, customer and third-party credentials are exposed. " +
			"Searching costs no points and returns no credentials. Use it early, right after the domain is in scope, to decide whether leaked accounts are worth pulling; " +
			"then leakradar_fetch_accounts to list them and leakradar_unlock_accounts to reveal passwords (that part spends points and needs an explicit budget).",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"domain": strParam("target domain, e.g. example.com (no scheme, no path)"),
			},
			"required": []any{"domain"},
		},
		ReadOnly:    func(json.RawMessage) bool { return true },
		Permissions: sessionPerm,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Domain string `json:"domain"`
			}
			_ = json.Unmarshal(in, &a)
			domain := normalizeLeakDomain(a.Domain)
			if domain == "" {
				return actool.Errorf("domain is required"), nil
			}
			c, _, err := s.leakradarReady()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var light leakDomainLight
			if err := c.do(ctx, http.MethodGet, "/search/domain/"+url.PathEscape(domain)+"?light=true", nil, &light); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out := map[string]any{
				"domain":                domain,
				"employees_compromised": light.Employees,
				"customers_compromised": light.Customers,
				"third_parties":         light.ThirdParty,
				"total":                 light.Employees + light.Customers + light.ThirdParty,
				"note":                  "counts only; no credentials and no points were used. Use leakradar_fetch_accounts to list the accounts.",
			}
			if light.Blacklisted != "" {
				out["blacklisted"] = light.Blacklisted
				out["note"] = "the domain matches one of the account's blacklist rules, so results are suppressed"
			}
			if light.HasMatches != nil {
				out["has_matches"] = *light.HasMatches
			}
			return jsonResult(out)
		},
	})
}

func (s *Server) leakradarFetchAccountsTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "leakradar_fetch_accounts",
		Description: "[Leaked credentials · recon/OSINT] Pull a page of leaked accounts for a target domain from LeakRadar and store them in this task's leaked-account list. " +
			"Credentials stay masked (searching is free) — call leakradar_unlock_accounts to reveal passwords, with a point budget. " +
			"Categories: employees (an address on the domain used on its own sites — the interesting ones for login testing), customers (any address used on the domain's sites), third_parties (an address on the domain used elsewhere). " +
			"After fetching, test the accounts against the target's login and record each verdict with leakradar_mark_account.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"domain":    strParam("target domain, e.g. example.com"),
				"leak_type": strParam("employees | customers | third_parties | all (default employees: accounts that actually belong to the domain)"),
				"limit":     map[string]any{"type": "integer", "description": "max accounts to pull this call (default 100, cap 500)"},
				"page":      map[string]any{"type": "integer", "description": "1-based page (default 1)"},
			},
			"required": []any{"domain"},
		},
		ReadOnly:    func(json.RawMessage) bool { return false },
		Permissions: sessionPerm,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Domain   string `json:"domain"`
				LeakType string `json:"leak_type"`
				Limit    int    `json:"limit"`
				Page     int    `json:"page"`
			}
			_ = json.Unmarshal(in, &a)
			domain := normalizeLeakDomain(a.Domain)
			if domain == "" {
				return actool.Errorf("domain is required"), nil
			}
			leakType := normalizeLeakType(a.LeakType)
			ri := agent.RunInfoFrom(ctx)
			if ri.ExplorationID <= 0 || ri.TaskID <= 0 {
				return actool.Errorf("leaked accounts must be fetched inside a task (they belong to the task's graph)"), nil
			}
			c, p, err := s.leakradarReady()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			limit := a.Limit
			if limit <= 0 {
				limit = p.PageSize
			}
			limit = min(limit, maxLeakradarPageSize)
			page := a.Page
			if page <= 0 {
				page = 1
			}
			q := url.Values{}
			q.Set("page", strconv.Itoa(page))
			q.Set("page_size", strconv.Itoa(limit))
			var lp leakPage
			path := "/search/domain/" + url.PathEscape(domain) + "/" + leakType + "?" + q.Encode()
			if err := c.do(ctx, http.MethodGet, path, nil, &lp); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			rows := make([]db.LeakedAccountInput, 0, len(lp.Items))
			for _, it := range lp.Items {
				email := firstNonEmpty(deref(it.Username), deref(it.UsernameMasked))
				if email == "" {
					continue
				}
				rows = append(rows, db.LeakedAccountInput{
					Domain:         domain,
					Email:          email,
					Username:       deref(it.Username),
					PasswordMasked: maskLeakPassword(deref(it.Password)),
					LeakID:         deref(it.ID),
					LeakType:       leakType,
					SourceURL:      deref(it.URL),
					Unlocked:       it.Unlocked,
				})
			}
			store := db.NewLeakedAccountStore(s.m.pg)
			n, err := store.UpsertLeakedAccounts(ctx, ri.TaskID, ri.ExplorationID, rows)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("fetched %d accounts but failed to store them: %v", len(rows), err)), nil
			}
			stats, _ := store.LeakedDomainSummary(ctx, ri.ExplorationID, domain)
			out := map[string]any{
				"domain":           domain,
				"leak_type":        leakType,
				"page":             lp.Page,
				"page_size":        lp.PageSize,
				"total":            lp.Total,
				"stored":           n,
				"already_unlocked": lp.TotalUnlocked,
				"task_totals":      stats,
				"sample":           leakSample(rows, 10),
				"next":             "unlock to get plaintext passwords (leakradar_unlock_accounts), then test the logins and record verdicts with leakradar_mark_account",
			}
			if lp.Blacklisted != "" {
				out["blacklisted"] = lp.Blacklisted
			}
			return jsonResult(out)
		},
	})
}

func (s *Server) leakradarUnlockTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "leakradar_unlock_accounts",
		Description: "[Leaked credentials · spends points] Unlock up to N leaked records for a domain category on LeakRadar (1 point per newly unlocked record) and store the plaintext passwords encrypted in this task. " +
			"Requires a configured budget (Settings → LeakRadar → max points per unlock); the request's max must be within it. " +
			"Only unlock what you will actually test: unlocks are paid and permanent. Prefer employees for login testing. " +
			"If it returns a 402 the balance is short — stop and tell the operator; do not retry in a loop.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"domain":     strParam("target domain, e.g. example.com"),
				"leak_type":  strParam("employees | customers | third_parties | all"),
				"max_points": map[string]any{"type": "integer", "description": "maximum records to unlock in this call (= points spent). Required, must be > 0 and within the configured budget."},
			},
			"required": []any{"domain", "max_points"},
		},
		ReadOnly:    func(json.RawMessage) bool { return false },
		Permissions: sessionPerm,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Domain    string `json:"domain"`
				LeakType  string `json:"leak_type"`
				MaxPoints int    `json:"max_points"`
			}
			_ = json.Unmarshal(in, &a)
			domain := normalizeLeakDomain(a.Domain)
			if domain == "" {
				return actool.Errorf("domain is required"), nil
			}
			ri := agent.RunInfoFrom(ctx)
			if ri.ExplorationID <= 0 || ri.TaskID <= 0 {
				return actool.Errorf("unlocking must happen inside a task (the unlocked passwords are stored on the task)"), nil
			}
			c, p, err := s.leakradarReady()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if p.MaxPoints <= 0 {
				return actool.Errorf("unlocking is disabled: no point budget is configured (Settings → LeakRadar → max points per unlock). Ask the operator to set one"), nil
			}
			max := a.MaxPoints
			if max <= 0 {
				return actool.Errorf("max_points is required and must be > 0 (it is the spending cap for this call)"), nil
			}
			if max > p.MaxPoints {
				return actool.Errorf(fmt.Sprintf("max_points %d exceeds the configured budget of %d; lower it", max, p.MaxPoints)), nil
			}
			leakType := normalizeLeakType(a.LeakType)
			items, err := s.leakradarUnlock(ctx, c, domain, leakType, max)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			store := db.NewLeakedAccountStore(s.m.pg)
			unlocked := 0
			var realEmails []string
			for _, it := range items {
				email := firstNonEmpty(deref(it.Username), deref(it.UsernameMasked))
				if email == "" || !it.Unlocked {
					continue
				}
				realEmails = append(realEmails, email)
				enc := ""
				if pw := deref(it.Password); pw != "" && s.credStore != nil {
					if e, err := s.credStore.EncryptSecret(pw); err == nil {
						enc = e
					}
				}
				n, err := store.MarkLeakedUnlocked(ctx, ri.ExplorationID, email, leakType, deref(it.ID), enc, 1)
				if err != nil {
					log.Printf("[leakradar] task %d: failed to store unlock for %s: %v", ri.TaskID, email, err)
					continue
				}
				if n == 0 {
					// The row was not in the task's list yet (e.g. unlocking a
					// category before fetching it): insert it now, unlocked.
					_, _ = store.UpsertLeakedAccounts(ctx, ri.TaskID, ri.ExplorationID, []db.LeakedAccountInput{{
						Domain: domain, Email: email, Username: deref(it.Username),
						PasswordMasked: maskLeakPassword(deref(it.Password)), LeakID: deref(it.ID),
						LeakType: leakType, SourceURL: deref(it.URL), Unlocked: true,
						PasswordEnc: enc, PointsSpent: 1,
					}})
				}
				unlocked++
			}
			// The masked search rows this unlock replaced are now duplicates of a real
			// address; drop them so the page lists each account once.
			_, _ = store.DeleteSupersededPlaceholders(ctx, ri.ExplorationID, leakType, realEmails)
			s.auditWrite(&db.AuditEntry{
				Channel: auditChannelTask, Action: "leakradar.unlock", Actor: "agent",
				TaskID: ri.TaskID, Target: domain, Outcome: "ok",
				Detail: json.RawMessage(fmt.Sprintf(`{"leak_type":%q,"requested_max":%d,"unlocked":%d,"points":%d}`, leakType, max, unlocked, unlocked)),
			})
			return jsonResult(map[string]any{
				"domain":        domain,
				"leak_type":     leakType,
				"unlocked":      unlocked,
				"points_spent":  unlocked,
				"requested_max": max,
				"next":          "the plaintext passwords are stored on the task's leaked-account rows; test the login and record the verdict with leakradar_mark_account",
			})
		},
	})
}

func (s *Server) leakradarAccountsTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "leakradar_accounts",
		Description: "[Leaked credentials] List the leaked accounts this task already knows about, with the unlock and login-verdict state (untested | valid | invalid | error). " +
			"Passwords are returned masked even when unlocked — use leakradar_test_account to try a login (the server holds the password) or leakradar_reveal_account for a browser-only login. The point of this tool is to see what still needs testing.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"status": strParam("optional filter: untested | testing | valid | invalid | error"),
				"limit":  map[string]any{"type": "integer", "description": "max rows (default 100, cap 500)"},
			},
		},
		ReadOnly:    func(json.RawMessage) bool { return true },
		Permissions: sessionPerm,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Status string `json:"status"`
				Limit  int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			ri := agent.RunInfoFrom(ctx)
			if ri.ExplorationID <= 0 {
				return actool.Errorf("no task context: leaked accounts belong to a task"), nil
			}
			limit := a.Limit
			if limit <= 0 {
				limit = 100
			}
			limit = min(limit, 500)
			store := db.NewLeakedAccountStore(s.m.pg)
			items, err := store.ListLeakedAccounts(ctx, ri.ExplorationID, strings.TrimSpace(a.Status), limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			stats, _ := store.LeakedStats(ctx, ri.ExplorationID)
			type row struct {
				ID           int64  `json:"id"`
				Email        string `json:"email"`
				LeakType     string `json:"leak_type"`
				Unlocked     bool   `json:"unlocked"`
				Status       string `json:"status"`
				StatusDetail string `json:"status_detail,omitempty"`
			}
			out := make([]row, 0, len(items))
			for _, it := range items {
				out = append(out, row{ID: it.ID, Email: it.Email, LeakType: it.LeakType,
					Unlocked: it.Unlocked, Status: it.Status, StatusDetail: preview(it.StatusDetail, 120)})
			}
			return jsonResult(map[string]any{"stats": stats, "accounts": out})
		},
	})
}

func (s *Server) leakradarMarkAccountTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "leakradar_mark_account",
		Description: "[Leaked credentials] Record the verdict after actually trying a leaked account's login against the target: valid (it logged in), invalid (credentials rejected), error (could not test — WAF, captcha, endpoint unknown). " +
			"Evidence is required for valid/invalid: the login endpoint, the response marker that proves success (redirect, session cookie, dashboard string) or the rejection. " +
			"A valid account is automatically promoted into the credential registry as a verified credential, so lateral-movement scoring sees it. " +
			"Never mark valid without a reproduced login.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"account_id": map[string]any{"type": "integer", "description": "leaked-account row id from leakradar_accounts"},
				"status":     strParam("valid | invalid | error"),
				"evidence":   strParam("required: how it was tested and what proved the verdict (endpoint + response marker)"),
			},
			"required": []any{"account_id", "status", "evidence"},
		},
		ReadOnly:    func(json.RawMessage) bool { return false },
		Permissions: sessionPerm,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				AccountID int64  `json:"account_id"`
				Status    string `json:"status"`
				Evidence  string `json:"evidence"`
			}
			_ = json.Unmarshal(in, &a)
			status := strings.ToLower(strings.TrimSpace(a.Status))
			switch status {
			case db.LeakStatusValid, db.LeakStatusInvalid, db.LeakStatusError:
			default:
				return actool.Errorf("status must be valid, invalid or error"), nil
			}
			evidence := strings.TrimSpace(a.Evidence)
			if len(evidence) < 12 {
				return actool.Errorf("evidence is required and must say what proved the verdict (at least a sentence: endpoint + response marker)"), nil
			}
			ri := agent.RunInfoFrom(ctx)
			store := db.NewLeakedAccountStore(s.m.pg)
			acc, err := store.GetLeakedAccount(ctx, a.AccountID)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("leaked account #%d not found: %v", a.AccountID, err)), nil
			}
			if ri.ExplorationID > 0 && acc.ExplorationID != ri.ExplorationID {
				return actool.Errorf(fmt.Sprintf("leaked account #%d belongs to another task", a.AccountID)), nil
			}
			if err := store.SetLeakedStatus(ctx, a.AccountID, status, evidence); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out := map[string]any{"ok": true, "account_id": a.AccountID, "status": status}
			if status == db.LeakStatusValid {
				credID, err := s.promoteLeakedAccount(ctx, acc, evidence)
				if err != nil {
					out["credential_error"] = err.Error()
				} else {
					out["credential_id"] = credID
				}
			}
			s.auditWrite(&db.AuditEntry{
				Channel: auditChannelTask, Action: "leakradar.verdict", Actor: "agent",
				TaskID: acc.TaskID, Target: acc.Domain, Outcome: "ok",
				Detail: json.RawMessage(fmt.Sprintf(`{"account":%q,"status":%q}`, acc.Email, status)),
			})
			return jsonResult(out)
		},
	})
}

// leakradarTestAccountTool is the deterministic validation path: the server holds
// the password, so the password never has to enter the model's context. The agent
// supplies what it can actually discover (the sign-in request and a marker); the
// server performs the login through the task's own egress, decides the verdict from
// the response, records it, and promotes a working account to a verified credential.
func (s *Server) leakradarTestAccountTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "leakradar_test_account",
		Description: "[Leaked credentials · validation] Deterministically test whether an unlocked leaked account still works, without putting the password in the model context: " +
			"the server decrypts it, substitutes {{username}} and {{password}} (also {{email}}, {{basic}} = base64(user:password)) in your request body/headers, sends the request through this task's egress, checks your success marker and records the verdict. " +
			"A valid account is promoted to a verified credential automatically. " +
			"The URL host must be the account's own domain or one of this task's assets — the password is never sent anywhere else. " +
			"One attempt per account by default: repeated failed logins lock accounts and trip alarms, so do not retry a rejected password without a real reason.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"account_id":     map[string]any{"type": "integer", "description": "leaked-account row id from leakradar_accounts"},
				"url":            strParam("absolute http(s) URL of the real sign-in request, e.g. https://app.example.com/api/auth/login"),
				"method":         strParam("POST (default) or GET"),
				"content_type":   strParam("request Content-Type, default application/x-www-form-urlencoded (use application/json for a JSON API)"),
				"body":           strParam("request body template, e.g. {\"username\":\"{{username}}\",\"password\":\"{{password}}\"}"),
				"headers":        map[string]any{"type": "object", "description": "optional extra headers, values may use the same placeholders (e.g. Authorization: Basic {{basic}})"},
				"success_marker": strParam("required: text that appears only after a successful login (dashboard title, session JSON field, account name)"),
				"failure_marker": strParam("optional: text that appears on a rejected login (\"Invalid credentials\")"),
				"allow_retry":    map[string]any{"type": "boolean", "description": "allow a second attempt for this account (default false; the hard cap is 2)"},
			},
			"required": []any{"account_id", "url", "success_marker"},
		},
		ReadOnly:    func(json.RawMessage) bool { return false },
		Permissions: sessionPerm,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				AccountID     int64             `json:"account_id"`
				URL           string            `json:"url"`
				Method        string            `json:"method"`
				ContentType   string            `json:"content_type"`
				Body          string            `json:"body"`
				Headers       map[string]string `json:"headers"`
				SuccessMarker string            `json:"success_marker"`
				FailureMarker string            `json:"failure_marker"`
				AllowRetry    bool              `json:"allow_retry"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.SuccessMarker) == "" {
				return actool.Errorf("success_marker is required: say what proves a successful login, otherwise the verdict is a guess"), nil
			}
			ri := agent.RunInfoFrom(ctx)
			store := db.NewLeakedAccountStore(s.m.pg)
			acc, err := store.GetLeakedAccount(ctx, a.AccountID)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("leaked account #%d not found: %v", a.AccountID, err)), nil
			}
			if ri.ExplorationID > 0 && acc.ExplorationID != ri.ExplorationID {
				return actool.Errorf(fmt.Sprintf("leaked account #%d belongs to another task", a.AccountID)), nil
			}
			if !acc.Unlocked {
				return actool.Errorf("this account is still locked: unlock it first (that spends points)"), nil
			}
			attempts, _ := store.LeakTestAttempts(ctx, acc.ID)
			if attempts >= maxLeakradarValidationTries {
				return actool.Errorf(fmt.Sprintf("account #%d already used its %d attempts; do not keep trying a rejected password — it locks real accounts", acc.ID, attempts)), nil
			}
			if attempts > 0 && !a.AllowRetry {
				return actool.Errorf(fmt.Sprintf("account #%d was already tried once; set allow_retry only if the operator asked for a second attempt", acc.ID)), nil
			}

			u, err := url.Parse(strings.TrimSpace(a.URL))
			if err != nil || u.Host == "" {
				return actool.Errorf("url must be an absolute http(s) URL"), nil
			}
			if u.Scheme != "http" && u.Scheme != "https" {
				return actool.Errorf("url must use http or https"), nil
			}
			host := u.Hostname()
			if !s.leakTestHostAllowed(ctx, acc.Domain, host, acc.TaskID) {
				return actool.Errorf(fmt.Sprintf("refusing to send the credential to %q: it is neither %s nor one of this task's assets. The password may only go to the account's own domain.", host, acc.Domain)), nil
			}

			enc, err := store.LeakedPasswordEnc(ctx, acc.ID)
			if err != nil || enc == "" || s.credStore == nil {
				return actool.Errorf("no stored password for this account"), nil
			}
			password, err := s.credStore.DecryptSecret(enc)
			if err != nil {
				return actool.Errorf("cannot decrypt the stored password: " + err.Error()), nil
			}
			username := firstNonEmpty(acc.Username, acc.Email)
			replacer := strings.NewReplacer(
				"{{username}}", username,
				"{{email}}", acc.Email,
				"{{password}}", password,
				"{{basic}}", base64.StdEncoding.EncodeToString([]byte(username+":"+password)),
			)

			method := strings.ToUpper(strings.TrimSpace(a.Method))
			if method == "" {
				method = http.MethodPost
			}
			if method != http.MethodPost && method != http.MethodGet {
				return actool.Errorf("method must be POST or GET"), nil
			}
			body := replacer.Replace(a.Body)
			if method == http.MethodGet && strings.TrimSpace(body) != "" {
				return actool.Errorf("GET cannot carry a body: use POST for a form/JSON login, or a Basic auth header with GET"), nil
			}
			req, err := http.NewRequestWithContext(ctx, method, u.String(), strings.NewReader(body))
			if err != nil {
				return actool.Errorf("bad request: " + err.Error()), nil
			}
			ct := strings.TrimSpace(a.ContentType)
			if ct == "" {
				ct = "application/x-www-form-urlencoded"
			}
			if body != "" {
				req.Header.Set("Content-Type", ct)
			}
			req.Header.Set("Accept", "text/html,application/json;q=0.9,*/*;q=0.8")
			req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36")
			for k, v := range a.Headers {
				if strings.EqualFold(k, "Host") || strings.EqualFold(k, "Content-Length") {
					continue // let the client own framing
				}
				req.Header.Set(k, replacer.Replace(v))
			}

			client := s.offenseClient(30 * time.Second)
			resp, err := client.Do(req)
			if err != nil {
				_ = store.BumpLeakTestAttempts(ctx, []int64{acc.ID})
				return jsonResult(map[string]any{"status": db.LeakStatusError, "error": preview(err.Error(), 300),
					"hint": "the request did not complete; check the URL and that the target is reachable"})
			}
			defer resp.Body.Close()
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
			page := string(raw)

			success := strings.TrimSpace(a.SuccessMarker) != "" && strings.Contains(page, a.SuccessMarker)
			failure := strings.TrimSpace(a.FailureMarker) != "" && strings.Contains(page, a.FailureMarker)

			status := db.LeakStatusError
			switch {
			case success:
				status = db.LeakStatusValid
			case failure:
				status = db.LeakStatusInvalid
			case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
				status = db.LeakStatusInvalid
			}

			evidence := fmt.Sprintf("%s %s%s → HTTP %d", method, u.Host, u.Path, resp.StatusCode)
			if loc := resp.Header.Get("Location"); loc != "" {
				evidence += " (Location: " + preview(loc, 120) + ")"
			}
			switch status {
			case db.LeakStatusValid:
				evidence += fmt.Sprintf("; success marker %q found in the response", preview(a.SuccessMarker, 80))
			case db.LeakStatusInvalid:
				if failure {
					evidence += fmt.Sprintf("; rejection marker %q found", preview(a.FailureMarker, 80))
				} else {
					evidence += "; credentials rejected (401/403), success marker absent"
				}
			default:
				evidence += fmt.Sprintf("; inconclusive: no success marker %q and no rejection signal — the endpoint may be wrong or the login needs JavaScript",
					preview(a.SuccessMarker, 80))
			}

			_ = store.BumpLeakTestAttempts(ctx, []int64{acc.ID})
			if err := store.SetLeakedStatus(ctx, acc.ID, status, evidence); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out := map[string]any{"status": status, "http_status": resp.StatusCode, "final_url": resp.Request.URL.String(), "evidence": evidence}
			if status == db.LeakStatusValid {
				if credID, err := s.promoteLeakedAccount(ctx, acc, evidence); err != nil {
					out["credential_error"] = err.Error()
				} else {
					out["credential_id"] = credID
				}
			}
			s.auditWrite(&db.AuditEntry{
				Channel: auditChannelTask, Action: "leakradar.test", Actor: "agent",
				TaskID: acc.TaskID, Target: acc.Domain, Outcome: "ok",
				Detail: json.RawMessage(fmt.Sprintf(`{"account":%q,"status":%q,"http_status":%d,"endpoint":%q}`,
					acc.Email, status, resp.StatusCode, preview(u.Host+u.Path, 160))),
			})
			return jsonResult(out)
		},
	})
}

// leakradarRevealAccountTool exists for the fallback that a deterministic request
// cannot cover: a JavaScript-only login that has to be driven in a browser. It is
// audited and deliberately loud about the cost — the plaintext password becomes
// part of the model's context.
func (s *Server) leakradarRevealAccountTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "leakradar_reveal_account",
		Description: "[Leaked credentials] Read the plaintext password of ONE unlocked leaked account, for the case leakradar_test_account cannot cover: a JavaScript-only login you must drive in a browser. " +
			"This puts the password into your context and into the model transcript — prefer leakradar_test_account whenever the login is a plain form or JSON API. Every reveal is audited.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"account_id": map[string]any{"type": "integer", "description": "leaked-account row id from leakradar_accounts"},
			},
			"required": []any{"account_id"},
		},
		ReadOnly:    func(json.RawMessage) bool { return true },
		Permissions: sessionPerm,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				AccountID int64 `json:"account_id"`
			}
			_ = json.Unmarshal(in, &a)
			ri := agent.RunInfoFrom(ctx)
			store := db.NewLeakedAccountStore(s.m.pg)
			acc, err := store.GetLeakedAccount(ctx, a.AccountID)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("leaked account #%d not found: %v", a.AccountID, err)), nil
			}
			if ri.ExplorationID > 0 && acc.ExplorationID != ri.ExplorationID {
				return actool.Errorf(fmt.Sprintf("leaked account #%d belongs to another task", a.AccountID)), nil
			}
			if !acc.Unlocked {
				return actool.Errorf("this account is still locked: unlock it first (that spends points)"), nil
			}
			enc, err := store.LeakedPasswordEnc(ctx, acc.ID)
			if err != nil || enc == "" || s.credStore == nil {
				return actool.Errorf("no stored password for this account"), nil
			}
			pw, err := s.credStore.DecryptSecret(enc)
			if err != nil {
				return actool.Errorf("cannot decrypt the stored password: " + err.Error()), nil
			}
			s.auditWrite(&db.AuditEntry{
				Channel: auditChannelTask, Action: "leakradar.reveal", Actor: "agent",
				TaskID: acc.TaskID, Target: acc.Domain, Outcome: "ok",
				Detail: json.RawMessage(fmt.Sprintf(`{"account":%q}`, acc.Email)),
			})
			return jsonResult(map[string]any{
				"account_id": acc.ID, "username": firstNonEmpty(acc.Username, acc.Email),
				"password": pw, "domain": acc.Domain,
				"warning": "the password is now in your context; use it for one login attempt and do not repeat it in notes",
			})
		},
	})
}

// leakTestHostAllowed is the exfiltration guard on the paid credential: the
// password may only be sent to the account's own registrable domain or to a host
// this task already has as an asset. Without it, a prompt-injected worker could
// ask the server to POST a real password to an attacker's host.
func (s *Server) leakTestHostAllowed(_ context.Context, domain, host string, taskID int64) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	domain = strings.ToLower(strings.TrimSpace(domain))
	if host == "" {
		return false
	}
	if domain != "" && (host == domain || strings.HasSuffix(host, "."+domain)) {
		return true
	}
	if s.m != nil && s.m.Assets() != nil && taskID > 0 {
		if hosts, err := s.m.Assets().HostsByTask(taskID); err == nil {
			for _, h := range hosts {
				if strings.EqualFold(strings.TrimSuffix(h, "."), host) {
					return true
				}
			}
		}
	}
	return false
}

// promoteLeakedAccount registers a proven account as a verified credential. It
// needs the plaintext, which only exists after an unlock; a locked row is an error
// the agent can fix (unlock first) rather than a silent no-op.
func (s *Server) promoteLeakedAccount(ctx context.Context, acc *db.LeakedAccount, evidence string) (int64, error) {
	if s.credStore == nil {
		return 0, fmt.Errorf("credential store is not initialised")
	}
	if acc.CredentialID != nil && *acc.CredentialID > 0 {
		_ = s.credStore.SetVerified(ctx, *acc.CredentialID, true)
		return *acc.CredentialID, nil
	}
	store := db.NewLeakedAccountStore(s.m.pg)
	enc, err := store.LeakedPasswordEnc(ctx, acc.ID)
	if err != nil {
		return 0, err
	}
	if enc == "" {
		return 0, fmt.Errorf("the account is still locked: unlock it (leakradar_unlock_accounts) before marking it valid")
	}
	plain, err := s.credStore.DecryptSecret(enc)
	if err != nil {
		return 0, err
	}
	source := "leakradar " + acc.LeakType + " leak"
	if acc.SourceURL != "" {
		source += " (" + preview(acc.SourceURL, 120) + ")"
	}
	rec := &db.CredentialRecord{
		TaskID: acc.TaskID, Username: acc.Email, CredType: "password",
		Secret: plain, Domain: acc.Domain, Source: source,
	}
	id, err := s.credStore.Create(ctx, rec)
	if err != nil {
		return 0, err
	}
	if err := s.credStore.SetVerified(ctx, id, true); err != nil {
		log.Printf("[leakradar] credential %d created but not marked verified: %v", id, err)
	}
	if err := store.SetLeakedCredential(ctx, acc.ID, id); err != nil {
		log.Printf("[leakradar] leaked account %d not linked to credential %d: %v", acc.ID, id, err)
	}
	return id, nil
}

// leakradarUnlock performs the paid call and returns the records. It is shared by
// the tool and the task-page action so both enforce the same budget.
func (s *Server) leakradarUnlock(ctx context.Context, c *leakradarClient, domain, leakType string, max int) ([]leakItem, error) {
	q := url.Values{}
	q.Set("max", strconv.Itoa(max))
	var items []leakItem
	path := "/search/domain/" + url.PathEscape(domain) + "/" + leakType + "/unlock?" + q.Encode()
	if err := c.do(ctx, http.MethodPost, path, nil, &items); err != nil {
		return nil, err
	}
	return items, nil
}

// --- helpers ---

func normalizeLeakDomain(raw string) string {
	d := strings.TrimSpace(strings.ToLower(raw))
	d = strings.TrimPrefix(d, "http://")
	d = strings.TrimPrefix(d, "https://")
	if i := strings.IndexAny(d, "/?#"); i >= 0 {
		d = d[:i]
	}
	d = strings.TrimPrefix(d, "www.")
	return d
}

func normalizeLeakType(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", db.LeakTypeEmployees:
		return db.LeakTypeEmployees
	case "customers", "customer":
		return db.LeakTypeCustomers
	case "third_parties", "third-parties", "thirdparties", "third_parties_compromised":
		return db.LeakTypeThirdParty
	case "all":
		return db.LeakTypeAll
	}
	return db.LeakTypeEmployees
}

func maskLeakPassword(pw string) string {
	if pw == "" {
		return ""
	}
	return strings.Repeat("*", min(len(pw), 12))
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return strings.TrimSpace(*s)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func leakSample(rows []db.LeakedAccountInput, n int) []map[string]any {
	out := make([]map[string]any, 0, min(n, len(rows)))
	for i, r := range rows {
		if i >= n {
			break
		}
		out = append(out, map[string]any{
			"email": r.Email, "password_masked": r.PasswordMasked, "leak_type": r.LeakType,
		})
	}
	return out
}

// --- HTTP API (task page) ---

// leakradarTask resolves the task and its exploration for a handler.
func (s *Server) leakradarTask(w http.ResponseWriter, r *http.Request) (*Task, bool) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok || t == nil {
		writeErr(w, 404, "task not found")
		return nil, false
	}
	return t, true
}

func (s *Server) listLeakedAccounts(w http.ResponseWriter, r *http.Request) {
	t, ok := s.leakradarTask(w, r)
	if !ok {
		return
	}
	store := db.NewLeakedAccountStore(s.m.pg)
	items, err := store.ListLeakedAccounts(r.Context(), t.ExpID, strings.TrimSpace(r.URL.Query().Get("status")), 500)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	stats, err := store.LeakedStats(r.Context(), t.ExpID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	p := s.leakradarPolicy()
	a := s.leakradarAutoPolicy()
	if items == nil {
		items = []*db.LeakedAccount{}
	}
	domains, _ := store.ListLeakDomains(r.Context(), t.ExpID)
	if domains == nil {
		domains = []*db.LeakDomain{}
	}
	spent, _ := store.TaskLeakPoints(r.Context(), t.ExpID)
	writeJSON(w, 200, map[string]any{
		"items": items, "stats": stats,
		"key_set": p.KeySet, "enabled": p.Enabled, "max_points": p.MaxPoints,
		"domains": domains, "points_spent": spent,
		"auto": map[string]any{
			"enabled": a.Enabled, "unlock": a.Unlock, "validate": a.Validate,
			"task_budget": a.TaskBudget, "interval_seconds": int(a.Interval.Seconds()),
			"rescan_hours": int(a.Rescan.Hours()),
		},
	})
}

func (s *Server) scanLeakedAccounts(w http.ResponseWriter, r *http.Request) {
	t, ok := s.leakradarTask(w, r)
	if !ok {
		return
	}
	var req struct {
		Domain   string `json:"domain"`
		LeakType string `json:"leak_type"`
		Limit    int    `json:"limit"`
		Page     int    `json:"page"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	domain := normalizeLeakDomain(req.Domain)
	if domain == "" {
		writeErr(w, 400, "domain is required")
		return
	}
	c, p, err := s.leakradarReady()
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	leakType := normalizeLeakType(req.LeakType)
	limit := req.Limit
	if limit <= 0 {
		limit = p.PageSize
	}
	limit = min(limit, maxLeakradarPageSize)
	page := req.Page
	if page <= 0 {
		page = 1
	}
	q := url.Values{}
	q.Set("page", strconv.Itoa(page))
	q.Set("page_size", strconv.Itoa(limit))
	lp, err := s.leakradarSearch(r.Context(), c, domain, leakType, page, limit)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	rows := leakRowsFromPage(domain, leakType, lp)
	store := db.NewLeakedAccountStore(s.m.pg)
	n, err := store.UpsertLeakedAccounts(r.Context(), atoiDefaultInt64(t.ID), t.ExpID, rows)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"stored": n, "total": lp.Total, "page": lp.Page, "page_size": lp.PageSize, "leak_type": leakType})
}

// leakradarSearch performs one free (no points) category query. Shared by the
// manual search handler and the automatic sweeper so both behave identically.
func (s *Server) leakradarSearch(ctx context.Context, c *leakradarClient, domain, leakType string, page, pageSize int) (*leakPage, error) {
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = defaultLeakradarPageSize
	}
	pageSize = min(pageSize, maxLeakradarPageSize)
	q := url.Values{}
	q.Set("page", strconv.Itoa(page))
	q.Set("page_size", strconv.Itoa(pageSize))
	var lp leakPage
	if err := c.do(ctx, http.MethodGet, "/search/domain/"+url.PathEscape(domain)+"/"+leakType+"?"+q.Encode(), nil, &lp); err != nil {
		return nil, err
	}
	return &lp, nil
}

// leakRowsFromPage flattens an API page into storage rows. A locked hit only has
// a masked address, and that is fine: unlocking replaces the placeholder.
func leakRowsFromPage(domain, leakType string, lp *leakPage) []db.LeakedAccountInput {
	rows := make([]db.LeakedAccountInput, 0, len(lp.Items))
	for _, it := range lp.Items {
		email := firstNonEmpty(deref(it.Username), deref(it.UsernameMasked))
		if email == "" {
			continue
		}
		rows = append(rows, db.LeakedAccountInput{
			Domain: domain, Email: email, Username: deref(it.Username),
			PasswordMasked: maskLeakPassword(deref(it.Password)), LeakID: deref(it.ID),
			LeakType: leakType, SourceURL: deref(it.URL), Unlocked: it.Unlocked,
		})
	}
	return rows
}

func (s *Server) unlockLeakedAccounts(w http.ResponseWriter, r *http.Request) {
	t, ok := s.leakradarTask(w, r)
	if !ok {
		return
	}
	var req struct {
		Domain    string `json:"domain"`
		LeakType  string `json:"leak_type"`
		MaxPoints int    `json:"max_points"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	domain := normalizeLeakDomain(req.Domain)
	if domain == "" {
		writeErr(w, 400, "domain is required")
		return
	}
	c, p, err := s.leakradarReady()
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if p.MaxPoints <= 0 {
		writeErr(w, 400, "unlocking is disabled: set a max points budget in Settings → LeakRadar")
		return
	}
	if req.MaxPoints <= 0 {
		writeErr(w, 400, "max_points is required and must be > 0")
		return
	}
	if req.MaxPoints > p.MaxPoints {
		writeErr(w, 400, fmt.Sprintf("max_points %d exceeds the configured budget of %d", req.MaxPoints, p.MaxPoints))
		return
	}
	leakType := normalizeLeakType(req.LeakType)
	unlocked, err := s.applyLeakUnlock(r.Context(), t, c, domain, leakType, req.MaxPoints)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	s.auditWrite(&db.AuditEntry{
		Channel: auditChannelTask, Action: "leakradar.unlock", Actor: "operator",
		TaskID: atoiDefaultInt64(t.ID), Target: domain, Outcome: "ok",
		Detail: json.RawMessage(fmt.Sprintf(`{"leak_type":%q,"requested_max":%d,"unlocked":%d}`, leakType, req.MaxPoints, unlocked)),
	})
	writeJSON(w, 200, map[string]any{"unlocked": unlocked, "points_spent": unlocked})
}

// applyLeakUnlock is the one paid path, shared by the manual unlock button and
// the automatic sweeper: call the API, store the plaintext encrypted, and drop
// the masked placeholders the real addresses supersede. Callers own the budget
// decision — this function only spends what it is told it may.
func (s *Server) applyLeakUnlock(ctx context.Context, t *Task, c *leakradarClient, domain, leakType string, maxPoints int) (int, error) {
	items, err := s.leakradarUnlock(ctx, c, domain, leakType, maxPoints)
	if err != nil {
		return 0, err
	}
	store := db.NewLeakedAccountStore(s.m.pg)
	unlocked := 0
	var realEmails []string
	for _, it := range items {
		email := firstNonEmpty(deref(it.Username), deref(it.UsernameMasked))
		if email == "" || !it.Unlocked {
			continue
		}
		realEmails = append(realEmails, email)
		enc := ""
		if pw := deref(it.Password); pw != "" && s.credStore != nil {
			if e, err := s.credStore.EncryptSecret(pw); err == nil {
				enc = e
			}
		}
		n, err := store.MarkLeakedUnlocked(ctx, t.ExpID, email, leakType, deref(it.ID), enc, 1)
		if err != nil {
			log.Printf("[leakradar] task %s: store unlock for %s: %v", t.ID, email, err)
			continue
		}
		if n == 0 {
			_, _ = store.UpsertLeakedAccounts(ctx, atoiDefaultInt64(t.ID), t.ExpID, []db.LeakedAccountInput{{
				Domain: domain, Email: email, Username: deref(it.Username),
				PasswordMasked: maskLeakPassword(deref(it.Password)), LeakID: deref(it.ID),
				LeakType: leakType, SourceURL: deref(it.URL), Unlocked: true, PasswordEnc: enc, PointsSpent: 1,
			}})
		}
		unlocked++
	}
	_, _ = store.DeleteSupersededPlaceholders(ctx, t.ExpID, leakType, realEmails)
	return unlocked, nil
}

func (s *Server) revealLeakedAccount(w http.ResponseWriter, r *http.Request) {
	t, ok := s.leakradarTask(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("aid"), 10, 64)
	if err != nil {
		writeErr(w, 400, "bad account id")
		return
	}
	store := db.NewLeakedAccountStore(s.m.pg)
	acc, err := store.GetLeakedAccount(r.Context(), id)
	if err != nil || acc.ExplorationID != t.ExpID {
		writeErr(w, 404, "leaked account not found")
		return
	}
	if !acc.Unlocked {
		writeErr(w, 400, "this account is still locked: unlock it first (that spends points)")
		return
	}
	enc, err := store.LeakedPasswordEnc(r.Context(), id)
	if err != nil || enc == "" || s.credStore == nil {
		writeErr(w, 409, "no stored password for this account")
		return
	}
	pw, err := s.credStore.DecryptSecret(enc)
	if err != nil {
		writeErr(w, 500, "cannot decrypt the stored password: "+err.Error())
		return
	}
	s.auditWrite(&db.AuditEntry{
		Channel: auditChannelTask, Action: "leakradar.reveal", Actor: "operator",
		TaskID: atoiDefaultInt64(t.ID), Target: acc.Domain, Outcome: "ok",
		Detail: json.RawMessage(fmt.Sprintf(`{"account":%q}`, acc.Email)),
	})
	writeJSON(w, 200, map[string]any{"id": id, "email": acc.Email, "password": pw})
}

func (s *Server) markLeakedAccount(w http.ResponseWriter, r *http.Request) {
	t, ok := s.leakradarTask(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("aid"), 10, 64)
	if err != nil {
		writeErr(w, 400, "bad account id")
		return
	}
	var req struct {
		Status   string `json:"status"`
		Evidence string `json:"evidence"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	status := strings.ToLower(strings.TrimSpace(req.Status))
	switch status {
	case db.LeakStatusUntested, db.LeakStatusTesting, db.LeakStatusValid, db.LeakStatusInvalid, db.LeakStatusError:
	default:
		writeErr(w, 400, "status must be untested, testing, valid, invalid or error")
		return
	}
	store := db.NewLeakedAccountStore(s.m.pg)
	acc, err := store.GetLeakedAccount(r.Context(), id)
	if err != nil || acc.ExplorationID != t.ExpID {
		writeErr(w, 404, "leaked account not found")
		return
	}
	if err := store.SetLeakedStatus(r.Context(), id, status, strings.TrimSpace(req.Evidence)); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := map[string]any{"ok": true, "status": status}
	if status == db.LeakStatusValid {
		if credID, err := s.promoteLeakedAccount(r.Context(), acc, req.Evidence); err != nil {
			out["credential_error"] = err.Error()
		} else {
			out["credential_id"] = credID
		}
	}
	writeJSON(w, 200, out)
}

func (s *Server) deleteLeakedAccount(w http.ResponseWriter, r *http.Request) {
	t, ok := s.leakradarTask(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("aid"), 10, 64)
	if err != nil {
		writeErr(w, 400, "bad account id")
		return
	}
	store := db.NewLeakedAccountStore(s.m.pg)
	acc, err := store.GetLeakedAccount(r.Context(), id)
	if err != nil || acc.ExplorationID != t.ExpID {
		writeErr(w, 404, "leaked account not found")
		return
	}
	if err := store.DeleteLeakedAccount(r.Context(), id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// leakradarUsageHandler answers "is the key valid and what is the balance" for the
// settings page and the task page header.
func (s *Server) leakradarUsageHandler(w http.ResponseWriter, r *http.Request) {
	p := s.leakradarPolicy()
	out := map[string]any{
		"enabled": p.Enabled, "key_set": p.KeySet, "base_url": p.BaseURL,
		"max_points": p.MaxPoints,
	}
	if !p.KeySet {
		writeJSON(w, 200, out)
		return
	}
	c := s.leakradarClientFor(p)
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	var usage leakUsage
	if err := c.do(ctx, http.MethodGet, "/profile/usage", nil, &usage); err != nil {
		out["ok"] = false
		out["error"] = err.Error()
		writeJSON(w, 200, out)
		return
	}
	out["ok"] = true
	out["plan"] = usage.PlanName
	out["is_paid"] = usage.IsPaid
	out["requests_daily"] = usage.Requests
	out["unlocked_lists"] = usage.UnlockedLists
	// The balance is on /profile, not /profile/usage. A failure here must not fail
	// the whole check: the key is already proven valid by the call above.
	var prof leakProfile
	if err := c.do(ctx, http.MethodGet, "/profile", nil, &prof); err == nil {
		out["account"] = prof.Email
		if n := prof.points(); n >= 0 {
			out["points"] = n
		}
	}
	writeJSON(w, 200, out)
}

// previewLeakDomains reports what the derivation would watch for this task,
// without writing anything or spending anything. It is the operator's sanity check
// on "which domains will this thing scan for me".
func (s *Server) previewLeakDomains(w http.ResponseWriter, r *http.Request) {
	t, ok := s.leakradarTask(w, r)
	if !ok {
		return
	}
	cands := s.leakradarTaskDomains(t, atoiDefaultInt64(t.ID))
	out := make([]leakDomainPreview, 0, len(cands))
	for _, c := range cands {
		out = append(out, leakDomainPreview{Domain: c.domain, Source: c.source, Weight: c.weight})
	}
	writeJSON(w, 200, map[string]any{"domains": out, "goal": preview(t.Goal, 200)})
}

// leakDomainToggleHandler stops or resumes watching one derived domain, so
// automatic discovery stays correctable by the operator.
func (s *Server) leakDomainToggleHandler(w http.ResponseWriter, r *http.Request) {
	t, ok := s.leakradarTask(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("did"), 10, 64)
	if err != nil {
		writeErr(w, 400, "bad domain id")
		return
	}
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Enabled == nil {
		writeErr(w, 400, `body must be {"enabled": true|false}`)
		return
	}
	store := db.NewLeakedAccountStore(s.m.pg)
	n, err := store.SetLeakDomainEnabled(r.Context(), t.ExpID, id, *req.Enabled)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if n == 0 {
		writeErr(w, 404, "watched domain not found")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "enabled": *req.Enabled})
}

// --- automatic pipeline HTTP API ---

// leakradarAutoStatusHandler answers "is the sweeper alive and what is it doing".
func (s *Server) leakradarAutoStatusHandler(w http.ResponseWriter, r *http.Request) {
	p := s.leakradarPolicy()
	a := s.leakradarAutoPolicy()
	last := s.leakradarSweptAt.Load()
	out := map[string]any{
		"enabled": a.Enabled, "unlock": a.Unlock, "validate": a.Validate,
		"task_budget": a.TaskBudget, "interval_seconds": int(a.Interval.Seconds()),
		"rescan_hours": int(a.Rescan.Hours()),
		"key_set":      p.KeySet, "leakradar_enabled": p.Enabled,
		"max_points_per_call": p.MaxPoints,
	}
	if last > 0 {
		out["last_sweep_at"] = last
		out["last_sweep_ago_seconds"] = int(time.Since(time.Unix(last, 0)).Seconds())
	}
	writeJSON(w, 200, out)
}

// leakradarAutoRunHandler forces a sweep now. It returns immediately; the sweep
// is single-flight, so a second click while one is running is a no-op.
func (s *Server) leakradarAutoRunHandler(w http.ResponseWriter, r *http.Request) {
	p := s.leakradarPolicy()
	if !p.KeySet {
		writeErr(w, 400, "no LeakRadar API key is configured (Settings → LeakRadar)")
		return
	}
	if !p.Enabled {
		writeErr(w, 400, "LeakRadar is disabled (Settings → LeakRadar)")
		return
	}
	go s.sweepLeakradarAuto(s.ctx)
	writeJSON(w, 200, map[string]any{"started": true})
}

// leakradarAutoSettingsHandler updates the automatic pipeline's switches.
func (s *Server) leakradarAutoSettingsHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled    *bool `json:"enabled"`
		Unlock     *bool `json:"unlock"`
		Validate   *bool `json:"validate"`
		TaskBudget *int  `json:"task_budget"`
		Interval   *int  `json:"interval_seconds"`
		Rescan     *int  `json:"rescan_hours"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if req.Enabled != nil {
		if err := s.m.pg.SetBool(settingLeakradarAuto, *req.Enabled); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.Unlock != nil {
		if err := s.m.pg.SetBool(settingLeakradarAutoUnlock, *req.Unlock); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.Validate != nil {
		if err := s.m.pg.SetBool(settingLeakradarAutoValidate, *req.Validate); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.TaskBudget != nil {
		n := *req.TaskBudget
		if n < 0 || n > maxLeakradarPoints {
			writeErr(w, 400, fmt.Sprintf("task_budget must be between 0 and %d (0 = never auto-unlock)", maxLeakradarPoints))
			return
		}
		if err := s.m.pg.SetSetting(settingLeakradarAutoTaskBudget, strconv.Itoa(n)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.Interval != nil {
		n := *req.Interval
		if n < 60 || n > 24*3600 {
			writeErr(w, 400, "interval_seconds must be between 60 and 86400")
			return
		}
		if err := s.m.pg.SetSetting(settingLeakradarAutoInterval, strconv.Itoa(n)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.Rescan != nil {
		n := *req.Rescan
		if n < 1 || n > 24*30 {
			writeErr(w, 400, "rescan_hours must be between 1 and 720")
			return
		}
		if err := s.m.pg.SetSetting(settingLeakradarAutoRescanHours, strconv.Itoa(n)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	a := s.leakradarAutoPolicy()
	writeJSON(w, 200, map[string]any{
		"enabled": a.Enabled, "unlock": a.Unlock, "validate": a.Validate,
		"task_budget": a.TaskBudget, "interval_seconds": int(a.Interval.Seconds()),
		"rescan_hours": int(a.Rescan.Hours()),
	})
}

// initLeakradar is called from New; it only needs the DB, which the tools read
// lazily.
func (s *Server) initLeakradar() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	if s.credStore == nil {
		log.Printf("[leakradar] credential store not ready; the API key cannot be stored yet")
	}
	// The sweeper only acts once a key is configured, so starting it here is safe
	// on a fresh install: it is a no-op until Settings has a key.
	if !s.noBackgroundRuntimes && s.ctx != nil {
		go s.runLeakradarAuto(s.ctx)
	}
}
