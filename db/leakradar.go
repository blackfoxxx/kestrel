package db

// Leaked-account discovery (LeakRadar): a task's domain is searched against the
// leak corpus, the results are kept per task (masked until unlocked), and each
// row carries the verdict of actually trying the login. This is the storage half;
// server/leakradar.go is the API client and the tools.
//
// The plaintext password is never stored in the clear: it is AES-GCM encrypted
// with the same key as the credential registry (gcm1: prefix), and only the
// masked form is kept for display until an unlock has happened.

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// Leaked account verdicts.
const (
	LeakStatusUntested = "untested"
	LeakStatusTesting  = "testing"
	LeakStatusValid    = "valid"
	LeakStatusInvalid  = "invalid"
	LeakStatusError    = "error"
)

// Leak types as LeakRadar names them. "all" is a virtual category (everything),
// the rest match the API's category paths.
const (
	LeakTypeEmployees  = "employees"
	LeakTypeCustomers  = "customers"
	LeakTypeThirdParty = "third_parties"
	LeakTypeAll        = "all"
)

// LeakedAccount is one (email, category) hit for a task's target domain.
type LeakedAccount struct {
	ID             int64      `json:"id"`
	TaskID         int64      `json:"task_id"`
	ExplorationID  int64      `json:"exploration_id"`
	Domain         string     `json:"domain"`
	Email          string     `json:"email"`
	Username       string     `json:"username"`
	PasswordMasked string     `json:"password_masked"`
	LeakID         string     `json:"leak_id,omitempty"`
	LeakType       string     `json:"leak_type"`
	SourceURL      string     `json:"source_url,omitempty"`
	Unlocked       bool       `json:"unlocked"`
	PointsSpent    int        `json:"points_spent"`
	Status         string     `json:"status"`
	StatusDetail   string     `json:"status_detail,omitempty"`
	ValidatedAt    *time.Time `json:"validated_at,omitempty"`
	CredentialID   *int64     `json:"credential_id,omitempty"`
	TestAttempts   int        `json:"test_attempts"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

// LeakedAccountStore is the persistence layer for leaked accounts. Every method
// takes the exploration id explicitly: the same code serves a task's worker tools
// and the task-scoped API, and there is no per-exploration store cache to keep
// consistent.
type LeakedAccountStore struct {
	d *DB
}

func NewLeakedAccountStore(d *DB) *LeakedAccountStore { return &LeakedAccountStore{d: d} }

// LeakedAccountInput is one search hit, before it is reconciled with the DB.
type LeakedAccountInput struct {
	Domain         string
	Email          string
	Username       string
	PasswordMasked string
	LeakID         string
	LeakType       string
	SourceURL      string
	Unlocked       bool
	PasswordEnc    string // only when the API returned the plaintext (already unlocked)
	PointsSpent    int
}

// UpsertLeakedAccounts inserts or refreshes a page of search hits. The identity is
// (exploration, lower(email), leak_type): the same address can be leaked in several
// categories, and re-scanning the same domain must not duplicate rows.
//
// A row that is already unlocked is never downgraded back to masked: the API only
// returns the plaintext id when it is unlocked for this account, and a later scan
// that omits it must not erase what was paid for.
func (s *LeakedAccountStore) UpsertLeakedAccounts(ctx context.Context, taskID, expID int64, rows []LeakedAccountInput) (inserted int, err error) {
	if len(rows) == 0 {
		return 0, nil
	}
	tx, err := s.d.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	for _, r := range rows {
		email := strings.TrimSpace(r.Email)
		if email == "" {
			continue
		}
		leakType := strings.TrimSpace(r.LeakType)
		if leakType == "" {
			leakType = "unknown"
		}
		var id int64
		err = tx.QueryRowContext(ctx, `
INSERT INTO leaked_accounts
    (task_id, exploration_id, domain, email, username, password_masked, password_enc,
     leak_id, leak_type, source_url, unlocked, points_spent)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
ON CONFLICT (exploration_id, lower(email), leak_type) DO UPDATE SET
    domain = EXCLUDED.domain,
    username = COALESCE(NULLIF(EXCLUDED.username,''), leaked_accounts.username),
    password_masked = COALESCE(NULLIF(EXCLUDED.password_masked,''), leaked_accounts.password_masked),
    leak_id = COALESCE(NULLIF(EXCLUDED.leak_id,''), leaked_accounts.leak_id),
    source_url = COALESCE(NULLIF(EXCLUDED.source_url,''), leaked_accounts.source_url),
    unlocked = leaked_accounts.unlocked OR EXCLUDED.unlocked,
    password_enc = CASE WHEN EXCLUDED.password_enc <> '' THEN EXCLUDED.password_enc ELSE leaked_accounts.password_enc END,
    points_spent = GREATEST(leaked_accounts.points_spent, EXCLUDED.points_spent),
    updated_at = now()
RETURNING id`,
			taskID, expID, r.Domain, email, r.Username, r.PasswordMasked, r.PasswordEnc,
			r.LeakID, leakType, r.SourceURL, r.Unlocked, r.PointsSpent).Scan(&id)
		if err != nil {
			return inserted, fmt.Errorf("upsert leaked account %s: %w", email, err)
		}
		inserted++
	}
	if err := tx.Commit(); err != nil {
		return inserted, err
	}
	return inserted, nil
}

// MarkLeakedUnlocked records a paid unlock: the plaintext (already encrypted),
// the leak id the API returned, and the points it cost.
func (s *LeakedAccountStore) MarkLeakedUnlocked(ctx context.Context, expID int64, email, leakType, leakID, passwordEnc string, points int) (int64, error) {
	res, err := s.d.ExecContext(ctx, `
UPDATE leaked_accounts SET
    unlocked = TRUE,
    leak_id = COALESCE(NULLIF($4,''), leak_id),
    password_enc = $5,
    points_spent = points_spent + $6,
    updated_at = now()
WHERE exploration_id=$1 AND lower(email)=lower($2) AND leak_type=$3`,
		expID, email, leakType, leakID, passwordEnc, points)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// DeleteSupersededPlaceholders removes the masked search rows that a paid unlock
// has now replaced with a real address. Searching returns locked rows whose
// username is masked ("a***@example.com"); unlocking the same record returns the
// real address, which cannot collide with the mask on the identity index, so
// without this the page would show the same account twice.
//
// Deliberately conservative: a mask is only treated as a match when it has at
// least one visible character in the local part, so a fully hidden local part
// ("***@example.com") never deletes a batch of placeholders for accounts that were
// not unlocked.
func (s *LeakedAccountStore) DeleteSupersededPlaceholders(ctx context.Context, expID int64, leakType string, realEmails []string) (int, error) {
	if len(realEmails) == 0 {
		return 0, nil
	}
	rows, err := s.d.QueryContext(ctx, `SELECT id, email FROM leaked_accounts
WHERE exploration_id=$1 AND leak_type=$2 AND position('*' in email) > 0`, expID, leakType)
	if err != nil {
		return 0, err
	}
	var drop []int64
	for rows.Next() {
		var id int64
		var masked string
		if err := rows.Scan(&id, &masked); err != nil {
			rows.Close()
			return 0, err
		}
		local := masked
		if i := strings.Index(local, "@"); i >= 0 {
			local = local[:i]
		}
		if strings.Trim(local, "*") == "" {
			continue // nothing visible to discriminate on
		}
		for _, real := range realEmails {
			if maskMatches(masked, real) {
				drop = append(drop, id)
				break
			}
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if len(drop) == 0 {
		return 0, nil
	}
	if _, err := s.d.ExecContext(ctx, `DELETE FROM leaked_accounts WHERE id = ANY($1)`, drop); err != nil {
		return 0, err
	}
	return len(drop), nil
}

// maskMatches reports whether a masked username is consistent with a real address:
// the visible fragments of the mask must appear, in order, in the real value.
func maskMatches(masked, real string) bool {
	if !strings.Contains(masked, "*") {
		return false
	}
	rest := strings.ToLower(real)
	for _, part := range strings.Split(strings.ToLower(masked), "*") {
		if part == "" {
			continue
		}
		i := strings.Index(rest, part)
		if i < 0 {
			return false
		}
		rest = rest[i+len(part):]
	}
	return true
}

// ListLeakedAccounts returns a task's rows, newest first, optionally filtered by
// status. limit <= 0 means "all" (the page always passes a bound).
func (s *LeakedAccountStore) ListLeakedAccounts(ctx context.Context, expID int64, status string, limit int) ([]*LeakedAccount, error) {
	q := `SELECT id, task_id, exploration_id, domain, email, username, password_masked,
       leak_id, leak_type, source_url, unlocked, points_spent, status, status_detail,
       validated_at, credential_id, test_attempts, created_at, updated_at
FROM leaked_accounts WHERE exploration_id=$1`
	args := []any{expID}
	if status != "" {
		args = append(args, status)
		q += fmt.Sprintf(" AND status=$%d", len(args))
	}
	q += " ORDER BY id DESC"
	if limit > 0 {
		args = append(args, limit)
		q += fmt.Sprintf(" LIMIT $%d", len(args))
	}
	rows, err := s.d.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*LeakedAccount
	for rows.Next() {
		a, err := scanLeakedAccount(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// GetLeakedAccount loads one row (used by the validation tool and the API).
func (s *LeakedAccountStore) GetLeakedAccount(ctx context.Context, id int64) (*LeakedAccount, error) {
	row := s.d.QueryRowContext(ctx, `SELECT id, task_id, exploration_id, domain, email, username,
       password_masked, leak_id, leak_type, source_url, unlocked, points_spent, status,
       status_detail, validated_at, credential_id, test_attempts, created_at, updated_at
FROM leaked_accounts WHERE id=$1`, id)
	return scanLeakedAccount(row)
}

// LeakedPasswordEnc returns the stored ciphertext for a row (empty when locked).
func (s *LeakedAccountStore) LeakedPasswordEnc(ctx context.Context, id int64) (string, error) {
	var enc string
	err := s.d.QueryRowContext(ctx, `SELECT password_enc FROM leaked_accounts WHERE id=$1`, id).Scan(&enc)
	return enc, err
}

// SetLeakedStatus records the verdict of trying the login. detail is the evidence
// (which endpoint, which response marker) and is required for valid/invalid so the
// page can show why a credential is believed to work.
func (s *LeakedAccountStore) SetLeakedStatus(ctx context.Context, id int64, status, detail string) error {
	switch status {
	case LeakStatusUntested, LeakStatusTesting, LeakStatusValid, LeakStatusInvalid, LeakStatusError:
	default:
		return fmt.Errorf("invalid status %q", status)
	}
	_, err := s.d.ExecContext(ctx, `UPDATE leaked_accounts SET
    status=$2,
    status_detail=$3,
    validated_at = CASE WHEN $2 IN ('valid','invalid','error') THEN now() ELSE NULL END,
    updated_at = now()
WHERE id=$1`, id, status, detail)
	return err
}

// SetLeakedCredential links a row to the credential-registry entry created when it
// was proven valid.
func (s *LeakedAccountStore) SetLeakedCredential(ctx context.Context, id, credentialID int64) error {
	_, err := s.d.ExecContext(ctx, `UPDATE leaked_accounts SET credential_id=$2, updated_at=now() WHERE id=$1`, id, credentialID)
	return err
}

func (s *LeakedAccountStore) DeleteLeakedAccount(ctx context.Context, id int64) error {
	_, err := s.d.ExecContext(ctx, `DELETE FROM leaked_accounts WHERE id=$1`, id)
	return err
}

// LeakedStats is the header summary for the page.
type LeakedStats struct {
	Total    int            `json:"total"`
	Unlocked int            `json:"unlocked"`
	Valid    int            `json:"valid"`
	Invalid  int            `json:"invalid"`
	Untested int            `json:"untested"`
	Points   int            `json:"points_spent"`
	ByType   map[string]int `json:"by_type"`
}

func (s *LeakedAccountStore) LeakedStats(ctx context.Context, expID int64) (*LeakedStats, error) {
	st := &LeakedStats{ByType: map[string]int{}}
	rows, err := s.d.QueryContext(ctx, `SELECT leak_type, status, unlocked, count(*), COALESCE(sum(points_spent),0)
FROM leaked_accounts WHERE exploration_id=$1 GROUP BY 1,2,3`, expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var leakType, status string
		var unlocked bool
		var n, pts int
		if err := rows.Scan(&leakType, &status, &unlocked, &n, &pts); err != nil {
			return nil, err
		}
		st.Total += n
		st.Points += pts
		st.ByType[leakType] += n
		if unlocked {
			st.Unlocked += n
		}
		switch status {
		case LeakStatusValid:
			st.Valid += n
		case LeakStatusInvalid:
			st.Invalid += n
		case LeakStatusUntested:
			st.Untested += n
		}
	}
	return st, rows.Err()
}

// LeakedDomainSummary aggregates what is already known about a domain for a task,
// so a tool call can answer "have I looked at this already" without the API.
func (s *LeakedAccountStore) LeakedDomainSummary(ctx context.Context, expID int64, domain string) (*LeakedStats, error) {
	st := &LeakedStats{ByType: map[string]int{}}
	rows, err := s.d.QueryContext(ctx, `SELECT leak_type, status, unlocked, count(*), COALESCE(sum(points_spent),0)
FROM leaked_accounts WHERE exploration_id=$1 AND lower(domain)=lower($2) GROUP BY 1,2,3`, expID, domain)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var leakType, status string
		var unlocked bool
		var n, pts int
		if err := rows.Scan(&leakType, &status, &unlocked, &n, &pts); err != nil {
			return nil, err
		}
		st.Total += n
		st.Points += pts
		st.ByType[leakType] += n
		if unlocked {
			st.Unlocked += n
		}
		switch status {
		case LeakStatusValid:
			st.Valid += n
		case LeakStatusInvalid:
			st.Invalid += n
		case LeakStatusUntested:
			st.Untested += n
		}
	}
	return st, rows.Err()
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanLeakedAccount(row rowScanner) (*LeakedAccount, error) {
	var a LeakedAccount
	var validated sql.NullTime
	var credID sql.NullInt64
	err := row.Scan(&a.ID, &a.TaskID, &a.ExplorationID, &a.Domain, &a.Email, &a.Username,
		&a.PasswordMasked, &a.LeakID, &a.LeakType, &a.SourceURL, &a.Unlocked, &a.PointsSpent,
		&a.Status, &a.StatusDetail, &validated, &credID, &a.TestAttempts, &a.CreatedAt, &a.UpdatedAt)
	if err != nil {
		return nil, err
	}
	if validated.Valid {
		t := validated.Time
		a.ValidatedAt = &t
	}
	if credID.Valid {
		id := credID.Int64
		a.CredentialID = &id
	}
	return &a, nil
}

// --- automatic discovery bookkeeping ---
//
// The sweeper (server/leakradar_auto.go) needs three things this store did not
// have: a per-domain watch list so a covered task is not re-queried every tick, a
// per-task point total so the budget is a real cap across sweeps, and a bounded
// view of what still needs a login attempt.

// LeakDomain is one (task, registrable domain) the automatic pipeline watches.
// Source records where it came from: "asset" (the task's own assets, hence in
// scope) or "goal" (parsed from the goal text, used only while a task has no
// domain assets yet).
type LeakDomain struct {
	ID            int64      `json:"id"`
	TaskID        int64      `json:"task_id"`
	ExplorationID int64      `json:"exploration_id"`
	Domain        string     `json:"domain"`
	Source        string     `json:"source"`
	Hits          int        `json:"hits"`
	Unlocked      int        `json:"unlocked"`
	PointsSpent   int        `json:"points_spent"`
	Enabled       bool       `json:"enabled"`
	LastScanAt    *time.Time `json:"last_scan_at,omitempty"`
	LastError     string     `json:"last_error,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
}

// WatchLeakDomain registers a domain for a task. Idempotent; the source is only
// upgraded (goal → asset) when the domain is later confirmed by a real asset.
func (s *LeakedAccountStore) WatchLeakDomain(ctx context.Context, taskID, expID int64, domain, source string) error {
	_, err := s.d.ExecContext(ctx, `
INSERT INTO leakradar_domains (task_id, exploration_id, domain, source)
VALUES ($1,$2,$3,$4)
ON CONFLICT (exploration_id, lower(domain)) DO UPDATE SET
    task_id = EXCLUDED.task_id,
    source  = CASE WHEN EXCLUDED.source = 'asset' THEN 'asset' ELSE leakradar_domains.source END,
    updated_at = now()
-- enabled is deliberately not touched: re-deriving a domain the operator dropped
-- must not quietly switch it back on.`, taskID, expID, strings.ToLower(strings.TrimSpace(domain)), source)
	return err
}

func (s *LeakedAccountStore) ListLeakDomains(ctx context.Context, expID int64) ([]*LeakDomain, error) {
	rows, err := s.d.QueryContext(ctx, `SELECT id, task_id, exploration_id, domain, source, hits,
       unlocked, points_spent, enabled, last_scan_at, last_error, created_at
FROM leakradar_domains WHERE exploration_id=$1 ORDER BY enabled DESC, hits DESC, id ASC`, expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*LeakDomain
	for rows.Next() {
		var d LeakDomain
		var last sql.NullTime
		if err := rows.Scan(&d.ID, &d.TaskID, &d.ExplorationID, &d.Domain, &d.Source, &d.Hits,
			&d.Unlocked, &d.PointsSpent, &d.Enabled, &last, &d.LastError, &d.CreatedAt); err != nil {
			return nil, err
		}
		if last.Valid {
			t := last.Time
			d.LastScanAt = &t
		}
		out = append(out, &d)
	}
	return out, rows.Err()
}

// RecordLeakDomainScan stamps the outcome of a free scan. hits is the API's own
// reported total, which is what "have we covered this domain" really means — a
// domain with zero leaks still needs the timestamp, or it would be re-scanned
// forever.
//
// scannedAt is the effective time of the scan: the caller back-dates it after a
// failure so the domain is retried sooner than a full rescan window, without the
// sweeper hammering a failing API every tick.
func (s *LeakedAccountStore) RecordLeakDomainScan(ctx context.Context, expID int64, domain string, hits int, scanErr string, scannedAt time.Time) error {
	if scannedAt.IsZero() {
		scannedAt = time.Now()
	}
	_, err := s.d.ExecContext(ctx, `UPDATE leakradar_domains SET
    hits = $3, last_error = $4, last_scan_at = $5, updated_at = now()
WHERE exploration_id=$1 AND lower(domain)=lower($2)`, expID, domain, hits, scanErr, scannedAt)
	return err
}

// SetLeakDomainEnabled stops (or resumes) watching one domain. Automatic discovery
// has to be correctable: when it picks up a provider or a partner domain the
// operator can drop it, and the row stays so the derivation cannot silently add it
// back on the next sweep.
func (s *LeakedAccountStore) SetLeakDomainEnabled(ctx context.Context, expID, id int64, enabled bool) (int64, error) {
	res, err := s.d.ExecContext(ctx, `UPDATE leakradar_domains SET enabled=$3, updated_at=now()
WHERE id=$1 AND exploration_id=$2`, id, expID, enabled)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// TaskLeakPoints is the total spent on a task across every sweep and every manual
// unlock. The auto budget is enforced against this, not against a per-call cap.
func (s *LeakedAccountStore) TaskLeakPoints(ctx context.Context, expID int64) (int, error) {
	var n int
	err := s.d.QueryRowContext(ctx, `SELECT COALESCE(sum(points_spent),0) FROM leaked_accounts WHERE exploration_id=$1`, expID).Scan(&n)
	return n, err
}

// LockedCountsByType is how many still-locked records each category has for a
// domain, so an unlock spends its points where the hits actually are. Locked rows
// are exactly the masked search placeholders: that is the only form a search
// returns for a record this account has not paid to reveal.
func (s *LeakedAccountStore) LockedCountsByType(ctx context.Context, expID int64, domain string) (map[string]int, error) {
	rows, err := s.d.QueryContext(ctx, `SELECT leak_type, count(*) FROM leaked_accounts
WHERE exploration_id=$1 AND lower(domain)=lower($2) AND NOT unlocked
GROUP BY 1`, expID, domain)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var t string
		var n int
		if err := rows.Scan(&t, &n); err != nil {
			return nil, err
		}
		out[t] = n
	}
	return out, rows.Err()
}

// LeakedAccountsForValidation returns unlocked accounts that still need a login
// attempt and have not burned their attempt allowance. Ordered oldest first so a
// backlog drains in the order it arrived.
func (s *LeakedAccountStore) LeakedAccountsForValidation(ctx context.Context, expID int64, maxAttempts, limit int) ([]*LeakedAccount, error) {
	if maxAttempts <= 0 {
		maxAttempts = 1
	}
	if limit <= 0 {
		limit = 12
	}
	rows, err := s.d.QueryContext(ctx, `SELECT id, task_id, exploration_id, domain, email, username,
       password_masked, leak_id, leak_type, source_url, unlocked, points_spent, status,
       status_detail, validated_at, credential_id, test_attempts, created_at, updated_at
FROM leaked_accounts
WHERE exploration_id=$1 AND unlocked AND status='untested' AND test_attempts < $2
ORDER BY id ASC LIMIT $3`, expID, maxAttempts, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*LeakedAccount
	for rows.Next() {
		a, err := scanLeakedAccount(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// BumpLeakTestAttempts charges one attempt to each account handed to a validation
// run, whether or not the run reports back. This is the lockout brake: it is
// incremented at dispatch, not at verdict time.
func (s *LeakedAccountStore) BumpLeakTestAttempts(ctx context.Context, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	_, err := s.d.ExecContext(ctx, `UPDATE leaked_accounts SET test_attempts = test_attempts + 1, updated_at = now() WHERE id = ANY($1)`, ids)
	return err
}

func (s *LeakedAccountStore) LeakTestAttempts(ctx context.Context, id int64) (int, error) {
	var n int
	err := s.d.QueryRowContext(ctx, `SELECT test_attempts FROM leaked_accounts WHERE id=$1`, id).Scan(&n)
	return n, err
}

// HasOpenValidationIntent reports whether a validation direction matching prefix
// is still in play, so a sweep never stacks a second one on top of the first.
func (s *LeakedAccountStore) HasOpenValidationIntent(ctx context.Context, expID int64, prefix string) (bool, error) {
	var n int
	err := s.d.QueryRowContext(ctx, `SELECT count(*) FROM exploration_nodes
WHERE exploration_id=$1 AND kind='intent' AND state IN ('open','running','paused')
  AND COALESCE(payload->>'summary','') LIKE $2`, expID, prefix+"%").Scan(&n)
	return n > 0, err
}
