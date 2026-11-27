package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// The operator audit ledger is the engagement's black box: one append-only row
// for every action the platform or an agent takes against a target. It answers
// the question a client's IR team asks first ("who did what, when, to which
// host"), and it is the platform's own defence if scope is ever questioned.
//
// Design constraints:
//
//   - Append-only at the database level. Triggers reject UPDATE/DELETE/TRUNCATE
//     unless the session sets kestrel.audit_purge=on, so an application bug can
//     never rewrite history. Retention purges must opt in explicitly.
//   - Tamper-evident. Every row carries prev_hash/entry_hash, chaining each entry
//     to the one before it. DetectAuditTampering walks the chain, so deleting a
//     row out-of-band (even as superuser) shows up as a break.
//   - Never a secret store. Callers pass a redacted excerpt plus a SHA-256 of the
//     raw arguments; the full fidelity stays in llm_records when that debug
//     feature is enabled.
//   - No foreign keys. Audit rows must outlive the task/finding they describe,
//     because the client's evidence outlives the engagement.

// AuditEntry is one ledger row.
type AuditEntry struct {
	ID       int64           `json:"id"`
	TS       time.Time       `json:"ts"`
	Actor    string          `json:"actor"`   // operator | agent:<key> | system
	Channel  string          `json:"channel"` // tool | tunnel | finding | auth | task | control | api
	Action   string          `json:"action"`  // tool.invoke, tunnel.deploy, finding.status, ...
	TaskID   int64           `json:"task_id,omitempty"`
	IntentID int64           `json:"intent_id,omitempty"`
	Target   string          `json:"target,omitempty"`
	Outcome  string          `json:"outcome"` // ok | error | denied
	Error    string          `json:"error,omitempty"`
	ArgsHash string          `json:"args_sha256,omitempty"`
	Detail   json.RawMessage `json:"detail,omitempty"`
	PrevHash string          `json:"prev_hash,omitempty"`
	Hash     string          `json:"entry_hash,omitempty"`
}

// auditChainLock serializes chain appends so two concurrent inserts cannot both
// chain onto the same predecessor. Any stable constant works; it only has to be
// unique within this database.
const auditChainLock = 72810041

// canonicalAuditHash builds the hash of one entry body EXCLUDING the chain fields
// themselves. Detail is normalized (compacted) so whitespace differences between
// writers cannot fork the chain.
func canonicalAuditHash(e *AuditEntry) string {
	detail := ""
	if len(e.Detail) > 0 {
		var buf any
		if json.Unmarshal(e.Detail, &buf) == nil {
			if b, err := json.Marshal(buf); err == nil {
				detail = string(b)
			}
		}
	}
	// A NULL/empty detail is stored as '{}' (the column is NOT NULL) and reads back
	// as "{}"; both must hash the same or every empty row would look tampered with.
	if detail == "{}" || detail == "null" {
		detail = ""
	}
	// Field order is fixed by construction; each field is length-prefixed so a
	// delimiter inside a value cannot shift the boundaries.
	body := struct {
		Prev   string `json:"prev"`
		TS     string `json:"ts"`
		Actor  string `json:"actor"`
		Chan   string `json:"channel"`
		Action string `json:"action"`
		TaskID int64  `json:"task_id"`
		Intent int64  `json:"intent_id"`
		Target string `json:"target"`
		Out    string `json:"outcome"`
		Err    string `json:"error"`
		Args   string `json:"args_sha256"`
		Detail string `json:"detail"`
	}{
		Prev: e.PrevHash, TS: e.TS.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano),
		Actor: e.Actor, Chan: e.Channel, Action: e.Action,
		TaskID: e.TaskID, Intent: e.IntentID, Target: e.Target,
		Out: e.Outcome, Err: e.Error, Args: e.ArgsHash, Detail: detail,
	}
	raw, _ := json.Marshal(body)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// InsertAudit appends one entry, chaining it onto the previous row. Best-effort:
// callers log and continue on error — a ledger write must never abort the action
// being audited (the action already happened or is about to).
func (d *DB) InsertAudit(e *AuditEntry) error {
	if e == nil {
		return nil
	}
	if e.TS.IsZero() {
		e.TS = time.Now()
	}
	// PostgreSQL keeps microseconds; hash the same precision it will store, or the
	// read-back verification would fail on the discarded nanoseconds.
	e.TS = e.TS.UTC().Truncate(time.Microsecond)
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	// Serialize appends. The lock is transaction-scoped, so a crashed writer
	// cannot leak it.
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock($1)`, auditChainLock); err != nil {
		return err
	}
	var prev string
	err = tx.QueryRow(`SELECT COALESCE(entry_hash,'') FROM operator_audit ORDER BY id DESC LIMIT 1`).Scan(&prev)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		// A missing table surfaces here; report it so startup wiring can warn once.
		return err
	}
	e.PrevHash = prev
	e.Hash = canonicalAuditHash(e)
	var detail any = "{}"
	if len(e.Detail) > 0 {
		if !json.Valid(e.Detail) {
			// Never let a malformed excerpt fail the insert: keep it as data.
			b, _ := json.Marshal(map[string]string{"unparsed": string(e.Detail)})
			e.Detail = b
			e.Hash = canonicalAuditHash(e)
		}
		detail = string(e.Detail)
	}
	err = tx.QueryRow(`
INSERT INTO operator_audit(ts, actor, channel, action, task_id, intent_id, target, outcome, error, args_sha256, detail, prev_hash, entry_hash)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
RETURNING id`,
		e.TS, e.Actor, e.Channel, e.Action, nullIfZero(e.TaskID), nullIfZero(e.IntentID),
		e.Target, e.Outcome, e.Error, e.ArgsHash, detail, e.PrevHash, e.Hash).Scan(&e.ID)
	if err != nil {
		return err
	}
	return tx.Commit()
}

// AuditFilter narrows a ledger read. Zero values mean "no constraint". BeforeID
// is a cursor: pass the smallest id of the previous page to walk backwards.
type AuditFilter struct {
	TaskID   int64
	Channel  string
	Action   string // exact match; use ActionPrefix for families
	Prefix   string // action prefix match (e.g. "tool.")
	Actor    string
	Since    time.Time
	BeforeID int64
	Limit    int
}

// ListAudit returns entries newest-first.
func (d *DB) ListAudit(f AuditFilter) ([]AuditEntry, error) {
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 200
	}
	q := `SELECT id, ts, COALESCE(actor,''), COALESCE(channel,''), action,
	             COALESCE(task_id,0), COALESCE(intent_id,0), COALESCE(target,''),
	             COALESCE(outcome,''), COALESCE(error,''), COALESCE(args_sha256,''),
	             COALESCE(detail::text,''), COALESCE(prev_hash,''), COALESCE(entry_hash,'')
	      FROM operator_audit WHERE 1=1`
	args := []any{}
	add := func(cond string, v any) {
		args = append(args, v)
		q += fmt.Sprintf(" AND %s $%d", cond, len(args))
	}
	addLike := func(v string) {
		args = append(args, v)
		q += fmt.Sprintf(" AND action LIKE $%d || '%%'", len(args))
	}
	if f.TaskID > 0 {
		add("task_id =", f.TaskID)
	}
	if f.Channel != "" {
		add("channel =", f.Channel)
	}
	if f.Action != "" {
		add("action =", f.Action)
	}
	if f.Prefix != "" {
		addLike(f.Prefix)
	}
	if f.Actor != "" {
		add("actor =", f.Actor)
	}
	if !f.Since.IsZero() {
		add("ts >=", f.Since)
	}
	if f.BeforeID > 0 {
		add("id <", f.BeforeID)
	}
	q += fmt.Sprintf(" ORDER BY id DESC LIMIT %d", f.Limit)

	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditEntry{}
	for rows.Next() {
		var e AuditEntry
		var detail string
		if err := rows.Scan(&e.ID, &e.TS, &e.Actor, &e.Channel, &e.Action,
			&e.TaskID, &e.IntentID, &e.Target, &e.Outcome, &e.Error,
			&e.ArgsHash, &detail, &e.PrevHash, &e.Hash); err != nil {
			return nil, err
		}
		if detail != "" {
			e.Detail = json.RawMessage(detail)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// AuditCount returns the number of entries matching a filter (ignoring Limit).
func (d *DB) AuditCount(f AuditFilter) (int64, error) {
	q := `SELECT COUNT(*) FROM operator_audit WHERE 1=1`
	args := []any{}
	add := func(cond string, v any) {
		args = append(args, v)
		q += fmt.Sprintf(" AND %s $%d", cond, len(args))
	}
	addLike := func(v string) {
		args = append(args, v)
		q += fmt.Sprintf(" AND action LIKE $%d || '%%'", len(args))
	}
	if f.TaskID > 0 {
		add("task_id =", f.TaskID)
	}
	if f.Channel != "" {
		add("channel =", f.Channel)
	}
	if f.Action != "" {
		add("action =", f.Action)
	}
	if f.Prefix != "" {
		addLike(f.Prefix)
	}
	if !f.Since.IsZero() {
		add("ts >=", f.Since)
	}
	var n int64
	if err := d.QueryRow(q, args...).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

// AuditChainBreak describes the first link that does not verify.
type AuditChainBreak struct {
	ID       int64  `json:"id"`
	Reason   string `json:"reason"`
	Expected string `json:"expected,omitempty"`
	Found    string `json:"found,omitempty"`
}

// verifyAuditChain checks a contiguous, oldest-first slice: each row's prev_hash
// must be the previous row's entry_hash, and each entry_hash must match its
// content.
func verifyAuditChain(rows []AuditEntry, startPrev string) *AuditChainBreak {
	prev := startPrev
	for i := range rows {
		e := &rows[i]
		if e.PrevHash != prev {
			return &AuditChainBreak{ID: e.ID, Reason: "previous link does not match (a row was deleted or reordered)",
				Expected: prev, Found: e.PrevHash}
		}
		if want := canonicalAuditHash(e); want != e.Hash {
			return &AuditChainBreak{ID: e.ID, Reason: "entry hash does not match its content (the row was modified)",
				Expected: want, Found: e.Hash}
		}
		prev = e.Hash
	}
	return nil
}

// DetectAuditTampering walks the hash chain and returns the first broken link, or
// nil when every row is intact. A missing row breaks the chain via prev_hash; a
// rewritten row breaks the recomputed hash. limit caps how many rows are checked
// (0 = all).
func (d *DB) DetectAuditTampering(limit int) (*AuditChainBreak, error) {
	if limit <= 0 {
		limit = 1 << 30
	}
	rows, err := d.Query(auditSelect+` ORDER BY id ASC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	all, err := collectAuditEntries(rows)
	if err != nil {
		return nil, err
	}
	return verifyAuditChain(all, ""), nil
}

// auditSelect is the read column list shared by the ledger readers.
const auditSelect = `SELECT id, ts, COALESCE(actor,''), COALESCE(channel,''), action,
       COALESCE(task_id,0), COALESCE(intent_id,0), COALESCE(target,''),
       COALESCE(outcome,''), COALESCE(error,''), COALESCE(args_sha256,''),
       COALESCE(detail::text,''), COALESCE(prev_hash,''), COALESCE(entry_hash,'')
FROM operator_audit`

// collectAuditEntries drains one audit result set.
func collectAuditEntries(rows *sql.Rows) ([]AuditEntry, error) {
	var out []AuditEntry
	for rows.Next() {
		var e AuditEntry
		var detail string
		if err := rows.Scan(&e.ID, &e.TS, &e.Actor, &e.Channel, &e.Action,
			&e.TaskID, &e.IntentID, &e.Target, &e.Outcome, &e.Error,
			&e.ArgsHash, &detail, &e.PrevHash, &e.Hash); err != nil {
			return nil, err
		}
		if detail != "" {
			e.Detail = json.RawMessage(detail)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ProbeAuditChain is the read-only preflight variant used by `kestrel doctor`: it
// opens its own connection (no migrations, no writes) and reports the ledger size
// plus the first broken link. A nil error with entries=0 means the ledger does not
// exist yet, which is normal before the first start.
func ProbeAuditChain(dsn string) (entries int, brk *AuditChainBreak, err error) {
	sqlDB, err := sql.Open("pgx", dsn)
	if err != nil {
		return 0, nil, err
	}
	defer sqlDB.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := sqlDB.PingContext(ctx); err != nil {
		return 0, nil, err
	}
	var exists bool
	if err := sqlDB.QueryRowContext(ctx, `SELECT to_regclass('operator_audit') IS NOT NULL`).Scan(&exists); err != nil {
		return 0, nil, err
	}
	if !exists {
		return 0, nil, nil
	}
	rows, err := sqlDB.QueryContext(ctx, auditSelect+` ORDER BY id ASC`)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	all, err := collectAuditEntries(rows)
	if err != nil {
		return 0, nil, err
	}
	return len(all), verifyAuditChain(all, ""), nil
}

// PurgeAudit deletes entries older than the cutoff. This is the ONLY sanctioned
// way to remove ledger rows: it flips kestrel.audit_purge for the transaction so
// the append-only trigger lets the delete through, and it requires the caller
// (a retention job or an operator) to be explicit about the cutoff.
func (d *DB) PurgeAudit(before time.Time) (int64, error) {
	tx, err := d.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.Exec(`SET LOCAL kestrel.audit_purge = 'on'`); err != nil {
		return 0, err
	}
	res, err := tx.Exec(`DELETE FROM operator_audit WHERE ts < $1`, before)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return n, nil
}
