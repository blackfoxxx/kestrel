package db

import (
	"strings"
	"testing"
	"time"
)

// The audit ledger is only worth having if three properties hold: rows chain, the
// database refuses to rewrite them, and a gap is detectable. All three are
// enforced by the schema, so they are asserted against a live PostgreSQL.
func TestAuditLedgerAppendOnlyAndChained(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { d.Close() })

	const marker = "zz-audit-test"
	t.Cleanup(func() { purgeAuditTestRows(t, d, marker) })
	purgeAuditTestRows(t, d, marker)

	base := time.Now().UTC().Truncate(time.Second)
	rows := []*AuditEntry{
		{Actor: "agent:worker", Channel: "tool", Action: "tool.invoke", TaskID: 4242,
			Target: "http://example.test/admin", Outcome: "ok", Error: marker, TS: base},
		{Actor: "operator", Channel: "finding", Action: "finding.status", TaskID: 4242,
			Outcome: "ok", Error: marker,
			Detail: []byte(`{"from":"pending","to":"confirmed","test_marker":"` + marker + `"}`), TS: base.Add(time.Second)},
		{Actor: "system", Channel: "task", Action: "task.budget.pause", TaskID: 4242,
			Outcome: "ok", Error: marker, TS: base.Add(2 * time.Second)},
	}
	for i, e := range rows {
		if err := d.InsertAudit(e); err != nil {
			t.Fatalf("insert %d: %v", i, err)
		}
		if e.ID == 0 {
			t.Fatalf("insert %d did not return an id", i)
		}
	}

	ours := auditTestRows(t, d, marker)
	if len(ours) != 3 {
		t.Fatalf("listed %d test rows, want 3", len(ours))
	}
	if brk := verifyAuditChain(ours, ours[0].PrevHash); brk != nil {
		t.Fatalf("fresh rows do not chain: %+v", brk)
	}

	// Filtering by the fields the UI uses.
	got, err := d.ListAudit(AuditFilter{Actor: "agent:worker", TaskID: 4242, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Action != "tool.invoke" || got[0].Target != "http://example.test/admin" {
		t.Fatalf("actor+task filter returned %+v", got)
	}
	if n, err := d.AuditCount(AuditFilter{TaskID: 4242}); err != nil || n < 3 {
		t.Fatalf("count = %d, %v", n, err)
	}

	// A rewrite or a delete is refused by the trigger.
	if _, err := d.Exec(`UPDATE operator_audit SET outcome='tampered' WHERE id=$1`, rows[0].ID); err == nil {
		t.Fatal("UPDATE on operator_audit succeeded, want the append-only trigger to reject it")
	} else if !strings.Contains(strings.ToLower(err.Error()), "append-only") {
		t.Fatalf("UPDATE error = %v, want the append-only message", err)
	}
	if _, err := d.Exec(`DELETE FROM operator_audit WHERE id=$1`, rows[0].ID); err == nil {
		t.Fatal("DELETE on operator_audit succeeded, want the append-only trigger to reject it")
	}

	// Removing a middle row out-of-band (the sanctioned purge path) must break the
	// chain at the NEXT row, which is what makes a silent deletion visible.
	purgeAuditTestRowByID(t, d, rows[0].ID)
	after := auditTestRows(t, d, marker)
	if len(after) != 2 {
		t.Fatalf("after purge: %d rows, want 2", len(after))
	}
	if brk := verifyAuditChain(after, rows[0].PrevHash); brk == nil {
		t.Fatal("a missing middle row left the chain intact, want a detected break")
	} else if brk.ID != after[0].ID {
		t.Fatalf("break reported at id %d, want %d", brk.ID, after[0].ID)
	}

	// The purge entry point exists and is inert for an ancient cutoff: retention is
	// opt-in, never accidental.
	if n, err := d.PurgeAudit(time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)); err != nil || n != 0 {
		t.Fatalf("PurgeAudit(2000) = %d, %v; want 0, nil", n, err)
	}
}

// auditTestRows returns this test's rows oldest-first.
func auditTestRows(t *testing.T, d *DB, marker string) []AuditEntry {
	t.Helper()
	rows, err := d.Query(`SELECT id, ts, actor, channel, action, COALESCE(task_id,0), COALESCE(intent_id,0),
	       target, outcome, error, args_sha256, COALESCE(detail::text,''), prev_hash, entry_hash
	FROM operator_audit WHERE error=$1 ORDER BY id ASC`, marker)
	if err != nil {
		t.Fatalf("query test rows: %v", err)
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var e AuditEntry
		var detail string
		if err := rows.Scan(&e.ID, &e.TS, &e.Actor, &e.Channel, &e.Action, &e.TaskID, &e.IntentID,
			&e.Target, &e.Outcome, &e.Error, &e.ArgsHash, &detail, &e.PrevHash, &e.Hash); err != nil {
			t.Fatalf("scan: %v", err)
		}
		if detail != "" {
			e.Detail = []byte(detail)
		}
		out = append(out, e)
	}
	return out
}

// purgeAuditTestRows removes this test's rows through the sanctioned purge path.
func purgeAuditTestRows(t *testing.T, d *DB, marker string) {
	t.Helper()
	tx, err := d.Begin()
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.Exec(`SET LOCAL kestrel.audit_purge = 'on'`); err != nil {
		t.Fatalf("set purge: %v", err)
	}
	if _, err := tx.Exec(`DELETE FROM operator_audit WHERE error=$1`, marker); err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("cleanup commit: %v", err)
	}
}

func purgeAuditTestRowByID(t *testing.T, d *DB, id int64) {
	t.Helper()
	tx, err := d.Begin()
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.Exec(`SET LOCAL kestrel.audit_purge = 'on'`); err != nil {
		t.Fatalf("set purge: %v", err)
	}
	if _, err := tx.Exec(`DELETE FROM operator_audit WHERE id=$1`, id); err != nil {
		t.Fatalf("purge row: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("purge commit: %v", err)
	}
}
