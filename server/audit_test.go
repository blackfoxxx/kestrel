package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"

	"kestrel/agent"
	"kestrel/db"
)

// stubAudit collects ledger entries so the wrapper can be tested without a database.
type stubAudit struct{ rows []*db.AuditEntry }

func (s *stubAudit) InsertAudit(e *db.AuditEntry) error {
	s.rows = append(s.rows, e)
	return nil
}

// A tool call must leave exactly one row carrying the actor, target, outcome and a
// hash of the raw arguments — and the row must never contain the secret it was
// called with.
func TestAuditedToolRecordsRedactedCall(t *testing.T) {
	rec := &stubAudit{}
	inner := actool.Build(actool.Spec{
		Name:        "zz_audit_probe",
		Description: "test tool",
		Schema:      map[string]any{"type": "object"},
		Run: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				URL      string `json:"url"`
				Password string `json:"password"`
				Command  string `json:"command"`
			}
			_ = json.Unmarshal(in, &a)
			if a.Password == "deny" {
				return actool.Errorf("login failed for " + a.URL), nil
			}
			return actool.Text("ok"), nil
		},
	})
	wrapped := auditTool(inner, rec, "worker", agent.RunInfo{TaskID: 77, IntentID: 12})

	arg := `{"url":"http://10.0.0.5/login","password":"hunter2","command":"curl -H 'Authorization: Bearer abcdef123456' http://10.0.0.5/"}`
	if _, err := wrapped.Call(context.Background(), json.RawMessage(arg), nil); err != nil {
		t.Fatalf("call: %v", err)
	}
	if len(rec.rows) != 1 {
		t.Fatalf("recorded %d rows, want 1", len(rec.rows))
	}
	e := rec.rows[0]
	if e.Actor != "agent:worker" || e.Channel != auditChannelTool || e.Action != "tool.invoke" {
		t.Fatalf("row identity = %+v", e)
	}
	if e.TaskID != 77 || e.IntentID != 12 {
		t.Fatalf("attribution = task %d intent %d", e.TaskID, e.IntentID)
	}
	if e.Outcome != "ok" {
		t.Fatalf("outcome = %q, want ok", e.Outcome)
	}
	if e.Target != "http://10.0.0.5/login" {
		t.Fatalf("target = %q", e.Target)
	}
	if len(e.ArgsHash) != 64 {
		t.Fatalf("args hash = %q, want a sha256 hex digest", e.ArgsHash)
	}
	detail := string(e.Detail)
	for _, secret := range []string{"hunter2", "abcdef123456"} {
		if strings.Contains(detail, secret) {
			t.Fatalf("ledger detail leaked %q: %s", secret, detail)
		}
	}
	if !strings.Contains(detail, "[redacted]") {
		t.Fatalf("detail carried no redaction marker: %s", detail)
	}
	if !strings.Contains(detail, "zz_audit_probe") {
		t.Fatalf("detail did not name the tool: %s", detail)
	}

	// A tool-level failure is recorded as an error, not silently as success.
	rec.rows = nil
	if _, err := wrapped.Call(context.Background(), json.RawMessage(`{"url":"http://10.0.0.5/","password":"deny"}`), nil); err != nil {
		t.Fatalf("call: %v", err)
	}
	if len(rec.rows) != 1 || rec.rows[0].Outcome != "error" {
		t.Fatalf("failed call = %+v", rec.rows)
	}
	if !strings.Contains(rec.rows[0].Error, "login failed") {
		t.Fatalf("error text = %q", rec.rows[0].Error)
	}
}

// A nil recorder must be transparent: tests and DB-less runs keep working.
func TestAuditToolPassesThroughWithoutRecorder(t *testing.T) {
	inner := actool.Build(actool.Spec{
		Name: "zz_audit_passthrough", Description: "d",
		Schema: map[string]any{"type": "object"},
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Text("ok"), nil
		},
	})
	if got := auditTool(inner, nil, "worker", agent.RunInfo{}); got != inner {
		t.Fatal("auditTool wrapped the tool despite a nil recorder")
	}
}

func TestAuditTargetAndRedaction(t *testing.T) {
	cases := []struct{ in, want string }{
		{`{"target":"10.1.1.1:8080"}`, "10.1.1.1:8080"},
		{`{"url":"https://app.test/a?b=1"}`, "https://app.test/a?b=1"},
		{`{"host":"db.internal"}`, "db.internal"},
		{`{"command":"nmap -sV 10.2.3.4"}`, "10.2.3.4"},
		{`{"command":"curl https://foo.test/x"}`, "https://foo.test/x"},
		{``, ""},
	}
	for _, c := range cases {
		if got := auditTargetOf([]byte(c.in)); got != c.want {
			t.Errorf("auditTargetOf(%s) = %q, want %q", c.in, got, c.want)
		}
	}

	redacted := auditRedactText(`password=Sup3rS3cret token: "abc123" --password hunter2 aad3b435b51404ee:31d6cfe0d16ae931`)
	for _, secret := range []string{"Sup3rS3cret", "abc123", "hunter2", "aad3b435b51404ee"} {
		if strings.Contains(redacted, secret) {
			t.Errorf("redaction left %q in: %s", secret, redacted)
		}
	}

	long := `{"command":"` + strings.Repeat("A", auditExcerptLimit+500) + `"}`
	if n := len(auditExcerpt([]byte(long))); n > auditExcerptLimit+32 {
		t.Fatalf("excerpt not capped: %d bytes", n)
	}
}

// CSV is the artefact handed to a client: quotes and newlines must survive.
func TestAuditCSVRowEscapes(t *testing.T) {
	e := db.AuditEntry{
		ID: 1, Actor: `agent:"worker"`, Channel: "tool", Action: "tool.invoke",
		Target: "http://a.test/x?a=\"1\"", Outcome: "ok", Detail: json.RawMessage(`{"k":"v"}`),
	}
	line := csvAuditRow(e)
	if strings.Count(line, "\n") != 1 || !strings.HasSuffix(line, "\n") {
		t.Fatalf("row must be one line: %q", line)
	}
	if !strings.Contains(line, `""worker""`) {
		t.Fatalf("inner quotes were not doubled: %s", line)
	}
	if !strings.HasPrefix(line, `"1","`) {
		t.Fatalf("row must lead with the id field: %s", line)
	}
}

func mustRequest(t *testing.T, target string) *http.Request {
	t.Helper()
	return httptest.NewRequest("GET", target, nil)
}

func TestAuditFilterParsing(t *testing.T) {
	r := mustRequest(t, "/api/audit?task_id=5&channel=tool&limit=25&since=24h")
	f, err := auditFilterFromRequest(r)
	if err != nil {
		t.Fatal(err)
	}
	if f.TaskID != 5 || f.Channel != "tool" || f.Limit != 25 || f.Since.IsZero() {
		t.Fatalf("filter = %+v", f)
	}
	for _, bad := range []string{"/api/audit?task_id=abc", "/api/audit?limit=0", "/api/audit?limit=5000", "/api/audit?since=yesterday"} {
		if _, err := auditFilterFromRequest(mustRequest(t, bad)); err == nil {
			t.Errorf("%s: want a validation error", bad)
		}
	}
}
