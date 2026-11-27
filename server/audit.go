package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"

	"kestrel/agent"
	"kestrel/db"
)

// The audit trail is written from three places:
//
//   - auditedTool wraps every tool an agent can call (catalog, host, MCP, skill),
//     so a tool invocation is recorded whether it came from the worker, the
//     verifier, or the main agent's chat.
//   - explicit hooks in the tunnel, finding and task-control handlers record the
//     lifecycle events a tool wrapper cannot see.
//   - the login/setup paths record authentication.
//
// Writes are best-effort and never block the audited action.

// Audit channel names. Kept short so the UI filter row stays readable.
const (
	auditChannelTool    = "tool"
	auditChannelTunnel  = "tunnel"
	auditChannelFinding = "finding"
	auditChannelTask    = "task"
	auditChannelAuth    = "auth"
)

// auditRecorder is the write side of the ledger (*db.DB satisfies it).
type auditRecorder interface {
	InsertAudit(*db.AuditEntry) error
}

// auditExcerptLimit bounds the redacted argument excerpt stored per row. The full
// request lives in llm_records (when enabled); the ledger keeps the index small.
const auditExcerptLimit = 4096

// Secret-looking fragments are masked before an argument excerpt reaches the
// ledger. The ledger is exported to clients as evidence, so it must not become a
// credential dump even though it is the most convenient place to put one.
var auditRedactions = []struct {
	re   *regexp.Regexp
	repl string
}{
	// Authorization: Bearer xyz / Basic base64. Runs before the key:value rule:
	// that rule consumes the scheme word ("Bearer") and would leave the token.
	{regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{6,}`), `$1 [redacted]`},
	// --password hunter2
	{regexp.MustCompile(`(?i)(--(?:password|pass|passwd|token|api-key)[= ])\S+`), `$1[redacted]`},
	// ssh-rsa AAAA..., LM:NT hash pairs (aad3b435b51404ee:31d6cfe0d16ae931)
	{regexp.MustCompile(`\bssh-(?:rsa|ed25519|dss)\s+AAAA[A-Za-z0-9+/=]+`), `[redacted ssh key]`},
	{regexp.MustCompile(`\b[a-fA-F0-9]{16,32}:[a-fA-F0-9]{16,32}\b`), `[redacted hash]`},
	// "password": "...", token=..., api_key: ..., Authorization: ...
	{regexp.MustCompile(`(?i)("?(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|authorization|session[_-]?id|cookie)"?\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;&}\]]+)`), `$1"[redacted]"`},
}

// auditRedactText masks secret-looking fragments in s.
func auditRedactText(s string) string {
	for _, r := range auditRedactions {
		s = r.re.ReplaceAllString(s, r.repl)
	}
	return s
}

// auditExcerpt returns a redacted, length-capped rendering of raw tool arguments.
func auditExcerpt(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	var buf any
	s := string(raw)
	if json.Unmarshal(raw, &buf) == nil {
		if b, err := json.Marshal(buf); err == nil {
			s = string(b)
		}
	}
	s = auditRedactText(s)
	if len(s) > auditExcerptLimit {
		s = s[:auditExcerptLimit] + "…(truncated)"
	}
	return s
}

func auditArgsHash(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

var (
	auditURLRe = regexp.MustCompile(`https?://[^\s"'\\<>]+`)
	auditIPRe  = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b`)
)

// auditTargetOf extracts "which host was this aimed at" from tool arguments. It
// prefers an explicit target-ish key and falls back to the first URL or IPv4
// literal anywhere in the arguments (that is how a Bash curl shows up).
func auditTargetOf(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) == nil {
		for _, k := range []string{"target", "url", "host", "hostname", "target_host",
			"domain", "ip", "address", "endpoint", "base_url", "listen_host"} {
			if v, ok := m[k].(string); ok {
				if v = strings.TrimSpace(v); v != "" {
					return truncateRunes(v, 200)
				}
			}
		}
	}
	s := string(raw)
	if u := auditURLRe.FindString(s); u != "" {
		return truncateRunes(strings.TrimRight(u, ".,;)"), 200)
	}
	if ip := auditIPRe.FindString(s); ip != "" {
		return ip
	}
	return ""
}

func truncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

// auditedTool records one ledger row per invocation. It wraps the resolved tool so
// identity, schema and permission behavior are unchanged.
type auditedTool struct {
	actool.CoreTool
	rec      auditRecorder
	agentKey string
	ri       agent.RunInfo
}

// auditTool wraps t for the ledger. A nil recorder passes the tool through, so
// tests and DB-less runs behave exactly as before.
func auditTool(t actool.CoreTool, rec auditRecorder, agentKey string, ri agent.RunInfo) actool.CoreTool {
	if rec == nil || t == nil {
		return t
	}
	return &auditedTool{CoreTool: t, rec: rec, agentKey: agentKey, ri: ri}
}

// unwrapAudited returns the tool inside the audit wrapper, or t itself. Used when
// a tool is re-decorated later in assembly (Bash gains a description addendum):
// decorating the wrapper would nest the ledger layer, which still works but makes
// "is every tool audited" impossible to assert by type. Re-wrapping keeps the
// audit layer outermost.
func unwrapAudited(t actool.CoreTool) actool.CoreTool {
	if a, ok := t.(*auditedTool); ok {
		return a.CoreTool
	}
	return t
}

func (a *auditedTool) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	start := time.Now()
	res, err := a.CoreTool.Call(ctx, input, tc)

	outcome, errText := "ok", ""
	switch {
	case err != nil:
		outcome, errText = "error", err.Error()
	case res.IsError:
		outcome = "error"
		for _, b := range res.Content {
			if b.Text != "" {
				errText = truncateRunes(b.Text, 300)
				break
			}
		}
	}
	actor := "agent"
	if a.agentKey != "" {
		actor = "agent:" + a.agentKey
	}
	detail, _ := json.Marshal(map[string]any{
		"tool":         a.CoreTool.Name(),
		"ms":           time.Since(start).Milliseconds(),
		"args_excerpt": auditExcerpt(input),
	})
	e := &db.AuditEntry{
		Actor:    actor,
		Channel:  auditChannelTool,
		Action:   "tool.invoke",
		TaskID:   a.ri.TaskID,
		IntentID: a.ri.IntentID,
		Target:   auditTargetOf(input),
		Outcome:  outcome,
		Error:    auditRedactText(errText),
		ArgsHash: auditArgsHash(input),
		Detail:   detail,
	}
	if err := a.rec.InsertAudit(e); err != nil {
		log.Printf("[audit] tool %s: %v", a.CoreTool.Name(), err)
	}
	return res, err
}

// auditWrite records one non-tool event (tunnel, finding, task control, auth).
// Errors are logged, never returned: the action has already been decided.
func (s *Server) auditWrite(e *db.AuditEntry) {
	if s == nil || s.m == nil || s.m.pg == nil || e == nil {
		return
	}
	if e.Actor == "" {
		e.Actor = "operator"
	}
	if e.Outcome == "" {
		e.Outcome = "ok"
	}
	if e.TS.IsZero() {
		e.TS = time.Now()
	}
	if err := s.m.pg.InsertAudit(e); err != nil {
		log.Printf("[audit] %s %s: %v", e.Channel, e.Action, err)
	}
}

// auditDetail marshals a small detail map, dropping the key on failure.
func auditDetail(m map[string]any) json.RawMessage {
	b, err := json.Marshal(m)
	if err != nil {
		return nil
	}
	return b
}

// auditFilterFromRequest parses the shared query parameters of the ledger API.
func auditFilterFromRequest(r *http.Request) (db.AuditFilter, error) {
	q := r.URL.Query()
	f := db.AuditFilter{
		Channel: strings.TrimSpace(q.Get("channel")),
		Actor:   strings.TrimSpace(q.Get("actor")),
		Action:  strings.TrimSpace(q.Get("action")),
		Prefix:  strings.TrimSpace(q.Get("prefix")),
	}
	if v := strings.TrimSpace(q.Get("task_id")); v != "" {
		id, err := strconv.ParseInt(v, 10, 64)
		if err != nil || id <= 0 {
			return f, fmt.Errorf("task_id must be a positive integer")
		}
		f.TaskID = id
	}
	if v := strings.TrimSpace(q.Get("before_id")); v != "" {
		id, err := strconv.ParseInt(v, 10, 64)
		if err != nil || id <= 0 {
			return f, fmt.Errorf("before_id must be a positive integer")
		}
		f.BeforeID = id
	}
	if v := strings.TrimSpace(q.Get("limit")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 || n > 1000 {
			return f, fmt.Errorf("limit must be between 1 and 1000")
		}
		f.Limit = n
	}
	if v := strings.TrimSpace(q.Get("since")); v != "" {
		// Accept RFC3339 or a duration like 24h (relative to now).
		if d, err := time.ParseDuration(v); err == nil {
			f.Since = time.Now().Add(-d)
		} else if ts, err := time.Parse(time.RFC3339, v); err == nil {
			f.Since = ts
		} else {
			return f, fmt.Errorf("since must be RFC3339 or a duration such as 24h")
		}
	}
	return f, nil
}

// GET /api/audit — newest-first page of the operator ledger.
func (s *Server) listAudit(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	f, err := auditFilterFromRequest(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	rows, err := pg.ListAudit(f)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	total, err := pg.AuditCount(f)
	if err != nil {
		log.Printf("[audit] count: %v", err)
	}
	writeJSON(w, 200, map[string]any{"entries": rows, "total": total, "limit": f.Limit})
}

// GET /api/audit/verify — walk the hash chain and report the first broken link.
func (s *Server) verifyAudit(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	limit := 0
	if v := strings.TrimSpace(r.URL.Query().Get("limit")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = n
		}
	}
	brk, err := pg.DetectAuditTampering(limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if brk != nil {
		writeJSON(w, 409, map[string]any{"ok": false, "break": brk})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// GET /api/audit/export — CSV of the ledger, streamed in id-cursor pages so a
// long engagement can be handed to a client without loading everything at once.
func (s *Server) exportAudit(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	f, err := auditFilterFromRequest(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	f.BeforeID = 0
	f.Limit = 1000
	name := fmt.Sprintf("kestrel-audit-%s.csv", time.Now().UTC().Format("20060102-150405"))
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	_, _ = w.Write([]byte("id,ts,actor,channel,action,task_id,intent_id,target,outcome,error,args_sha256,detail\n"))
	cursor := int64(0)
	const maxRows = 200000
	written := 0
	for {
		page := f
		page.BeforeID = cursor
		rows, err := pg.ListAudit(page)
		if err != nil {
			log.Printf("[audit] export: %v", err)
			break
		}
		if len(rows) == 0 {
			break
		}
		for _, e := range rows {
			_, _ = w.Write([]byte(csvAuditRow(e)))
			written++
		}
		cursor = rows[len(rows)-1].ID
		if written >= maxRows {
			log.Printf("[audit] export truncated at %d rows", written)
			break
		}
	}
}

// csvAuditRow renders one entry, quoting every field and doubling inner quotes.
func csvAuditRow(e db.AuditEntry) string {
	fields := []string{
		strconv.FormatInt(e.ID, 10),
		e.TS.UTC().Format(time.RFC3339),
		e.Actor, e.Channel, e.Action,
		strconv.FormatInt(e.TaskID, 10), strconv.FormatInt(e.IntentID, 10),
		e.Target, e.Outcome, e.Error, e.ArgsHash, string(e.Detail),
	}
	for i, v := range fields {
		fields[i] = `"` + strings.ReplaceAll(v, `"`, `""`) + `"`
	}
	return strings.Join(fields, ",") + "\n"
}
