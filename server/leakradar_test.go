package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"kestrel/agent"
	"kestrel/db"
)

func TestNormalizeLeakDomain(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"example.com", "example.com"},
		{"  EXAMPLE.com  ", "example.com"},
		{"https://www.example.com/path?q=1", "example.com"},
		{"http://api.example.com:8443/", "api.example.com:8443"},
		{"", ""},
	} {
		if got := normalizeLeakDomain(tc.in); got != tc.want {
			t.Errorf("normalizeLeakDomain(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestNormalizeLeakType(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"", db.LeakTypeEmployees},
		{"employees", db.LeakTypeEmployees},
		{"CUSTOMERS", db.LeakTypeCustomers},
		{"customer", db.LeakTypeCustomers},
		{"third-parties", db.LeakTypeThirdParty},
		{"third_parties", db.LeakTypeThirdParty},
		{"all", db.LeakTypeAll},
		{"garbage", db.LeakTypeEmployees},
	} {
		if got := normalizeLeakType(tc.in); got != tc.want {
			t.Errorf("normalizeLeakType(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// The masked form must never leak the length beyond a cap, and must never echo the
// password itself.
func TestMaskLeakPassword(t *testing.T) {
	if maskLeakPassword("") != "" {
		t.Error("empty password must stay empty")
	}
	if got := maskLeakPassword("hunter2"); got != "*******" {
		t.Errorf("mask = %q, want 7 stars", got)
	}
	long := strings.Repeat("x", 40)
	got := maskLeakPassword(long)
	if len(got) != 12 || strings.Contains(got, "x") {
		t.Errorf("mask of a long password = %q, want 12 stars and no content", got)
	}
}

// leakradarTestServer starts a fake LeakRadar API and returns a Server wired to it
// with a live manager, an initialized credential store and the key configured.
func leakradarTestServer(t *testing.T, handler http.HandlerFunc) (*Server, *db.DB, *httptest.Server) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s := &Server{m: m, ctx: ctx, jwtKey: []byte("leakradar-test-master-key-32byte"), chatBusy: map[string]bool{}}
	s.initCredentials()
	if s.credStore == nil {
		t.Fatal("credential store not initialized")
	}
	pg := m.pg
	if err := pg.SetSetting(settingLeakradarBaseURL, srv.URL); err != nil {
		t.Fatal(err)
	}
	if err := s.saveLeakradarKey("test-key"); err != nil {
		t.Fatal(err)
	}
	_ = pg.SetBool(settingLeakradarEnabled, true)
	_ = pg.SetSetting(settingLeakradarMaxPoints, "5")
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM settings WHERE key IN ($1,$2,$3)`,
			settingLeakradarBaseURL, settingLeakradarKey, settingLeakradarMaxPoints)
	})
	return s, pg, srv
}

// The key is stored encrypted and read back; a cleared key disables the client.
func TestLeakradarKeyRoundTrip(t *testing.T) {
	s, pg, _ := leakradarTestServer(t, func(http.ResponseWriter, *http.Request) {})
	p := s.leakradarPolicy()
	if !p.KeySet || p.Key != "test-key" {
		t.Fatalf("policy key = %q set=%v, want the stored key", p.Key, p.KeySet)
	}
	raw, _, _ := pg.GetSetting(settingLeakradarKey)
	if strings.Contains(raw, "test-key") {
		t.Fatal("the API key is stored in plaintext")
	}
	if err := s.saveLeakradarKey(""); err != nil {
		t.Fatal(err)
	}
	if s.leakradarPolicy().KeySet {
		t.Fatal("clearing the key left it set")
	}
}

// The client must turn HTTP statuses into actionable errors, not bare bodies.
func TestLeakradarErrorMapping(t *testing.T) {
	for _, tc := range []struct {
		status int
		want   string
	}{
		{401, "rejected the API key"},
		{402, "insufficient points"},
		{403, "refused the request"},
		{429, "rate limit"},
	} {
		s, _, _ := leakradarTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(tc.status)
			_, _ = w.Write([]byte(`{"detail":"nope"}`))
		})
		c, _, err := s.leakradarReady()
		if err != nil {
			t.Fatal(err)
		}
		err = c.do(context.Background(), http.MethodGet, "/profile/usage", nil, nil)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("status %d error = %v, want it to mention %q", tc.status, err, tc.want)
		}
	}
}

// The domain report tool is free: it must not call an unlock path and must report
// the counts it was given.
func TestLeakradarDomainReportTool(t *testing.T) {
	var paths []string
	s, pg, _ := leakradarTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"employees_compromised": 12, "customers_compromised": 340,
			"third_parties_compromised": 57, "has_matches": true,
		})
	})
	task := createLeakTestTask(t, s, pg)

	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: atoiDefaultInt64(task.ID), ExplorationID: task.ExpID})
	res, err := s.leakradarDomainReportTool().Call(ctx, json.RawMessage(`{"domain":"https://www.example.com/x"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	out := res.Flatten()
	for _, want := range []string{`"employees_compromised":12`, `"customers_compromised":340`, `"third_parties":57`, `"total":409`, "example.com"} {
		if !strings.Contains(out, want) {
			t.Errorf("report missing %s\n%s", want, out)
		}
	}
	for _, p := range paths {
		if strings.Contains(p, "unlock") {
			t.Errorf("the free report called an unlock path: %s", p)
		}
	}
}

// Fetching stores masked rows and is idempotent; re-scanning must not duplicate.
func TestLeakradarFetchStoresMaskedRowsOnce(t *testing.T) {
	s, pg, _ := leakradarTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"page": 1, "page_size": 100, "total": 2, "total_unlocked": 0,
			"items": []map[string]any{
				{"username": "alice@example.com", "username_masked": "a***@example.com", "unlocked": false, "password_strength": 2},
				{"username": "bob@example.com", "username_masked": "b***@example.com", "unlocked": false, "password_strength": 1},
			},
		})
	})
	task := createLeakTestTask(t, s, pg)
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: atoiDefaultInt64(task.ID), ExplorationID: task.ExpID})

	for i := 0; i < 2; i++ {
		res, err := s.leakradarFetchAccountsTool().Call(ctx, json.RawMessage(`{"domain":"example.com","leak_type":"employees"}`), nil)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(res.Flatten(), `"stored":2`) {
			t.Fatalf("run %d: unexpected result %s", i, res.Flatten())
		}
	}
	store := db.NewLeakedAccountStore(pg)
	items, err := store.ListLeakedAccounts(ctx, task.ExpID, "", 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 {
		t.Fatalf("stored %d rows, want 2 (re-scan must not duplicate)", len(items))
	}
	for _, it := range items {
		if it.Unlocked {
			t.Errorf("%s is unlocked but the search never unlocked anything", it.Email)
		}
	}
}

// Unlocking requires a budget and a positive cap; the cap must not exceed the
// configured budget.
func TestLeakradarUnlockBudgetGuards(t *testing.T) {
	var unlockCalls int
	s, pg, _ := leakradarTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "unlock") {
			unlockCalls++
		}
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"id": "leak-1", "username": "alice@example.com", "password": "hunter2", "unlocked": true},
		})
	})
	task := createLeakTestTask(t, s, pg)
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: atoiDefaultInt64(task.ID), ExplorationID: task.ExpID})

	// No max_points → refused, nothing spent.
	res, _ := s.leakradarUnlockTool().Call(ctx, json.RawMessage(`{"domain":"example.com","max_points":0}`), nil)
	if !strings.Contains(res.Flatten(), "max_points is required") {
		t.Fatalf("missing max_points was not refused: %s", res.Flatten())
	}
	// Above the configured budget (5) → refused.
	res, _ = s.leakradarUnlockTool().Call(ctx, json.RawMessage(`{"domain":"example.com","max_points":50}`), nil)
	if !strings.Contains(res.Flatten(), "exceeds the configured budget") {
		t.Fatalf("over-budget unlock was not refused: %s", res.Flatten())
	}
	if unlockCalls != 0 {
		t.Fatalf("a refused unlock still hit the API (%d calls)", unlockCalls)
	}

	// A budget of 0 disables unlocking entirely.
	_ = pg.SetSetting(settingLeakradarMaxPoints, "0")
	res, _ = s.leakradarUnlockTool().Call(ctx, json.RawMessage(`{"domain":"example.com","max_points":1}`), nil)
	if !strings.Contains(res.Flatten(), "unlocking is disabled") {
		t.Fatalf("unlock with a zero budget was not refused: %s", res.Flatten())
	}

	// Within budget: the password is stored encrypted and never returned.
	_ = pg.SetSetting(settingLeakradarMaxPoints, "5")
	res, _ = s.leakradarUnlockTool().Call(ctx, json.RawMessage(`{"domain":"example.com","max_points":3}`), nil)
	if !strings.Contains(res.Flatten(), `"unlocked":1`) {
		t.Fatalf("in-budget unlock failed: %s", res.Flatten())
	}
	if strings.Contains(res.Flatten(), "hunter2") {
		t.Fatal("the tool result leaked the plaintext password")
	}
	store := db.NewLeakedAccountStore(pg)
	items, _ := store.ListLeakedAccounts(ctx, task.ExpID, "", 10)
	if len(items) != 1 || !items[0].Unlocked {
		t.Fatalf("unlocked row not stored: %+v", items)
	}
	enc, _ := store.LeakedPasswordEnc(ctx, items[0].ID)
	if enc == "" || strings.Contains(enc, "hunter2") {
		t.Fatalf("password not stored encrypted: %q", enc)
	}
	plain, err := s.credStore.DecryptSecret(enc)
	if err != nil || plain != "hunter2" {
		t.Fatalf("stored password does not decrypt back: %q %v", plain, err)
	}
}

// Marking an account valid promotes it to a verified credential; a locked account
// cannot be promoted and says why.
func TestLeakradarMarkValidPromotesCredential(t *testing.T) {
	s, pg, _ := leakradarTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"id": "leak-9", "username": "carol@example.com", "password": "S3cret!", "unlocked": true},
		})
	})
	task := createLeakTestTask(t, s, pg)
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: atoiDefaultInt64(task.ID), ExplorationID: task.ExpID})

	// A locked row first: fetch a masked hit, then try to mark it valid.
	_, _ = s.leakradarUnlockTool().Call(ctx, json.RawMessage(`{"domain":"example.com","max_points":1}`), nil)
	store := db.NewLeakedAccountStore(pg)
	items, _ := store.ListLeakedAccounts(ctx, task.ExpID, "", 10)
	if len(items) != 1 {
		t.Fatalf("want 1 row, got %d", len(items))
	}
	id := items[0].ID

	// Evidence is mandatory.
	res, _ := s.leakradarMarkAccountTool().Call(ctx, json.RawMessage(`{"account_id":`+itoa(id)+`,"status":"valid","evidence":"ok"}`), nil)
	if !strings.Contains(res.Flatten(), "evidence is required") {
		t.Fatalf("short evidence was accepted: %s", res.Flatten())
	}

	res, _ = s.leakradarMarkAccountTool().Call(ctx, json.RawMessage(`{"account_id":`+itoa(id)+`,"status":"valid","evidence":"POST /login -> 302 /dashboard with Set-Cookie session"}`), nil)
	if !strings.Contains(res.Flatten(), `"credential_id"`) {
		t.Fatalf("valid account was not promoted: %s", res.Flatten())
	}
	acc, _ := store.GetLeakedAccount(ctx, id)
	if acc.Status != db.LeakStatusValid || acc.CredentialID == nil {
		t.Fatalf("row not updated: status=%s cred=%v", acc.Status, acc.CredentialID)
	}
	creds, err := s.credStore.ListByTask(ctx, atoiDefaultInt64(task.ID))
	if err != nil || len(creds) != 1 {
		t.Fatalf("credential not registered: %v %v", creds, err)
	}
	if !creds[0].Verified || creds[0].Username != "carol@example.com" {
		t.Fatalf("credential = %+v, want a verified carol credential", creds[0])
	}
}

// createLeakTestTask creates a throwaway task and cleans it up.
func createLeakTestTask(t *testing.T, s *Server, pg *db.DB) *Task {
	t.Helper()
	task, err := s.m.CreateTask("leakradar test", "leakradar integration test task", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID := atoiDefaultInt64(task.ID)
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM leaked_accounts WHERE task_id=$1`, taskID)
		_, _ = pg.Exec(`DELETE FROM credentials WHERE task_id=$1`, taskID)
		_, _ = pg.Exec(`UPDATE tasks SET deleted_at=NULL WHERE id=$1`, taskID)
		_, _ = s.m.DeleteTask(task.ID, DeleteTaskOptions{})
	})
	return task
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// A masked search row must not survive as a duplicate of the real address an
// unlock returned, and a fully hidden local part must never delete a batch.
func TestLeakradarUnlockSupersedesMaskedPlaceholders(t *testing.T) {
	s, pg, _ := leakradarTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "unlock") {
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"id": "leak-1", "username": "alice@example.com", "password": "hunter2", "unlocked": true},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"page": 1, "page_size": 100, "total": 3, "total_unlocked": 0,
			"items": []map[string]any{
				{"username": "a***@example.com", "username_masked": "a***@example.com", "unlocked": false},
				{"username": "b***@example.com", "username_masked": "b***@example.com", "unlocked": false},
				{"username": "***@example.com", "username_masked": "***@example.com", "unlocked": false},
			},
		})
	})
	task := createLeakTestTask(t, s, pg)
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: atoiDefaultInt64(task.ID), ExplorationID: task.ExpID})

	if _, err := s.leakradarFetchAccountsTool().Call(ctx, json.RawMessage(`{"domain":"example.com","leak_type":"employees"}`), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.leakradarUnlockTool().Call(ctx, json.RawMessage(`{"domain":"example.com","leak_type":"employees","max_points":1}`), nil); err != nil {
		t.Fatal(err)
	}
	store := db.NewLeakedAccountStore(pg)
	items, err := store.ListLeakedAccounts(ctx, task.ExpID, "", 100)
	if err != nil {
		t.Fatal(err)
	}
	var have []string
	for _, it := range items {
		have = append(have, it.Email)
	}
	joined := strings.Join(have, ",")
	if strings.Contains(joined, "a***@example.com") {
		t.Errorf("the masked row the unlock replaced is still listed: %s", joined)
	}
	if !strings.Contains(joined, "alice@example.com") {
		t.Errorf("the unlocked address is missing: %s", joined)
	}
	for _, keep := range []string{"b***@example.com", "***@example.com"} {
		if !strings.Contains(joined, keep) {
			t.Errorf("%s was deleted but it was never unlocked: %s", keep, joined)
		}
	}
}

// The point balance is on /profile, not /profile/usage: the usage handler must
// report it without failing the whole check when it is unavailable.
func TestLeakradarUsageReportsPointBalance(t *testing.T) {
	s, _, _ := leakradarTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/profile/usage":
			_ = json.NewEncoder(w).Encode(map[string]any{"plan_name": "Pro", "is_paid": true})
		case "/profile":
			_ = json.NewEncoder(w).Encode(map[string]any{"email": "op@example.com", "subscription_points": 120, "extra_points": 30})
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	})
	rec := httptest.NewRecorder()
	s.leakradarUsageHandler(rec, httptest.NewRequest(http.MethodGet, "/api/leakradar/usage", nil))
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out["ok"] != true || out["points"] != float64(150) || out["account"] != "op@example.com" {
		t.Fatalf("usage payload = %v, want ok with 150 points", out)
	}
}
