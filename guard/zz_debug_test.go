package guard

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"kestrel/db"
	"kestrel/intercept"
)

func TestZZRealReplica(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no db: %v", err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	ic := intercept.New(d)
	if err := ic.SetAutoAllow(false, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ic.SetAutoAllow(false, 0) })
	marker := fmt.Sprintf("autoallow-guard-%d", time.Now().UnixNano())
	denyRule, err := d.CreateInterceptRule("zzreal-deny", "tool_input", "string", marker+"-deny", "deny", "deny fallback", 1<<30, true, false, 0, "deny")
	if err != nil {
		t.Fatal(err)
	}
	askRule, err := d.CreateInterceptRule("zzreal-ask", "tool_input", "string", marker+"-ask", "ask", "", 1<<30, true, false, 0, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = d.DeleteInterceptRule(denyRule.ID)
		_ = d.DeleteInterceptRule(askRule.ID)
	})
	if err := ic.SetAutoAllow(true, 2); err != nil {
		t.Fatal(err)
	}
	g := NewWithInterceptor(ic)
	input, _ := json.Marshal(map[string]string{"command": marker + "-deny"})
	dec, matched := ic.Match("Bash", input)
	t.Logf("matched=%v action=%s rule=%s", matched, dec.Action, dec.RuleName)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	blocked, msg, _ := g.Hooks().PreToolUse(ctx, "Bash", input)
	t.Logf("blocked=%v msg=%s", blocked, msg)
	if !blocked {
		t.Fatal("deny must block")
	}
}
