package agent

import (
	"encoding/json"
	"strings"
	"testing"
)

// add_intent 的 chain_tags:合法值写入意图 payload(不破坏原有契约),非法值/超 2 个报错。
func TestAddOneIntentChainTags(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	task, err := d.CreateTask("chain tags", "test chain_tags", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	tools := NewToolSet(d.Exploration(task.ExplorationID), "planner")
	tools.SetTaskID(task.ID)

	id, err := tools.addOneIntent(intentItem{Summary: "对 example.com 登录口做 sql 注入测试", ChainTags: []string{" Web ", "sqli?"}})
	_ = id
	if err == nil || !strings.Contains(err.Error(), "chain_tags") {
		t.Fatalf("非法 tag 应报 chain_tags 错, got err=%v", err)
	}

	if _, err := tools.addOneIntent(intentItem{Summary: "x", ChainTags: []string{"web", "ad", "priv"}}); err == nil {
		t.Fatal("超过 2 个 tag 应报错")
	}

	id, err = tools.addOneIntent(intentItem{Summary: "对 example.com 登录口做 sql 注入测试", ChainTags: []string{"web", "PRIV"}})
	if err != nil {
		t.Fatalf("合法 tags 不应报错: %v", err)
	}
	n, err := tools.ts.GetNode(id)
	if err != nil || n == nil {
		t.Fatalf("取意图节点: %v", err)
	}
	var p map[string]any
	if err := json.Unmarshal(n.Payload, &p); err != nil {
		t.Fatalf("payload unmarshal: %v", err)
	}
	tags, _ := p["chain_tags"].([]any)
	if len(tags) != 2 || tags[0] != "web" || tags[1] != "priv" {
		t.Fatalf("payload must carry the normalized chain_tags [web priv], got: %s", n.Payload)
	}
	// 原有字段不受影响
	if _, ok := p["summary"]; !ok {
		t.Fatalf("payload missing summary: %s", n.Payload)
	}
}

// L2 meta 铁律:静态常量追加在 planner/worker system 的代码固定尾。
func TestSystemPromptMetaRules(t *testing.T) {
	p := plannerSystem("拿下X", "/data", "/data")
	if !strings.Contains(p, "meta iron rules (counter-questioning discipline, in force at all times)") {
		t.Fatal("plannerSystem is missing the planner meta iron rules")
	}
	w := workerSystem("", "", "/data", "/data", false)
	if !strings.Contains(w, "meta iron rules (observation authenticity and stuck self-check)") {
		t.Fatal("workerSystem 缺 worker 版 meta 铁律")
	}
}
