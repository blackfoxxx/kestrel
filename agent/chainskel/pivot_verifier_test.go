package chainskel

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestVerifierChecklistGeneralAlways(t *testing.T) {
	for _, v := range []string{"", "某种没见过的洞", "weird-vuln"} {
		out := VerifierChecklist(v)
		if !strings.Contains(out, "walk every item to disprove the finding") {
			t.Fatalf("vulnclass=%q is missing the fixed section header:\n%s", v, out)
		}
		for _, want := range []string{"Universal criteria", "200 ≠ it works", "Anchor the expected marker", "Negative ≠ no bug"} {
			if !strings.Contains(out, want) {
				t.Fatalf("vulnclass=%q 通用层缺 %q:\n%s", v, want, out)
			}
		}
		if strings.Contains(out, "Class-specific criteria") {
			t.Fatalf("vulnclass=%q must not get class-specific criteria when nothing matched:\n%s", v, out)
		}
	}
}

func TestVerifierChecklistClasses(t *testing.T) {
	cases := []struct {
		vulnclass string
		class     string
		want      string // 专项判据里的锚点词
	}{
		{"SQL注入", "sqli", "true/false fork"},
		{"sqli (time-based)", "sqli", "baseline"},
		{"XSS 反射型", "xss", "Echo ≠ executable"},
		{"跨站脚本", "xss", "Echo"},
		{"SSRF", "ssrf", "source IP"},
		{"命令注入", "cmdi", "correspond linearly"},
		{"远程命令执行(RCE)", "cmdi", "linear"},
		{"文件上传", "upload", "Landing + parsing"},
		{"越权访问", "auth-bypass", "Two-account"},
		{"IDOR", "auth-bypass", "Two-account"},
		{"敏感信息泄露", "info-leak", "authenticity"},
	}
	for _, c := range cases {
		out := VerifierChecklist(c.vulnclass)
		if !strings.Contains(out, "→ "+c.class) {
			t.Fatalf("vulnclass=%q 应归一到 %s:\n%s", c.vulnclass, c.class, out)
		}
		if !strings.Contains(out, c.want) {
			t.Fatalf("vulnclass=%q 专项判据缺 %q:\n%s", c.vulnclass, c.want, out)
		}
		if !strings.Contains(out, "Universal criteria") {
			t.Fatalf("vulnclass=%q universal layer must always be present:\n%s", c.vulnclass, out)
		}
	}
	// 顺序敏感:命令注入不能被 sqli 的"注入"类锚点截胡。
	if out := VerifierChecklist("命令注入"); !strings.Contains(out, "→ cmdi") {
		t.Fatalf("命令注入应归一到 cmdi 而非 sqli:\n%s", out)
	}
}

func TestPivotHintsByTags(t *testing.T) {
	out := PivotHints([]string{"web"}, "", 3)
	if out == "" {
		t.Fatal("web tag 应抽出转向条目")
	}
	if !strings.Contains(out, "[web] ") {
		t.Fatalf("转向条目应带类别标记:\n%s", out)
	}
	if !strings.HasPrefix(out, "Optional pivot paths") {
		t.Fatalf("缺引导行:\n%s", out)
	}
	if total := strings.Count(out, "\n- ["); total != 3 {
		t.Fatalf("max=3 应恰取 3 条, got %d:\n%s", total, out)
	}
	// 内容应来自骨架"转向:"后的原文(web.md 首条)。
	if !strings.Contains(out, "No fork → switch to time-blind/OOB") {
		t.Fatalf("应抽出自骨架的转向原文:\n%s", out)
	}
}

func TestPivotHintsMaxCap(t *testing.T) {
	out := PivotHints([]string{"web"}, "", 1)
	if total := strings.Count(out, "\n- ["); total != 1 {
		t.Fatalf("max=1 应只取 1 条, got %d:\n%s", total, out)
	}
	if PivotHints([]string{"web"}, "", 0) != "" {
		t.Fatal("max<=0 应返回空")
	}
}

func TestPivotHintsFallbackSummary(t *testing.T) {
	// tags 全非法 → 回退 summary 关键词匹配。
	out := PivotHints([]string{"bogus"}, "内网隧道选型与横向", 3)
	if !strings.Contains(out, "[pivot] ") {
		t.Fatalf("非法 tag 应回退关键词匹配到 pivot:\n%s", out)
	}
}

func TestPivotHintsNoMatchDegrades(t *testing.T) {
	if out := PivotHints(nil, "随便看看", 3); out != "" {
		t.Fatalf("无匹配应返回空(调用方用通用措辞), got:\n%s", out)
	}
	if out := PivotHints(nil, "", 3); out != "" {
		t.Fatal("空输入应返回空")
	}
}

func TestPivotHintsForIntent(t *testing.T) {
	out := PivotHintsForIntent(payload(t, map[string]any{"summary": "x", "chain_tags": []string{"web"}}), 3)
	if !strings.Contains(out, "[web] ") {
		t.Fatalf("payload 入口应按 chain_tags 出 web 转向:\n%s", out)
	}
	if out := PivotHintsForIntent(json.RawMessage(`{bad json`), 3); out != "" {
		t.Fatal("payload 解析失败应返回空")
	}
}

func TestRefsGuideForIntent(t *testing.T) {
	out := RefsGuideForIntent(payload(t, map[string]any{"summary": "打某站", "chain_tags": []string{"web"}}))
	if !strings.Contains(out, "skills/chains-web/refs/") || !strings.Contains(out, "exact filenames in the matching SKILL.md") {
		t.Fatalf("web tag 应给出 refs 指引:\n%s", out)
	}
	// 双 tag:两个路径都在一行里。
	out = RefsGuideForIntent(payload(t, map[string]any{"summary": "x", "chain_tags": []string{"web", "ad", "pivot"}}))
	if !strings.Contains(out, "skills/chains-web/refs/") || !strings.Contains(out, "skills/chains-ad/refs/") {
		t.Fatalf("前 2 个 tag 的路径都应在:\n%s", out)
	}
	if strings.Contains(out, "chains-pivot") {
		t.Fatal("第 3 个 tag 超上限不应出现")
	}
	// 无 tag 回退关键词;无命中静默。
	out = RefsGuideForIntent(payload(t, map[string]any{"summary": "做 sql 注入测试"}))
	if !strings.Contains(out, "skills/chains-web/refs/") {
		t.Fatalf("关键词回退应给出 web refs 指引:\n%s", out)
	}
	if out := RefsGuideForIntent(payload(t, map[string]any{"summary": "随便看看"})); out != "" {
		t.Fatalf("匹配不中应静默不注入, got:\n%s", out)
	}
	if out := RefsGuideForIntent(json.RawMessage(`{bad json`)); out != "" {
		t.Fatal("payload 解析失败应静默不注入")
	}
}
