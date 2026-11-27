package agent

import (
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// clearLLMEnv removes every variable FromEnv consults, so each case starts from
// the same empty box (t.Setenv restores the original values afterwards).
func clearLLMEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		"KESTREL_LLM_PROVIDER", "KESTREL_LLM_MODEL", "KESTREL_LLM_BASE_URL",
		"KESTREL_LLM_PROXY", "KESTREL_LLM_STREAM",
		"ANTHROPIC_API_KEY", "OPENAI_API_KEY",
		"OPENROUTER_API_KEY", "DEEPSEEK_API_KEY",
		"ORCAROUTER_API_KEY", "ORCA_API_KEY",
		"NOREFUSAL_API_KEY", "REFUSAL_FREE_API_KEY",
	} {
		t.Setenv(k, "")
	}
}

// 网关预设:一个环境变量 + 一个 key 就能配好第三方网关,格式/地址/默认模型
// 都来自 presets.go 的表,而不是每个网关单独写一段 switch。
func TestFromEnvGatewayPresets(t *testing.T) {
	cases := []struct {
		provider   string
		keyEnv     string
		key        string
		wantFormat llm.Format
		wantBase   string
		wantModel  string
	}{
		{"openrouter", "OPENROUTER_API_KEY", "sk-or-1", llm.FormatOpenAI, "https://openrouter.ai/api/v1", "anthropic/claude-sonnet-4.5"},
		{"OpenRouter", "OPENROUTER_API_KEY", "sk-or-1", llm.FormatOpenAI, "https://openrouter.ai/api/v1", "anthropic/claude-sonnet-4.5"},
		{"deepseek", "DEEPSEEK_API_KEY", "sk-ds-1", llm.FormatOpenAI, "https://api.deepseek.com/v1", "deepseek-chat"},
		{"orca", "ORCAROUTER_API_KEY", "orca-1", llm.FormatOpenAI, "https://api.orcarouter.ai/v1", "orcarouter/auto"},
		{"orcarouter", "ORCA_API_KEY", "orca-2", llm.FormatOpenAI, "https://api.orcarouter.ai/v1", "orcarouter/auto"},
		{"norefusal", "NOREFUSAL_API_KEY", "nr_live_1", llm.FormatOpenAI, "https://api.norefusal.ai/v1", "qwen3.8-flash-next"},
		{"refuesless", "NOREFUSAL_API_KEY", "nr_live_1", llm.FormatOpenAI, "https://api.norefusal.ai/v1", "qwen3.8-flash-next"},
	}
	for _, tc := range cases {
		clearLLMEnv(t)
		t.Setenv("KESTREL_LLM_PROVIDER", tc.provider)
		t.Setenv(tc.keyEnv, tc.key)
		c, ok := FromEnv()
		if !ok {
			t.Fatalf("%s: FromEnv returned ok=false", tc.provider)
		}
		if c.Format != tc.wantFormat {
			t.Errorf("%s: format=%v, want %v", tc.provider, c.Format, tc.wantFormat)
		}
		if c.BaseURL != tc.wantBase {
			t.Errorf("%s: base=%q, want %q", tc.provider, c.BaseURL, tc.wantBase)
		}
		if c.Model != tc.wantModel {
			t.Errorf("%s: model=%q, want %q", tc.provider, c.Model, tc.wantModel)
		}
		if c.APIKey != tc.key {
			t.Errorf("%s: key=%q, want %q", tc.provider, c.APIKey, tc.key)
		}
	}
}

// 只导出一个网关 key、不写 KESTREL_LLM_PROVIDER 时,也能推断出网关:
// 以前这种情况直接 ok=false,引擎空转。
func TestFromEnvInfersGatewayFromLoneKey(t *testing.T) {
	clearLLMEnv(t)
	t.Setenv("OPENROUTER_API_KEY", "sk-or-lone")
	c, ok := FromEnv()
	if !ok {
		t.Fatal("FromEnv returned ok=false with a lone OPENROUTER_API_KEY")
	}
	if c.Format != llm.FormatOpenAI || !strings.Contains(c.BaseURL, "openrouter.ai") {
		t.Fatalf("got format=%v base=%q, want openai/openrouter", c.Format, c.BaseURL)
	}
	if c.Model != "anthropic/claude-sonnet-4.5" {
		t.Fatalf("model=%q, want the preset default", c.Model)
	}
}

// 显式 base URL / model 仍然优先于预设(私有网关、自建代理都走这条路)。
func TestFromEnvPresetDoesNotOverrideExplicitValues(t *testing.T) {
	clearLLMEnv(t)
	t.Setenv("KESTREL_LLM_PROVIDER", "deepseek")
	t.Setenv("DEEPSEEK_API_KEY", "sk-ds")
	t.Setenv("KESTREL_LLM_BASE_URL", "https://gw.internal/v1")
	t.Setenv("KESTREL_LLM_MODEL", "deepseek-reasoner")
	c, ok := FromEnv()
	if !ok {
		t.Fatal("FromEnv returned ok=false")
	}
	if c.BaseURL != "https://gw.internal/v1" || c.Model != "deepseek-reasoner" {
		t.Fatalf("base=%q model=%q, explicit values must win over the preset", c.BaseURL, c.Model)
	}
}

// 云端网关没有 key 就是不可用 —— 预设不能把它变成匿名端点。
func TestFromEnvGatewayWithoutKeyIsUnusable(t *testing.T) {
	clearLLMEnv(t)
	t.Setenv("KESTREL_LLM_PROVIDER", "orca")
	if _, ok := FromEnv(); ok {
		t.Fatal("FromEnv must refuse a cloud gateway with no key")
	}
}

// 拼写别名(站点上的名字、常见写法)都要能解析到同一份预设。
func TestProviderPresetByIDAliases(t *testing.T) {
	cases := map[string]string{
		"orcarouter":   "orca",
		"Orca-Router":  "orca",
		"open-router":  "openrouter",
		"OpenRouter":   "openrouter",
		"refusal_free": "norefusal",
		"refusal-free": "norefusal",
		"norefusal.ai": "norefusal",
		"claude":       "anthropic",
		"local":        "ollama",
	}
	for in, want := range cases {
		p, ok := ProviderPresetByID(in)
		if !ok || p.ID != want {
			t.Errorf("ProviderPresetByID(%q) = %q,%v; want %q", in, p.ID, ok, want)
		}
	}
	if _, ok := ProviderPresetByID("definitely-not-a-provider"); ok {
		t.Error("an unknown id must not resolve")
	}
}

// 表自身的完整性:UI 直接渲染它,坏的条目会变成点了没反应的按钮。
func TestProviderPresetsWellFormed(t *testing.T) {
	seen := map[string]bool{}
	for _, p := range ProviderPresets() {
		if p.ID == "" || p.Label == "" || p.BaseURL == "" {
			t.Errorf("incomplete preset: %+v", p)
		}
		if seen[p.ID] {
			t.Errorf("duplicate preset id %q", p.ID)
		}
		seen[p.ID] = true
		if len(p.Models) == 0 && p.Format != "ollama" {
			t.Errorf("%s: no suggested model", p.ID)
		}
		if p.ID != "ollama" && !strings.HasPrefix(p.BaseURL, "https://") {
			t.Errorf("%s: base URL %q is not https", p.ID, p.BaseURL)
		}
		switch p.Format {
		case "anthropic", "openai", "openai-responses", "ollama":
		default:
			t.Errorf("%s: unknown format %q", p.ID, p.Format)
		}
		if p.Keyless() != (p.ID == "ollama") {
			t.Errorf("%s: keyless=%v, only the local Ollama preset is keyless", p.ID, p.Keyless())
		}
	}
	// The four canonical formats keep their historical names, so a preset id can
	// never shadow them.
	for _, id := range []string{"anthropic", "openai", "ollama"} {
		if !seen[id] {
			t.Errorf("preset %q is missing", id)
		}
	}
}
