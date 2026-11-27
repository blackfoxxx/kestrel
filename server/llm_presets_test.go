package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"kestrel/agent"
)

// 预设接口是静态表:不碰数据库、不返回任何密钥值,只返回环境变量名。
func TestLLMPresetsEndpoint(t *testing.T) {
	s := &Server{}
	rec := httptest.NewRecorder()
	s.llmPresets(rec, httptest.NewRequest(http.MethodGet, "/api/llm/presets", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct == "" || ct[:16] != "application/json" {
		t.Fatalf("Content-Type=%q, want application/json", ct)
	}
	var body struct {
		Presets []agent.ProviderPreset `json:"presets"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(body.Presets) != len(agent.ProviderPresets()) {
		t.Fatalf("got %d presets, want %d", len(body.Presets), len(agent.ProviderPresets()))
	}
	byID := map[string]agent.ProviderPreset{}
	for _, p := range body.Presets {
		byID[p.ID] = p
	}
	for _, want := range []string{"openrouter", "deepseek", "orca", "refuseless", "ollama"} {
		p, ok := byID[want]
		if !ok {
			t.Fatalf("preset %q missing from the response", want)
		}
		if p.BaseURL == "" || p.Format == "" {
			t.Errorf("%s: incomplete preset %+v", want, p)
		}
	}
	// The response must never carry a key: only the variable names to look in.
	if p := byID["openrouter"]; len(p.KeyEnv) != 1 || p.KeyEnv[0] != "OPENROUTER_API_KEY" {
		t.Errorf("openrouter key_env=%v, want [OPENROUTER_API_KEY]", p.KeyEnv)
	}
}
