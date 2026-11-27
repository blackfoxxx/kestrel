package agent

import (
	"os"
	"strings"

	"github.com/Autumn-27/norma/llm"
)

// ProviderPreset is a hosted LLM endpoint this build ships defaults for: the
// wire format it speaks, its base URL, a starting model and the environment
// variables checked for its key.
//
// Presets are conveniences, not a whitelist. Every hosted gateway below speaks
// the OpenAI Chat Completions wire protocol, so a profile saved by hand with
// format "openai" plus that base URL is equivalent; the preset only removes the
// copy-paste. A private gateway is configured the same way (or with
// KESTREL_LLM_BASE_URL).
type ProviderPreset struct {
	ID      string   `json:"id"`       // stable id: KESTREL_LLM_PROVIDER value and the UI preset key
	Label   string   `json:"label"`    // display name
	Format  string   `json:"format"`   // wire format: anthropic | openai | openai-responses | ollama
	BaseURL string   `json:"base_url"` // API root; the provider appends the endpoint path itself
	Models  []string `json:"models"`   // suggested models, first = default
	KeyEnv  []string `json:"key_env"`  // env vars checked in order; empty = keyless
	Note    string   `json:"note,omitempty"`
	DocsURL string   `json:"docs_url,omitempty"`
}

// providerPresets is the single source of truth. The UI fetches it from
// GET /api/llm/presets, and FromEnv consults it for KESTREL_LLM_PROVIDER.
//
// Order is the order the UI lists them in: first the formats a fresh install is
// most likely to have a key for, then the routers, then the specialist gateways.
var providerPresets = []ProviderPreset{
	{
		ID:      "anthropic",
		Label:   "Anthropic",
		Format:  "anthropic",
		BaseURL: "https://api.anthropic.com",
		Models:  []string{"claude-opus-4-8", "claude-sonnet-4-5"},
		KeyEnv:  []string{"ANTHROPIC_API_KEY"},
		DocsURL: "https://docs.anthropic.com/en/api/getting-started",
	},
	{
		ID:      "openai",
		Label:   "OpenAI",
		Format:  "openai",
		BaseURL: "https://api.openai.com/v1",
		Models:  []string{"gpt-4o"},
		KeyEnv:  []string{"OPENAI_API_KEY"},
		DocsURL: "https://platform.openai.com/docs",
	},
	{
		ID:      "deepseek",
		Label:   "DeepSeek",
		Format:  "openai",
		BaseURL: "https://api.deepseek.com/v1",
		Models:  []string{"deepseek-chat", "deepseek-reasoner"},
		KeyEnv:  []string{"DEEPSEEK_API_KEY"},
		Note:    "Native API, OpenAI wire format. deepseek-chat is the general model; deepseek-reasoner also returns its reasoning trace, so keep streaming on.",
		DocsURL: "https://api-docs.deepseek.com",
	},
	{
		ID:      "openrouter",
		Label:   "OpenRouter",
		Format:  "openai",
		BaseURL: "https://openrouter.ai/api/v1",
		Models:  []string{"openrouter/auto", "anthropic/claude-sonnet-4.5", "openai/gpt-5"},
		KeyEnv:  []string{"OPENROUTER_API_KEY"},
		Note:    "One key across hundreds of models. openrouter/auto lets the router pick; a concrete slug pins a provider. Fallbacks are configured on the account.",
		DocsURL: "https://openrouter.ai/docs",
	},
	{
		ID:      "orca",
		Label:   "OrcaRouter",
		Format:  "openai",
		BaseURL: "https://api.orcarouter.ai/v1",
		Models:  []string{"orcarouter/auto"},
		KeyEnv:  []string{"ORCAROUTER_API_KEY", "ORCA_API_KEY"},
		Note:    "Adaptive router: orcarouter/auto grades each prompt and forwards it to the model that clears the bar, with failover. The cyber-tier models require business verification.",
		DocsURL: "https://docs.orcarouter.ai",
	},
	{
		ID:      "refuseless",
		Label:   "Refuseless",
		Format:  "openai",
		BaseURL: "https://api.refuseless.com/v1",
		Models:  []string{"glm-5.3-abliterated", "deepseek-v4.1-flash-abliterated", "minimax-m3.1-flash"},
		KeyEnv:  []string{"REFUSELESS_API_KEY"},
		Note:    "Hosted abliterated open weights (refusal behaviour removed from the weights, not prompted away). The same host also answers the Anthropic Messages API at /v1/messages.",
		DocsURL: "https://docs.refuseless.com",
	},
	{
		ID:      "ollama",
		Label:   "Ollama (local, no key)",
		Format:  "ollama",
		BaseURL: DefaultOllamaBaseURL,
		Models:  []string{"llama3.2"},
		DocsURL: "https://ollama.com",
	},
}

// ProviderPresets returns the presets in display order. The slice is copied so
// a caller (the HTTP handler) cannot mutate the table.
func ProviderPresets() []ProviderPreset {
	out := make([]ProviderPreset, len(providerPresets))
	for i, p := range providerPresets {
		out[i] = p
		out[i].Models = append([]string(nil), p.Models...)
		out[i].KeyEnv = append([]string(nil), p.KeyEnv...)
	}
	return out
}

// presetAliases maps the spellings an operator is likely to type onto the
// canonical id. The visible names on the providers' own sites differ from the
// ids we use, and a typo in KESTREL_LLM_PROVIDER used to fall through to
// Anthropic silently — which shipped ANTHROPIC_API_KEY to a foreign base URL.
var presetAliases = map[string]string{
	"claude":        "anthropic",
	"orcarouter":    "orca",
	"orca-router":   "orca",
	"open-router":   "openrouter",
	"deep-seek":     "deepseek",
	"refuesless":    "refuseless", // the spelling this was requested with
	"refuseless.ai": "refuseless",
	"refusal-free":  "refuseless",
	"refusal_free":  "refuseless",
	"local":         "ollama",
}

// ProviderPresetByID looks a preset up by id or alias, case-insensitively.
func ProviderPresetByID(id string) (ProviderPreset, bool) {
	key := strings.ToLower(strings.TrimSpace(id))
	if a, ok := presetAliases[key]; ok {
		key = a
	}
	for _, p := range providerPresets {
		if p.ID == key {
			return p, true
		}
	}
	return ProviderPreset{}, false
}

// APIKeyFromEnv returns the first non-empty key among the preset's variables.
func (p ProviderPreset) APIKeyFromEnv() string {
	for _, name := range p.KeyEnv {
		if v := strings.TrimSpace(os.Getenv(name)); v != "" {
			return v
		}
	}
	return ""
}

// Keyless reports whether the preset is usable without an API key (only the
// local Ollama server is).
func (p ProviderPreset) Keyless() bool { return len(p.KeyEnv) == 0 }

// formatOf maps a preset's wire format onto the llm.Format constants. Kept next
// to the table so a new preset cannot silently inherit the wrong protocol.
func formatOf(format string) llm.Format {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "openai":
		return llm.FormatOpenAI
	case "openai-responses":
		return llm.FormatOpenAIResponses
	case "ollama":
		return FormatOllama
	default:
		return llm.FormatAnthropic
	}
}

// applyPreset fills an unresolved Config from a preset: format always, base
// URL/model/key only where the caller has not overridden them already.
func (c *Config) applyPreset(p ProviderPreset) {
	c.Format = formatOf(p.Format)
	if strings.TrimSpace(c.BaseURL) == "" {
		c.BaseURL = p.BaseURL
	}
	if strings.TrimSpace(c.Model) == "" && len(p.Models) > 0 {
		c.Model = p.Models[0]
	}
	if strings.TrimSpace(c.APIKey) == "" {
		c.APIKey = p.APIKeyFromEnv()
	}
	if c.Format == FormatOllama {
		c.BaseURL = normalizeOllamaBaseURL(c.BaseURL)
	}
}
