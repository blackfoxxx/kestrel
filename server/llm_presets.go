package server

import (
	"net/http"

	"kestrel/agent"
)

// llmPresets serves the provider preset table (agent/presets.go): wire format,
// base URL, suggested models and the *names* of the environment variables that
// may hold a key (never a key value). Static data — no database, no secrets.
//
// The UI uses it to fill the "add profile" form for OpenRouter, DeepSeek,
// OrcaRouter, norefusal.ai and friends instead of duplicating those URLs in
// TypeScript, where they would silently drift from what FromEnv honours.
func (s *Server) llmPresets(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"presets": agent.ProviderPresets()})
}
