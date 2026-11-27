package server

import "os"

// secretEnv lists the credentials read from the environment only at startup:
// KESTREL_PG_DSN by NewManager, the API keys by agent.FromEnv inside New.
var secretEnv = []string{"KESTREL_PG_DSN", "ANTHROPIC_API_KEY", "OPENAI_API_KEY"}

// ScrubSecretEnv removes secretEnv from the process environment once startup has
// read it. Child processes (agent shells, custom tools, MCP stdio servers) copy
// os.Environ() when they are spawned, so they no longer inherit these values.
//
// It runs inside New, after both readers and before the MCP discovery goroutine
// and the task resume loop: both can spawn children, and resuming a task starts
// workers that run shells. Scrubbing in main after New returned left that window
// open.
func ScrubSecretEnv() {
	for _, k := range secretEnv {
		_ = os.Unsetenv(k)
	}
}

// Option configures New. Options keep the test call sites unchanged: only the
// binary opts into scrubbing, because tests create several servers in one
// process and still need KESTREL_PG_DSN on later calls.
type Option func(*Server)

// WithNoBackgroundRuntimes keeps New from resuming persisted tasks, starting the
// concurrency reconciler and the archive worker. Live wiring tests connect to a
// deployment's database to inspect what an agent would see; without this they also
// resume that deployment's tasks in the test process, duplicating workers and
// letting a second engine write to the same graph.
func WithNoBackgroundRuntimes() Option {
	return func(s *Server) { s.noBackgroundRuntimes = true }
}

// WithSecretScrub makes New drop the startup secrets after reading them, before
// the MCP discovery goroutine and the task resume loop can spawn children.
func WithSecretScrub() Option { return func(s *Server) { s.scrubSecrets = true } }
