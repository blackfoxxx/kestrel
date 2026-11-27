package guard

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/url"
	"strings"

	"kestrel/intercept"
	"github.com/Autumn-27/norma/hook"
)

// RoEConfig wires the RoE authorization-scope check (F5 / AUDIT-REPORT H2) into
// the PreToolUse chain. All fields are optional; a nil Scope disables the check
// entirely (保持现状语义).
type RoEConfig struct {
	// Mode returns the enforcement mode from settings 键 roe_enforcement:
	// "off" | "warn" | "deny" | "strict". 空/未知值按 warn(默认)。
	// deny 直接拦截(无人工审批往返);strict 走审批,无人值守任务会等到超时。
	Mode func() string
	// Scope returns the task's registered scope rules; server 装配时从
	// db task_scope 拉取。空列表 = 未登记范围 → Unknown → 放行。
	Scope func(taskID int64) []ScopeRule
	// TaskIDOf extracts the task id from the hook ctx (server 注入
	// agent.RunInfoFrom;guard 不反向依赖 agent 包)。nil → 0 → Unknown。
	TaskIDOf func(ctx context.Context) int64
	// Allow returns host suffixes that are always treated as in-scope: the
	// operator's declared tooling egress (package mirrors, code hosts, the VPN
	// probe). Fetching a public wordlist is not an engagement target, and
	// flagging it teaches the agent to hunt for proxies instead of testing the
	// target. Entries are matched as suffixes on the hostname; an entry without
	// a dot is ignored so a typo cannot widen the allowlist to a whole TLD.
	Allow func() []string
}

// SetRoE installs the RoE scope check. Zero RoEConfig disables it.
func (g *Guard) SetRoE(cfg RoEConfig) {
	g.mu.Lock()
	g.roe = cfg
	g.mu.Unlock()
}

// roeMode normalizes the configured mode; 默认 warn。
func (c RoEConfig) mode() string {
	if c.Mode == nil {
		return "warn"
	}
	switch strings.ToLower(strings.TrimSpace(c.Mode())) {
	case "off":
		return "off"
	case "strict":
		return "strict"
	case "deny":
		return "deny"
	default:
		return "warn"
	}
}

// checkRoE is the PreToolUse RoE scope gate: extract interaction targets from
// the tool call and compare them against the task's registered scope. Returns
// stop=true with a hook.Result when the call is gated (strict ask / block).
// In / Unknown / no-target all pass through.
func (g *Guard) checkRoE(ctx context.Context, ev hook.Event, cmd string) (hook.Result, bool) {
	g.mu.Lock()
	cfg := g.roe
	g.mu.Unlock()
	if cfg.Scope == nil {
		return hook.Result{}, false
	}
	mode := cfg.mode()
	if mode == "off" {
		return hook.Result{}, false
	}
	var taskID int64
	if cfg.TaskIDOf != nil {
		taskID = cfg.TaskIDOf(ctx)
	}
	if taskID <= 0 {
		return hook.Result{}, false // 非任务运行(chat 等),无范围可查 → Unknown → 放行
	}
	hosts := roeHosts(ev.ToolName, ev.Input, cmd)
	if len(hosts) == 0 {
		return hook.Result{}, false // 提取不出目标 = 无目标,不拦截(保守取向)
	}
	if len(cfg.allow()) > 0 {
		hosts = withoutAllowedHosts(hosts, cfg.allow())
		if len(hosts) == 0 {
			return hook.Result{}, false // 全是已声明的工具出口(镜像/代码仓/探测端点),不是任务目标
		}
	}
	matcher := NewScopeMatcher(cfg.Scope(taskID))
	var out []string
	unknown := false
	for _, h := range hosts {
		switch matcher.Check(h) {
		case ScopeOut:
			out = append(out, h)
		case ScopeUnknown:
			unknown = true
		}
	}
	if len(out) == 0 {
		return hook.Result{}, false // In 或 Unknown → 放行
	}
	if unknown {
		// 部分目标出了已登记范围、部分无规则可依 —— 按 Out 处理已有的违规即可。
		log.Printf("[guard][roe] task %d some targets have no scope rule to rely on: %v", taskID, hosts)
	}
	reason := roeMessage(out, cfg.Scope(taskID))
	switch mode {
	case "strict":
		return g.roeAsk(ctx, ev, reason)
	case "deny":
		// Deterministic block, no human round-trip: an unattended task that wanders
		// to an unrelated third-party service should be told "no" in the same turn,
		// not wait out the approval timeout. The agent still sees the reason and can
		// pick an in-scope route.
		g.record(ev.ToolName, "block", reason, cmd)
		log.Printf("[guard][roe] task %d out-of-scope target (deny, blocked): %s", taskID, reason)
		return g.block(ev.ToolName, systemBlockMessage(reason), ""), true
	}
	// warn:放行,但写 guard 审计 + 日志。
	g.record(ev.ToolName, "allow", reason, cmd)
	log.Printf("[guard][roe] task %d out-of-scope target (warn, allowed): %s", taskID, reason)
	return hook.Result{}, false
}

// allow returns the declared tooling-egress suffixes, never nil-dereferencing a
// partially wired config.
func (c RoEConfig) allow() []string {
	if c.Allow == nil {
		return nil
	}
	return c.Allow()
}

// withoutAllowedHosts drops hosts covered by the operator's tooling-egress
// allowlist. Matching mirrors ScopeMatcher: exact host or a dot-boundary suffix,
// case-insensitive, ports and trailing dots stripped.
func withoutAllowedHosts(hosts []string, allow []string) []string {
	out := make([]string, 0, len(hosts))
	for _, h := range hosts {
		if !hostAllowed(h, allow) {
			out = append(out, h)
		}
	}
	return out
}

// hostAllowed reports whether host is covered by an allowlist entry.
func hostAllowed(host string, allow []string) bool {
	h := normalizeHost(host)
	if h == "" {
		return false
	}
	for _, raw := range allow {
		d := strings.ToLower(strings.TrimSpace(raw))
		d = strings.TrimPrefix(d, "*.")
		d = strings.TrimPrefix(d, ".")
		d = strings.TrimSuffix(d, ".")
		if d == "" || !strings.Contains(d, ".") {
			continue // a bare label (or "*") must never match every host
		}
		if h == d || strings.HasSuffix(h, "."+d) {
			return true
		}
	}
	return false
}

// roeAsk routes a strict-mode out-of-scope call through the same human-approval
// machinery as intercept ask rules; without an interceptor it hard-blocks.
func (g *Guard) roeAsk(ctx context.Context, ev hook.Event, reason string) (hook.Result, bool) {
	if g.interceptor == nil {
		return g.block(ev.ToolName, systemBlockMessage(reason), ""), true
	}
	if ctx.Err() != nil {
		return g.block(ev.ToolName, systemBlockMessage("Work canceled, execution blocked by platform safety controls"), ""), true
	}
	dec := intercept.Decision{Action: "ask", RuleName: "Built-in RoE scope enforcement", Message: reason}
	convID := intercept.ConvIDFromContext(ctx)
	if !g.interceptor.HandleAsk(ctx, convID, dec, ev.ToolName, ev.Input) {
		return g.block(ev.ToolName, systemBlockMessage("Target outside RoE scope, manual approval not granted (user rejected or approval timed out)"), ""), true
	}
	// 审批通过只豁免 RoE 这一道,其余拦截规则照常评估(不借 RoE 审批绕过 deny 规则)。
	g.interceptor.Log(ctx, convID, dec, ev.ToolName, ev.Input, "allowed")
	return hook.Result{}, false
}

// roeMessage builds the human/agent-facing justification for an out-of-scope
// verdict: 命中的 host、登记的范围规则、如何关闭/降级。
func roeMessage(out []string, rules []ScopeRule) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "RoE authorization-scope check: target %s is not in this task's registered scope", strings.Join(out, ", "))
	if len(rules) > 0 {
		parts := make([]string, 0, len(rules))
		for _, r := range rules {
			parts = append(parts, r.Kind+"="+r.Value)
		}
		fmt.Fprintf(&sb, " (registered: %s)", strings.Join(parts, ", "))
	}
	sb.WriteString(". To allow it: add the target to the task scope (add_task_scope), declare the service as tooling egress (roe_allow_hosts), or set roe_enforcement to warn (log only) / off in system settings.")
	return sb.String()
}

// roeHosts returns the interaction targets of a tool call: ExtractHosts over
// the shell surface for Bash 类工具,URL host for WebFetch。
func roeHosts(toolName string, input []byte, cmd string) []string {
	if cmd != "" {
		return ExtractHosts(cmd)
	}
	// Any tool that names a URL is checked, not just WebFetch: the HTTP probe
	// tools (http_variant_matrix, race_burst) target a host the same way a fetch
	// does, and a tool added later should not need a guard change to be in scope.
	var in struct {
		URL string `json:"url"`
	}
	if json.Unmarshal(input, &in) == nil && in.URL != "" {
		if u, err := url.Parse(in.URL); err == nil && u.Hostname() != "" {
			return []string{u.Hostname()}
		}
	}
	_ = toolName
	return nil
}
