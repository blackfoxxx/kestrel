// session.go 装配立足点session子系统（内网渗透期 1a,INTRANET-PIVOT-DESIGN.md §4.2):
// 进程内 Registry + DB 恢复 + 四个 host 工具（register_session/session_exec/
// session_read/session_write)。工具全部是普通工具调用——自动过 guard 审批、
// 自动进 activity 留痕，这是相对外部通道的本质优势。
//
// 立足点策略（foothold ladder):webshell 优先为主通道；反弹/隧道后期经主通道投递。
package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"kestrel/agent"
	"kestrel/db"
	"kestrel/guard"
	"kestrel/session"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// maxSessionToolOutput 是 session_exec/session_read 返回给模型的输出上限（64KB)。
const maxSessionToolOutput = 64 * 1024

// 启动探活参数（治理假存活：靶场已停、台账仍显示 alive):只探 last_beat 超过
// sessionStaleProbeAge 的 alive session（新鲜session近期刚用过，不必再探）;每session
// startupProbePerTimeout 超时，最多 startupProbeMaxConc 并发，整体预算
// startupProbeBudget。阈值改动只动 sessionStaleProbeAge 这一个常量。
const (
	sessionStaleProbeAge   = 24 * time.Hour
	startupProbePerTimeout = 8 * time.Second
	startupProbeBudget     = 60 * time.Second
	startupProbeMaxConc    = 8
)

// sessionNeedsStartupProbe 是启动探活的阈值判定（纯函数，可测）:
// alive 且 last_beat 距今超过 age 才需要探活；恰好在边界上不算陈旧。
func sessionNeedsStartupProbe(rec *db.SessionRecord, now time.Time, age time.Duration) bool {
	return rec != nil && rec.Status == db.SessionAlive && now.Sub(rec.LastBeat) > age
}

// initSessions 建session注册表与落库访问层，并从 DB 恢复存活session
// (restore_reverse_listeners 模式：启动重建驱动，不逐条重探马型）。恢复后对
// 陈旧（last_beat 超 sessionStaleProbeAge）session做一次异步启动探活
// (startupProbeStale)：失败诚实标 dead，治理假存活；新鲜session仍由下次使用时的
// 真实请求验证。失败只记日志，不拖垮启动。
func (s *Server) initSessions() {
	if s.m.pg == nil {
		return
	}
	s.sessStore = db.NewSessionStore(s.m.pg, s.jwtKey)
	s.sessReg = session.NewRegistry()
	if s.noBackgroundRuntimes {
		// Inspection mode (live wiring tests): the registry exists so the tools are
		// instantiable, but nothing is restored or probed against the deployment.
		return
	}
	recs, err := s.sessStore.List(s.ctx, db.SessionAlive)
	if err != nil {
		log.Printf("[session] startup recovery read failed: %v", err)
		return
	}
	restored := 0
	for _, rec := range recs {
		var sec session.Secret
		if err := json.Unmarshal(rec.Secret, &sec); err != nil {
			log.Printf("[session] session %d secret parse failed, skipped: %v", rec.ID, err)
			continue
		}
		var sh *session.HTTPShell
		switch rec.Kind {
		case "http_php", "http_phpcmd", "http_jsp", "http_aspx", "http_phpenc", "http_jspenc":
			sh, err = session.RestoreHTTPShell(rec.ID, sec)
		case "reverse":
			// 期 5:reverse session活在 penelope 进程内存,MCP 接入参数随平台进程
			// 丢失,不可恢复——initReverse 已统一诚实标 dead,这里静默跳过。
			continue
		default:
			log.Printf("[session] session %d type %s not supported for restore in this release, skipping", rec.ID, rec.Kind)
			continue
		}
		if err != nil {
			log.Printf("[session] session %d restore failed, skipping: %v", rec.ID, err)
			continue
		}
		s.sessReg.Add(sh)
		restored++
	}
	if len(recs) > 0 {
		log.Printf("[session] startup restore: %d/%d live sessions loaded into registry", restored, len(recs))
	}
	// 启动卫生：对陈旧（last_beat 超 24h)alive session异步探活，失败诚实标 dead。
	// 异步执行不拖启动；整体预算 60s 内完成。
	go s.startupProbeStale(recs)
}

// startupProbeStale 对陈旧 alive session并发探活：成功刷新 last_beat（状态归
// alive),失败诚实标 dead。只探注册表内session（reverse/恢复失败的行无驱动可探，
// 维持现状）。结束后日志汇报「启动探活：N 活 M 死」。
func (s *Server) startupProbeStale(recs []*db.SessionRecord) {
	ctx, cancel := context.WithTimeout(s.ctx, startupProbeBudget)
	defer cancel()
	sem := make(chan struct{}, startupProbeMaxConc)
	var wg sync.WaitGroup
	var aliveN, deadN atomic.Int64
	probed := 0
	now := time.Now()
	for _, rec := range recs {
		if !sessionNeedsStartupProbe(rec, now, sessionStaleProbeAge) {
			continue
		}
		sess, ok := s.sessReg.Get(rec.ID)
		if !ok {
			continue
		}
		probed++
		wg.Add(1)
		go func(id int64, sess session.Session) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			pctx, pcancel := context.WithTimeout(ctx, startupProbePerTimeout)
			err := sess.Test(pctx)
			pcancel()
			// 状态落库用独立短 ctx：探活 ctx 可能已随预算/超时取消，标死必须落库。
			dctx, dcancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer dcancel()
			if err != nil {
				if uerr := s.sessStore.UpdateStatus(dctx, id, db.SessionDead); uerr != nil {
					log.Printf("[session] startup liveness probe: failed to persist session %d marked dead: %v", id, uerr)
				}
				deadN.Add(1)
				return
			}
			_ = s.sessStore.UpdateStatus(dctx, id, db.SessionAlive)
			s.sessStore.Touch(dctx, id)
			aliveN.Add(1)
		}(rec.ID, sess)
	}
	wg.Wait()
	if probed > 0 {
		log.Printf("[session] startup liveness probe: %d alive %d dead (%d stale sessions probed)",
			aliveN.Load(), deadN.Load(), probed)
	}
}

// sessionRoECheck 在登记session前校验目标 URL 的 host 是否在本任务 RoE 范围内：
// strict 拦截、warn 告警放行、范围未登记/范围内直接放行。返回告警文本（可空）
// 与拦截错误（可空）。非任务运行（无 task scope 可查）按未登记范围放行。
func (s *Server) sessionRoECheck(ctx context.Context, rawURL string) (string, error) {
	ri := agent.RunInfoFrom(ctx)
	if ri.TaskID <= 0 || s.m.pg == nil {
		return "", nil
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return "", nil // 提取不出目标 = 无目标,不拦截（与 guard RoE 保守取向一致）
	}
	mode, _, _ := s.m.pg.GetSetting(settingRoEEnforcement)
	if strings.EqualFold(strings.TrimSpace(mode), "off") {
		return "", nil
	}
	rows, err := s.m.pg.Assets().ListTaskScope(ri.TaskID)
	if err != nil {
		return "", nil // 读取失败按未登记范围处理（fail-open,与 guard 一致）
	}
	verdict := guard.NewScopeMatcher(scopeRulesFromRows(rows)).Check(u.Hostname())
	if verdict != guard.ScopeOut {
		return "", nil
	}
	msg := fmt.Sprintf("RoE authorization scope check: webshell target %s is not within the registered scope of this task (task %d). "+
		"To allow it: add the target to the task scope (add_task_scope), or set roe_enforcement to warn/off in system settings.",
		u.Hostname(), ri.TaskID)
	if strings.EqualFold(strings.TrimSpace(mode), "strict") {
		return "", fmt.Errorf("%s", msg)
	}
	return "⚠ " + msg, nil // warn：告警放行
}

// --- host 工具（默认绑 worker;seed 进 tools 表，按 agent 过滤） ---

func sessionPerm(context.Context, json.RawMessage, permission.Context) permission.Decision {
	return permission.Allowed()
}

// sessionTools 返回立足点工具(期 1a 四个 + 加密马生成 + 期 2 被动侦察)。sessReg 为 nil
// (DB 未就绪)时不提供。
func (s *Server) sessionTools() []actool.CoreTool {
	if s.sessReg == nil || s.sessStore == nil {
		return nil
	}
	return []actool.CoreTool{
		s.registerSessionTool(),
		s.sessionExecTool(),
		s.sessionReadTool(),
		s.sessionWriteTool(),
		s.generateWebshellTool(), // 自研加密马生成(phpenc/jspenc)
		s.sessionReconTool(),     // 期 2 被动侦察(只读命令包 + recon 解析)
	}
}

// registerSessionTool 让 worker 把拿到的 webshell 登记为平台管理的立足点session：
// 先无害探针探测马型，成功才落库登记；失败返回探针回显摘要，不伪造成功。
func (s *Server) registerSessionTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "register_session",
		Description: "[Foothold main channel] Register an obtained webshell as a platform-managed session. " +
			"Shell type: PHP eval one-liner (php), PHP command-execution shell (phpcmd: the POST parameter is the shell command directly, the shell body execs and echoes directly, no eval), jsp / aspx / auto (auto-detect, eval probe and cmd probe classify the type separately); self-developed encrypted shell (phpenc/jspenc, generated by generate_webshell)," +
			"Encrypted shells communicate fully encrypted with a per-session key; registration must pass secret=the key_b64 returned by generate_webshell. " +
			"First send a harmless probe to the URL (plaintext shell: echo a sentinel; encrypted shell: op=probe encrypted probe) to detect the shell type and available execution functions; register only after the probe succeeds," +
			"Returns session_id, shell type (eval/cmd/jsp/aspx/enc), available execution functions, disable_functions fingerprint and availability of the built-in LD_PRELOAD bypass; " +
			"On failure returns an explicit reason (distinguishing shell unreachable / probe protocol mismatch / suspected interception, with an echo summary, no fabrication). At registration the target host goes through RoE task scope validation. " +
			"Foothold strategy: webshell is the preferred main channel; subsequent session_exec/session_read/session_write all execute on the target side through it, mind OPSEC.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"url":      strParam("Full webshell URL, including scheme (required)"),
				"password": strParam("Connection password (POST field name, default cmd; not needed for encrypted shells)"),
				"lang":     strParam("Shell language: php / phpcmd (PHP command-execution shell, the POST parameter is the shell command directly) / jsp / aspx / auto (plaintext shell, default auto); phpenc / jspenc (self-developed encrypted shell)"),
				"secret":   strParam("Encrypted shell key (required only for phpenc/jspenc: the key_b64 returned by generate_webshell)"),
			},
			"required": []any{"url"},
		},
		ReadOnly:    func(json.RawMessage) bool { return false },
		Permissions: sessionPerm,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				URL      string `json:"url"`
				Password string `json:"password"`
				Lang     string `json:"lang"`
				Secret   string `json:"secret"`
			}
			_ = json.Unmarshal(in, &a)
			a.URL = strings.TrimSpace(a.URL)
			if a.URL == "" {
				return actool.Errorf("url is a required parameter"), nil
			}
			warn, roeErr := s.sessionRoECheck(ctx, a.URL)
			if roeErr != nil {
				return actool.Errorf(roeErr.Error()), nil
			}
			var sh *session.HTTPShell
			var info session.ProbeInfo
			var err error
			if a.Lang == "phpenc" || a.Lang == "jspenc" {
				// 模型常把加密马密钥本能地放进 password(一句话马的连接密钥语义),
				// secret 为空时接受 password 作为别名,避免可预期的误用循环。
				if strings.TrimSpace(a.Secret) == "" {
					a.Secret = strings.TrimSpace(a.Password)
				}
				if a.Secret == "" {
					return actool.Errorf("Encrypted shell (" + a.Lang + ") registration requires a key: put the key_b64 returned by generate_webshell into the secret (or password) parameter"), nil
				}
				sh, info, err = session.ProbeEnc(ctx, a.URL, a.Lang, a.Secret)
			} else {
				sh, info, err = session.Probe(ctx, a.URL, a.Password, a.Lang)
			}
			if err != nil {
				return actool.Errorf("Probe failed: " + err.Error()), nil
			}
			secret, _ := json.Marshal(sh.Secret())
			ri := agent.RunInfoFrom(ctx)
			rec := &db.SessionRecord{
				Kind: info.Kind, URL: a.URL, Secret: secret, Lang: info.Lang,
				Status: db.SessionAlive, CreatedByTask: ri.TaskID, CreatedByIntent: ri.IntentID,
			}
			id, err := s.sessStore.Create(ctx, rec)
			if err != nil {
				return actool.Errorf("Failed to persist session: " + err.Error()), nil
			}
			sh.SetID(id)
			s.sessReg.Add(sh)
			// webshell 本身登记为 endpoint 资产（复用 insert_assets 路径）;best-effort。
			var assetID int64
			if s.m.Assets() != nil {
				if aid, aerr := s.m.Assets().UpsertEndpoint(db.UpsertEndpointReq{
					URL: a.URL, Method: "POST", TaskID: ri.TaskID,
				}); aerr == nil {
					assetID = aid
					s.sessStore.SetHostAsset(ctx, id, aid)
				}
			}
			out := map[string]any{
				"session_id": id, "kind": info.Kind, "lang": info.Lang,
				"variant": info.Variant, "funcs": info.Funcs, "platform": info.Platform,
				"shell_type": shellTypeLabel(info), "message": registerMessage(info),
			}
			if assetID > 0 {
				out["host_asset_id"] = assetID
			}
			// disable_functions 指纹与内建绕过可用性（复盘 R1)：如实上报，不伪造。
			if strings.HasPrefix(info.Lang, "php") && info.Variant != "cmd" {
				out["disable_functions"] = info.DisableFunctions
				out["mail"], out["putenv"] = info.Mail, info.Putenv
				if info.Bypass != "" {
					out["bypass"], out["bypass_lib"] = info.Bypass, info.BypassLib
				}
				if info.BypassNote != "" {
					out["bypass_note"] = info.BypassNote
				}
			}
			if len(info.Funcs) == 0 && strings.HasPrefix(info.Lang, "php") && info.Variant != "cmd" {
				if info.Bypass != "" {
					out["warning"] = "The target PHP has disabled all command execution functions (disable_functions); direct execution via session_exec is unavailable, file read/write still works; " +
						"Registered LD_PRELOAD bypass (.so already delivered " + info.BypassLib + "), wiring session_exec to the bypass execution is a follow-up item"
				} else {
					out["warning"] = "The target PHP has disabled all command execution functions (disable_functions); session_exec is unavailable, file read/write still works"
				}
			}
			if warn != "" {
				out["roe_warning"] = warn
			}
			return jsonResult(out)
		},
	})
}

// shellTypeLabel 给模型的人类可读马型标签。
func shellTypeLabel(info session.ProbeInfo) string {
	switch {
	case strings.HasSuffix(info.Lang, "enc"):
		return "enc"
	case info.Lang == "phpcmd" || info.Variant == "cmd":
		return "cmd"
	case info.Lang == "php":
		return "eval"
	default:
		return info.Lang
	}
}

// registerMessage 是登记结论的明示文案（复盘 R1：命令马登记成功必须明示）。
func registerMessage(info session.ProbeInfo) string {
	switch shellTypeLabel(info) {
	case "cmd":
		return "Registered as a command-execution shell (cmdshell): session_exec passes shell commands straight through (sentinel sync), file read/write goes over the shell base64 channel"
	case "enc":
		return "Registered as an encrypted session (" + info.Lang + "): fully encrypted communication"
	case "eval":
		if info.DisableFunctions {
			if info.Bypass != "" {
				return "Registered as a PHP eval shell; disable_functions fully disabled, direct execution via session_exec unavailable, LD_PRELOAD bypass confirmed available"
			}
			return "Registered as a PHP eval shell; disable_functions fully disabled, session_exec unavailable, file read/write only"
		}
		return "Registered as a PHP eval shell (" + info.Variant + " family)"
	default:
		return "Registered as " + info.Lang + " session"
	}
}

// generateWebshellTool 生成自研加密 webshell 马体（phpenc/jspenc):AES-256-GCM
// 全密文通信 + 随机填充（PHP 无 GCM 时马体运行时降级 CBC+HMAC)，每session独立随机
// 密钥，变量/函数名每份随机化。工具只在平台侧渲染模板，不触碰目标。
func (s *Server) generateWebshellTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "generate_webshell",
		Description: "Generate a self-developed encrypted webshell body (phpenc/jspenc): requests/responses fully encrypted (AES-256-GCM; the body automatically downgrades to CBC+HMAC when PHP lacks GCM), random padding to kill traffic signatures," +
			"per-session independent random key, randomized variable names; optional light obfuscation (string splitting/concatenation, avoiding the high-signature eval(base64) form). " +
			"Returns the shell body content, a suggested filename, the key_b64 and a key digest. " +
			"Usage: upload content to the target under the above filename (via an existing foothold or a file upload vulnerability), then register_session(lang=phpenc|jspenc, secret=key_b64) to register it as an encrypted session.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"lang":      strParam("Shell body language: php / jsp (required)"),
				"obfuscate": map[string]any{"type": "boolean", "description": "Light syntax morphing of the PHP shell body (string splitting/concatenation), default false"},
				"note":      strParam("Note (returned with the generation result for audit cross-reference, optional)"),
			},
			"required": []any{"lang"},
		},
		ReadOnly:    func(json.RawMessage) bool { return true }, // 只读：平台侧渲染，无外部副作用
		Permissions: sessionPerm,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Lang      string `json:"lang"`
				Obfuscate bool   `json:"obfuscate"`
				Note      string `json:"note"`
			}
			_ = json.Unmarshal(in, &a)
			gen, err := session.GenerateShell(a.Lang, a.Obfuscate, a.Note)
			if err != nil {
				return actool.Errorf("Shell body generation failed: " + err.Error()), nil
			}
			return jsonResult(gen)
		},
	})
}

// sessionExecTool 经session在目标侧执行命令（目标侧执行 = 网络位置在立足点）。
func (s *Server) sessionExecTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "session_exec",
		Description: "Execute a shell command on the [target side] through a registered foothold session (foothold main channel, webshell preferred). " +
			"Complex commands (containing quotes/newlines) are automatically base64-written to a target temp file and then executed, cleaned up afterwards; temp files are namespaced by the calling worker's" +
			"task_intent prefix for isolation, execution is serialized per session (to prevent output crosstalk between workers). " +
			"Returns stdout/stderr; stderr is merged with stdout (the webshell channel cannot separate them); output over 64KB is truncated and marked. " +
			"The command runs on the target machine, mind OPSEC (logs/processes/network traces).",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"session_id": map[string]any{"type": "integer", "description": "session id returned by register_session"},
				"command":    strParam("shell command to execute on the target side"),
				"timeout":    map[string]any{"type": "integer", "description": "Timeout in seconds (optional, default 15)"},
			},
			"required": []any{"session_id", "command"},
		},
		ReadOnly:    func(json.RawMessage) bool { return false },
		Permissions: sessionPerm,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				SessionID int64  `json:"session_id"`
				Command   string `json:"command"`
				Timeout   int    `json:"timeout"`
			}
			_ = json.Unmarshal(in, &a)
			sess, err := s.lookupSession(a.SessionID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			timeout := time.Duration(a.Timeout) * time.Second
			// per-worker 命名空间（复盘 R5)：目标侧临时文件按 task_intent 前缀
			// 注入，多 worker 共用同一session不再互相覆盖落盘脚本；驱动内
			// per-session 锁保证同session执行串行，防输出串台。
			ri := agent.RunInfoFrom(ctx)
			execCtx := session.WithTmpPrefix(ctx, session.WorkerTmpPrefix(ri.TaskID, ri.IntentID))
			stdout, stderr, err := sess.Exec(execCtx, a.Command, timeout)
			s.sessStore.Touch(ctx, a.SessionID)
			if err != nil {
				return actool.Errorf("Execution failed: " + err.Error()), nil
			}
			out := map[string]any{"stdout": truncateOutput(stdout), "stderr": truncateOutput(stderr)}
			if len(stdout) > maxSessionToolOutput || len(stderr) > maxSessionToolOutput {
				out["truncated"] = true
			}
			return jsonResult(out)
		},
	})
}

// sessionReadTool 经session读目标侧文件（大文件分块）。
func (s *Server) sessionReadTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "session_read",
		Description: "Read a target-side file through a foothold session (large files are automatically chunked at 512KB). " +
			"Text returns content (over 64KB truncated and marked); binary returns content_base64.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"session_id": map[string]any{"type": "integer", "description": "session id"},
				"path":       strParam("Absolute path of the target-side file"),
			},
			"required": []any{"session_id", "path"},
		},
		ReadOnly:    func(json.RawMessage) bool { return false },
		Permissions: sessionPerm,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				SessionID int64  `json:"session_id"`
				Path      string `json:"path"`
			}
			_ = json.Unmarshal(in, &a)
			sess, err := s.lookupSession(a.SessionID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			data, err := sess.ReadFile(ctx, strings.TrimSpace(a.Path))
			s.sessStore.Touch(ctx, a.SessionID)
			if err != nil {
				return actool.Errorf("Read failed: " + err.Error()), nil
			}
			out := map[string]any{"size": len(data)}
			truncated := false
			if len(data) > maxSessionToolOutput {
				data = data[:maxSessionToolOutput]
				truncated = true
			}
			if utf8.Valid(data) {
				out["content"] = string(data)
			} else {
				out["content_base64"] = base64.StdEncoding.EncodeToString(data)
			}
			if truncated {
				out["truncated"] = true
			}
			return jsonResult(out)
		},
	})
}

// sessionWriteTool 经session写目标侧文件（大文件分块 append)。
func (s *Server) sessionWriteTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "session_write",
		Description: "Write a file to the target side through a foothold session (binary-safe, large files automatically appended in 512KB chunks). " +
			"Writing files is a high-risk write operation, mind OPSEC (writing to disk has a detection surface for AV engines).",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"session_id":     map[string]any{"type": "integer", "description": "session id"},
				"path":           strParam("Absolute path of the target-side file"),
				"content":        strParam("Text content (either this or content_base64)"),
				"content_base64": strParam("base64 of binary content (either this or content, takes precedence)"),
			},
			"required": []any{"session_id", "path"},
		},
		ReadOnly:    func(json.RawMessage) bool { return false },
		Permissions: sessionPerm,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				SessionID     int64  `json:"session_id"`
				Path          string `json:"path"`
				Content       string `json:"content"`
				ContentBase64 string `json:"content_base64"`
			}
			_ = json.Unmarshal(in, &a)
			sess, err := s.lookupSession(a.SessionID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			data := []byte(a.Content)
			if a.ContentBase64 != "" {
				data, err = base64.StdEncoding.DecodeString(a.ContentBase64)
				if err != nil {
					return actool.Errorf("Failed to decode content_base64: " + err.Error()), nil
				}
			}
			if err := sess.WriteFile(ctx, strings.TrimSpace(a.Path), data); err != nil {
				return actool.Errorf("Write failed: " + err.Error()), nil
			}
			s.sessStore.Touch(ctx, a.SessionID)
			return jsonResult(map[string]any{"bytes": len(data), "path": a.Path})
		},
	})
}

// lookupSession 从注册表取session；查无返回带语义错误。
func (s *Server) lookupSession(id int64) (session.Session, error) {
	if id <= 0 {
		return nil, fmt.Errorf("session_id is required and must be > 0")
	}
	sess, ok := s.sessReg.Get(id)
	if !ok {
		return nil, fmt.Errorf("session %d does not exist (not registered / deleted / restore failed after process restart), re-register with register_session", id)
	}
	return sess, nil
}

// truncateOutput 截断超长输出并标注。
func truncateOutput(s string) string {
	if len(s) <= maxSessionToolOutput {
		return s
	}
	return s[:maxSessionToolOutput] + fmt.Sprintf("\n...[output truncated: %d bytes total, only first %d returned]", len(s), maxSessionToolOutput)
}

// seedSessionTools 把四个session工具 seed 进 tools 表、默认绑定 worker
// （与 stage_share 同一套 SeedTool 首插入语义：老库的用户编辑不被覆盖）。
func (s *Server) seedSessionTools() {
	workerAgents, _ := json.Marshal([]string{"worker"})
	for _, t := range s.sessionTools() {
		schema, _ := json.Marshal(t.InputSchema())
		if err := s.m.PG().SeedTool(t.Name(), t.Description(), schema, workerAgents); err != nil {
			log.Printf("[tools] seed %s failed: %v", t.Name(), err)
		}
	}
}
