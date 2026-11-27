// tunnel.go 装配多层代理隧道子系统（内网渗透期 3a,INTRANET-PIVOT-DESIGN.md
// §4.3/4.3a):tunnel.Manager（进程看护 + 健康health interval）+ 四个 host 工具
// (tunnel_probe/tunnel_deploy/tunnel_list/tunnel_teardown，默认绑 worker)。
// 隧道是长寿命受管资源：平台 server 进程、目标 client 进程、stage 投递条目全部
// 落 tunnels 台账；工具描述明确「用完 teardown，不要用裸 Bash 自起隧道进程」。
package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"kestrel/agent"
	"kestrel/config"
	"kestrel/db"
	"kestrel/guard"
	"kestrel/tunnel"
	actool "github.com/Autumn-27/norma/tool"
)

// initTunnels 建隧道运行时：chisel 二进制解析（KESTREL_CHISEL_PATH > data/tools/chisel)、
// 台账访问层、端口审计挂钩、平台重启孤儿行标 error（诚实，不装活）、健康health interval启动。
// 失败只记日志，不拖垮启动。
func (s *Server) initTunnels(dataDir string) {
	if s.m.pg == nil || s.sessReg == nil {
		return
	}
	chiselPath := strings.TrimSpace(os.Getenv("KESTREL_CHISEL_PATH"))
	if chiselPath == "" {
		chiselPath = filepath.Join(dataDir, "tools", "chisel")
	}
	suo5Path := strings.TrimSpace(os.Getenv("KESTREL_SUO5_PATH"))
	if suo5Path == "" {
		suo5Path = filepath.Join(dataDir, "tools", "suo5")
	}
	suo5PayloadsDir := strings.TrimSpace(os.Getenv("KESTREL_SUO5_PAYLOADS_DIR"))
	if suo5PayloadsDir == "" {
		suo5PayloadsDir = filepath.Join(dataDir, "tools", "suo5-payloads")
	}
	mgr, err := tunnel.NewManager(tunnel.Options{
		Store:           db.NewTunnelStore(s.m.pg),
		Stage:           s.stage,
		Sessions:        s.sessReg,
		ChiselPath:      chiselPath,
		Suo5Path:        suo5Path,
		Suo5PayloadsDir: suo5PayloadsDir,
		DataDir:         dataDir,
	})
	if err != nil {
		log.Printf("[tunnel] disabled: %v", err)
		return
	}
	// 隧道 server 监听口登记进端口审计台账（受管资源原则：台账外监听才告警）。
	mgr.OnListenStart = registerManagedPort
	mgr.OnListenStop = unregisterManagedPort
	// 期 3b:隧道状态变化(新增/死亡/重拉/teardown)→ 热切换该任务 MITM 实例上游。
	mgr.OnStateChange = s.m.RefreshTaskProxy
	s.tunnels = mgr
	if !s.noBackgroundRuntimes {
		mgr.MarkOrphansError(s.ctx) // 平台重启 = server 进程全灭，诚实标 error，health interval按 deploy_params 重拉
		mgr.StartHealth(s.ctx)
	}
	log.Printf("[tunnel] multi-layer tunnel subsystem ready（port pool %s，health interval %v)", config.TunnelPortRange(), tunnel.HealthInterval)
}

// callbackHost 取目标回连平台用的主机地址（KESTREL_CALLBACK_ADDR 的 host 部分）。
func callbackHost() (string, error) {
	addr := config.CallbackAddr()
	if addr == "" {
		return "", fmt.Errorf("platform callback address not configured: set KESTREL_CALLBACK_ADDR=<platform IP:port reachable from the target> and retry")
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr, nil //  bare host（无端口）也接受
	}
	return host, nil
}

// roeCheckHost 校验目标 host 是否在本任务 RoE 范围内（与 register_session 同一套：
// strict 拦截、warn 告警放行、fail-open)。返回告警文本与拦截错误。
func (s *Server) roeCheckHost(ctx context.Context, host string) (string, error) {
	ri := agent.RunInfoFrom(ctx)
	if ri.TaskID <= 0 || s.m.pg == nil || host == "" {
		return "", nil
	}
	mode, _, _ := s.m.pg.GetSetting(settingRoEEnforcement)
	if strings.EqualFold(strings.TrimSpace(mode), "off") {
		return "", nil
	}
	rows, err := s.m.pg.Assets().ListTaskScope(ri.TaskID)
	if err != nil {
		return "", nil // 读取失败按未登记范围处理（fail-open，与 guard 一致）
	}
	verdict := guard.NewScopeMatcher(scopeRulesFromRows(rows)).Check(host)
	if verdict != guard.ScopeOut {
		return "", nil
	}
	msg := fmt.Sprintf("RoE scope check: tunnel target %s is not within the registered scope of this task (task %d). "+
		"To allow it: add the target to the task scope (add_task_scope), or change roe_enforcement to warn/off in system settings.",
		host, ri.TaskID)
	if strings.EqualFold(strings.TrimSpace(mode), "strict") {
		return "", fmt.Errorf("%s", msg)
	}
	return "⚠ " + msg, nil
}

// sessionVerifyAddr 取立足点会话的 webshell host:port 作为 socks 决定性验证目标
// （目标一定能回连自己的 web 端口——这是「隧道真的通」的最硬证据）。
func (s *Server) sessionVerifyAddr(ctx context.Context, sessionID int64) string {
	if s.sessStore == nil {
		return ""
	}
	rec, err := s.sessStore.Get(ctx, sessionID)
	if err != nil || rec == nil || rec.URL == "" {
		return ""
	}
	u, err := url.Parse(rec.URL)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return net.JoinHostPort(u.Hostname(), port)
}

// --- host 工具（默认绑 worker;seed 进 tools 表，按 agent 过滤） ---

// tunnelTools 返回隧道四工具。tunnels 为 nil(DB 未就绪）时不提供。
func (s *Server) tunnelTools() []actool.CoreTool {
	if s.tunnels == nil {
		return nil
	}
	return []actool.CoreTool{
		s.tunnelProbeTool(),
		s.tunnelDeployTool(),
		s.tunnelListTool(),
		s.tunnelTeardownTool(),
	}
}

// tunnelProbeTool 出网探测 + 选型建议（四件套之 probe)。
func (s *Server) tunnelProbeTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "tunnel_probe",
		Description: "[Tunnel toolkit 1/4 · probe] Measure egress capability on the target side through the foothold session: TCP callback to the platform's common ports (443/80/53) " +
			"and sampled ports from the tunnel port pool (tunnel_port_range start/end), HTTP egress, DNS recursion, optionally ICMP. " +
			"TCP probe has three states: connected or refused (RST proves the path is open, just nothing listening yet) both count as reachable; only timeout counts as filtered. " +
			"Returns evidence for each probe + a tiered evidence-based adapter selection conclusion (including suggested_adapter): " +
			"TCP egress works -> recommend tunnel_deploy adapter=chisel reverse socks; all egress blocked but webshell usable -> " +
			"recommend tunnel_deploy adapter=suo5 (HTTP tunnel, does not depend on egress); DNS only -> command-channel-level note. " +
			"Run this before starting a tunnel; don't build blindly.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"session_id": map[string]any{"type": "integer", "description": "foothold session id (returned by register_session)"},
				"icmp":       map[string]any{"type": "boolean", "description": "whether to add an ICMP probe (noisy, default false)"},
			},
			"required": []any{"session_id"},
		},
		ReadOnly:    func(json.RawMessage) bool { return false },
		Permissions: sessionPerm,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				SessionID int64 `json:"session_id"`
				ICMP      bool  `json:"icmp"`
			}
			_ = json.Unmarshal(in, &a)
			sess, err := s.lookupSession(a.SessionID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			host, err := callbackHost()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			// 探测目标 = 常用回连口 443/80/53 + 隧道port pool采样（起始终端各 1 个）:
			// 隧道实际要用的监听口必须被探测到，否则「常用口被过滤」会误判 TCP 出不去。
			addrs := tunnel.ProbeAddrs(host, config.TunnelPortRange())
			rep, err := tunnel.Probe(ctx, sess, addrs, a.ICMP)
			if err != nil {
				return actool.Errorf("probe failed: " + err.Error()), nil
			}
			return jsonResult(map[string]any{
				"report":     rep,
				"conclusion": tunnel.Conclude(rep),
			})
		},
	})
}

// tunnelDeployTool 计划+部署+决定性验证（四件套之 plan+deploy)。
func (s *Server) tunnelDeployTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "tunnel_deploy",
		Description: "[Tunnel toolkit 2/4 · plan and deploy] Deploy a reverse tunnel through the foothold session. Two adapters: " +
			"adapter=chisel (default capability): used when the target has TCP egress; the platform starts a chisel server, and the binary is delivered via managed staging to the target to call back; " +
			"adapter=suo5 (target has no egress scenario, gap from the Hongri 3 retrospective): HTTP tunnel, payload (suo5.jsp/php/aspx, auto-selected by session language) " +
			"written to the same directory as the webshell; the platform suo5 CLI establishes socks5 over inbound HTTP, fully independent of target egress, only supports kind=socks; " +
			"adapter=auto (default): run probe on site; if TCP egress works -> chisel, otherwise -> suo5. " +
			"kind=socks creates a reverse socks5 (returns the platform loopback socks_addr); kind=portfwd creates a single-port forward (chisel only, target=host:port required). " +
			"Flow: deploy -> decisive in-tunnel verification (real CONNECT to the webshell host through socks); only mark alive if it passes; roll back layer by layer on any failure. " +
			"[Tunnels are long-lived managed resources] Always reclaim with tunnel_teardown when done; do not start tunnel processes with raw Bash yourself (no ledger, they will be reaped). " +
			"The portfwd target host goes through RoE task scope validation.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"session_id": map[string]any{"type": "integer", "description": "foothold session id"},
				"kind":       strParam("tunnel type: socks (reverse socks5) / portfwd (single-port forward, chisel only), required"),
				"target":     strParam("required for portfwd: the internal target host:port accessed through the tunnel"),
				"adapter":    strParam("adapter: auto (default, driven by probe conclusion) / chisel (target has egress) / suo5 (target has no egress, socks only)"),
			},
			"required": []any{"session_id", "kind"},
		},
		ReadOnly:    func(json.RawMessage) bool { return false },
		Permissions: sessionPerm,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				SessionID int64  `json:"session_id"`
				Kind      string `json:"kind"`
				Target    string `json:"target"`
				Adapter   string `json:"adapter"`
			}
			_ = json.Unmarshal(in, &a)
			sess, err := s.lookupSession(a.SessionID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			cbHost, err := callbackHost()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			kind := strings.TrimSpace(a.Kind)
			adapter := strings.ToLower(strings.TrimSpace(a.Adapter))
			if adapter == "" {
				adapter = "auto"
			}
			switch adapter {
			case "auto", tunnel.AdapterChisel, tunnel.AdapterSuo5:
			default:
				return actool.Errorf(fmt.Sprintf("invalid adapter: %q (auto|chisel|suo5)", a.Adapter)), nil
			}
			if adapter == tunnel.AdapterSuo5 && kind != tunnel.KindSocks {
				return actool.Errorf("suo5 adapter only supports kind=socks (HTTP socks tunnel for no-egress scenarios); use chisel for portfwd"), nil
			}
			if adapter == "auto" {
				// probe 结论驱动：portfwd 只能 chisel;socks 现场跑 probe,
				// 能 TCP 出网→chisel，全 filtered/仅 DNS/仅 ICMP→suo5（不依赖出网）。
				adapter = tunnel.AdapterChisel
				if kind == tunnel.KindSocks {
					rep, perr := tunnel.Probe(ctx, sess, tunnel.ProbeAddrs(cbHost, config.TunnelPortRange()), false)
					if perr != nil {
						return actool.Errorf("auto adapter selection probe failed (you can skip it by explicitly setting adapter=chisel|suo5): " + perr.Error()), nil
					}
					if concl := tunnel.Conclude(rep); concl.Grade != tunnel.GradeTCPEgress {
						adapter = tunnel.AdapterSuo5
						log.Printf("[tunnel] auto selection: probe tier %s (target has no TCP egress) -> adapter=suo5", concl.Grade)
					}
				}
			}
			ri := agent.RunInfoFrom(ctx)
			opts := &tunnel.PlanOpts{
				TaskID:       ri.TaskID,
				ViaSessionID: a.SessionID,
				CallbackHost: cbHost,
				DataDir:      s.tunnels.PlanDataDir(),
			}
			opts.PortMin, opts.PortMax, err = tunnel.ParsePortRange(config.TunnelPortRange())
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			used, err := s.tunnels.OccupiedPorts(ctx)
			if err != nil {
				return actool.Errorf("failed to summarize port usage: " + err.Error()), nil
			}
			opts.UsedPorts = used
			opts.CanListen = tunnel.CanListen
			var roeWarn string
			var plan *tunnel.Plan
			if adapter == tunnel.AdapterSuo5 {
				shellURL := s.sessionShellURL(ctx, a.SessionID)
				if shellURL == "" {
					return actool.Errorf(fmt.Sprintf("cannot get the webshell URL for session %d (the suo5 payload must be written to the same directory); cannot deploy suo5", a.SessionID)), nil
				}
				plan, err = tunnel.PlanSuo5(&tunnel.Suo5PlanOpts{
					TaskID:       ri.TaskID,
					ViaSessionID: a.SessionID,
					ShellURL:     shellURL,
					SessionKind:  sess.Kind(),
					VerifyAddr:   s.sessionVerifyAddr(ctx, a.SessionID),
					PortMin:      opts.PortMin,
					PortMax:      opts.PortMax,
					UsedPorts:    opts.UsedPorts,
					CanListen:    opts.CanListen,
					DataDir:      opts.DataDir,
				})
			} else {
				switch kind {
				case tunnel.KindSocks:
					opts.VerifyAddr = s.sessionVerifyAddr(ctx, a.SessionID)
					plan, err = tunnel.PlanSocks(opts)
				case tunnel.KindPortfwd:
					host, portStr, perr := net.SplitHostPort(strings.TrimSpace(a.Target))
					if perr != nil || host == "" {
						return actool.Errorf("portfwd requires target=host:port (e.g. 10.0.0.8:3306)"), nil
					}
					port, perr := strconv.Atoi(portStr)
					if perr != nil || port <= 0 {
						return actool.Errorf("invalid target port: " + portStr), nil
					}
					warn, roeErr := s.roeCheckHost(ctx, host)
					if roeErr != nil {
						return actool.Errorf(roeErr.Error()), nil
					}
					roeWarn = warn
					opts.TargetHost, opts.TargetPort = host, port
					plan, err = tunnel.PlanPortfwd(opts)
				default:
					return actool.Errorf("kind is required: socks | portfwd"), nil
				}
			}
			if err != nil {
				return actool.Errorf("plan generation failed: " + err.Error()), nil
			}
			rec, err := s.tunnels.Deploy(ctx, plan)
			if err != nil {
				s.auditWrite(&db.AuditEntry{
					Channel: auditChannelTunnel, Action: "tunnel.deploy",
					TaskID: agent.RunInfoFrom(ctx).TaskID, IntentID: agent.RunInfoFrom(ctx).IntentID,
					Target:  net.JoinHostPort(plan.TargetHost, strconv.Itoa(plan.TargetPort)),
					Outcome: "error", Error: err.Error(),
					Detail: auditDetail(map[string]any{"kind": plan.Kind, "adapter": plan.Adapter, "session_id": a.SessionID}),
				})
				return actool.Errorf("deployment failed (rolled back layer by layer): " + err.Error()), nil
			}
			s.auditWrite(&db.AuditEntry{
				Channel: auditChannelTunnel, Action: "tunnel.deploy",
				TaskID: agent.RunInfoFrom(ctx).TaskID, IntentID: agent.RunInfoFrom(ctx).IntentID,
				Target:  net.JoinHostPort(plan.TargetHost, strconv.Itoa(plan.TargetPort)),
				Outcome: "ok",
				// The auth token lives in the ledger deploy_params; the audit row only
				// records the shape of the tunnel, never its credential.
				Detail: auditDetail(map[string]any{
					"tunnel_id": rec.ID, "kind": rec.Kind, "adapter": rec.Adapter,
					"listen_host": plan.ListenHost, "listen_port": plan.SocksPort,
					"target_host": plan.TargetHost, "target_port": plan.TargetPort,
					"session_id": a.SessionID, "state": rec.State,
				}),
			})
			out := map[string]any{
				"tunnel_id": rec.ID,
				"kind":      rec.Kind,
				"adapter":   rec.Adapter,
				"state":     rec.State,
				"note": "Tunnels are managed long-lived resources: reclaim with tunnel_teardown when done; the platform auto-restarts on link loss (max 3 times). " +
					"The auth token is stored only in the ledger deploy_params.",
			}
			if rec.Kind == tunnel.KindSocks {
				addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(plan.SocksPort))
				out["socks_addr"] = addr
				out["socks_url"] = "socks5://" + addr // 期 3b 按任务 proxyEnv 直接消费此形式
				if rec.Adapter == tunnel.AdapterSuo5 {
					// suo5 入口带 --auth 鉴权：消费方必须带口令（台账 deploy_params 有，平台内部消费用）。
					out["socks_url"] = "socks5://" + plan.AuthUser + ":" + plan.AuthPass + "@" + addr
					out["payload_url"] = plan.PayloadURL
				}
			} else {
				out["forward_addr"] = net.JoinHostPort("127.0.0.1", strconv.Itoa(plan.LocalPort))
				out["forward_to"] = net.JoinHostPort(plan.TargetHost, strconv.Itoa(plan.TargetPort))
			}
			if roeWarn != "" {
				out["roe_warning"] = roeWarn
			}
			return jsonResult(out)
		},
	})
}

// sessionShellURL 取立足点会话的 webshell URL(suo5 payload 定位同目录用）。
func (s *Server) sessionShellURL(ctx context.Context, sessionID int64) string {
	if s.sessStore == nil {
		return ""
	}
	rec, err := s.sessStore.Get(ctx, sessionID)
	if err != nil || rec == nil {
		return ""
	}
	return strings.TrimSpace(rec.URL)
}

// tunnelListTool 列隧道台账（四件套之 health 的可见面）。
func (s *Server) tunnelListTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "tunnel_list",
		Description: "[Tunnel toolkit 3/4] List this platform's tunnel ledger: id/type/status (deploying/alive/error/stopped)/" +
			"entry port/target/which session/error message/last liveness check time. Within a task, only this task's tunnels are listed by default; when not running in a task, all non-terminated ones are listed.",
		Schema: map[string]any{
			"type":       "object",
			"properties": map[string]any{},
		},
		ReadOnly:    func(json.RawMessage) bool { return true },
		Permissions: sessionPerm,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			ri := agent.RunInfoFrom(ctx)
			var recs []*db.TunnelRecord
			var err error
			if ri.TaskID > 0 {
				recs, err = s.tunnels.TaskRecords(ctx, ri.TaskID)
			} else {
				recs, err = s.tunnels.ActiveRecords(ctx)
			}
			if err != nil {
				return actool.Errorf("failed to read ledger: " + err.Error()), nil
			}
			out := []map[string]any{}
			for _, r := range recs {
				var p tunnel.Plan
				_ = json.Unmarshal(r.DeployParams, &p)
				row := map[string]any{
					"tunnel_id":      r.ID,
					"kind":           r.Kind,
					"adapter":        r.Adapter,
					"state":          r.State,
					"listen_port":    r.ListenPort,
					"via_session_id": r.ViaSessionID,
					"last_check":     r.LastCheck.Format("2006-01-02 15:04:05"),
				}
				if r.Kind == tunnel.KindSocks && p.SocksPort > 0 {
					row["socks_addr"] = net.JoinHostPort("127.0.0.1", strconv.Itoa(p.SocksPort))
				}
				if r.Kind == tunnel.KindPortfwd {
					row["forward_addr"] = net.JoinHostPort("127.0.0.1", strconv.Itoa(p.LocalPort))
					row["target"] = net.JoinHostPort(r.TargetHost, strconv.Itoa(r.TargetPort))
				}
				if r.Error != "" {
					row["error"] = r.Error
				}
				out = append(out, row)
			}
			return jsonResult(map[string]any{"tunnels": out, "count": len(out)})
		},
	})
}

// tunnelTeardownTool 回收隧道（四件套之受管回收）。
func (s *Server) tunnelTeardownTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "tunnel_teardown",
		Description: "[Tunnel toolkit 4/4] Reclaim a tunnel: kill the target-side client process through the session (check the remote side, verify the command line to avoid killing the wrong process) -> " +
			"kill the platform-side server -> delete the stage delivery entry -> delete the authfile -> mark the ledger as stopped. You must call this when done with a tunnel; " +
			"don't leave tunnels running unattended, and don't kill/start tunnel processes with raw Bash yourself.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"tunnel_id": map[string]any{"type": "integer", "description": "tunnel id returned by tunnel_deploy/tunnel_list"},
			},
			"required": []any{"tunnel_id"},
		},
		ReadOnly:    func(json.RawMessage) bool { return false },
		Permissions: sessionPerm,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				TunnelID int64 `json:"tunnel_id"`
			}
			_ = json.Unmarshal(in, &a)
			if a.TunnelID <= 0 {
				return actool.Errorf("tunnel_id is required and must be > 0"), nil
			}
			if err := s.tunnels.Teardown(ctx, a.TunnelID); err != nil {
				s.auditWrite(&db.AuditEntry{
					Channel: auditChannelTunnel, Action: "tunnel.teardown",
					TaskID: agent.RunInfoFrom(ctx).TaskID, IntentID: agent.RunInfoFrom(ctx).IntentID,
					Outcome: "error", Error: err.Error(),
					Detail: auditDetail(map[string]any{"tunnel_id": a.TunnelID}),
				})
				return actool.Errorf("reclaim failed: " + err.Error()), nil
			}
			s.auditWrite(&db.AuditEntry{
				Channel: auditChannelTunnel, Action: "tunnel.teardown",
				TaskID: agent.RunInfoFrom(ctx).TaskID, IntentID: agent.RunInfoFrom(ctx).IntentID,
				Outcome: "ok", Detail: auditDetail(map[string]any{"tunnel_id": a.TunnelID}),
			})
			return jsonResult(map[string]any{"tunnel_id": a.TunnelID, "state": db.TunnelStopped})
		},
	})
}

// seedTunnelTools 把隧道四工具 seed 进 tools 表、默认绑定 worker
// （与 sessionTools 同一套 SeedTool 首插入语义：老库的用户编辑不被覆盖）。
func (s *Server) seedTunnelTools() {
	if s.tunnels == nil {
		return
	}
	workerAgents, _ := json.Marshal([]string{"worker"})
	for _, t := range s.tunnelTools() {
		schema, _ := json.Marshal(t.InputSchema())
		if err := s.m.PG().SeedTool(t.Name(), t.Description(), schema, workerAgents); err != nil {
			log.Printf("[tools] seed %s failed: %v", t.Name(), err)
		}
	}
}
