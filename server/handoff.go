// handoff.go 期 4:外网→内网任务移交。以一个立足点会话为起点建子任务:
// 初始 scope 只登记立足点主机 /32(source='manual'),只读继承原任务、parent_ref
// 父子关联,走 launchTask 同款建后流程。新网段一律走 pending_scope 人工审批
// (见 pendingscope.go),移交 goal 里把这条纪律写明。
package server

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"kestrel/db"
)

// handoffHostIP 确定立足点主机 IP:优先 host_asset_id 指向的资产(资产带解析后
// 的 IP),回落会话 URL 的 IP 字面量 host。两者都没有 → ""。
func (s *Server) handoffHostIP(rec *db.SessionRecord) string {
	if rec.HostAssetID > 0 && s.m.Assets() != nil {
		if assets, err := s.m.Assets().GetByIDs([]int64{rec.HostAssetID}); err == nil {
			for _, a := range assets {
				if a.IP != "" {
					return a.IP
				}
			}
		}
	}
	if u, err := url.Parse(rec.URL); err == nil {
		if h := u.Hostname(); net.ParseIP(h) != nil {
			return h
		}
	}
	return ""
}

// handoffGoal 构造移交 goal 文本(中文模板):立足点信息 + 已发现但未授权的
// pending 网段 + 已授权 scope + 内网纪律。
func handoffGoal(rec *db.SessionRecord, hostIP string, pending []db.PendingScope, scope []db.TaskScope) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Internal lateral movement: session #%d (%s, %s) on foothold host %s — expand deeper into the internal network.\n",
		rec.ID, rec.Kind, rec.URL, hostIP)
	fmt.Fprintf(&b, "Foothold: session_id=%d kind=%s url=%s host_asset_id=%d.\n",
		rec.ID, rec.Kind, rec.URL, rec.HostAssetID)
	if len(pending) > 0 {
		segs := make([]string, 0, len(pending))
		for _, p := range pending {
			segs = append(segs, p.Value)
		}
		fmt.Fprintf(&b, "Subnets discovered by the original task but [NOT authorized] (do not touch directly, manual approval required): %s.\n", strings.Join(segs, ", "))
	}
	if len(scope) > 0 {
		items := make([]string, 0, len(scope))
		for _, sc := range scope {
			v := sc.Domain + sc.Net + sc.Value
			if v != "" {
				items = append(items, fmt.Sprintf("%s=%s", sc.Kind, v))
			}
		}
		if len(items) > 0 {
			fmt.Fprintf(&b, "Scope already authorized by the original task (background reference only, authorization is not inherited automatically): %s.\n", strings.Join(items, ", "))
		}
	}
	b.WriteString("\nDiscipline:\n")
	b.WriteString("1. The initial authorized scope of this task is only the foothold host " + hostIP + "/32; any new subnets discovered by passive recon (session_recon) must first be registered in pending_scope and await manual approval; before approval, do not actively probe or send packets to the new subnets.\n")
	b.WriteString("2. Passive first: use the session_recon read-only command bundle to collect NICs/routes/neighbors/listeners; only if passive information is insufficient, consider active slow scanning (subject to separate guard approval).\n")
	b.WriteString("3. Network access that leaves the foothold must go through the tunnel_deploy toolkit (deploy tunnel → task-level proxy automatically enters the internal network via socks); do not blindly scan outside the foothold directly.\n")
	b.WriteString("4. Noise control: commands run through the session must respect OPSEC (logs/processes/network traces); avoid large-volume high-noise actions.\n")
	return b.String()
}

// POST /api/sessions/{id}/handoff — 外网→内网任务移交,返回 {task_id}。
func (s *Server) sessionHandoff(w http.ResponseWriter, r *http.Request) {
	if !s.intranetSessionsReady(w) {
		return
	}
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	rec, err := s.sessStore.Get(r.Context(), id)
	if err != nil {
		writeErr(w, 500, "Failed to read session: "+err.Error())
		return
	}
	if rec == nil {
		writeErr(w, 404, fmt.Sprintf("Session %d does not exist", id))
		return
	}
	srcTask, ok := s.m.Task(strconv.FormatInt(rec.CreatedByTask, 10))
	if rec.CreatedByTask <= 0 || !ok {
		writeErr(w, 404, fmt.Sprintf("Source task #%d of session %d does not exist", id, rec.CreatedByTask))
		return
	}
	hostIP := s.handoffHostIP(rec)
	if hostIP == "" {
		writeErr(w, 400, "Cannot determine foothold host IP (host_asset has no IP and the session URL is not an IP literal)")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store is not enabled")
		return
	}
	pending, err := as.ListPendingScope(rec.CreatedByTask, false)
	if err != nil {
		writeErr(w, 500, "Failed to read pending_scope: "+err.Error())
		return
	}
	scope, err := as.ListTaskScope(rec.CreatedByTask)
	if err != nil {
		writeErr(w, 500, "Failed to read task_scope: "+err.Error())
		return
	}

	desc := fmt.Sprintf("Internal lateral movement (foothold session #%d %s)", rec.ID, hostIP)
	goal := handoffGoal(rec, hostIP, pending, scope)
	// 与编排 spawn_task 同路径:只读继承原任务 + parent_ref 父子关联 + launchTask。
	t, err := s.m.CreateTaskWithOptions(desc, goal, db.TaskCreateOptions{
		SourceTaskIDs: []int64{rec.CreatedByTask},
	})
	if err != nil {
		writeErr(w, 500, "Failed to create subtask: "+err.Error())
		return
	}
	t.ParentRef = srcTask.ID
	if newID, e := strconv.ParseInt(t.ID, 10, 64); e == nil {
		_ = s.m.PG().SetParentRef(newID, srcTask.ID)
		// 初始 scope 只登记立足点主机 /32(人工来源;guard 现查 scope,即时生效)。
		if _, e := as.AddAgentScope(newID, "ip", hostIP,
			fmt.Sprintf("handoff foothold (session #%d)", rec.ID), "manual"); e != nil {
			writeErr(w, 500, "Failed to register foothold scope: "+e.Error())
			return
		}
	}
	s.launchTask(t, desc+" "+goal, false)
	s.auditIntranet(r, "handoff session=%d host=%s → task=%s (source task %s)", rec.ID, hostIP, t.ID, srcTask.ID)
	writeJSON(w, 200, map[string]any{"task_id": t.ID})
}
