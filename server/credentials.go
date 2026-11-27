// credentials.go 装配凭据一等实体的三个 host 工具(内网渗透期 2,
// INTRANET-PIVOT-DESIGN.md §4.4):add_credential/list_credentials/
// credential_reuse_plan。与期 1a 会话工具同模式:普通工具调用,自动过 guard
// 审批、自动进 activity 留痕;seed 进 tools 表、默认绑 worker。
package server

import (
	"context"
	"encoding/json"
	"log"

	"kestrel/agent"
	"kestrel/db"
	actool "github.com/Autumn-27/norma/tool"
)

// initCredentials 建凭据落库访问层(secret AES-GCM,密钥由 jwtKey 派生,
// 与 sessions 不同域标签)。失败只记日志,不拖垮启动。
func (s *Server) initCredentials() {
	if s.m.pg == nil {
		return
	}
	s.credStore = db.NewCredentialStore(s.m.pg, s.jwtKey)
}

// credentialTools 返回三个凭据工具。credStore 为 nil(DB 未就绪)时不提供。
func (s *Server) credentialTools() []actool.CoreTool {
	if s.credStore == nil {
		return nil
	}
	return []actool.CoreTool{
		s.addCredentialTool(),
		s.listCredentialsTool(),
		s.credentialReusePlanTool(),
	}
}

// addCredentialTool 把从目标收割的凭据登记为平台管理的一等实体(加密落库)。
func (s *Server) addCredentialTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "add_credential",
		Description: "[Credential registry] Register a password/hash/key/ticket read from the target as a platform-managed credential (the secret is stored AES-GCM encrypted). " +
			"Register every credential you harvest: the reuse scorer (credential_reuse_plan) depends on it to infer laterally reachable targets. " +
			"Write source precisely (where it came from, e.g. 'sqli dump of the users table' / '/etc/shadow' / 'mimikatz lsass dump') — " +
			"the scorer matches service keywords such as ssh/rdp/smb inside source. Once you have proven a login works, re-register with verify=true or let the platform mark it verified.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"username":      strParam("username (optional; leave empty for tickets/tokens with no username)"),
				"cred_type":     strParam("credential type: password / hash_nt / hash_lm / hash_sha1 / ticket / ssh_key / token"),
				"secret":        strParam("credential material (plaintext password / hash / private key / ticket string; stored encrypted, never in plaintext)"),
				"domain":        strParam("domain (optional, e.g. CORP or corp.local; domain credentials score much higher for reuse)"),
				"source":        strParam("source description (required): which host and how it was obtained, e.g. '10.0.0.5 /etc/shadow' or 'sqli dump of the users table'"),
				"host_asset_id": map[string]any{"type": "integer", "description": "asset id of the host the credential came from (optional; used for same-subnet scoring)"},
			},
			"required": []any{"cred_type", "secret", "source"},
		},
		ReadOnly:    func(json.RawMessage) bool { return false },
		Permissions: sessionPerm,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Username    string `json:"username"`
				CredType    string `json:"cred_type"`
				Secret      string `json:"secret"`
				Domain      string `json:"domain"`
				Source      string `json:"source"`
				HostAssetID int64  `json:"host_asset_id"`
			}
			_ = json.Unmarshal(in, &a)
			if !db.ValidCredType(a.CredType) {
				return actool.Errorf("invalid cred_type " + a.CredType + " (password/hash_nt/hash_lm/hash_sha1/ticket/ssh_key/token)"), nil
			}
			if a.Secret == "" {
				return actool.Errorf("secret is required"), nil
			}
			if a.Source == "" {
				return actool.Errorf("source is required (both reuse scoring and provenance depend on it)"), nil
			}
			ri := agent.RunInfoFrom(ctx)
			if ri.TaskID <= 0 {
				return actool.Errorf("credentials must be registered inside a task context (a non-task run has no task to attribute them to)"), nil
			}
			rec := &db.CredentialRecord{
				TaskID: ri.TaskID, HostAssetID: a.HostAssetID, Username: a.Username,
				CredType: a.CredType, Secret: a.Secret, Domain: a.Domain, Source: a.Source,
			}
			id, err := s.credStore.Create(ctx, rec)
			if err != nil {
				return actool.Errorf("failed to persist credential: " + err.Error()), nil
			}
			return jsonResult(map[string]any{"credential_id": id})
		},
	})
}

// listCredentialsTool 返回本任务凭据的脱敏列表(secret 只露前后各 2 字符)。
func (s *Server) listCredentialsTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "list_credentials",
		Description: "List every credential registered for this task (redacted: secret is returned only as a mask of its first and last 2 characters). " +
			"Check existing credentials before lateral movement to avoid re-harvesting; for a specific target, use credential_reuse_plan to get reuse advice.",
		Schema: map[string]any{
			"type":       "object",
			"properties": map[string]any{},
		},
		ReadOnly:    func(json.RawMessage) bool { return true },
		Permissions: sessionPerm,
		Run: func(ctx context.Context, _ json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			ri := agent.RunInfoFrom(ctx)
			if ri.TaskID <= 0 {
				return actool.Errorf("list_credentials requires a task context"), nil
			}
			creds, err := s.credStore.ListByTask(ctx, ri.TaskID)
			if err != nil {
				return actool.Errorf("failed to read credentials: " + err.Error()), nil
			}
			items := []map[string]any{}
			for _, c := range creds {
				items = append(items, map[string]any{
					"id": c.ID, "username": c.Username, "cred_type": c.CredType,
					"secret_masked": db.MaskSecret(c.Secret),
					"domain":        c.Domain, "source": c.Source, "verified": c.Verified,
					"host_asset_id": c.HostAssetID, "created_at": c.CreatedAt,
				})
			}
			return jsonResult(map[string]any{"credentials": items, "count": len(items)})
		},
	})
}

// credentialReusePlanTool 对本任务凭据 × 本任务资产跑服务端复用打分,返回 top 10。
func (s *Server) credentialReusePlanTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "credential_reuse_plan",
		Description: "[Credential reuse scoring] Score registered credentials against discovered host assets (pure rules: same subnet / domain credential / service overlap / PtH / verified), " +
			"returning the top 10 lateral-movement suggestions (credential × target asset, with the reason for each score). A suggestion is only a prior on success probability: " +
			"the actual lateral move (ssh/wmi/psexec/spraying) is a high-noise action, goes through guard manual confirmation and must stay inside the RoE.",
		Schema: map[string]any{
			"type":       "object",
			"properties": map[string]any{},
		},
		ReadOnly:    func(json.RawMessage) bool { return true },
		Permissions: sessionPerm,
		Run: func(ctx context.Context, _ json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			ri := agent.RunInfoFrom(ctx)
			if ri.TaskID <= 0 {
				return actool.Errorf("credential_reuse_plan requires a task context"), nil
			}
			creds, err := s.credStore.ListByTask(ctx, ri.TaskID)
			if err != nil {
				return actool.Errorf("failed to read credentials: " + err.Error()), nil
			}
			if len(creds) == 0 {
				return actool.Text("No credentials are registered for this task yet (register them with add_credential first) — no reuse suggestions"), nil
			}
			assets, err := s.m.pg.Assets().QueryByTask(ri.TaskID, "ip", 2000, 0)
			if err != nil {
				return actool.Errorf("failed to read assets: " + err.Error()), nil
			}
			cands, byID := reuseCandidates(assets)
			type row struct {
				CredID   int64    `json:"cred_id"`
				Username string   `json:"username"`
				CredType string   `json:"cred_type"`
				AssetID  int64    `json:"asset_id"`
				IP       string   `json:"ip"`
				Score    int      `json:"score"`
				Reasons  []string `json:"reasons"`
			}
			flat := []row{}
			for _, c := range creds {
				var src *db.ReuseCandidate
				if c.HostAssetID != 0 {
					src = byID[c.HostAssetID]
				}
				for _, sug := range db.ScoreReuse(c, src, cands) {
					flat = append(flat, row{c.ID, c.Username, c.CredType, sug.AssetID, sug.IP, sug.Score, sug.Reasons})
				}
			}
			// 全局排序:得分降序,同分 cred_id/asset_id 升序(确定性)。
			for i := 0; i < len(flat); i++ {
				for j := i + 1; j < len(flat); j++ {
					if flat[j].Score > flat[i].Score ||
						(flat[j].Score == flat[i].Score && (flat[j].CredID < flat[i].CredID ||
							(flat[j].CredID == flat[i].CredID && flat[j].AssetID < flat[i].AssetID))) {
						flat[i], flat[j] = flat[j], flat[i]
					}
				}
			}
			if len(flat) > 10 {
				flat = flat[:10]
			}
			return jsonResult(map[string]any{
				"suggestions": flat, "credential_count": len(creds), "asset_count": len(cands),
			})
		},
	})
}

// reuseCandidates 把 ip 资产投影为打分候选(服务名取自 open_ports)。
func reuseCandidates(assets []*db.Asset) ([]db.ReuseCandidate, map[int64]*db.ReuseCandidate) {
	out := []db.ReuseCandidate{}
	byID := map[int64]*db.ReuseCandidate{}
	for _, a := range assets {
		if a == nil || a.IP == "" {
			continue
		}
		services := []string{}
		for _, p := range a.OpenPorts {
			if svc, ok := p["service"].(string); ok && svc != "" {
				services = append(services, svc)
			}
		}
		out = append(out, db.ReuseCandidate{
			AssetID: a.ID, IP: a.IP, CSegment: a.CSegment, Services: services,
		})
		byID[a.ID] = &out[len(out)-1]
	}
	return out, byID
}

// seedCredentialTools 把三个凭据工具 seed 进 tools 表、默认绑定 worker
// (与 seedSessionTools 同一套 SeedTool 首插入语义:老库的用户编辑不被覆盖)。
func (s *Server) seedCredentialTools() {
	workerAgents, _ := json.Marshal([]string{"worker"})
	for _, t := range s.credentialTools() {
		schema, _ := json.Marshal(t.InputSchema())
		if err := s.m.PG().SeedTool(t.Name(), t.Description(), schema, workerAgents); err != nil {
			log.Printf("[tools] seeding %s failed: %v", t.Name(), err)
		}
	}
}
