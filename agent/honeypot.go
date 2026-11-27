package agent

// 批 6 L1(设计文档 HONEYPOT-DETECTION-DESIGN.md 二·L1 + 「处置策略」表):
// 蜜罐静态签名识别层在 agent 侧的挂点与 planner 处置纪律。
// - evaluateHoneypot:service 资产落库后跑 honeydetect 签名评估,score>0 时
//   回写资产 honeypot_score/evidence(db.SetHoneypotScore,取更高分+证据去重),
//   并写一条 fact 进探索图锚定该资产(planner 每轮态势可见)。全部 best-effort,
//   失败不影响资产登记主流程。
// - plannerHoneypotRules:处置纪律,与批 5 红线同风格的代码固定尾(不可被 DB
//   正文覆盖),plannerSystem 统一追加。

import (
	"fmt"
	"net/url"
	"strings"

	"kestrel/db"
	"kestrel/honeydetect"
)

// plannerHoneypotRules 是 planner 的蜜罐处置纪律(设计文档「处置策略」表):
// 双信号才封锁,单信号只降级,疑似蜜罐上不投递/不爆破/不利用。
const plannerHoneypotRules = `

**Honeypot handling discipline (not editable)**:
1. The honeypot_assets in the situation are suspected honeypot assets hit by static signatures, belonging to the [single-signal] category: **degrade interaction** with them — continue observing only with passive/read-only means, **do not deliver tools/payloads, do not brute-force, do not exploit**; a single signal alone must not block a direction.
2. Only a [dual-signal hit] (static signature + behavioral/post-login characteristics, e.g. /proc/meminfo read repeatedly without change, ps timestamps fixed, egress callback claims success but no traffic arrives) confirms a honeypot, **stop dispatching intents in that direction**; for countermeasure types (MySQL reading client files, client-side luring), do not even initiate a client connection.
3. If intents are already running on a suspected honeypot asset, let them close the kill with minimal interaction and do not add high-value actions; prioritize reconnaissance and exploitation resources toward directions with no honeypot signal.
4. All-negative **does not equal** non-honeypot (high-interaction/hardened honeypots are immune to automated identification): likewise do not deliver high-value exploits to signal-free targets, and control noise.`

// honeypotConfidence 把评分映射到处置档:≥0.9 high、≥0.6 medium(其余不记录)。
func honeypotConfidence(score float64) string {
	if score >= 0.9 {
		return "high"
	}
	return "medium"
}

// evaluateHoneypot 是 service 资产落库后的 L1 签名评分挂点(insert_assets 与
// httpx 回写同路径)。best-effort:任何失败都只影响蜜罐标记,不影响资产登记。
func (t *ToolSet) evaluateHoneypot(assetID int64, v honeydetect.ServiceView) {
	if assetID <= 0 {
		return
	}
	score, evidence := honeydetect.Evaluate(v)
	if score <= 0 {
		return
	}
	if t.as != nil {
		_ = t.as.SetHoneypotScore(assetID, score, evidence)
	}
	if t.ts == nil || t.taskID <= 0 {
		return
	}
	conf := honeypotConfidence(score)
	payload := map[string]any{
		"summary": fmt.Sprintf("Suspected honeypot asset #%d: static signature hit (score=%.2f, %s)", assetID, score, conf),
		"detail":  "Hit signature: " + strings.Join(evidence, "; ") + ". Handling: a single signal only degrades interaction (passive/read-only), no delivery/brute-force/exploitation; only a dual-signal hit blocks the direction.",
		// 签名匹配是对 banner/title/证书的直接观察 → observed;
		// honeypot_confidence 另记处置档(high/medium,评分映射)。
		"confidence":          FactConfidenceObserved,
		"honeypot_score":      score,
		"honeypot_confidence": conf,
		"honeypot_signatures": evidence,
	}
	_, _ = t.ts.AddNode(db.KindFact, payload, 5, "confirmed", t.worker, []int64{assetID})
}

// urlPort 从 URL 取端口(缺省按 scheme),取不到返回 0。
func urlPort(raw string) int {
	u, err := url.Parse(raw)
	if err != nil {
		return 0
	}
	if p := u.Port(); p != "" {
		var n int
		if _, err := fmt.Sscanf(p, "%d", &n); err == nil {
			return n
		}
		return 0
	}
	switch strings.ToLower(u.Scheme) {
	case "http":
		return 80
	case "https":
		return 443
	}
	return 0
}
