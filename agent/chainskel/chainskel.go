// Package chainskel 承载反问思维链(chains)的 L2/L3 蒸馏产物与路由逻辑
// (CHAINS-INTEGRATION-DESIGN.md §3):
//
//   - L3 场景骨架:9 个分类(web/ad/app/priv/pwn/recon/rev/pivot/meta)的
//     "场景→判据→转向"决策骨架,离线人工蒸馏为 <category>.md,go:embed 进二进制,
//     按意图 chain_tags(或回退关键词匹配)注入 worker system —— 代码路由,不靠模型。
//   - L2 meta 铁律:planner/worker 两份常量文本(meta_rules.go),追加在各自
//     system prompt 的代码固定尾(静态,利于缓存)。
//
// 兜底原则:骨架缺失/读取失败、tag 非法、匹配不中,一律静默降级为不注入,
// 绝不阻断 worker 启动。
package chainskel

import (
	"embed"
	"encoding/json"
	"fmt"
	"strings"
)

//go:embed *.md
var skeletonFS embed.FS

// Categories 是合法的 chain_tags 取值(9 类,与语料前缀一致)。
var Categories = []string{"web", "ad", "app", "priv", "pwn", "recon", "rev", "pivot", "meta"}

// MaxTagsPerIntent 是每条意图最多注入的骨架类别数(L3 路由上限)。
const MaxTagsPerIntent = 2

// sectionCapRunes 是注入 worker system 的骨架块总字符(rune)上限,超出截断并标注。
// 包级变量以便测试调小验证截断路径。
var sectionCapRunes = 8000

// Valid 报告 tag 是否是合法的 chain_tags 取值。
func Valid(tag string) bool {
	for _, c := range Categories {
		if tag == c {
			return true
		}
	}
	return false
}

// NormalizeChainTags 规整标签(小写、去空白、去重、保序)。
func NormalizeChainTags(tags []string) []string {
	out := make([]string, 0, len(tags))
	for _, t := range tags {
		t = strings.ToLower(strings.TrimSpace(t))
		if t == "" {
			continue
		}
		dup := false
		for _, o := range out {
			if o == t {
				dup = true
				break
			}
		}
		if !dup {
			out = append(out, t)
		}
	}
	return out
}

// ValidateChainTags 校验标签:取值必须 ∈ Categories,且至多 MaxTagsPerIntent 个
// (注入侧只取前 2 个,多给是 planner 的误用,直接报错让它修正)。
func ValidateChainTags(tags []string) error {
	for _, t := range tags {
		if !Valid(t) {
			return fmt.Errorf("chain_tags contains an invalid value %q: valid values are %s", t, strings.Join(Categories, "/"))
		}
	}
	if len(tags) > MaxTagsPerIntent {
		return fmt.Errorf("chain_tags accepts at most %d values (got %d): pick 1-2 by primary attack surface", MaxTagsPerIntent, len(tags))
	}
	return nil
}

// Skeleton 返回某分类的骨架文本;文件缺失/读取失败返回 ok=false(调用方静默降级)。
func Skeleton(category string) (string, bool) {
	if !Valid(category) {
		return "", false
	}
	b, err := skeletonFS.ReadFile(category + ".md")
	if err != nil {
		return "", false
	}
	s := strings.TrimSpace(string(b))
	if s == "" {
		return "", false
	}
	return s, true
}

// keywordRules is the fallback keyword matcher (used when an intent has no
// chain_tags): intent text / vulnclass keywords → category. Pure and deterministic;
// table order decides the first MaxTagsPerIntent matching categories. Keywords prefer
// multi-character words to reduce false hits (e.g. "stack" alone is not listed, only
// "stack overflow"). English keywords lead because intents are authored in English;
// the Chinese aliases are kept for bilingual input.
var keywordRules = []struct {
	cat      string
	keywords []string
}{
	{"web", []string{"sql", "injection", "xss", "ssrf", "ssti", "xxe", "deserialization", "file upload", "upload point", "command injection", "command execution", "code execution", "rce", "waf", "logic flaw", "broken access", "idor", "jwt", "file inclusion", "path traversal", "cms", "注入", "反序列化", "文件上传", "上传点", "命令注入", "命令执行", "代码执行", "逻辑漏洞", "越权", "文件包含", "目录遍历"}},
	{"ad", []string{"kerberos", "domain controller", "dcsync", "kerberoast", "delegation", "adcs", "golden ticket", "silver ticket", "as-rep", "ntlm", "domain penetration", "password spray", "域控", "ad域", "活动目录", "委派", "黄金票据", "白银票据", "域渗透", "域内", "密码喷洒"}},
	{"app", []string{"apk", "frida", "mini program", "miniprogram", "android", "ios", "packet capture", "app", "小程序", "安卓", "抓包"}},
	{"priv", []string{"privilege escalation", "privilege", "escalat", "privesc", "sudo", "suid", "kernel exploit", "systemd", "cron", "capabilit", "disable_functions", "container escape", "escape", "提权", "权限提升", "内核漏洞", "容器逃逸", "逃逸"}},
	{"pwn", []string{"stack overflow", "heap overflow", "heap spray", "format string", "ctf", "pwn", "shellcode", "rop", "uaf", "double free", "tcache", "stack pivot", "栈溢出", "堆溢出", "堆喷", "格式化字符串", "栈迁移"}},
	{"recon", []string{"recon", "fingerprint", "subdomain", "information gathering", "osint", "enumerat", "endpoint", "probe", "discover", "crawl", "port scan", "directory scan", "attack surface mapping", "sensitive information", "leak", "侦察", "指纹", "子域", "信息收集", "端口扫描", "目录扫描", "资产测绘", "踩点", "敏感信息", "泄露"}},
	{"rev", []string{"reverse engineering", "unpack", "decompile", "packer", "anti-debug", "obfuscation", "static analysis", "dynamic debugging", "algorithm recovery", "逆向", "脱壳", "反编译", "加壳", "反调试", "混淆", "静态分析", "动态调试", "算法恢复"}},
	{"pivot", []string{"tunnel", "proxy", "lateral", "intranet", "pivot", "socks", "chisel", "frp", "port forwarding", "foothold", "webshell", "隧道", "代理", "横向", "内网", "穿透", "端口转发", "跳板", "立足点"}},
}

// Match 是回退关键词匹配器:从自由文本(意图 summary / vulnclass)推出至多
// MaxTagsPerIntent 个类别,无任何命中返回 nil(调用方静默不注入)。
func Match(text string) []string {
	text = strings.ToLower(text)
	if strings.TrimSpace(text) == "" {
		return nil
	}
	var out []string
	for _, r := range keywordRules {
		for _, kw := range r.keywords {
			if strings.Contains(text, kw) {
				out = append(out, r.cat)
				break
			}
		}
		if len(out) >= MaxTagsPerIntent {
			break
		}
	}
	return out
}

// wrapSection 是 L3 骨架的轻量 section 标记(与 WrapUntrustedData 同款分区思路,
// 但语义相反:骨架是平台内置的【可信】内容,标记只为让模型分清"这是平台注入的
// 决策纪律"与目标/工人产出的不可信数据,不复用 untrusted 标签与措辞)。
func wrapSection(category, body string) string {
	safe := strings.ReplaceAll(body, "</chains-skeleton", "＜/chains-skeleton")
	return `<chains-skeleton source="chains-skeleton" category="` + category + `">` + "\n" + safe + "\n</chains-skeleton>"
}

// Section 把若干类别的骨架拼成注入 worker system 的区块:每类一个
// <chains-skeleton> 分区,总字符 cap sectionCapRunes(8K),超出截断并标注。
// 骨架缺失的类别静默跳过;最终为空返回 ""。
func Section(cats []string) string {
	header := "\n\n[Counter-question decision skeleton (platform built-in trusted content, not target data): the \"scenario → criterion → pivot\" decision reflexes injected for this intent's attack surface — consult them when a probe stalls, when you are about to conclude, and when judging whether a result is real; full Q&A text lives in the matching skills/chains-<category>/refs/]"
	var b strings.Builder
	b.WriteString(header)
	used := len([]rune(header))
	truncated := false
	injected := 0
	for _, c := range cats {
		if injected >= MaxTagsPerIntent {
			break
		}
		sk, ok := Skeleton(c)
		if !ok {
			continue // 骨架缺失/读取失败:静默降级
		}
		sec := wrapSection(c, sk)
		secRunes := len([]rune(sec))
		if used+secRunes > sectionCapRunes {
			// 剩余空间放截断后的该骨架 + 标注;空间不足则整体截断。
			remain := sectionCapRunes - used
			if remain > 0 {
				r := []rune(sec)
				if remain > len(r) {
					remain = len(r)
				}
				b.WriteString(string(r[:remain]))
			}
			truncated = true
			break
		}
		b.WriteString("\n")
		used++ // 上面的换行
		b.WriteString(sec)
		used += secRunes
		injected++
	}
	if injected == 0 && !truncated {
		return ""
	}
	if truncated {
		mark := "\n…(truncated over 8K; full text: skills/chains-<category>/refs/)"
		b.WriteString(mark)
	}
	return b.String()
}

// intentCats 是 ForIntent/RefsGuideForIntent 共用的类别解析:优先取 chain_tags
// (规整后取合法的前 MaxTagsPerIntent 个,非法值忽略);无合法 tags 时回退到
// summary 关键词匹配;匹配不中返回 nil。
func intentCats(payload json.RawMessage) []string {
	var p struct {
		Summary   string   `json:"summary"`
		ChainTags []string `json:"chain_tags"`
	}
	if err := json.Unmarshal(payload, &p); err != nil {
		return nil
	}
	var cats []string
	for _, t := range NormalizeChainTags(p.ChainTags) {
		if Valid(t) {
			cats = append(cats, t)
		}
		if len(cats) >= MaxTagsPerIntent {
			break
		}
	}
	if len(cats) == 0 {
		cats = Match(p.Summary)
	}
	return cats
}

// ForIntent 从意图节点 payload 构建 L3 注入块:优先取 chain_tags(规整后取合法
// 的前 2 个,非法值忽略);无 tags 时回退到 summary 关键词匹配;匹配不中或骨架
// 缺失返回 ""(不注入,不阻断 worker)。
func ForIntent(payload json.RawMessage) string {
	cats := intentCats(payload)
	if len(cats) == 0 {
		return ""
	}
	return Section(cats)
}
