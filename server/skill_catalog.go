package server

import (
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/Autumn-27/norma/skill"

	"kestrel/agent"
	"kestrel/db"
)

// The skill catalog the intent matcher scores against. It is the filesystem tree
// (the same one the Skill meta-tool loads from) filtered by the agent's
// agent_skill_visibility rows, so a worker can never be pointed at a skill the UI
// has not given it.
//
// Cached for a minute: the block is built once per worker launch and once per
// planner round, and a skills edit should take effect without a restart.

const skillCatalogTTL = 60 * time.Second

// settingSkillAutoLoad gates full-body injection of the best-matching skill.
const settingSkillAutoLoad = "skill_autoload"

type skillCatalogCache struct {
	mu      sync.Mutex
	at      time.Time
	stamp   string
	byAgent map[string][]agent.SkillMeta
}

// wireSkillCatalog installs the per-agent skill reader and the auto-load setting.
func (s *Server) wireSkillCatalog() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	pg := s.m.pg
	cache := &skillCatalogCache{}
	agent.SetSkillCatalog(func(agentKey string) []agent.SkillMeta {
		return cache.forAgent(s.skillDir, pg, agentKey)
	})
	// Auto-loads land in the same ledger as model calls, marked auto=true, so
	// "the agents are using skills" is visible without reading raw requests.
	agent.SetSkillAutoLoadHook(func(agentKey, skillName string, ri agent.RunInfo) {
		err := pg.InsertSkillUsage(&db.SkillUsage{
			Skill:         skillName,
			AgentKey:      agentKey,
			TaskID:        ri.TaskID,
			ExplorationID: ri.ExplorationID,
			IntentID:      ri.IntentID,
			Found:         true,
			Auto:          true,
		})
		if err != nil {
			log.Printf("[skills] auto-load ledger write failed (%s/%s): %v", agentKey, skillName, err)
		}
	})
	agent.SetSkillAutoLoad(func() bool {
		v, ok, err := pg.GetSetting(settingSkillAutoLoad)
		if err != nil || !ok || v == "" {
			return true // default on: the whole point is that skills get used
		}
		b, err := strconv.ParseBool(v)
		if err != nil {
			return true
		}
		return b
	})
}

// forAgent returns the skills visible to agentKey. It rebuilds the map when the
// TTL expires or the skills tree changed (a new or edited SKILL.md bumps the
// fingerprint), so an upload shows up without a restart.
func (c *skillCatalogCache) forAgent(skillDir string, pg *db.DB, agentKey string) []agent.SkillMeta {
	if skillDir == "" || agentKey == "" {
		return nil
	}
	stamp := skillTreeStamp(skillDir)

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.byAgent != nil && stamp == c.stamp && time.Since(c.at) < skillCatalogTTL {
		return c.byAgent[agentKey]
	}

	reg, err := skill.LoadDir(skillDir)
	if err != nil || reg == nil {
		return c.byAgent[agentKey] // keep the last good catalog on a transient read error
	}
	all := make(map[string]agent.SkillMeta, 128)
	for _, sk := range reg.List() {
		key := sk.Name
		if sk.Dir != "" {
			key = filepath.Base(sk.Dir)
		}
		all[key] = agent.SkillMeta{
			Name:        key,
			Description: sk.Description,
			Dir:         sk.Dir,
			Body:        sk.Instructions,
		}
	}

	byAgent := make(map[string][]agent.SkillMeta, 8)
	agents, err := pg.ListAgents()
	if err != nil {
		return c.byAgent[agentKey]
	}
	for _, a := range agents {
		if a == nil || !a.Enabled {
			continue
		}
		names, err := pg.AgentSkillNames(a.ID)
		if err != nil || len(names) == 0 {
			continue
		}
		out := make([]agent.SkillMeta, 0, len(names))
		for _, n := range names {
			if meta, ok := all[n]; ok {
				out = append(out, meta)
			}
		}
		sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
		byAgent[a.Key] = out
	}

	c.byAgent, c.stamp, c.at = byAgent, stamp, time.Now()
	return byAgent[agentKey]
}

// skillTreeStamp fingerprints the skills tree cheaply: directory mtimes plus the
// mtime of each SKILL.md. A skills tree is ~84 files, so this is a handful of
// stat calls, and it catches both edits and uploads.
func skillTreeStamp(skillDir string) string {
	entries, err := os.ReadDir(skillDir)
	if err != nil {
		return ""
	}
	var b []byte
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		b = append(b, e.Name()...)
		b = append(b, ':')
		b = strconv.AppendInt(b, info.ModTime().UnixNano(), 10)
		b = append(b, ';')
		if st, err := os.Stat(filepath.Join(skillDir, e.Name(), "SKILL.md")); err == nil {
			b = strconv.AppendInt(b, st.ModTime().UnixNano(), 10)
		}
		b = append(b, '|')
	}
	return string(b)
}
