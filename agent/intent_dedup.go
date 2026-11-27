package agent

import (
	"fmt"
	"strings"
	"time"
)

// The goal budget stops a goal from consuming the frontier forever. This stops a
// single *idea* from being re-submitted: the planner routinely re-phrases an
// attempt it already made ("retry of intent 0, same as 3507/3552") because the
// frontier digest is lossy by design and it cannot see that the wording is new but
// the work is not.
//
// The check is lexical on purpose: cheap, explainable, and it fails toward
// allowing work (a genuinely new angle differs in its nouns: asset, parameter,
// technique, credential, endpoint).

const (
	// duplicateSimilarity is the Jaccard overlap at which two summaries are the
	// same direction. 0.70 catches rewording ("retry the panel chain on .57" vs
	// "panel chain retry against 87.106.166.57") while leaving a different vector
	// on the same host well below it.
	duplicateSimilarity = 0.70
	// duplicateWindow bounds the comparison set: the newest N intents plus every
	// open one. Comparing against a full 1000-intent history per add is pointless
	// (old directions are already represented in the digest) and slow.
	duplicateWindow = 400
)

// IntentBrief is the minimum needed to judge duplication.
type IntentBrief struct {
	ID        int64
	Summary   string
	State     string
	Tags      []string
	CreatedAt time.Time
}

// intentWords tokenizes a summary into comparable words. Short tokens and glue are
// dropped; digits are kept because asset octets and ids are exactly what makes two
// directions different.
func intentWords(s string) map[string]bool {
	out := make(map[string]bool, 24)
	for _, t := range strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9')
	}) {
		if len(t) < 3 || stopSkillTokens[t] {
			continue
		}
		out[t] = true
	}
	return out
}

// jaccard is the overlap of two word sets.
func jaccard(a, b map[string]bool) float64 {
	if len(a) == 0 || len(b) == 0 {
		return 0
	}
	inter := 0
	for w := range a {
		if b[w] {
			inter++
		}
	}
	union := len(a) + len(b) - inter
	if union == 0 {
		return 0
	}
	return float64(inter) / float64(union)
}

// findDuplicateIntent returns the prior intent that this one repeats, or nil.
//
// A new technique class exempts it: the same asset with a different chain_tag is a
// legitimate re-test, which is exactly the behaviour the goal budget asks for.
func findDuplicateIntent(summary string, tags []string, prior []IntentBrief, newestEvidence time.Time) (*IntentBrief, float64) {
	words := intentWords(summary)
	if len(words) < 4 {
		return nil, 0 // too short to judge; do not block on a fragment
	}
	newTags := make(map[string]bool, len(tags))
	for _, t := range tags {
		newTags[strings.ToLower(strings.TrimSpace(t))] = true
	}

	var best *IntentBrief
	bestScore := 0.0
	for i := range prior {
		p := &prior[i]
		score := jaccard(words, intentWords(p.Summary))
		if score < duplicateSimilarity {
			continue
		}
		// Same wording but a class never tried on it → a real re-test.
		if len(newTags) > 0 {
			old := make(map[string]bool, len(p.Tags))
			for _, t := range p.Tags {
				old[strings.ToLower(strings.TrimSpace(t))] = true
			}
			fresh := false
			for t := range newTags {
				if t != "" && !old[t] {
					fresh = true
					break
				}
			}
			if fresh {
				continue
			}
		}
		// Anchored on evidence newer than the duplicate: the same words now rest on
		// facts the earlier attempt did not have. That is a legitimate re-derivation.
		if !newestEvidence.IsZero() && p.CreatedAt.Before(newestEvidence) {
			continue
		}
		if score > bestScore {
			best, bestScore = p, score
		}
	}
	return best, bestScore
}

// duplicateIntentError is the planner-facing refusal. It names the intent it
// repeats so the next attempt can be checked against it, and states what would make
// the direction new.
func duplicateIntentError(dup *IntentBrief, score float64) error {
	return fmt.Errorf("this direction repeats intent %d (%.0f%% word overlap): %q. "+
		"Re-running a known attempt is not progress. Make it new in a way the next reader can see — "+
		"a different asset, parameter, credential, endpoint or technique class (chain_tags) — "+
		"or work the facts that intent already produced instead of re-asking for them",
		dup.ID, score*100, oneLine(dup.Summary))
}
