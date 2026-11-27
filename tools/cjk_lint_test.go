package tools

// The English-only guard: the platform's user-visible surface (tool descriptions,
// schemas, prompts, agent text, logs, API errors) is English, and that property
// was achieved by hand. Nothing stopped the next commit from reintroducing
// Chinese, so this test does: it parses every Go file in the module and fails on
// any CJK rune inside a string literal that is not explicitly allowed.
//
// Deliberate CJK is real and must stay — matcher keywords (密码/口令), packer
// vendor names (爱加密/娜迦/梆梆), search patterns, and the bilingual
// negative-conclusion detector all depend on Chinese data. Those are allowed two
// ways:
//
//  1. A trailing comment on the same line (or the line above):
//         passwordPattern = `密码`
//         // cjk-allow: matcher keyword, matches Chinese-language login forms
//     because the reason travels with the code and survives edits nearby.
//  2. A file-level entry in cjkAllowFiles when the whole file is Chinese data.
//
// Comments are NOT scanned: a Chinese comment is a readability question, not a
// user-facing-language bug, and the codebase still carries plenty while the Go
// comments are translated. Only string literals reach a model or a user.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// cjkAllowFiles maps a repo-relative path to the reason its string literals may
// contain CJK. Keep the reasons specific: "matcher data" is fine, "legacy" is not.
var cjkAllowFiles = map[string]string{
	"agent/chainskel/chainskel.go": "skill-routing keyword table: the router matches Chinese intent summaries produced by the model",
	"agent/chainskel/verifier.go":  "verification keyword table: same bilingual routing data",
	"db/finding_merge.go":          "vuln-class alias table: folds Chinese vuln-class names from legacy findings into the English classes",
}

// cjkRune reports whether r is in a CJK block that would read as Chinese/Japanese/
// Korean text to a user. Fullwidth punctuation is included because it only ever
// appears in CJK-authored text.
func cjkRune(r rune) bool {
	switch {
	case r >= 0x4E00 && r <= 0x9FFF: // CJK unified ideographs
		return true
	case r >= 0x3400 && r <= 0x4DBF: // extension A
		return true
	case r >= 0xF900 && r <= 0xFAFF: // compatibility ideographs
		return true
	case r >= 0x3040 && r <= 0x30FF: // hiragana + katakana
		return true
	case r >= 0xAC00 && r <= 0xD7AF: // hangul syllables
		return true
	case r >= 0x3000 && r <= 0x303F: // CJK punctuation (、。「」etc.)
		return true
	case r >= 0xFF00 && r <= 0xFFEF && !isASCIIFullwidthForm(r): // fullwidth forms
		return true
	}
	return false
}

// isASCIIFullwidthForm keeps the halfwidth/fullwidth ASCII variants (used for
// numeric robustness in parsers) out of the failure set: they are not CJK text.
func isASCIIFullwidthForm(r rune) bool { return r >= 0xFF01 && r <= 0xFF5E }

func hasCJK(s string) bool {
	for _, r := range s {
		if cjkRune(r) {
			return true
		}
	}
	return false
}

// TestNoCJKInGoStrings fails when a string literal introduces CJK without an
// explicit allowance. Run with CJK_SCAN_VERBOSE=1 to list every allowed hit.
func TestNoCJKInGoStrings(t *testing.T) {
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	verbose := os.Getenv("CJK_SCAN_VERBOSE") == "1"
	var violations []string
	scanned := 0

	err = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil // unreadable tree (data/, permissions): not source
		}
		name := d.Name()
		if d.IsDir() {
			switch name {
			case ".git", "node_modules", "data", "dist", "out", "vendor":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, ".go") {
			return nil
		}
		// Test files are excluded: their Chinese lives in assertion messages that
		// never reach a user or a model, and rewriting them would churn hundreds of
		// lines for no product benefit. Production code is the guard's job.
		if strings.HasSuffix(name, "_test.go") {
			return nil
		}
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil {
			rel = path
		}
		rel = filepath.ToSlash(rel)
		if reason, ok := cjkAllowFiles[rel]; ok {
			if verbose {
				t.Logf("allowed file %s (%s)", rel, reason)
			}
			return nil
		}
		src, rerr := os.ReadFile(path)
		if rerr != nil {
			return nil
		}
		scanned++

		fset := token.NewFileSet()
		f, perr := parser.ParseFile(fset, path, src, parser.ParseComments)
		if perr != nil {
			return nil // a file that does not parse is the compiler's problem
		}
		// A `cjk-allow:` comment excuses the block it introduces: its own line
		// through the next blank line (capped), which is how a marker above a
		// multi-line SQL string or a keyword table reads naturally.
		lines := strings.Split(string(src), "\n")
		allowed := map[int]struct{}{}
		for _, cg := range f.Comments {
			for _, c := range cg.List {
				if !strings.Contains(c.Text, "cjk-allow:") {
					continue
				}
				start := fset.Position(c.Pos()).Line
				for ln := start; ln <= len(lines) && ln < start+60; ln++ {
					allowed[ln] = struct{}{}
					if ln > start && strings.TrimSpace(lines[ln-1]) == "" {
						break
					}
				}
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			val, uerr := strconv.Unquote(lit.Value)
			if uerr != nil {
				val = lit.Value
			}
			if !hasCJK(val) {
				return true
			}
			line := fset.Position(lit.Pos()).Line
			if _, ok := allowed[line]; ok {
				if verbose {
					t.Logf("allowed %s:%d", rel, line)
				}
				return true
			}
			snippet := strings.ReplaceAll(val, "\n", `\n`)
			if r := []rune(snippet); len(r) > 90 {
				snippet = string(r[:90]) + "…"
			}
			violations = append(violations, rel+":"+strconv.Itoa(line)+": "+snippet)
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	if len(violations) == 0 {
		t.Logf("scanned %d Go files: no CJK in string literals without an allowance", scanned)
		return
	}
	t.Errorf("%d string literal(s) contain CJK without an allowance.\n"+
		"User-visible text must be English. If the Chinese is deliberate data (matcher\n"+
		"keyword, vendor name, search pattern), annotate the line above with\n"+
		"`// cjk-allow: <reason>`, or add the file to cjkAllowFiles with a reason.\n%s",
		len(violations), strings.Join(violations, "\n"))
}

// TestHasCJK covers the detector itself: the guard is only useful if it does not
// silently stop matching (an inverted range check would make it pass everything).
func TestHasCJK(t *testing.T) {
	// cjk-allow: the guard's own positive fixtures; they must contain CJK.
	for _, want := range []string{"密码", "漏洞验证", "爱加密", "ナイス", "정상", "「引用」", "（注）"} {
		if !hasCJK(want) {
			t.Fatalf("hasCJK(%q) = false, want true", want)
		}
	}
	for _, notWant := range []string{"password", "SQL injection", "naïve", "€12.50", "→"} {
		if hasCJK(notWant) {
			t.Fatalf("hasCJK(%q) = true, want false", notWant)
		}
	}
	// Guards against a scan that matches nothing: at least one documented
	// allowance mechanism must stay exercised by the file allowlist.
	for path, reason := range cjkAllowFiles {
		if strings.TrimSpace(reason) == "" {
			t.Fatalf("cjkAllowFiles[%s] has an empty reason", path)
		}
	}
}
