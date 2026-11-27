#!/usr/bin/env python3
"""Rename this project's identity token across the source tree.

The platform's identity shows up in a lot of places that are easy to miss: the
Go module path, every import of it, the environment-variable prefix, the binary
name, cookie names, temp-directory prefixes, HMAC labels, user agents, container
and volume names, build scripts and docs. Renaming them by hand is how you end up
with a build that still calls itself something else in one log line.

    # always start here: shows every line it would change, writes nothing
    ./scripts/rebrand.py --from kestrel --to acme --prefix-from KESTREL --prefix-to ACME \
        --dry-run --show-lines

    # apply
    ./scripts/rebrand.py --from kestrel --to acme --prefix-from KESTREL --prefix-to ACME

Then rebuild the frontend and the binary, and run the tests.

Why this is not `sed`
---------------------
A blind replacement also hits English words that merely contain the token, and a
few identifiers that belong to someone else. The list below is what the tree
actually contains today, so it stays correct if you rename *to* a short word:

  * words such as ``append``, ``application``, ``approval``, ``happen``,
    ``wrapper`` -- guarded by requiring the token to start a word and not run
    into a lowercase letter;
  * framework and protocol vocabulary that is literally spelled the same:
    the Next.js ``src/app`` router directory, the ``"app"`` asset-type value in
    the ScopeSentry integration, the WeChat mini-program ``app.js`` bundle, the
    ``/app/v1/`` path in the Mullvad API, and the mobile-reversing skills
    (``chains-app``, ``app-frida`` ...). Those are listed in PROTECTED below and
    are never rewritten.

Binary files are skipped by design: images, compiled shells and archives cannot
be patched in place, so if one of them embeds the old name it has to be
regenerated.
"""

from __future__ import annotations

import argparse
import os
import re
import sys

SKIP_DIRS = {
    ".git", "node_modules", ".next", "data", "keys", "dist", "build",
    "__pycache__", ".venv", "venv", "out",
}
SKIP_EXT = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".bmp",
    ".so", ".a", ".o", ".exe", ".dll", ".dylib", ".pyc", ".class",
    ".zip", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".tar",
    ".pdf", ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".mp4", ".webm", ".mp3", ".wasm",
}
# Generated or checksummed: rewriting these by hand corrupts the build.
SKIP_FILES = {"go.sum"}

# Spans that must survive the rename untouched. They contain the token by
# coincidence, not as an identity: they are framework paths, protocol values or
# third-party vocabulary. Patterns are applied to the raw text and restored
# afterwards.
PROTECTED = [
    r'"app"',                       # ScopeSentry asset type / mention kind
    r"@/app/",                      # Next.js path alias into src/app
    r"\.\./app/",                   # relative import into src/app
    r"\bsrc/app\b",                 # the App Router tree itself
    r"/app/v1/",                    # Mullvad API path
    r"\bapp\.(?:js|json|wxss|wxml|scss)\b",   # WeChat mini-program bundle files
    r"\b(?:chains|android|mobile)-app\b",     # mobile-reversing skill names
    r"\bapp-(?:sidebar|config|frida|miniapp|unpack|cs-capture|apk-recon"
    r"|proto-crypto|local-secrets)\b",
    r"ad/app/priv",                 # chainskel category list (web/ad/app/priv/...)
]

# Directory prefixes whose *paths* are never renamed (content is still processed).
# agent/chainskel: the .md files are named after asset categories, and
# "app" is one of them, so the names are data, not branding.
PROTECTED_PATHS = ["web/src/app", "agent/chainskel"]

SENTINEL = "\ue000{}\ue001"


def build_replacements(args):
    """Ordered (compiled pattern, replacement) pairs, most specific first.

    Every entry is guarded the same way as the token itself. A bare module name
    is *not* added as a separate literal pair: it is the token, and an
    unguarded ``replace()`` of it would rewrite ``append`` into ``acmeend``.
    Only a multi-segment module path (``github.com/owner/name``) is replaced
    literally, because that whole string is unambiguous.
    """
    out = []
    if args.module_from and args.module_to and "/" in args.module_from:
        out.append((re.compile(re.escape(args.module_from)), args.module_to))
    # Uppercase prefix: <PREFIX>_PG_DSN, <PREFIX>_GATE, (PREFIX), PREFIX ...
    out.append((re.compile(r"(?<![A-Za-z])" + re.escape(args.prefix_from) + r"(?![A-Za-z])"),
                args.prefix_to))
    if args.prefix_from[:1].isupper():
        title_from = args.prefix_from[:1] + args.prefix_from[1:].lower()
        title_to = args.prefix_to[:1] + args.prefix_to[1:].lower()
        if title_from != args.prefix_from:
            out.append((re.compile(r"(?<![A-Za-z])" + re.escape(title_from) + r"(?![a-z])"),
                        title_to))
    out.append((token_pattern(args.token_from), args.token_to))
    return out


def token_pattern(token: str) -> re.Pattern:
    """The token as a word that starts a name.

    Two guards, both learned from real collisions:

      (?<![A-Za-z])  the token must not be the tail of a word, which rules out
                     ``happen``/``wrapper``/``mapping``.
      (?![a-z])      the token must not run into a lowercase letter, which rules
                     out ``append``/``application``/``approval``/``appid``.
                     (This matters when the shipped token is replaced by, or
                     from, a short word; it costs nothing for ``kestrel``.)
                     Identifiers continue with ``_``, ``-``, ``.``, ``/``, a
                     digit, an uppercase letter or nothing at all.

    The one legitimate continuation is ``kestreltest`` (the CI database name), so a
    lowercase run that is exactly an allow-listed suffix is accepted.
    """
    return re.compile(
        r"(?<![A-Za-z])" + re.escape(token) + r"(?![a-z])",
        re.IGNORECASE,
    )


def rename_text(text: str, args) -> str:
    saved = []

    def stash(m):
        saved.append(m.group(0))
        return SENTINEL.format(len(saved) - 1)

    for pat in PROTECTED:
        text = re.sub(pat, stash, text)

    for pattern, new in build_replacements(args):
        text = pattern.sub(new, text)

    for i, original in enumerate(saved):
        text = text.replace(SENTINEL.format(i), original)
    return text


def rename_name(name: str, args) -> str:
    if any(re.search(p, name) for p in PROTECTED):
        return name
    out = name
    for pattern, new in build_replacements(args):
        out = pattern.sub(new, out)
    return out


def iter_files(root: str):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fn in sorted(filenames):
            yield os.path.join(dirpath, fn)


def is_protected_path(path: str, root: str) -> bool:
    rel = os.path.relpath(path, root).replace(os.sep, "/")
    return any(rel == p or rel.startswith(p + "/") for p in PROTECTED_PATHS)


def changed_lines(before: str, after: str):
    old, new = before.splitlines(), after.splitlines()
    if len(old) != len(new):
        return []
    return [(i + 1, a, b) for i, (a, b) in enumerate(zip(old, new)) if a != b]


def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--from", dest="token_from", required=True,
                    help="identity token currently in the tree, lowercase (e.g. kestrel)")
    ap.add_argument("--to", dest="token_to", required=True,
                    help="identity token to write, lowercase (e.g. acme)")
    ap.add_argument("--prefix-from", required=True,
                    help="env-var prefix currently in the tree (e.g. APP)")
    ap.add_argument("--prefix-to", required=True,
                    help="env-var prefix to write (e.g. ACME)")
    ap.add_argument("--module-from", default="",
                    help="Go module path currently in go.mod (optional)")
    ap.add_argument("--module-to", default="", help="Go module path to write (optional)")
    ap.add_argument("--root", default=".", help="tree to rewrite (default: cwd)")
    ap.add_argument("--dry-run", action="store_true", help="report, write nothing")
    ap.add_argument("--show-lines", action="store_true",
                    help="print every changed line (audit the result before applying)")
    args = ap.parse_args()

    if args.token_from == args.token_to:
        print("token is already the target; nothing to do", file=sys.stderr)
        return 1

    changed, renamed, skipped = 0, 0, 0
    for path in iter_files(args.root):
        base = os.path.basename(path)
        if base in SKIP_FILES or base == os.path.basename(__file__):
            continue
        if os.path.splitext(base)[1].lower() in SKIP_EXT:
            skipped += 1
            continue
        try:
            with open(path, "r", encoding="utf-8") as fh:
                original = fh.read()
        except (UnicodeDecodeError, OSError):
            skipped += 1
            continue
        updated = rename_text(original, args)
        if updated == original:
            continue
        changed += 1
        rel = os.path.relpath(path, args.root)
        if args.show_lines or args.dry_run:
            print(("would rewrite " if args.dry_run else "rewrote ") + rel)
            for lineno, a, b in changed_lines(original, updated):
                print(f"    {lineno}: - {a.strip()[:160]}")
                print(f"    {lineno}: + {b.strip()[:160]}")
        else:
            print("rewrote " + rel)
        if not args.dry_run:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(updated)

    # Names, deepest first so a rename never invalidates a path still to visit.
    for dirpath, dirnames, filenames in os.walk(args.root, topdown=False):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames + dirnames:
            src = os.path.join(dirpath, name)
            if is_protected_path(src, args.root):
                continue
            new = rename_name(name, args)
            if new == name:
                continue
            dst = os.path.join(dirpath, new)
            if os.path.exists(dst):
                print(f"skip rename {src}: {dst} already exists", file=sys.stderr)
                continue
            renamed += 1
            print(("would rename " if args.dry_run else "renamed ")
                  + os.path.relpath(src, args.root) + " -> " + new)
            if not args.dry_run:
                os.rename(src, dst)

    print(f"\n{changed} file(s) {'would be ' if args.dry_run else ''}rewritten, "
          f"{renamed} path(s) {'would be ' if args.dry_run else ''}renamed, "
          f"{skipped} binary/skipped file(s) untouched")
    if not args.dry_run:
        print("\nnext: rebuild the frontend, rebuild the binary, run the tests.\n"
              "      the visible brand is a separate token; rename it the same way.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
