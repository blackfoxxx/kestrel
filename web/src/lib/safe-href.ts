// safeHref validates a URL before it is placed in an href: only http: / https:
// are allowed.
//
// Why: asset URLs, GitHub release links and similar data come from the backend
// or the target side. Dropping them straight into <a href> turns pseudo-protocols
// such as javascript: or data: into clickable links (an XSS entry point). Any
// href that is not a compile-time constant must pass this check first; when it
// returns undefined the caller should fall back to plain text.
//
// Note: the URL constructor needs a base for relative strings ("/path", or the
// protocol-relative "//host"), and this deliberately provides none — relative or
// malformed input is treated as untrusted and returns undefined.
export function safeHref(raw: string | null | undefined): string | undefined {
  if (!raw) return undefined;
  const trimmed = raw.trim();
  if (!trimmed) return undefined;
  // Control characters and whitespace can hide inside a scheme to defeat a naive
  // prefix check ("java\tscript:"); the browser ignores them when parsing href,
  // so strip them before validating.
  // biome-ignore lint/suspicious/noControlCharactersInRegex: matching control characters is the point — they mask a disguised scheme
  const cleaned = trimmed.replace(/[\u0000-\u0020]+/g, "");
  let parsed: URL;
  try {
    parsed = new URL(cleaned);
  } catch {
    return undefined;
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return undefined;
  return trimmed;
}
