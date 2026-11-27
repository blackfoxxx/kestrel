# Payload Mutation (general techniques)

This document only covers payload-mutation techniques that are generic across attack types.
For SQLi/XSS/command-injection-specific bypass payloads, see the references of each attack's own methodology.

## Generic encoding mutation

```
# Mixed case
SeLeCt, ScRiPt, UnIoN — bypass case-sensitive regex

# NULL byte insertion
SE%00LECT, <scr%00ipt> — some WAFs truncate matching at NULL

# Comment insertion (generic across types)
Insert comments in the middle of keywords to break signature matching:
UNI/**/ON, SEL/**/ECT, al/**/ert
```

## Whitespace substitution (generic)

```
%09    Tab
%0a    newline
%0c    form feed
%0d    carriage return
/**/   inline comment (generic for SQL/JS)
```

## String concatenation/splitting

```
# General principle: split sensitive keywords into multiple segments to bypass signatures based on complete keywords
# The specific concatenation syntax varies by target language, but the splitting idea is generic
'sel' + 'ect'
'al' + 'ert'
```

## Double/multiple encoding

```
# URL double encoding
' → %27 → %2527
< → %3C → %253C

# Unicode encoding
< → <
' → '

# HTML entity encoding
< → &lt; → &#60; → &#x3c;

# Mixed encoding (multi-layer stacking)
URL-encode first, then Unicode, or nest HTML entities
```

## Request-body format switching

```
# Exploit the fact that the WAF only inspects request bodies of specific Content-Types
# Switching Content-Type may let the payload escape detection

application/x-www-form-urlencoded → multipart/form-data
application/x-www-form-urlencoded → application/json
application/json → application/xml
```
