# Web · Attacks on Authentication Mechanisms like JWT/OAuth/SSO

### Once you get a JWT, first decide which dimension to attack from
**Q1**: I've captured a three-part base64url string that looks like a JWT. What should I assess first instead of blindly tampering with it?
**A1**: First base64url-decode the first two segments to inspect the header and payload. Focus on the header's `alg`, `kid`, `jku`, `x5u`, `typ`, and the payload's `iss`/`aud`/`exp`/`sub`/`role`-type fields. The attack surface is almost entirely in the header's signature-verification routing. First build a model of "what algorithm this token uses and where the key comes from," then decide on the attack method.
**Q2**: The header says HS256, and the payload has an obvious privilege field. What's my first instinct?
**A2**: HS256 is symmetric-key signing, so the core of the attack becomes "can I obtain/brute-force that secret." First assume a weak key: tamper with the role in the payload, then brute-force the signature offline with a wordlist. Meanwhile keep a fallback: check whether the server has alg confusion (RS→HS) potential.
**Q3**: What if it's RS256/ES256 asymmetric?
**A3**: With asymmetric you don't have the private key, so directly modifying the signature won't work. Pivot to: alg confusion (downgrade RS256 to HS256, using the public key as the HMAC secret), `kid` injection, `jku`/`x5u` pointing to our own JWKS, and the `none` algorithm. The attack surface shifts from "brute-forcing the key" to "hijacking the key source used for verification."
**Q4**: How do I quickly tell whether a modified token is actually accepted?
**A4**: Find a "differential response that only appears when verification passes": a privileged endpoint returning 200 vs 401, a username in the response body, or triggering a backend log/behavior. Use a minimal change (e.g., altering only an irrelevant field but re-signing) to first verify "is signature checking actually happening," then move to privilege tampering.
**Q5**: All header attacks fail and the signature is rock-solid—where do I pivot?
**A5**: Move off the "forge a signature" line and attack the token's [logic/lifecycle]: is exp actually validated (does an expired token still work?), can the same token be replayed across sessions/users, does it become invalid after logout, are aud/iss validated (using a token signed by another service). Signature security ≠ logic security, and a large number of targets lie in the latter.
**Q6**: I want to dig one layer deeper—is there an information-disclosure dimension?
**A6**: The payload itself is plaintext and may leak internal user-id formats, tenant ids, internal service names, and privilege-model enum values. Even if you can't forge, these are intel for lateral movement and privilege escalation. Read the JWT as a "structure spec the server exposes about itself."

### Probing order for alg=none and algorithm downgrade
**Q1**: I want to try alg tampering—should I try `none` first or RS→HS confusion first?
**A1**: Try the `none` family first, since it's zero-cost and zero-dependency. Construct header `{"alg":"none"}`, change the payload to the target privilege, and leave the signature segment empty (some implementations require keeping the trailing dot). Also prepare variants: `None`, `NONE`, `nOnE` to bypass case-sensitive blacklists.
**Q2**: none is rejected—how do I tell whether "the library doesn't support it at all" or "it's explicitly blocked"?
**A2**: Look at the difference in error messages. If it's an "unsupported alg" type, the library level disables it; if it's "signature required," it expects a signature field. For the former, pivot to RS→HS; for the latter, try various encodings of an empty signature and whether there's a historical vulnerable version with a "allow none as a config switch" flaw.
**Q3**: Pivoting to RS→HS confusion—what's the prerequisite?
**A3**: The prerequisite is that I can obtain the server's RSA public key. Public keys are commonly found at: `/.well-known/jwks.json`, OAuth discovery endpoints, TLS certificates, frontend JS, docs. Once I have the public key PEM, treat it as the HMAC secret string and sign the tampered payload with HS256.
**Q4**: What pitfalls are easy to hit with public-key format details?
**A4**: The HMAC key bytes must be [byte-for-byte identical] to the string the server uses when loading the public key—including PEM line breaks, whether there's a trailing newline, and whether it's SPKI or PKCS1. Prepare several PEM variants and sign with each to try; don't assert failure after trying only one.
**Q5**: Confusion doesn't work either—does this library fundamentally distinguish algorithm families?
**A5**: Most modern libraries strongly bind key type to `alg`, so confusion failing is normal. Pivot to "key-source hijacking" like `kid`/`jku`, or fall back to the symmetric scenario: confirm whether it even uses HS; if it's RS throughout with strict verification, shift effort to the token logic/OAuth flow layer.
**Q6**: How do I avoid wasting too much time at the algorithm layer?
**A6**: Set a time box for the algorithm layer (e.g., run the none/downgrade/kid/jku four-piece set within 15 minutes). If none of the four lights up, decisively pivot to the OAuth flow or privilege-escalation logic—don't grind on the signature. In red teaming, the discipline of pivoting matters more than single-point depth.

### Determining the injection surface of the kid parameter
**Q1**: There's a `kid` field in the header—what should I suspect?
**A1**: `kid` is a key identifier; the server uses it to look up the key. If the lookup implementation concatenates SQL, file paths, or commands, there's injection. First determine the shape of the kid value: does it look like a filename (`keys/1.pem`), a database id (number/uuid), or a URL?
**Q2**: I suspect it's a path—how do I exploit it?
**A2**: Try directory traversal to point at [a file whose contents I know], making the signing key controllable. The classic is pointing at `/dev/null` (key is empty, then sign with an empty secret) or at a static, predictable file. Core idea: turn the "key value" into something I already know, thereby forging a valid signature.
**Q3**: I suspect it's concatenated into SQL?
**A3**: Try SQL injection to make the query return a key value I specify (UNION out a string I control as the key), then sign with that string. Criterion: the injection payload changes the signature-verification result, or triggers a database error.
**Q4**: How does kid injection connect to command execution?
**A4**: If the backend concatenates kid into a system command (rare but exists), try command injection. But priority is low—first exhaust the path/SQL two main lines.
**Q5**: All kid injections fail—what could be the reason, and where do I pivot?
**A5**: Possibly kid only does whitelist table lookup with no concatenation. Pivot to `jku`/`x5u`—also "controlling the key source," but via URL rather than local table lookup. If these fields aren't in the header, pivot back to alg confusion or the token logic layer.
**Q6**: Is there a signal that tells me in advance kid is worth digging into?
**A6**: A change in response time/error type after modifying kid (e.g., pointing at a nonexistent file returns 500, injecting a quote returns a SQL error) is a strong signal that the server really uses it for dynamic lookup—worth continuing. If modifying kid produces no reaction, it's basically table lookup—don't linger.

### Implementing jku / x5u pointing to our own JWKS
**Q1**: The header shows `jku` (JWK Set URL)—what attack does this imply?
**A1**: The server will fetch the public key from the URL specified by `jku` to verify the signature. If the URL is controllable, I put a key pair I generated on my own server, sign the token with the private key, point `jku` at my JWKS, and the server verifying with my public key will necessarily pass. The core is "I bring my own key to prove my identity."
**Q2**: Swapping jku directly to my domain—what interception will I usually hit?
**A2**: The server likely has a host whitelist (only its own domain allowed). To bypass, use the SSRF/URL-parsing bypass toolkit: `@` confusion (`https://trusted.com@evil.com`), subdomains (`trusted.com.evil.com`), open redirect (find an endpoint on the whitelisted domain that redirects to my JWKS), DNS/parsing ambiguity.
**Q3**: How should I configure the kid in my JWKS?
**A3**: Make the `kid` of the key in my JWKS match the `kid` in the token header so the server selects my key. Put my public key (n/e) in the JWK and sign the token with the corresponding private key. Aligning the details is the key to success.
**Q4**: What if the server has no outbound network access / can't fetch my URL?
**A4**: This is the firewalled scenario. Pivot to `x5u` (certificate URL, same idea but via X.509), or back to a local key source (kid). If all "external key sources" fail due to no outbound access, pivot entirely away from key hijacking to attack OAuth redirect_uri or token logic.
**Q5**: I've tried every whitelist bypass and it still fails—is it worth continuing?
**A5**: Set a cap on SSRF bypass attempts. If the whitelist is strict exact-match with no open redirect, the jku line is basically dead. The orthogonal pivot: since it trusts its own domain's JWKS, can I poison/upload to some controllable path under its own domain (file upload + jku pointing at a file I uploaded under its own domain)—turning the "external URL" problem into a "controllable content under its own domain" problem.
**Q6**: After achieving jku forgery, how do I maximize the payoff?
**A6**: Don't stop at elevating to admin. Use the controllable signature to enumerate the privilege model (try role/scope values one by one), forge tokens for service-to-service calls (if the same key system covers internal microservices), and expand single-point token forgery into a pass for the entire trust domain.

### Trade-offs in HS256 weak-key brute-forcing
**Q1**: Confirmed HS256—should I invest in brute-forcing? What's the criterion?
**A1**: First run a low-cost quick pass with a general weak-password wordlist (common secrets, `secret`, company name, defaults, leaked framework example keys). If a few minutes yields nothing, assess: if the key is a high-entropy random string, the expected return from brute-forcing is extremely low—don't make it the main line.
**Q2**: What's the most efficient brute-forcing approach?
**A2**: Offline brute-forcing, without touching the server. Feed the full JWT to hashcat (the mode corresponding to HS256) or john—wordlist first, rules second, pure mask last. Wordlist sources: general weak-key lists, target-related words (domain/product name/year combinations), historical leaked secret databases.
**Q3**: The wordlist is exhausted—should I go to mask brute-force?
**A3**: Look for clues about the key's shape. If leaked examples/docs hint at key length or charset (e.g., 32-char hex), a targeted mask is worth a shot; if there are no clues, blind masking is a waste—stop.
**Q4**: The brute-force line is dead—where do I pivot?
**A4**: Pivot to "key acquisition" rather than "key guessing": secrets are often hardcoded in source/config/env vars/git history/frontend bundles. If I can reach arbitrary file read, source leak, `.env`, or backup files, reading the secret directly is ten thousand times more reliable than brute-forcing. Turn the authentication problem into an information-disclosure problem.
**Q5**: What if the secret is fetched dynamically from KMS and never lands anywhere?
**A5**: Then abandon the HS key line entirely and pivot to the token logic layer and OAuth flow layer. Also reflect: strong key management often means the team has high security awareness, so shift focus to business-logic privilege escalation rather than cryptographic attacks.
**Q6**: After cracking a weak secret, besides modifying my own token, what else can I do?
**A6**: Being able to sign arbitrary tokens equals possessing "identity issuance authority": forge any user, forge service accounts, construct tokens with anomalous fields to probe backend parsing logic (e.g., oversized exp, injected role arrays, multi-tenant ids). One secret is a master key for the entire authentication chain—squeeze it dry.

### Logic flaws where tokens don't validate expiry/replay
**Q1**: The signature won't budge—how do I systematically verify whether the token lifecycle has flaws?
**A1**: Go item by item: 1) replay an old expired (exp in the past) token and see if it's still accepted; 2) does the original token become invalid after logout; 3) does the old token become invalid after a password change; 4) can the same token be used concurrently across multiple devices/IPs. Each item is an independent target.
**Q2**: An expired token still works—what does that mean, and how do I amplify it?
**A2**: It means the server doesn't validate exp, or the clock/validation logic is flawed. Amplification direction: then any old token from any leak (logs, Referer, cache, historical traffic) is valid long-term, greatly raising its value. Combine with other leak points to collect historical tokens.
**Q3**: The token is still valid after logout—what's the red-team value?
**A3**: This is common with stateless JWTs (the server maintains no blacklist). Value: once you get a token (even if the victim has logged out), persistent access is unaffected by the other party's "log out." This is also a probe for whether it's a "stateless JWT" or a "stateful session."
**Q4**: How do I distinguish whether it's stateless or the server has a session table?
**A4**: Tampering with things in the payload not protected by the signature isn't realistic, but you can observe: is the token still valid after a server restart (valid → stateless), does logout invalidate it immediately (immediate → stateful blacklist). Choose subsequent attack methods accordingly.
**Q5**: All these logic tests pass (everything invalidates correctly)—where do I pivot?
**A5**: It means lifecycle management is robust. Pivot to the token's [acquisition path] rather than [forgery/replay]: XSS to steal tokens, token storage location (localStorage vs HttpOnly cookie), CSRF, and token leak points in the OAuth flow (redirect, Referer, logs). The attack shifts from "forging credentials" to "stealing credentials."
**Q6**: Is there an item that's easily overlooked?
**A6**: `nbf` (not before) and clock skew, plus refresh token rotation/reuse detection. Many implementations only watch the access token; the refresh token can be reused infinitely or not rotated—a goldmine for persistence, often missed in testing.
### OAuth redirect_uri Open Redirect / Token Theft
**Q1**: When entering the OAuth authorization flow, what's the first parameter I should focus on?
**A1**: `redirect_uri`. It determines where the authorization code/token gets sent back. First test how strict its validation is: can it be changed to a domain I control, can the path be changed, can parameters be added, is it substring matching or exact matching. This is the highest-frequency entry point in OAuth.
**Q2**: Full domain replacement is rejected — what other bypasses are there?
**A2**: Try in layers: open redirect on the same domain (keep redirect_uri on the whitelisted domain, but that domain has a jump endpoint that forwards the code to me), path traversal, appending `?`/`#`/`@`/backslash, subdomain wildcards being overly permissive, case and encoding variants, and whether `localhost`/private addresses are whitelisted.
**Q3**: What exactly am I trying to steal — the code or the token?
**A3**: Depends on response_type. In the `code` flow I steal the authorization code (still need to be able to exchange it for a token, or exploit missing PKCE); in the `token` (implicit) flow I directly steal the access token from the fragment. Implicit flow leaks more directly — prioritize checking whether an implicit flow is available.
**Q4**: I stole the code but can't exchange it for a token — where's the blocker, and how do I break it?
**A4**: Usually a missing client_secret or PKCE. Bypasses: check whether PKCE is actually enforced (can it still work with code_challenge removed), whether client_secret is leaked in the frontend/docs, whether the code is reusable or usable across clients. If PKCE is strict and the secret is confidential, code theft yields limited value — pivot to implicit flow or other parameters.
**Q5**: redirect_uri is strict across the board, the whole redirect dimension is walled off — where do I pivot?
**A5**: Pivot to OAuth's other controllable parameters and logic: missing `state` → CSRF/login confusion; `scope` privilege escalation; loose authorization code binding → code injection/substitution attacks; and identity confusion in the account linking flow. Redirect isn't OAuth's only weak spot.
**Q6**: After obtaining someone else's access token, how do I assess the impact?
**A6**: Use the token to hit the resource server and userinfo endpoints, enumerate its actual scope, which APIs it can access, whether it can be reused across applications (multiple clients sharing the same IdP). Assess whether it's a "single-app credential" or a "passport to the entire identity platform" — this determines the reporting severity of the finding.

### Login CSRF / Account Takeover Caused by Missing OAuth state
**Q1**: The `state` parameter is missing or unvalidated in the OAuth request — what can I do?
**A1**: state is the binding value that prevents CSRF. Missing means I can initiate an authorization flow and get the chance to "bind my account to the victim's session" or "bind the victim's third-party account to my account", resulting in login CSRF or account takeover. First figure out "whose code, landing in whose session".
**Q2**: How exactly do I construct account takeover?
**A2**: Classic account linking scenario: lure the victim into clicking a callback link carrying 【my】 authorization code, so the victim's currently logged-in account gets linked to a third-party identity I control; afterward I log in with that third-party identity = logging into the victim's account. Criterion: the binding operation doesn't validate state and doesn't require secondary confirmation.
**Q3**: Conversely, how does pre-account-takeover work?
**A3**: If the target allows "register with email first, then auto-merge when logging in via OAuth with the same email", I first register a placeholder with the victim's email, and when the victim later logs in via OAuth for the first time, they get merged into the account whose password I already know. The core is "email as identity primary key but verification missing".
**Q4**: state actually exists but I suspect it's not validated — how do I confirm?
**A4**: Change/delete/replace the state value with a fixed value and see whether the flow still completes normally. If it does → not validated. Then check whether state is strongly bound to the session (can another session's state pass).
**Q5**: state validation is strict, the login CSRF path is cut — where do I pivot?
**A5**: Pivot to other facets of identity confusion: whether the email/sub returned by the IdP is trusted but unverified (unverified email treated as verified), whether the same email under multiple IdPs/different providers gets mixed up, missing `nonce` causing id_token replay. Shift from "CSRF binding" to "trustworthiness of identity claims".
**Q6**: How do I verify this kind of logic flaw with low risk without harming real users?
**A6**: Use two accounts I control (attacker account + simulated victim account) to reproduce in my own browser/across two sessions, never touching real users. The red team report must self-prove the PoC is controllable and replayable, not rely on luck.

### Verification Blind Spots in OIDC id_token
**Q1**: I've got the OIDC id_token (JWT) — how does attacking it differ from a regular JWT?
**A1**: id_token has extra OIDC-specific claims: `iss`, `aud`, `nonce`, `azp`, `at_hash`. Besides the generic JWT attack surface, there's the additional question of "does the client actually validate these claims". Many clients only verify the signature and don't check iss/aud/nonce.
**Q2**: What can I do if iss/aud aren't validated?
**A2**: If the client doesn't validate `aud`, I can take an id_token issued by the same IdP to 【another client】 and feed it directly to the target client, impersonating an identity (token confusion/audience confusion). If `iss` isn't validated, I can even use a token signed by my own IdP.
**Q3**: Consequences of missing or unvalidated nonce?
**A3**: The id_token can be replayed. An intercepted id_token can be resubmitted to complete login. Criterion: submitting the same id_token twice both succeed, or changing the nonce doesn't affect the result.
**Q4**: I suspect the client uses id_token as an access token — what's the problem with that?
**A4**: Mixing them means the id_token's lax validation is used for authorization decisions, amplifying the impact of all the claim-validation flaws above. Test: can the id_token be used to directly call protected APIs.
**Q5**: All claims are strictly validated, no holes at the OIDC layer — where do I pivot?
**A5**: Pivot to the 【flow】 between IdP and client: authorization code flow's code binding, PKCE, and the IdP's own configuration (whether dynamic client registration is open, redirect_uri whitelist). Also pivot to SAML/other coexisting SSO protocols — the same target often has multiple protocols coexisting; one being strict doesn't mean all are.
**Q6**: Facing multi-protocol SSO, how do I pick the breakthrough point?
**A6**: Pick the one implemented most "by hand" and least using mature libraries. SAML's XML parsing, self-built token exchange, and legacy CAS protocols are often more fragile than standard OIDC libraries. During recon, enumerate all login methods the target supports and hit the crudest one.

### SAML Assertion and Signature Wrapping Attacks (XSW)
**Q1**: The target uses SAML SSO — what do I test first?
**A1**: Prioritize testing the robustness of signature verification, especially XML Signature Wrapping (XSW). SAML assertions are XML; the node protected by the signature and the node the application actually reads may not be the same — this misalignment is the root of XSW. First capture a legitimate SAMLResponse as a baseline.
**Q2**: What's the core operation of XSW?
**A2**: Insert a forged assertion into the XML (with NameID/attribute changed to the target user) while keeping the original signed assertion, and by adjusting node positions/id references, make the signature verification check the original one while the application reads my forged one. There are multiple XSW variants (several classic layouts) — try them one by one.
**Q3**: How do I know which node the application reads?
**A3**: Observe the response: change the forged assertion's NameID to different values and see who ends up logged in. Whoever takes effect tells you which node the application read. Use this feedback to locate the misalignment point between the "signature verification node" and the "data reading node".
**Q4**: The target doesn't validate the signature at all or can be signature-stripped — how do I find that quickly?
**A4**: Try the easiest first: directly delete the `<Signature>` element, or modify the assertion and send it without re-signing. If login still works, the signature isn't verified at all (more severe and simpler than XSW). Always try "is the signature verified at all" before going for complex XSW.
**Q5**: The library is very new, all XSW variants fail, signature verification is strict — where do I pivot?
**A5**: Pivot to SAML's non-signature facets: assertion replay (no `NotOnOrAfter`/`OneTimeUse` validation), `Recipient`/`Audience` not validated (take an assertion issued elsewhere and use it), acceptance of IdP-initiated flows, and XXE (SAML is XML; the parser may consume external entities). The SAML message itself is a natural carrier for XXE.
**Q6**: What other often-overlooked high-value point is there in SAML?
**A6**: Injection and identity confusion in NameID/attributes: comment truncation (`admin<!---->@evil.com` parsed as admin), user matching misalignment caused by case/normalization differences. And if the IdP metadata can be replaced, you directly change the trust root. These logic facets often yield higher returns than the cryptographic ones.

### Choosing Between session cookie and JWT When Both Coexist
**Q1**: The target uses both session cookie and JWT — which do I attack?
**A1**: First figure out "who is authoritative". Some systems have cookie as primary and JWT as auxiliary (or vice versa), some validate both in parallel, some have downgrade paths. Find out "which credential actually determines authorization" and "can I bypass the other's validation by carrying only one".
**Q2**: How do I probe this relationship?
**A2**: Control variables: carry only cookie without JWT, only JWT without cookie, carry contradictory ones (cookie is user A, JWT is user B), and observe each endpoint's behavior. The contradictory state best exposes "who's in charge" and whether trust confusion exists.
**Q3**: I find some endpoints only accept cookie, some only accept JWT — how do I exploit that?
**A3**: This inconsistency is a breeding ground for privilege escalation. If a high-privilege endpoint mistakenly trusts the weaker credential, forge the weaker credential accordingly. Treat "the boundary gap between the two authentication schemes" as the attack surface.
**Q4**: Both are strict, no gap — where do I pivot?
**A4**: Pivot to the acquisition dimension: cookie → XSS/CSRF/fixation/SameSite config; JWT → storage location and leakage. Also pivot to CSRF — if JWT is in a cookie and auto-sent, CSRF may be possible; if in a header, it's naturally CSRF-resistant — choose your path accordingly.
**Q5**: What classic points are worth testing on the session cookie itself?
**A5**: session fixation (does the session id change before/after login), predictability, missing HttpOnly/Secure/SameSite, overly broad cross-subdomain scope, and server-side session deserialization (some frameworks store serialized objects in session → deserialization RCE).
**Q6**: If I find serialized objects in the session, how do I escalate this line?
**A6**: Immediately escalate from "auth bypass" to "RCE attempt": determine the serialization format (language/framework characteristics) and find the corresponding gadget chain. Auth attacks are sometimes the entry point to code execution — don't stop at the privilege escalation layer.

### Cookie Attribute and Scope Configuration Attacks
**Q1**: I've got the target's auth cookie — which attributes should I check one by one?
**A1**: `HttpOnly` (missing → stealable via XSS), `Secure` (missing → interceptable in plaintext), `SameSite` (None/missing → CSRF), `Domain` (too broad → subdomains can read/write), `Path`, and whether the `__Host-`/`__Secure-` prefixes can be forged/exploited. Each missing one corresponds to a steal/forge/replay path.
**Q2**: What can be attacked if Domain is set to the parent domain (e.g. `.example.com`)?
**A2**: Any subdomain can read/write that cookie. If I can control a subdomain (subdomain takeover, user-content subdomain, test subdomain), I can read or inject the auth cookie, forming a cross-subdomain session attack. Criterion: first enumerate subdomains, find controllable/takeover-able ones.
**Q3**: With SameSite=Lax, is CSRF still viable?
**A3**: Conditionally. Lax still sends cookies on top-level navigation GETs; if the sensitive operation accepts GET or has method override (`_method`), CSRF is still viable. There's also Lax's brief grace window, and subdomain/same-site requests aren't restricted. Don't give up on CSRF just because you see Lax.
**Q4**: Cookie attributes are all perfectly configured — where do I pivot?
**A4**: Pivot to cookie parsing/injection facets: cookie name conflicts (same name multiple values, frontend and backend reading different ones), cookie tossing (a subdomain writes a same-name cookie that overrides the main domain's), and `__Host-` prefix bypass. Shift from "attribute protection" to "cookie parsing ambiguity".
**Q5**: What's the specific threat model of cookie tossing?
**A5**: From a controllable subdomain I write a same-name cookie related to auth/csrf; the browser sends it along, and if the server picks "the wrong one" I may be able to fix/pollute it. Commonly used to attack CSRF token fixation or session fixation. Prerequisite: a controllable subdomain.
**Q6**: No controllable subdomain, all these are hard — final fallback?
**A6**: Fall back to the most direct: whether the cookie leaks in URL/logs/Referer, whether it's predictable, whether it isn't rotated after login. And pivot entirely away from cookies to the three main lines: JWT/OAuth/SAML. Auth attacks advance on multiple protocols in parallel — when one is blocked, switch to another.
### JWT Storage Location Determines the Theft Path
**Q1**: I want to steal the target's JWT — what do I need to figure out first?
**A1**: First locate where the token is stored: HttpOnly cookie (JS can't read it — go via CSRF/network), localStorage/sessionStorage (XSS can read it directly), memory/JS variable, or URL/fragment. The storage location directly determines which theft method to use — don't use the wrong tool.
**Q2**: Found it's in localStorage — how does the attack chain connect?
**A2**: Then the prerequisite for token theft becomes "can I get XSS." With XSS → one line of JS reads the token and exfiltrates it. Without XSS → look for DOM sinks, third-party scripts, dependency poisoning, and other indirect JS execution paths. Turn the auth problem into an XSS problem.
**Q3**: It's an HttpOnly cookie, JS can't steal it — what now?
**A3**: Switch to paths that don't rely on JS reading: CSRF (auto-send requests with the cookie to act as the victim), network-layer interception (no HTTPS/mixed content), or make the server reflect the cookie back (some debug/error pages echo request headers). HttpOnly blocks reading, not use.
**Q4**: The token appears in the URL or fragment — what's the risk?
**A4**: A token in the URL ends up in browser history, server logs, the Referer header (leaked when navigating to external sites), and shares/bookmarks. Find a point that makes the victim's browser navigate to my domain with the token (external links, open redirects), and harvest the token from the Referer.
**Q5**: The token is well protected — no XSS, no leak point — where to turn?
**A5**: Turn to forgery instead of theft (back to signature/logic attacks), or turn downstream: after the token is handed to the backend, how does the backend pass it to microservices? Is the token passed in plaintext between services, is it logged, can SSRF read internal requests carrying the token? The theft battlefield moves from the browser front to the server interior.
**Q6**: After stealing the token, how do I extend control?
**A6**: Immediately look for the refresh token. Access tokens are short-lived; the refresh token is the key to persistence. See whether you can steal the refresh too, whether the refresh rotates, and whether it can be renewed indefinitely. Persistent access relies on refresh, not one-off access.

### Privilege Escalation: Tampering Probes on Permission Fields in the Token
**Q1**: The token has fields like `role`/`scope`/`is_admin`/`tenant_id` — how do I systematically probe for privilege escalation?
**A1**: Even if you can't change the signature, first "read the permission model": enumerate the possible values of these fields (derived by comparing tokens from multiple accounts with different privileges). Once you have a low-priv token, the goal is to make the server treat me as high-priv — two methods: forgery (requires breaking the signature) or finding a logic gap where the server "doesn't fully rely on the token fields."
**Q2**: The server may not fully trust the token fields — how do I exploit that?
**A2**: Many systems put role in the token but then query the database or another header for actual authorization. Test: change auxiliary headers like `X-User-Id`/`X-Role` in the request, swap the resource id in the URL for someone else's (IDOR), and see which wins — the permission field or the actual authorization. The gap is often here.
**Q3**: How do I attack the multi-tenant tenant_id field?
**A3**: If you can forge it, or if the server doesn't isolate strictly, change tenant_id to achieve cross-tenant access. Even if the signature is locked down, test IDOR: is the resource id in the URL/body constrained only by the token's tenant, and does swapping in another tenant's id cross the boundary? Multi-tenant isolation often fails at the application layer, not the token layer.
**Q4**: I need two accounts for comparative testing — what if I can't get a second one?
**A4**: Find a way to self-register a second one (different privilege level). If you can't register, use different states of the same account (before/after upgrade), or reverse-engineer the permission field format from the token structure and construct guessed values. Comparative testing is the most efficient way to find privilege escalation — worth investing in getting an account.
**Q5**: Token fields won't budge, and IDOR is all server-validated — where to turn?
**A5**: Turn to lateral "function-level privilege escalation": not data-id escalation, but whether you can call high-privilege [endpoints/actions] (admin API paths, internal endpoints). And turn to "privilege escalation chains": can a normal user reach an endpoint that modifies their own role (e.g. a role field mixed into a profile update — mass assignment).
**Q6**: How do I quickly try the mass assignment angle?
**A6**: In any "update user profile"-type request body, append fields like `role`/`is_admin`/`permissions` and see whether the server accepts them wholesale. This is the classic shortcut to bypass token signature limits and directly change backend permission records — extremely low cost, try it first.

### JWT Header Injection and typ Confusion
**Q1**: Besides alg, what else in the header is playable?
**A1**: `typ` (some implementations distinguish `JWT` from `at+jwt` etc., and confusion can cause a token to be accepted in the wrong context), `cty`, and custom header fields. Also the `crit` parameter — if the server doesn't handle critical headers correctly, it may ignore checks that should be enforced. Stuff in anomalous values one by one and observe.
**Q2**: What's a real-world scenario for typ confusion?
**A2**: In one system, the access token and refresh token, or the id_token and access token, may both be JWTs but with different typ. If the server doesn't validate typ, I can use a refresh token as an access token or vice versa, breaking token purpose isolation.
**Q3**: How do I discover this missing purpose isolation?
**A3**: Cross-feed: submit a token of purpose A to an endpoint of purpose B. If accepted, isolation is broken. This is pure logic testing, no cryptography needed — run the full matrix early.
**Q4**: What's the usual reaction to stuffing unknown fields into the header?
**A4**: Most libraries ignore unknown headers — no gain. But if it triggers parsing anomalies/different error codes, that means it's processing the header and worth following up to find parsing differences. The criterion is still "does the response change."
**Q5**: No luck at the header layer — where to turn?
**A5**: Turn to payload parsing robustness: duplicate claims (two `role`s with the same name — which is taken?), claim type confusion (`role` expected as a string but given an array/object), oversized/overlong values, Unicode normalization. JSON parsing ambiguity can cause a token with a valid signature to be misinterpreted.
**Q6**: When do these parsing attacks count as valuable?
**A6**: Most valuable when the target has [multiple components parsing the same token separately]: if the signature-verifying library and the code reading business fields use different JSON parsers, a duplicate claim can cause "the verifier sees the safe value, the business logic reads the malicious value." Recon whether a gateway + backend dual-parsing architecture exists to decide how deep to go on this line.

### Implementation Flaws in the Authorization Code/PKCE Flow
**Q1**: The target uses authorization code + PKCE — what points can I still hit?
**A1**: PKCE isn't a silver bullet. Test: 1) does removing `code_challenge` still pass (PKCE not enforced); 2) can `code_challenge_method` be downgraded to `plain`; 3) is code_verifier actually bound and validated against the challenge; 4) is the authorization code one-time and short-expiring. Poke the implementation item by item.
**Q2**: What does "PKCE not enforced" mean?
**A2**: It means you can fall back to authorization code theft without PKCE (combined with a redirect_uri flaw, steal the code and exchange for a token). This directly collapses the assumption "it has PKCE so it's secure." This is a high-value finding — verify it first.
**Q3**: What's the use of downgrading method to plain?
**A3**: In plain mode the challenge is the verifier in cleartext, so if the challenge leaks during the flow (URL/logs), that equals a verifier leak and PKCE is useless. Test whether the server accepts `plain`.
**Q4**: How do I attack a replayable/cross-client authorization code?
**A4**: An authorization code should be one-time and bound to a single client and redirect_uri. Test: exchange the same code for a token twice, use client A's code to exchange a token at client B. Any success is a serious code injection surface.
**Q5**: PKCE and code validation are all strict — where to turn?
**A5**: Turn to the token endpoint itself: client authentication method (is client_secret weak/leaked/optional), whether `grant_type` can be switched to a looser one (e.g. allowing password grant / client_credentials escalation), abuse of the refresh_token grant. Move from the "authorization phase" to the "token exchange phase."
**Q6**: How exactly do I probe the grant_type switch?
**A6**: Change `grant_type` in the token request to various values and see whether unexpected grant modes are enabled (e.g. `password` exchanging username/password directly for a token bypassing the frontend flow, `client_credentials` getting a service-level token). Config oversights often leave extra grant types — an overlooked backdoor.

### Persistent Exploitation Without Refresh Rotation
**Q1**: I've got a refresh token — how do I assess its persistence value?
**A1**: Test three things: 1) after exchanging it for an access token, does the old refresh become invalid (rotation?); 2) how many times can the same refresh be used consecutively; 3) how long is the refresh valid, and can it be renewed indefinitely. No rotation + long validity = persistent backdoor-grade asset.
**Q2**: Found the refresh doesn't rotate — how does red team use it?
**A2**: Steal the refresh once and you can self-service refresh access long-term (weeks to months); if the victim changes password/logs out without revoking the refresh, control persists. This is an order of magnitude bigger than an access token — preserve and report it as a priority.
**Q3**: The refresh rotates but detects "reuse"?
**A3**: A secure implementation revokes the whole chain when it detects an old refresh being reused (reuse detection). Test: after getting a new refresh, use the old one — if it triggers full-chain revocation, detection exists, meaning my stolen refresh will be exposed/invalidated once the real owner also uses it. Decide exploitation timing accordingly.
**Q4**: How do I reduce the chance of exploitation being detected?
**A4**: If there's reuse detection, avoid using the same chain concurrently with the real user; if there's no rotation, exploit quietly long-term. Red team should choose "lightning exploitation" or "sleeper exploitation" based on the refresh mechanism.
**Q5**: The refresh mechanism is strict (rotation + detection + short-lived) — persistence is weak here, where to turn?
**A5**: Turn to other persistence means: request/forge a long-lived API key, OAuth's offline_access long-term authorization, create a new OAuth client, or leave a backdoor at the account layer (backup email/MFA device). Credential persistence isn't only via refresh.
**Q6**: What's the most easily missed point in refresh-related attacks?
**A6**: Whether the refresh token and access token have consistent scope — some implementations allow exchanging a refresh for a token with a larger scope than the original (scope escalation). This is pure logic escalation, often missed. When exchanging the token, deliberately request a larger scope and try.

### JWT Encryption (JWE) and Nested Token Attack Surface
**Q1**: The token is five segments, not three (JWE) — how does the attack differ?
**A1**: Five segments is JWE (encryption), not JWS (signing). In the header, `alg` (key management) and `enc` (content encryption) are the focus. Attack surface: key management algorithm downgrade, `alg:dir`/RSA-related classic padding oracle (Bleichenbacher-type), and zip bomb via the `zip` header.
**Q2**: Which classic cryptographic attack exists in JWE?
**A2**: If RSA1_5 (PKCS#1 v1.5) is used for key wrapping, a Bleichenbacher padding oracle may exist, allowing step-by-step recovery of the CEK. Criterion: can you get a distinguishable response from the server ("decryption success/padding error") (oracle)? With an oracle, you can attack.
**Q3**: No distinguishable oracle, or modern algorithms are used?
**A3**: Then the cryptographic attack is basically blocked. Turn to JWE implementation pitfalls: does it accept unprotected variants like `alg:none`, is there algorithm confusion (using a signing key as an encryption key), and is nested JWT (JWS inside JWE) validated at both layers.
**Q4**: What's a common oversight with nested tokens?
**A4**: After decrypting the outer layer, the inner JWS signature may not be re-verified (assuming encryption is enough). Test: construct a token with an invalid inner signature but correct outer encryption and see whether it's accepted. Encryption ≠ authentication — a common confusion.
**Q5**: JWE is all too hard (modern algorithms + strict implementation) — where to turn?
**A5**: Decisively move away from the crypto layer. JWE usually means the team has high security maturity — invest resources in business logic escalation, OAuth flows, and the seams of SSO integration; the return is far higher than grinding on crypto.
**Q6**: What mindset should I have facing JWE?
**A6**: Treat the presence of JWE as a signal that "crypto attacks here are low ROI" — quickly run the two low-cost points (downgrade/nested validation), and retreat if they don't hit. Red team must read "defense strength signals" to allocate effort.
### Cross-service token passing and SSRF chaining
**Q1**: The frontend token reaches the backend—how does the backend use it to call internal services? What's attackable here?
**A1**: In microservice architectures, after the gateway validates the external token, it often passes identity to internal services (forwarding the original token, or exchanging it for an internal service token, or adding internal headers like `X-Authenticated-User`). If I can reach the internal side, these internal trust headers are often [unsigned and forgeable].
**Q2**: How do I reach and abuse internal trust headers?
**A2**: Combine with SSRF: find a point where the server will send requests on your behalf, then hit internal services directly with forged `X-User`/`X-Role` headers. Internal services usually blindly trust headers coming from the gateway. SSRF + missing internal auth = direct privilege escalation.
**Q3**: What happens if I just stuff internal headers into an external request?
**A3**: Test whether the gateway sanitizes client-supplied internal headers. Many gateways forget to strip them, so sending `X-Authenticated-User: admin` from the outside gets trusted internally. This is zero-cost, high-reward—try it early.
**Q4**: The gateway correctly strips internal headers and there's no SSRF—where next?
**A4**: Back to the perimeter: since internal trust isn't reachable from outside, focus on breaking the external token itself (the earlier items), or find SSRF/RCE to get into the internal network and then return to the internal trust surface. Internal auth flaws are a privilege-escalation springboard "after getting in"—you need a foothold first.
**Q5**: After obtaining an internal service token, how do I expand the impact?
**A5**: Internal service-to-service tokens usually have broad permissions and lax validation. Use it to laterally call other internal APIs, enumerate the service inventory, and access downstream services it trusts. One internal token may be a pass for the entire service mesh—extremely valuable.
**Q6**: What should I collect during recon on this line?
**A6**: Collect architecture info: gateway fingerprints in response headers, internal service names/path leaks (error messages, swagger, JS config), and how token form changes across layers. Understanding the trust topology is what lets you locate "which hop has the weakest auth."

### Bypass seams in MFA and SSO
**Q1**: The target has MFA—is there still room for auth attacks, and where do I find seams?
**A1**: Yes. MFA often only protects the "login" step, and once a token/session is issued, MFA is bypassed. Look for "leak/forge points for the token issued after MFA," or flow flaws that "skip the MFA step and jump straight to an authenticated state." MFA protects the entrance, not the credentials after it.
**Q2**: How exactly do I try skipping the MFA step?
**A2**: Observe the multi-step login flow: after entering the password you land on the MFA page—has a partial/full credential already been issued at this point? Can you directly request post-MFA endpoints to skip verification? Is MFA enforced on the frontend or backend? If the backend doesn't enforce it, you can just skip.
**Q3**: In SSO scenarios, what special MFA bypasses exist?
**A3**: In SSO, MFA is often handled by the IdP, and the SP trusts the IdP's assertion. If some login path (backup IdP, legacy protocol, IdP-initiated) doesn't trigger MFA, it's bypassed. Enumerate all login entry points and find the one that doesn't enforce MFA.
**Q4**: How do I attack remember-me / trusted-device mechanisms?
**A4**: These mechanisms issue a long-lived credential to skip subsequent MFA. If that credential is predictable, stealable, or loosely bound (still valid after changing device/IP), it becomes an MFA-exemption backdoor. Focus on testing its binding strength and forgeability.
**Q5**: Every MFA step is backend-enforced, SSO enforces MFA on all paths, and trusted-device binding is strict—where next?
**A5**: Move to account recovery flows: password reset, MFA reset/recovery codes are often the weak side door to MFA. And move to the session layer—if you can't bypass MFA, just steal the post-MFA session/token (XSS/CSRF/network). The weakest point in the defense is often "recovery," not "login."
**Q6**: Why is the account recovery line worth prioritizing?
**A6**: Recovery flows must still verify identity when the user has lost their credentials, so they're inherently caught in the contradiction of "lowering verification strength": recovery codes can be brute-forced, reset links can be predictable/non-expiring, resets don't revoke existing sessions, and there's a customer-support social engineering surface. It's the meta-entry point for bypassing all frontend auth strength.

### Enumeration of auth endpoints and rate-limit bypass
**Q1**: I want to brute-force/enumerate auth endpoints—what do I determine first?
**A1**: First determine whether there's rate limiting/lockout, and whether "username enumeration" is feasible (whether response differences in login/register/password-recovery can distinguish whether a user exists). Enumerating valid users is the prerequisite for all subsequent brute-forcing. Response timing, error text, and HTTP codes are all enumeration signals.
**Q2**: How do I bypass rate limiting?
**A2**: Common bypasses: rotate source IPs (`X-Forwarded-For`/`X-Real-IP` if trusted), distributed requests, stretch intervals to avoid the time window, switch to endpoints without rate limiting (mobile APIs, old-version interfaces), and password spraying (try only a few high-frequency weak passwords per user to avoid per-account lockout).
**Q3**: Under an account lockout policy, how do I avoid locking out real users?
**A3**: Use spraying rather than brute force: horizontally hit all users with one password, and vertically keep per-account attempts below the lockout threshold. Efficient and doesn't trigger lockout alerts. Red teams must be restrained—don't lock out all target users and cause a response.
**Q4**: XFF-type headers aren't trusted and rate limiting is strict—where next?
**A4**: Move off online brute-forcing. Find assets that can be brute-forced offline: leaked hashes, offline-crackable JWT HS signatures, cached credentials. Or move to auth logic bypass (the earlier items)—one logic hole beats ten million brute-force attempts. Online brute-forcing should be the last resort.
**Q5**: Are there dedicated bypasses for OTP/verification-code endpoints?
**A5**: Common OTP issues: no rate limit and brute-forceable (6 digits = millions; crackable if unlimited), OTP doesn't change per request/reusable, OTP leaked in the response, and the "verify OTP" and "complete login" steps being decoupled and skippable. Test whether the OTP endpoint is rate-limited independently—main login being rate-limited while OTP verification isn't is very common.
**Q6**: After enumerating valid users and weak passwords, how do I maximize?
**A6**: Credential reuse (credential stuffing mindset): a user/password combo obtained in one place, reused on the target's other systems, VPN, email, cloud console. The payoff of auth attacks often lies in the lateral reuse value of credentials, not the single sign-on itself.

### Logic bypass: auth bypass via parameter tampering
**Q1**: Besides cryptography and flows, are there "dumber" but effective auth bypasses?
**A1**: Yes, and scan these low-cost, high-reward points first: whether changing `{"success":false}` to true in the login response is trusted by the frontend, whether frontend state like `isAuthenticated` can be tampered with via JS, and whether the "remember login" cookie is just base64 (`user=guest` changed to `user=admin`). Crude tricks often kill in one hit.
**Q2**: How do I judge a scenario where the frontend trusts the response?
**A2**: See whether auth is done on the frontend or backend. If intercepting the login response and changing failure to success lets you into internal pages, and the internal APIs no longer validate, auth is misplaced on the frontend. These "fat frontend" apps are disaster zones. Criterion: after changing the response, does the internal data API actually return data?
**Q3**: How do I attack when the cookie/token is a plaintext, editable structure?
**A3**: If the "credential" is just base64/JSON/plaintext key-value (unsigned), just change fields to escalate. Decode and inspect the structure first. Many homegrown remember-me and homegrown session mechanisms are unsigned, editable strings. This is the fastest win—decode every cookie during recon.
**Q4**: How is forced browsing used in auth bypass?
**A4**: Directly request protected URLs without logging in, and test whether protection relies only on "no link shown to you" (security by obscurity). Also test whether the admin panel is reachable unauthenticated and whether APIs can be called without a token. Bypassing the UI to hit backend APIs directly is the core idea.
**Q5**: All these crude tricks are blocked by strict backend validation—what does that mean, and where next?
**A5**: It means backend auth is centralized and robust, and crude tricks are useless. Turn to surfaces requiring technical depth: JWT cryptography, OAuth flows, IDOR. Crude tricks are "free recon"—run through them quickly and move on, don't get stuck.
**Q6**: How do I organize these scattered attempts into a checklist with no omissions?
**A6**: Build an auth-bypass checklist (frontend trust/plaintext credentials/forced browsing/default passwords/debug backdoors/backup interfaces), and mechanically run through it on every new target. Red-team consistency comes from checklists, inspiration from deep digging; combine both—breadth first, depth later.

### JWT time claims and clock-skew abuse
**Q1**: The payload has `exp`/`iat`/`nbf`—besides "still usable after expiry," what else is there to play with?
**A1**: Play with the boundaries of time semantics: without the signing key you can't change them, but you can observe how the server handles them. If I gain signing power (cracked the secret), I can issue permanent tokens with an extremely long exp, or set nbf in the future for scheduled credentials. Without signing power, focus on testing how lax the server's validation is.
**Q2**: What overlooked uses does iat have?
**A2**: Some systems use `iat` to "invalidate all tokens earlier than a certain time after a password change." If it doesn't validate iat or iat can be bypassed, the password-change/kick-out mechanism is useless and stolen old tokens live on. Test: after a password change, is a token with an earlier iat still valid?
**Q3**: How is clock skew (leeway) abused?
**A3**: Libraries often allow tens of seconds to minutes of clock tolerance. Usually minor, but if the tolerance is configured absurdly (hours/days), the usable window of expired tokens is greatly extended, raising the exploitation value of stolen tokens. Check how long after exp a token actually becomes invalid.
**Q4**: After gaining signing power, how do I maximize persistence via time claims?
**A4**: Issue a token with an extremely distant exp, covering the highest privileges, bypassing all frontend constraints. This is more thorough persistence than stealing a refresh—as long as the secret isn't rotated, the token is valid forever. Be sure to confirm the secret rotation mechanism first.
**Q5**: Server time validation is all strict and you can't get signing power—is this line worthless? Where next?
**A5**: The time dimension does lose value—move to the spatial dimension of the token: the same token's scope (which services/endpoints accept it), cross-environment reuse (can a test-environment token be used in production, and vice versa). If time is locked down, attack the spatial boundary.
**Q6**: How do I investigate test/production token mixing?
**A6**: Collect tokens from different environments and compare iss/aud/kid. If they share a key or IdP, a token issued by the weakly protected test environment may be accepted by production—get signing power from the soft target to hit the hard target. Cross-environment trust is an often-overlooked lateral path.

### Identifying and breaking homegrown/modified auth protocols
**Q1**: The target's token/auth is clearly not standard JWT/OAuth—it's homegrown. How do I start?
**A1**: Homegrown = no mature library backing = likely flawed, so [raise] the priority. First reverse its structure: capture multiple credential samples and compare to find which part is random (signature/nonce), which part is encoded data (user id/time/permissions), and what encoding is used (base64/hex/custom).
**Q2**: How do I locate its integrity protection mechanism?
**A2**: Modify different parts of the credential and test byte by byte, seeing which changes are rejected (integrity-protected) and which are accepted (unprotected/controllable). Map out the "tamperable zone" and the "locked zone" accordingly. Directly change permission fields in the unprotected zone.
**Q3**: I find it uses a homegrown signature/checksum—how do I attack?
**A3**: Analyze the algorithm: is it a simple CRC/MD5 (self-recomputable and re-signable), or a keyed HMAC (requires cracking the key)? If it's a keyless checksum, tamper arbitrarily and recompute. If it's homegrown encryption, look for ECB mode traits (identical plaintext blocks produce identical ciphertext blocks), controllable IV, padding oracle.
**Q4**: Can't reverse the algorithm and don't have enough samples—stuck. What now?
**A4**: Move to obtaining source code/implementation details: homegrown auth logic is often hidden in frontend JS, decompiled mobile apps, leaked source, docs. Reading the implementation is far faster than black-box reversing. Turn the cryptanalysis problem into an info-leak/reversing problem.
**Q5**: Can't even get the implementation and black-box won't budge—where ultimately?
**A5**: Move outside auth to the overall flow: systems with homegrown auth are often homegrown and fragile elsewhere too (homegrown session, homegrown permissions, homegrown crypto)—laterally find other weak spots from the same dev team. A team's security level is relatively consistent.
**Q6**: What's the right mindset toward homegrown auth?
**A6**: Homegrown auth is an opportunity for red teams, not an obstacle—standard protocols are audited by the whole world, homegrown ones only by a few insiders. The ROI of investing in reversing is usually higher than grinding on standard protocols. Seeing "non-standard" should excite you, not deter you—but set a reversing time-box to avoid a bottomless pit.

### Auth token leakage in caches/logs/CDN
**Q1**: Attacking the token directly is too hard—can I start from "where tokens leak"?
**A1**: Yes, and it's an underrated dimension. Systematically hunt token leak points: tokens in URLs enter CDN caches/logs/browser history/Referer; error/debug pages echo request headers; monitoring/APM records full requests; third-party JS (analytics, ads) can read tokens. Turn "stealing tokens" into "finding leak points."
**Q2**: How do CDN/cache poisoning and token leakage chain together?
**A2**: If an authenticated response is wrongly cached (cache misconfiguration), the next user may get the previous user's cached response with token/private data. Test: request a resource with a token and see if the response is publicly cached (`Cache-Control`/`Age` headers); request again with a different identity/no token and see if you get someone else's data (web cache deception).
**Q3**: How exactly do I construct web cache deception?
**A3**: Request a path that "looks like a static resource" (e.g. `/account/info.css`) so the CDN caches by extension, while the backend still returns dynamic account data. If cached, the victim's private data gets cached after they visit that path, and I retrieve it by visiting the same path. The premise is that the cache keys on suffix and the backend doesn't validate the suffix.
**Q4**: The target's cache config is correct and tokens don't go in URLs—where next?
**A4**: Move to downstream logs/third parties: if the SIEM/log platform is accessible (weak passwords/unauth Kibana, etc.) you can search historical tokens; integrated third-party services (webhooks, analytics) may receive data containing tokens. The leak battlefield shifts from the target itself to the third parties its data flows through.
**Q5**: How do I judge whether a leaked token is still usable?
**A5**: Combine with the earlier "lifecycle" judgment: check exp first, then actually replay it. Historical tokens in logs may still be valid if the system is stateless and doesn't revoke. Leak + long validity = ready-made credentials, prioritized over any forgery attempt.
**Q6**: How do I collect on this line at scale?
**A6**: Cast a wide net with a recon mindset: search git leaks, public caches/archives, JS source maps, public CI logs, Postman collections, API doc hosting platforms. Auth attacks aren't always "hitting"—often it's "picking up." Ready-made tokens/secrets are everywhere; pick up first, attack later.
### Credential Leakage Caused by Same-Origin Policy and CORS Misconfiguration
**Q1**: The target API uses tokens with a decoupled frontend/backend. What do I watch for in the CORS config?
**A1**: Watch whether `Access-Control-Allow-Origin` reflects arbitrary Origins, and whether `Access-Control-Allow-Credentials: true` is set. If both hold simultaneously, any site can read the response cross-origin with the victim's credentials—I spin up a malicious page and read the victim's data/token on their behalf.
**Q2**: How do I quickly verify CORS is exploitable?
**A2**: Send a request with a custom `Origin: https://evil.com` and see whether the response ACAO reflects my Origin verbatim and carries credentials. Reflection = exploitable. Then check for loose variants like null origin, subdomain wildcards, and regex errors (`example.com.evil.com` matching).
**Q3**: ACAC is false but ACAO reflects—is there still a play?
**A3**: Without credentials you can't read authenticated responses, but you can still read public/no-cookie data, so the value drops. If the token lives in the body/localStorage rather than a cookie, the CORS+credentials model doesn't apply—pivot to XSS to read it. Determine how credentials are carried before deciding the attack method.
**Q4**: The CORS config is strict (precise allowlist)—where do I pivot when this is cut off?
**A4**: Pivot to postMessage: cross-window communication that doesn't validate origin can be hijacked or injected. Also pivot to CSRF (CORS blocks reads, not writes; without a CSRF token, cross-origin write operations still work). The same-origin attack surface is more than just CORS.
**Q5**: How do you attack authentication via postMessage?
**A5**: OAuth/SSO commonly uses postMessage to pass tokens/codes between popup and main window. If the receiver doesn't validate `event.origin`, a malicious page can embed it and steal the token in transit; if the sender uses `*` for targetOrigin, the token can be intercepted by any embedder. Audit postMessage usage in SSO popup flows.
**Q6**: How do I locate this kind of client-side auth leakage?
**A6**: Read the frontend JS, search for `postMessage`, `addEventListener('message'`, `document.domain`, and CORS request configs. Client-side auth logic is fully exposed in JS—static auditing beats black-box probing. Under a decoupled frontend architecture, the JS is the attack map.

### Multi-Step Login State Machines and Response Tampering
**Q1**: Login is multi-step (account→password→MFA→device confirmation). What structural weaknesses does such a multi-step flow have?
**A1**: Multi-step flows are strung together by an "intermediate-state credential" (temp token/session). The weaknesses: whether the intermediate state is over-trusted, whether steps can be skipped, whether another identity can be injected at some step. Core question: is the identity used at step N bound tightly to step 1.
**Q2**: How is "response manipulation" used in multi-step login?
**A2**: Intercept a step's response (e.g. the MFA verification return), flip `verified:false` to true or change the status code, and see whether the backend advances based on it. If intermediate-state progression relies on the result echoed back by the frontend, you can tamper to bypass. Criterion: does changing the response get you into the next authenticated step.
**Q3**: How is the lack of identity binding between steps exploited?
**A3**: Classic: submit the victim's account at step 1 to get an intermediate token, then at step 3 (MFA/final confirmation) use *my* MFA/confirmation. If the backend only honors the intermediate token without re-checking identity consistency, you may log in as the victim. Test whether each step re-verifies the same subject.
**Q4**: All these multi-step bypasses are blocked by a strict backend state machine—where do I pivot?
**A4**: Pivot to the diversity of lateral login entry points: does the same account have multiple login paths (password/OAuth/magic link/API), where one path's state machine may be less strict. Also pivot to "post-login"—if you can't bypass login, steal post-login credentials.
**Q5**: What specific weaknesses do magic links/passwordless login have?
**A5**: The link token's entropy (predictable = brute-forceable), whether it's one-time, whether it expires, whether it's bound to the requesting device/session, and whether you can request one for an arbitrary email and obtain it via a side channel. Passwordless login stakes all security on link delivery and token strength—focus testing there.
**Q6**: How do I decide which step of a multi-step flow to bet heavily on?
**A6**: Place "probes" between each step: observe which step actually issues a privileged credential. Focus the attack on "the step where the privilege credential is actually issued" and the seams around it, rather than wasting effort on irrelevant preliminary steps. Locating the key transition point is the core of efficiency.

### Permission Model: scope and audience Mismatches
**Q1**: The token carries `scope`. How do I find scope-related privilege escalation?
**A1**: First enumerate all scope values in the system (docs/discovery/comparing different tokens). Then test three kinds of mismatch: 1) whether requesting excessive scopes when getting a token is granted; 2) whether the server actually restricts endpoints by scope (has scope but doesn't enforce); 3) whether a low-scope token can call high-scope endpoints.
**Q2**: How do I confirm scope isn't enforced?
**A2**: Take a token clearly missing some scope and call an endpoint requiring that scope. If it succeeds, scope is just decoration and authorization isn't implemented. This is the common "has OAuth but no real authorization" problem, discoverable with pure logic testing.
**Q3**: How is audience mismatch exploited?
**A3**: One IdP signs tokens for multiple services (audiences). If service B doesn't validate `aud`, you can use service A's token to access B. Test: feed tokens across services. This is extremely common when enterprises share SSO across systems and can laterally bridge multiple systems.
**Q4**: Both scope and aud are strictly validated—where do I pivot?
**A4**: Pivot to resource-level privilege escalation beneath scope: even with the right scope, ownership checks on specific resource IDs (IDOR) may be missing. Scope governs "can you read orders," but "can you read *someone else's* orders" is a separate check, often missed. Move from coarse scope to fine-grained object authorization.
**Q5**: What's attackable in the consent step?
**A5**: Test whether consent can be bypassed (request directly with scope to skip the consent page), whether scope upgrades re-prompt for consent, and whether "already-authorized apps" are silently reused. Also malicious clients inducing users to grant excessive scopes (phishing-style OAuth, akin to "OAuth phishing").
**Q6**: How do I assess the value of OAuth phishing in a red team?
**A6**: If the target allows third-party OAuth client registration and the consent copy is vague, register a seemingly legitimate client to induce employees to authorize, gaining long-term offline access to their token/email/data. This is a high-value persistence entry combining social engineering and technique, especially deadly in enterprise SSO environments.

### Abuse of token introspection and revocation endpoints
**Q1**: The target exposes OAuth token introspection or revocation endpoints—what's attackable?
**A1**: Introspection (`/introspect`) returns token validity and metadata; revocation (`/revoke`) can revoke tokens. First check the auth requirements of these two endpoints: do they need client credentials, can anyone query. Unauthenticated introspection is a token-status leakage and enumeration surface.
**Q2**: What can unauthenticated introspection do?
**A2**: It can verify whether a stolen/guessed token is valid (offline oracle), even enumerate a token's scope/sub/exp, aiding subsequent forgery and privilege-escalation decisions. Treat it as a "free server-provided token validator" to accelerate other attacks.
**Q3**: What's the harm if the revocation endpoint has insufficient auth?
**A3**: If you can revoke arbitrary tokens, it's a DoS/kick-out tool (kick admins offline to cause chaos), or used in late-stage red team to clean traces/block responders. Criterion: does submitting someone else's token to revoke succeed.
**Q4**: Both endpoints require strict client auth—where do I pivot?
**A4**: Pivot to the discovery endpoint (`/.well-known/openid-configuration`)—it's often unauthenticated and leaks all endpoints, supported algorithms, jwks_uri, grant types. It's a reconnaissance goldmine that lets you infer the entry config for all the aforementioned attacks. When the endpoints themselves can't be attacked, use it for intel.
**Q5**: Which fields in discovery most guide the attack?
**A5**: `jwks_uri` (grab the public key for RS→HS / inspect kid), `token_endpoint_auth_methods` (whether `none` is allowed), `grant_types_supported` (any superfluous password/implicit), `response_types_supported` (any implicit flow), `scopes_supported` (enumerate escalation targets). A single discovery doc is an attack plan.
**Q6**: If even discovery isn't exposed, how do I fill in intel?
**A6**: Pivot to active enumeration: guess common endpoint paths, extract config constants from frontend JS, capture hardcoded endpoints from mobile apps. Missing intel doesn't mean the path doesn't exist—it just needs more active digging. Pivot to other info-gathering channels rather than giving up.

### Closing Out: From Auth Vulnerability to Account Takeover
**Q1**: I can already forge/steal a user's token—how do I upgrade "access" to "takeover"?
**A1**: Access is temporary, takeover is persistent. Closing actions: rebind email/phone, reset password, add my own MFA device, generate a long-term API key, create a backup admin. The goal is to retain account control even after the original vuln is fixed and the original token invalidated.
**Q2**: Rebinding email often hits "current password required"—what then?
**A2**: Find rebind paths that don't require re-auth: some "update profile" endpoints change email without a password, OAuth binding doesn't require one, or rebinding doesn't send a confirmation to the old email (old email never notices). Test the re-auth strength of each rebind path and pick the loosest.
**Q3**: How do I take over without alerting the real user?
**A3**: Red teams assess stealth: changing the password/killing sessions makes the user notice immediately. Stealthier is adding a backup credential (API key, secondary email, app-specific password, OAuth authorization) without touching the user's existing login. Lurking beats seizing.
**Q4**: What if takeover actions trigger notifications/alerts?
**A4**: That's a "blocked" signal—pivot to stealthy persistence: use mechanisms without notifications (the aforementioned non-rotating refresh, long-lived tokens, non-expiring sessions). Also assess whether the objective is already met (exfiltrate key data and leave) to avoid exposure for persistence's sake. Red teams weigh gains against exposure.
**Q5**: After taking over a single account, how do I move laterally to more accounts/systems?
**A5**: Mine the taken-over account: its contacts/shares/team permissions, other system credentials it stores, all downstream apps it can log into as an SSO identity. In an SSO ecosystem, one account is a node to the whole org. Map its trust radius.
**Q6**: What most needs recording for the report in the closing phase?
**A6**: The full reproducible attack chain (PoC per step), impact scope (how many/what-level accounts can be taken over), and the minimal fix point (which missing check is the root cause). Red team value isn't just "I got in" but "letting defenders stop the bleeding precisely." Clear root-cause localization is the watershed of delivery quality.

### JWT header self-contained public key (jwk) forgery
**Q1**: The header directly embeds a `jwk` (full public key object)—how is this fundamentally different from jku, and how do you attack it?
**A1**: `jku` is an external URL; `jwk` stuffs the public key right into the header. If the server wrongly *trusts the key embedded in the header to verify the signature*, I generate my own keypair, put my public key in `jwk`, and sign with my private key—the server verifies my lock with my key, guaranteed to pass. This is self-proving identity with no outbound network and no external resources.
**Q2**: How do I tell whether the server accepts the jwk in the header?
**A2**: Craft a self-signed token (my own jwk + my own private-key signature), change a privilege field, and send it. If accepted, it's a fatal verification-logic flaw. Same criterion as before: a privileged endpoint goes from 401 to 200. This is the most direct of all "key-source hijacks" and should be tried before jku (if the header supports jwk).
**Q3**: The server doesn't accept a self-contained jwk, but might there be other looseness?
**A3**: Some implementations do "if the header has a jwk use the jwk, otherwise look locally"—even if the normal flow uses a local key, as long as it doesn't disable the jwk branch you're in. Also test hybrids: keep the original kid but add my jwk, see the priority. Parsing-priority ambiguity is the breeding ground for this class of vuln.
**Q4**: jwk is correctly ignored/disabled—which sibling dimension do I pivot to?
**A4**: Pivot to jku/x5u (external key) and kid (local key source). These all "control the source of the key used for verification"—if jwk is dead, try the other three. If all are dead, the verification key is hardcoded—pivot to the token logic layer or HS key brute-forcing.
**Q5**: How does the outcome of jwk forgery differ from jku forgery?
**A5**: Essentially the same (gaining signing authority), but jwk is stealthier and more stable (doesn't depend on my server being online). Use it to mass-forge arbitrary identities and probe backend handling of anomalous claims. The maximize-outcome approach is the same as jku: enumerate privileges, bridge all services within the trust domain.
**Q6**: What info most needs collecting in advance for this chain?
**A6**: Collect the target's JWT library and version (response headers, error messages, behavioral fingerprints). Defects like `jwk`/`jku`/`none` are strongly correlated with specific versions of specific libraries—identify the library and you can look up its known verification flaws, turning black-box probing into targeted strikes.
### Authentication bypass via reverse proxy/gateway path normalization
**Q1**: The target does authentication at the gateway layer (protected paths require a token). I suspect the gateway can be bypassed to reach the backend directly. What do I think about first?
**A1**: Think about "whether the gateway and the backend interpret the same URL identically." Authentication is matched by path at the gateway; if the gateway and backend handle path normalization differently (case, `;`, `//`, `..`, `%2e`, trailing slash, `.json` suffix), I can craft a path that the gateway considers public but the backend resolves to a protected resource, bypassing authentication to reach sensitive endpoints.
**Q2**: Which specific mutations do I try?
**A2**: Against a known protected path `/admin`, try: `/Admin`, `/admin/`, `/./admin`, `/%61dmin`, `/admin;foo`, `/admin/..;/admin`, `/public/../admin`, appending `.json`/`.css` suffixes, etc. Observe which one both passes the gateway (no token required) and gets executed by the backend as a protected resource.
**Q3**: How does this combine with HTTP request smuggling?
**A3**: If the front-end proxy and backend parse request boundaries inconsistently (CL/TE disagreement), you can smuggle a hidden request straight to a protected backend endpoint, fully bypassing the gateway auth layer. The criterion: can the smuggled request get a backend response? This is a heavy weapon for bypassing front-end auth, suited to heterogeneous gateway/backend setups.
**Q4**: Path mutation and smuggling both tried with no bypass — where next?
**A4**: It means the gateway and backend parse consistently or the backend has independent authz. Go back to "breaking the token itself" or "internal trust header forgery" (the cross-service item above). If bypassing the boundary fails, go back to cracking credentials. Don't enumerate normalization endlessly — set a timebox.
**Q5**: How do I first determine "whether auth is at the gateway or the backend"?
**A5**: Compare: direct access to the backend port (if reachable) vs access through the gateway, with malformed Host/path to see if auth fails. If some paths return data without a token, auth is purely at the gateway layer and bypassable. Locating the auth boundary is the prerequisite recon for this chain.
**Q6**: After bypassing, how do I confirm I've got real sensitive functionality rather than an illusion?
**A6**: Verify with a write operation/data read that only works when authenticated, to prove real privilege escalation rather than getting an empty shell page. Distinguish "bypassed the auth route" from "actually executed sensitive logic" to avoid false positives. A red team report must withstand defenders' reproduction challenges.

### Password reset flow and Host header/token flaws
**Q1**: To take over an account via password reset, which parts of the flow do I review first?
**A1**: Review four segments: 1) reset token generation (predictable? sequential? timestamp-derived?); 2) token binding (bound to user? one-time? expiring?); 3) reset link construction (does it build the URL from the request's Host header?); 4) whether reset revokes existing sessions. Each segment is an independent takeover entry.
**Q2**: How exactly is Host header poisoning exploited?
**A2**: If the server builds the reset link domain from the request's `Host`/`X-Forwarded-Host`, I request a reset for the victim while changing Host to my domain. The victim's email contains a link to my domain; the moment they click it, the reset token is sent to me. The criterion: is the link domain in the email influenced by a header I control?
**Q3**: How do I judge and exploit token predictability?
**A3**: Request several reset tokens in a row and observe the pattern: is it auto-incrementing, a timestamp, weak randomness (based on uid+time). If predictable, generate/derive the token for the victim directly to complete the reset. Comparing multiple samples to find insufficient entropy is key.
**Q4**: Token strongly random, Host uncontrollable, binding strict — this is walled off, where next?
**A4**: Move to the logic side of the reset flow: does the reset request response leak the token (some APIs echo it directly), can the reset endpoint specify an arbitrary uid, does the old session remain valid after reset (combine with other vulns), and the IDOR of "reset changes any account's password without the old token." Logic flaws often bypass cryptographic strength.
**Q5**: How do I verify with low risk without actually changing someone's password?
**A5**: Demonstrate with two accounts I control: proving I can obtain a valid reset token for account B is enough; no need to actually submit a new password and lock the real user out. A PoC up to "can control the token / can specify an arbitrary target" is sufficient to establish the finding — restraint is red team professionalism.
**Q6**: How does reset takeover coordinate with the earlier OAuth/JWT attacks?
**A6**: Password reset is the meta-entry that "bypasses the strength of every login state" — no matter how strong MFA, SSO, or JWT is, if you can reset the password you can take over. When all auth protocol layers are hard, treat the reset flow as the last soft spot and dig it first. It is often a defensive blind spot.

### Identification and abuse of static credentials (API key / Bearer)
**Q1**: The target uses not session tokens but static API keys/long-lived Bearer — how does the attack approach differ?
**A1**: Static credentials don't rotate, are valid long-term, and are often hardcoded — the attack focus shifts from "forge/bypass" to "dig them out + determine the permission boundary." First confirm it's static (fixed format, no exp, unchanged across requests), then focus on its leak points and permission scope.
**Q2**: Where do static keys most often leak?
**A2**: Hardcoded in front-end JS/mobile apps, git history and public repos, CI/CD configs and logs, Postman/API docs, error message echoes, and interceptable client-server communication. The core risk of static credentials is "copied everywhere, leaked everywhere" — cast a wide net.
**Q3**: After picking up a key, how do I judge its permissions and ownership?
**A3**: Use it against low-risk read-only endpoints to probe the boundary (userinfo, account info), see which user/service it represents, what permissions it has, whether there are scope limits. Don't hit high-risk endpoints first and expose yourself. Figure out "which doors this key opens" before acting.
**Q4**: The key has tiny/read-only permissions — is this path dead? Where next?
**A4**: Not dead — pivot to "small to big": a low-privilege key may still leak internal info for the next step, or there may be privilege escalation endpoints, or the same leak source holds higher-privilege keys. Also pivot to key predictability — if key generation follows a pattern, other users' keys can be enumerated.
**Q5**: Key strongly random, permissions strict, no leak anywhere, auth layer hard — where ultimately?
**A5**: Go back to business logic and other auth mechanisms. Well-designed static credentials usually mean the API side is mature; move effort to session auth on the Web UI side, OAuth flows, and IDOR. In a multi-entry system, one hard entry doesn't mean all are hard.
**Q6**: What operational risk should I most guard against in red team static-credential attacks?
**A6**: Using a static key may trigger anomaly detection (calls from a new IP/UA), and unlike session tokens it isn't "supposed to fly around everywhere." When using a picked-up key, assess its normal call pattern and stay close to its original use, to avoid exposing the operation through credential-abuse profiling. Stealth first.
