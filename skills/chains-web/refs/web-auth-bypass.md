# Web · Authentication and Session Bypass Approaches

### What to do first when facing a login box: figure out the authentication mechanism instead of rushing to brute-force
**Q1**: I open target X and there's only a login box, with no credentials in hand. What should the first step be?
**A1**: Don't immediately throw a wordlist at it. First do "authentication mechanism fingerprinting": see whether the login request is a form POST, a JSON API, or an OAuth/SAML redirect; see whether the response issues a self-signed cookie, a JWT, or an opaque session id; capture one successful flow (even with a fake account) to see how many steps there are and whether there's front-end encryption/signing. The criterion is — figure out "what the server actually relies on to determine who you are"; the bypass point is always at the weakest link in that trust chain.
**Q2**: Packet capture shows the password is encrypted by JS on the front end before being sent, and I can't even construct a brute-force payload.
**A2**: Don't fight it at the ciphertext layer. Extract the encryption function from the JS and reproduce it locally (usually CryptoJS/RSA public key, with the public key right there in the front end) to make a preprocessor before brute-forcing; or, easier still — hook the encryption function directly in the browser console and have it spit out ciphertext one by one for the plaintext dictionary I feed it. Front-end encryption only defends against passive sniffing; it can't stop an active attacker.
**Q3**: I observe that successful and failed logins return the same HTTP status code, but the response body/redirect differs slightly.
**A3**: This is an "oracle." Quantify the difference: byte length, response time, presence/absence of Set-Cookie, Location redirect target. Any signal that can reliably distinguish "right from wrong" can be used as the criterion for username enumeration or subsequent boolean blind injection.
**Q4**: Is it possible this box isn't the main battlefield at all?
**A4**: Be alert to this. Often the login box is rock solid, but registration, password recovery, API docs (swagger), and legacy mobile endpoints on the same domain are the soft spots. First do a horizontal sweep of authentication-related endpoints (/api, /oauth, /reset, /register, /graphql), then decide the main direction of attack.
**Q5**: I've tried regular brute-force, SQLi, and weak passwords, and this login point hasn't budged — completely stuck.
**A5**: Withdraw from the "directly bypass authentication" dimension and switch to orthogonal dimensions: first, switch to "resources accessible without logging in" — look for unauthenticated endpoints, backups/configs exposed via directory traversal, where authentication info may be lying in plaintext; second, switch to "links that trust external input" — password recovery, email verification, third-party login callbacks; these flows are often looser than login itself. When the authentication wall is high, going around it beats climbing it.

### Want to try default/weak passwords but afraid of triggering lockout
**Q1**: The target looks like some open-source system or device admin panel. I want to try default credentials first, but I don't know whether it will lock the account.
**A1**: First determine the system identity (via favicon hash, page copyright strings, unique paths, error style), and pin down its official default credential list — this action has a far higher success rate than blind brute-forcing. At the same time, use a "sacrificial account" to probe the lockout policy: enter wrong credentials several times in a row to see whether lockout/captcha/delay appears, figure out the threshold, then decide the pace.
**Q2**: The default password has been changed, but the system type is confirmed beyond doubt.
**A2**: Switch to that system's historical CVEs: many products have public vulnerabilities such as authentication bypass, hardcoded backdoors, and unauthenticated APIs. Use version fingerprinting to match known vulnerabilities — far more efficient than continuing to guess passwords. Product known + version determined = prioritize checking the vulnerability database.
**Q3**: The version is too new, with no usable N-day.
**A3**: Fall back to weak passwords but change strategy: use "password spraying" instead of "account brute-forcing" — fix one high-frequency weak password (season+year, company name+123 and similar construction patterns) and try it once against a large number of usernames, naturally avoiding single-account lockout.
**Q4**: I don't have a valid username list, so spraying has no starting point.
**A4**: First solve the orthogonal problem of username sources: derive from corporate email format (first.last@domain), collect names from LinkedIn/GitHub/document metadata, and infer from enumeration differences in login/recovery endpoints. Usernames are the ammunition for spraying; if ammunition is insufficient, go resupply in the reconnaissance dimension first.
**Q5**: The whole site has uniform strict lockout + captcha, and spraying doesn't work either.
**A5**: Switch to "bypassing the counter itself": lockout is often counted by username or IP — rotate IP pools (X-Forwarded-For is sometimes trusted), change case/add spaces to create "different usernames," and find alternate login endpoints not counted toward lockout (mobile API, Basic auth endpoint). The counter has boundaries; outside the boundaries is the path through.

### Suspecting SQL injection bypass at the login point
**Q1**: Entering special characters at the login causes exceptions or behavior changes; I suspect SQL injection can bypass authentication.
**A1**: First determine whether the injection occurs in the authentication query: try classic logic-always-true closures and comments in the username/password fields, and observe whether login succeeds directly or errors change. The key criterion is "whether I bypassed the password check rather than merely causing an error" — the former is authentication bypass, the latter is just ordinary injection.
**Q2**: Injection is possible, but the login logic is "fetch the hash then compare," so always-true doesn't get in.
**A2**: Change approach: use UNION or a subquery to construct a fake row with "a password I control," so the returned hash equals the hash of a plaintext I know; or inject so the query returns the row of a known account. The goal isn't to make WHERE always true, but to make the returned credentials something I know.
**Q3**: The WAF blocks all common injection keywords.
**A3**: Don't give up on the injection dimension yet; try WAF bypass: case obfuscation, inline comments, encoding, equivalent functions, oversized payloads. But set a stop-loss — if the cost of bypassing the WAF is too high, note the intelligence "this may be injectable here," move elsewhere, and come back to it later.
**Q4**: Confirmed blind injection, no output.
**A4**: Use boolean/time-based blind injection, but at the authentication point the blind injection goal must be precise: not slowly dumping the entire database, but prioritizing the credential field of the admin account or directly constructing a bypass. Blind injection is slow; in an authentication scenario you want "targeted extraction" rather than full extraction.
**Q5**: The database layer is completely uninjectable (parameterization is in place); the SQLi path is dead.
**A5**: Switch to orthogonal dimensions — authentication bypass has more than one path besides SQLi. Switch to NoSQL injection (if the backend is a document store, operator injection can make the password check always true), switch to authentication logic flaws (modify return values, skip steps), switch to the token layer (JWT/session forgery). The database being uninjectable doesn't mean the authentication logic has no holes.

### Got a JWT: tear down the structure first, then decide the attack
**Q1**: After login the server issues a JWT, and I want to work at the token layer. First step?
**A1**: Base64-decode the header and payload and read three things: what alg is (none/HS*/RS*), whether the payload contains identity/role/permission fields (role, isAdmin, uid), and whether there are headers like kid/jku/x5u pointing to keys. These three determine the subsequent attack surface. A JWT is "a token that carries its own answers" — first see what information it exposes to me.
**Q2**: The header's alg is HS256, and the payload has a role field.
**A2**: Run two lines in parallel: first, try alg=none/empty signature to see whether the server accepts an unsigned token; second, if the signature must be verified, bet that the HS256 key is a weak password, brute-force the key offline, and once cracked you can freely issue tokens with any role.
**Q3**: alg=none is rejected, and the key can't be cracked either.
**A3**: Check whether it's RS256 (asymmetric). If so, try "algorithm confusion": change alg to HS256 and use the server's public RSA key as the HMAC key to sign. If the backend uses the same verify function without locking down the algorithm, it will use the public key for symmetric verification and be bypassed. The public key is public — that's its fatal weakness.
**Q4**: The header has kid or jku.
**A4**: This is the key injection surface. If kid is concatenated into SQL/a file path, you can do injection or path traversal to point to a key I control; jku/x5u points to a key URL — try changing it to a server I control hosting my own key pair, so it verifies my signature with my public key. The core is "make the server verify my forged token with the key I supply."
**Q5**: All token forgery attempts are strictly rejected, and signature verification is impeccable.
**A5**: Switch from "forging tokens" to the orthogonal dimension of "stealing/reusing tokens": find XSS to steal the token, find tokens leaked in logs/URLs/referers, check whether the token never expires and can be replayed, and check whether the token is written to localStorage with a read path. No matter how strict the signing, a leaked token works just the same.

### Session cookies aren't JWTs: judge predictability and fixation
**Q1**: The server issues an opaque session id (a string of unreadable characters), not a JWT. How to approach it?
**A1**: First judge whether it's "predictable" or "forgeable." Collect multiple session id samples and see whether they are sequentially incrementing, timestamp-encoded, or weakly random (run a batch through an entropy assessment tool). If a derivable pattern is hidden in the structure, you can predict others' sessions. Opaque doesn't mean secure.
**Q2**: The session id looks high-entropy random; prediction is hopeless.
**A2**: Switch to "session fixation": see whether the session id changes before and after login. If it isn't reissued after login, I can first obtain an unauthenticated session id and somehow plant it on the victim; after he logs in, this id is upgraded to an authenticated session, and I just reuse it.
**Q3**: Login reissues the id, so fixation doesn't work either.
**A3**: Switch to session lifecycle flaws: whether the old id truly becomes invalid after logout, whether other sessions are kicked after a password change, and whether the token validity period is infinitely long. Find a window where it "should have expired but is still valid," and combine it with any previously leaked old token for replay.
**Q4**: I want to plant a forged cookie on the victim, but there's no injection point.
**A4**: Check the cookie attributes: if HttpOnly is missing, XSS can read/write it; if Secure is missing, it can be injected over a plaintext channel; if SameSite is lax, it facilitates cross-site carrying. Attribute flaws determine which delivery method (XSS/man-in-the-middle/CSRF) I can use to manipulate it.
**Q5**: The cookie is high-entropy, attributes are complete, and the lifecycle is rigorous; the session layer is completely unbreakable.
**A5**: Switch to an orthogonal dimension: don't attack the session, attack "the authorization behind the session": many systems have secure sessions but loose API authorization — directly change the uid/object id in the request for horizontal privilege escalation (IDOR), or call admin APIs that are only hidden in the front end and not role-checked in the backend. If you can't seize someone else's session, use your own session to escalate privileges.

### The password recovery flow is often looser than login
**Q1**: Login is unbreakable, so I turn my attention to "forgot password." What to look at first?
**A1**: Walk through the entire recovery flow and record each step: what is entered (email/phone/username), what the server sends (email link/SMS OTP), what the reset credential looks like (is the token in the URL? predictable?), and whether the reset endpoint re-verifies identity. The goal of the reset flow is "set a new password without knowing the old one," which is inherently a legitimate channel for bypassing the password; if the logic is loose, it's a disaster.
**Q2**: The reset link carries a token, and I want to judge whether it's predictable/forgeable.
**A2**: Request multiple reset tokens and compare: whether it's a weak construction based on timestamp/auto-increment/user id, or a value like MD5(email) that can be computed offline. If the token can be derived from public information, you can reset the password of any user.
**Q3**: The token is strongly random and can't be derived.
**A3**: Switch to trust flaws in the "token delivery link": is the link domain in the reset email taken from the Host header? If so, change the Host to a domain I control when sending the request, and the link the victim receives points to my server; the moment he clicks, I get the token. Host header injection is the classic soft spot of reset links.
**Q4**: The link domain is hardcoded, and the Host header has no effect.
**A4**: Switch to the logic of the reset endpoint itself: when submitting a new password, does the request carry a tamperable user identifier (userid/email) that the backend simply trusts without verifying whether the token matches that user? Try submitting my legitimate token paired with the victim's id to see whether I can change his password without authorization.
**Q5**: Every step of the reset flow is rigorous, and the recovery path is blocked too.
**A5**: Switch to the orthogonal dimension of 2FA/OTP, or to "other entry points for account takeover": the email change flow, the account merging logic when linking third-party login, and email squatting during registration. Password recovery is just one path to account takeover; broaden your view to "all operations that can change account ownership."

### Judging bypasses of OTP / two-factor verification
**Q1**: The password is correct but I'm stuck at the OTP/SMS code step. How to find a bypass?
**A1**: First classify the OTP weakness surface: whether the code is brute-forceable (few digits + no rate limit), whether responses can distinguish right from wrong, and whether the verification request is decoupled from the "has passed 2FA" state. The criterion is — 2FA is essentially "a second door"; either pick the lock by force, or find a bypass that doesn't go through this door.
**Q2**: The OTP is 6 digits, but I don't see an obvious rate limit.
**A2**: Try brute-forcing first, but probe for hidden rate limits (some systems silently invalidate or issue a new code after N attempts). At the same time try OTP reuse/fixation: whether the same code can be used multiple times, whether the old code is still valid in a new session, and whether the code is bound to a specific action.
**Q3**: There is a rate limit, and brute-forcing gets blocked.
**A3**: Switch to the "state decoupling" flaw: after the OTP verification endpoint passes, it gives a "verified" marker (cookie field/returned token/redirect to a certain step). Try skipping the OTP and directly requesting the protected endpoint behind it, to see whether the backend only trusts this marker without re-confirming that the OTP actually passed. Multi-step flows are most prone to crashing on "step skipping."
**Q4**: The backend verifies every step; it can't be skipped.
**A4**: Switch to response tampering: intercept the OTP verification response packet, change {"success":false} to true, change status code 400 to 200, and see whether the front end lets it through based on that. Especially effective against fat clients where "the front end decides the next step based on the return value."
**A5**: The server does authoritative verification, response tampering is also ineffective, and 2FA is rock solid.
**A5**: Switch to an orthogonal dimension — rather than bypassing 2FA, "make the account not need 2FA at all" or "enter through an entry point without 2FA": check whether the API/mobile/legacy endpoints are exempt from 2FA, whether the backup recovery code flow is weaker, and whether logging in via third-party SSO bypasses local 2FA. When the second door is locked tight, go find a room without this door installed.

### The redirect_uri and state surface of OAuth login
**Q1**: The target uses OAuth/third-party login, and I want to find a takeover point in this flow. What to watch first?
**A1**: Watch the parameters of the authorization request, especially redirect_uri and state. redirect_uri determines where the authorization code/token is sent back — if validation is lax (allows subdomains, paths, open redirects), I can hijack the credentials to my address. state is for CSRF protection; if missing or unvalidated, login CSRF is possible. First probe how strictly these two parameters are validated.
**Q2**: I changed redirect_uri to a completely different domain and it was rejected.
**A2**: Don't give up yet; try the boundaries of lax matching: an open redirect endpoint under the same registered domain, path appending, @ symbol construction, subdomain wildcards, trailing slash/parameter differences. Validation often only does prefix or contains matching; construct a URL that "looks legitimate but actually sends the response back to me."
**Q3**: redirect_uri is locked down tight, exact match.
**A3**: Switch to other leakage paths for the authorization code/token: whether the code appears in the Referer and leaks to third parties, whether it can be reused across clients (exchange app A's code for app B's token), and whether the implicit flow's token remains in the URL fragment and is read by subsequent pages.
**Q4**: Is the state parameter also worth attacking separately?
**A4**: Yes. If state is missing or the server doesn't validate it, you can launch "login CSRF" — induce the victim to complete binding with my authorization code, making his session log into my account, or bind my third-party identity to his account, then later use my third-party login to directly enter his account. The direction is "messing up the identity binding relationship."
**Q5**: All OAuth parameter validation is standard, and this chain can't be broken.
**A5**: Switch to an orthogonal dimension: attack the "account merging/binding logic" behind OAuth — how the same email is merged when verified on the third party vs unverified locally, and whether you can preemptively register a local account with the victim's email and wait for him to log in via third party so it merges in. You can also switch back entirely to the local authentication surface. The OAuth protocol itself is mature; the holes are mostly in the implementer's account mapping logic.
### Signature Handling of SAML / SSO Assertions
**Q1**: The enterprise target uses SAML SSO, and I want to forge identity at the assertion layer. What's the entry point?
**A1**: Get a SAMLResponse sample and look at three things: whether the assertion is signed, the signature coverage (the whole response or just the assertion), and whether the parser has room for XML Signature Wrapping (XSW). SAML's weak spot is whether the "XML node whose signature is verified" and the "XML node from which identity is actually taken" can be misaligned.
**Q2**: The assertion is signed, so directly changing the NameID breaks the signature.
**A2**: Try XML Signature Wrapping (XSW): keep the original signed node so verification passes, while inserting a forged unsigned assertion for the business logic to consume. Exploit the mismatch between "which node is verified" and "which node is used." This is SAML's most classic bypass paradigm.
**Q3**: The parser has protections against XSW.
**A3**: Pivot to other old XML-layer issues: XXE (SAML is XML; if the parser is insecure it can read files / SSRF), comment truncation (insert an XML comment inside the NameID to change the value the parser reads), and signature stripping (some implementations actually default to allowing through when the signature is missing).
**Q4**: I want to directly forge the entire assertion and sign it myself.
**A4**: Then you need the IdP private key—pivot to the intelligence dimension to find it: metadata endpoints, config leaks, whether the certificate uses a weak key or a public test key. Without the private key, forging a signature is empty talk; spend effort on "finding the key" or "bypassing the signature" rather than "brute-forcing the signature."
**Q5**: The SAML implementation is solid; both signing and parsing are impeccable.
**A5**: Pivot to the orthogonal dimension: attack the end of the SSO trust chain—after the session between SP and IdP is established, whether the SP's local session management has those ordinary vulnerabilities mentioned earlier; or pivot to application entry points outside this SSO's protection (legacy local login, service accounts, API tokens). The protocol may be solid, but the group of applications plugged into it always has stragglers.

### Authentication Is a Multi-Step Flow—Look for "Step Skipping"
**Q1**: Authentication isn't one-shot but multi-step like "enter account → enter password → select device → enter homepage." How to exploit?
**A1**: Record each step's request and the "progress credential" it carries (hidden fields, step parameters, temporary tokens, state in cookies). Vulnerabilities in multi-step flows almost always lie in "whether progress can be forged, whether later steps can be requested directly while skipping earlier checks." First draw out this state machine.
**Q2**: I request the last step directly and get bounced back to the first step.
**A2**: That means there's progress validation. Look at where the progress credential comes from: if it's issued at the first step (entering account, before the password is verified), then using it to request subsequent steps may skip the password. Look for "credentials issued too early."
**Q3**: The progress credential is issued only after password verification.
**A3**: Pivot to parameter tampering: multi-step flows often have parameters like step=2, stage=verify; try changing them directly to the completed state; or flip boolean decision parameters like "whether 2FA is required" from true to false. Frontend-driven flows are especially fragile.
**Q4**: The server authoritatively maintains state; parameters can't be changed.
**A4**: Pivot to race conditions: when there's a time window between check and use across two steps, concurrent requests may drive the state machine into an unexpected combination (e.g., simultaneous submission causing validation to be skipped). Multi-step auth + concurrency is an overlooked corner.
**Q5**: The state machine is tight, no race window, step skipping completely fails.
**A5**: Pivot to the orthogonal dimension: since the flow won't budge, attack the "data" the flow depends on—whether the user identity trusted at each step can be replaced with privilege escalation (pair my progress credential with the victim's id). Turn "bypassing the flow" into "substituting someone else's identity within a legitimate flow."

### Frontend vs Backend Authorization Inconsistency
**Q1**: I logged in with a low-privilege account and want to escalate. What to suspect first?
**A1**: First suspect "hidden in frontend, unvalidated in backend." The frontend hides menus/buttons based on role, but the corresponding API may lack server-side permission checks. Grab a request sample for a high-privilege function (mine endpoints from JS, from docs), hit it directly with my low-privilege session, and see whether the backend accepts it.
**Q2**: I don't know what the high-privilege interfaces look like.
**A2**: Statically mine from frontend JS: all routes, API paths, and calls wrapped in role checks are in the code. List the endpoints that appear in JS but aren't reachable by the current role, and try each with my session. Frontend code is the map to backend interfaces.
**Q3**: Calling the high-privilege interface directly returns 403.
**A3**: Pivot to parameter-level privilege escalation: the interface itself is open, but fields in the request distinguish who/what can be operated on. Change fields like uid, objectId, role, tenantId (horizontal IDOR / vertical escalation) and see whether you can operate on others' data or act as a higher role.
**Q4**: The key operation also requires a token/signature field I don't have.
**A4**: Check whether this field can be obtained elsewhere or is predictable, or whether it leaked in some low-privilege interface's response. Many "extra validation fields" were actually given in plaintext in other responses.
**Q5**: Backend authorization is strict everywhere; escalation is completely stuck.
**A5**: Pivot to the orthogonal dimension: laterally find "same-privilege but more trusted entry points"—internal/admin subsystems, ops interfaces, message queues/callbacks and other channels trusted by default on the intranet; or pivot back to obtaining higher-privilege credentials (hijack the admin's session/password). If the current app's authorization is strict, switch the attack surface rather than banging against the same wall.

### Mass Assignment Privilege Escalation in the Registration Flow
**Q1**: The system has open registration, and I want to make myself an admin at registration time. What's the approach?
**A1**: Capture the registration request's JSON/form and see which fields it submits. The core guess is whether the backend binds the entire object directly into storage (mass assignment). Try adding fields like role, isAdmin, isVerified, accountType to the request and see whether you can set attributes that shouldn't be user-controlled.
**Q2**: I don't know which controllable fields exist in the backend model.
**A2**: Infer field names from elsewhere: the user info interface's response JSON, API docs, hidden items in frontend forms, error messages. Field names appearing in response bodies are often exactly the attribute names worth trying to inject.
**Q3**: Adding isAdmin didn't work; maybe the field name is wrong.
**A3**: Try naming variants (is_admin, admin, userType=1, level=99) and nested structures (role:{name:"admin"}). The ORM's binding granularity and naming conventions determine the correct key; try several combinations.
**Q4**: The registration interface filters sensitive fields.
**A4**: Pivot to other endpoints that "accept object updates": profile modification, preference settings, and bulk import interfaces often filter less strictly than registration. The same mass assignment vulnerability is often left unpatched on update interfaces.
**Q5**: All write interfaces have field whitelists; escalation fields can't get in.
**A5**: Pivot to the orthogonal dimension: from "elevating my own privileges" to "lowering the verification threshold"—whether registration can skip email verification and activate directly, whether a privileged email domain can be squatted (e.g., @internal-domain treated as employee by the backend), whether edge logic that grants high privileges by default can be triggered. When writes are blocked by whitelists, look for side doors of logic-based privilege granting.

### Tampering with Role/Identity Fields in Cookies
**Q1**: The cookie isn't purely random but partly readable (e.g., username or role in base64). What to do?
**A1**: Decode all decodable parts, identify the identity/permission fields and the integrity protection method (pure plaintext? with a signature? encrypted?). The criterion is "after I change a field, does the server have a way to detect it." First determine what guarantees the cookie isn't tampered with.
**Q2**: The cookie has a "data + signature" structure.
**A2**: Attack the signature: if it's HMAC with a weak key, brute-force offline; if the signing algorithm is inferable from the data (e.g., a framework's known signature format); if the server has a downgrade that allows through when the signature is missing. Once cracked/bypassed, you can change role arbitrarily.
**Q3**: The cookie is entirely encrypted; the internals are unreadable.
**A3**: Pivot to the cryptographic attack surface: if ECB mode, do block rearrangement; if CBC, try bit-flipping (padding oracle) to produce desired plaintext; if encryption lacks integrity protection, tampering with ciphertext may yield favorable plaintext. Encryption is not the same as tamper-proofing.
**Q4**: Encryption has integrity (AEAD); can't touch it.
**A4**: Pivot to "legitimately obtaining a high-privilege cookie" rather than forging: can you register/lure a high-privilege role, can you make the system issue me a cookie containing a higher role (via the aforementioned mass assignment, etc.). If you can't change it, find a way to make it legitimately issue you a good one.
**Q5**: The cookie is tight from cryptography to issuance logic; the tampering route is dead.
**A5**: Pivot to the orthogonal dimension: abandon "changing my own identity credential" and pivot to "using my legitimate credential for unauthorized access"—the identity in the cookie can't be changed, but the interface's authorization on data objects may be missing (IDOR). The identity is real, but the object accessed can be someone else's.

### Logic Flaw: Response Value Determines Login Success
**Q1**: I suspect this is a fat client/SPA where login success is determined by the frontend reading the backend return value. How to verify?
**A1**: Log in with a wrong password and intercept the response packet. Observe whether the return structure has fields like authenticated, success, role, code. Hypothesis: the frontend may let you through just by looking at these values. The criterion is—after changing false to true and a normal user to admin and replaying, does the frontend mistakenly think login succeeded.
**Q2**: After changing the return value, the frontend does get in, but any operation reports unauthorized.
**A2**: That means it's a "frontend fake login"; the backend doesn't recognize it. Getting in this way mostly only lets you see statically rendered frontend content, of limited value. But don't waste it: the interface you get into exposes real API endpoints and data structures; use it as reconnaissance output to attack the real backend authorization.
**Q3**: After the frontend gets in, it actually calls up some real data interfaces.
**A3**: That means some backend interfaces lack authorization (the frontend login gate is a mere facade). Immediately inventory these interfaces and hit them directly with unauthenticated requests to see which can actually fetch data/execute operations. The value of fake login is precisely that it helps you find the naked backend.
**Q4**: The backend interfaces all require a real token; fake login can't get one.
**A4**: Pivot "return value tampering" to other stages: 2FA verification, permission determination, payment/approval and other flows that likewise rely on returned booleans. Wherever "the frontend decides to let through based on the backend return," reuse this trick.
**Q5**: The whole site uses authoritative backend validation; response tampering is useless.
**A5**: Pivot to the orthogonal dimension: acknowledge this is a fat-backend application and shift attention from "fooling the frontend" to "real credential acquisition and injection vulnerabilities" (SQLi, SSTI, deserialization, token forgery). Response tampering only works on architectures that trust the client; against a fat backend you need a whole different playbook.

### Authentication Bypass on GraphQL Endpoints
**Q1**: Found the target has a GraphQL endpoint; what can be mined on the authentication front?
**A1**: First use introspection to map the schema (if open), focusing on: which queries/mutations aren't protected by auth directives, whether there are fields directly exposing users/credentials, whether there are "backdoor" operations that bypass the REST-layer authorization. GraphQL often flattens and exposes capabilities that were well hidden on REST.
**Q2**: Introspection is disabled; can't see the schema.
**A2**: Pivot to field brute-forcing/inference: guess query names with common naming dictionaries, use error messages ("did you mean...") to reverse-infer fields, or mine real queries from GraphQL docs in frontend JS. Hiding the schema doesn't mean the interface is gone.
**Q3**: Found a sensitive mutation but it requires authentication.
**A3**: Try authorization inconsistency: within the same schema, some fields have @auth directives and some are missed; in batch queries (aliases), whether only the first is validated; in nested queries, whether an authorized parent object can be used to reach unauthorized child fields. GraphQL's authorization gaps mostly lie in "uneven granularity."
**Q4**: Want to brute-force login, but how does GraphQL amplify the attack?
**A4**: Use aliases to stuff hundreds or thousands of login calls into a single request, completing large-scale brute-forcing in one HTTP request, naturally bypassing request-count-based rate limiting. This is GraphQL's characteristic brute-force amplification.
**Q5**: Authorization is uniform and rate limiting is also counted by operation count; the GraphQL route yields no breakthrough.
**A5**: Pivot to the orthogonal dimension: behind GraphQL is still the same data layer; pivot to attacking the injections it may introduce (parameters concatenated into SQL/NoSQL), IDOR (node(id:) fetching any object directly by id), or DoS from batch queries to assist other attacks. If the protocol can't be bypassed, attack the data access logic it exposes.

### "Simple Authentication" Like Basic/Digest and API Keys
**Q1**: A target interface uses HTTP Basic or an API Key for authentication; how to approach it?
**A1**: First locate where credentials may leak—Basic/API Key are "static shared secrets," whose biggest weakness is leakage rather than cracking. Dig through frontend JS, mobile decompilation, Git history, public code repos, Swagger examples, Wayback archives. The criterion is "whether this static secret has ever been hardcoded in plaintext somewhere."
**Q2**: No leak found; want to brute-force Basic auth.
**A2**: Basic is just base64(user:pass), so you can build a dictionary and brute-force offline, but first probe rate limiting and lockout. Also note: Basic is often used machine-to-machine, so accounts may be fixed names like service/admin, paired with weak-password spraying.
**Q3**: The API Key can't be cracked and hasn't leaked.
**A3**: Pivot to "the key's authorization boundary": whether a low-privilege API Key can call high-privilege endpoints (backend only validates key validity, not permissions), whether the key can be reused across environments (test key can hit production), whether the key in the URL is logged by logs/referer. A valid key with loose boundaries can still escalate.
**Q4**: The interface binds strict permissions to every key.
**A4**: Pivot to "obtaining a higher-privilege key": keys flowing through admin panels, CI/CD configs, container environment variables, and internal service-to-service calls. Many high-privilege keys lie in configs and logs; no cracking needed.
**Q5**: Static credentials are strict everywhere; can't obtain or crack them.
**A5**: Pivot to the orthogonal dimension: abandon the credential itself and pivot to the protocol/transport layer—if Basic goes over plaintext HTTP it can be intercepted by a MITM; if there's SSRF you can access from an intranet perspective the auth-free interfaces that only trust the intranet. When the static secret can't be obtained, find a way to stand in "a trusted position."
### Flaws in Session Logout/Invalidation Logic
**Q1**: I got hold of a token that seems expired or logged out, and I still want to use it. Is it worth it?
**A1**: It's worth first verifying whether "invalid" really means invalid. Many systems only delete the client-side cookie on logout while the server-side session remains alive; or old tokens stay valid after a password change. Replay a protected request with this token and see if it still goes through. The criterion is—whether the server actually maintains revocation state for the token.
**Q2**: The token does still work, but I'm not sure about its permission scope.
**A2**: Gradually probe the endpoint boundaries this token can access, and confirm its corresponding role and validity period. A high-privilege token that "should have expired but is still alive" is gold—prioritize solidifying access (use it ASAP to gain a more persistent foothold).
**Q3**: The token is a JWT, and the server fundamentally cannot actively revoke it.
**A3**: This is the inherent weakness of stateless JWTs: once issued, they cannot be invalidated before expiry. If the expiry is set very long, any leaked token is a long-term valid key. Shift the attack focus to "obtaining any leaked JWT," because once obtained, it's usable long-term.
**Q4**: The token's validity period is very short, the window is too small.
**A4**: Pivot to the refresh token: it has a long lifecycle and is the key to renewal. If the refresh token leaks, is predictable, or the refresh logic has flaws (incomplete rotation, reusable), you can continuously exchange for new access tokens. Under a short window, the refresh token is the real target.
**Q5**: Session invalidation, revocation, and refresh logic are all rigorous.
**A5**: Pivot to an orthogonal dimension: stop attacking "session persistence" and switch to "convenience of re-obtaining a session"—is there a "remember me" long-term cookie, can you re-login at any time via the aforementioned takeover flow, are there login-free API credentials. If sessions are strictly managed, find a stable channel that lets you walk back in repeatedly.

### CAPTCHA/Human Challenge Blocking Automation
**Q1**: The brute-force/enumeration path is blocked by CAPTCHA, how to continue?
**A1**: First determine whether the CAPTCHA "actually takes effect": sometimes the CAPTCHA is only rendered on the frontend, and the backend doesn't validate it or validation can be bypassed (empty value, reusing the last passed value, a fixed universal code). First try submitting with the captcha field empty/garbage and see if the backend accepts it. The criterion is—whether this human challenge is just for show.
**Q2**: The backend does validate the CAPTCHA.
**A2**: Try "CAPTCHA reuse": can a once-passed captcha token be reused across multiple requests, does refreshing the page not refresh the code. If the code isn't bound to a single request, grab one passed code and hammer away to bypass rate limiting.
**Q3**: The code changes every time and is bound to a single use.
**A3**: Pivot to the trigger condition: does the CAPTCHA only appear after N failures? If so, slow the pace below the threshold for "low-frequency spraying," never triggering the CAPTCHA. Sometimes bypassing the CAPTCHA is worse than "not alerting it."
**Q4**: I want to directly recognize the CAPTCHA.
**A4**: Simple graphic/numeric codes can be OCR'd or passed to a CAPTCHA-solving service, but evaluate the cost-benefit—building a recognition pipeline for a login point with uncertain weak passwords may not be worthwhile. Set a stop-loss: first confirm there's really something brute-forceable behind it before investing.
**Q5**: The CAPTCHA is strong, rate limiting is strict, the automation route is fully blocked.
**A5**: Pivot to an orthogonal dimension: abandon "large-scale guessing" and switch to "precise single-point"—use real credentials from OSINT/leaked databases for one-off credential stuffing (small volume, doesn't trigger protection), or pivot to attacking interfaces with no CAPTCHA protection at all (APIs, mobile, recovery flows). Human challenges defend against massive automation, not precise small-volume attempts.

### Credential Stuffing: Holding a Batch of Leaked Accounts/Passwords
**Q1**: I got a batch of "email:password" from public leaks and want to hit this target. How to use them most effectively?
**A1**: Do credential stuffing rather than brute-forcing—use real existing account-password combos, test one-to-one, the success rate is far higher and it doesn't trigger single-account lockout. Start with small batches at low speed, verify whether the target reuses these leaked credentials. The criterion is the hit rate; once there's a hit, it means users reuse passwords here.
**Q2**: Hitting the production login point directly risks triggering risk controls.
**A2**: First probe the risk control shape: device fingerprinting, IP reputation, behavioral analysis may all intercept. Use a small number of samples, distributed IPs, simulate normal rhythm to probe boundaries, or prioritize entry points with weaker risk control (legacy APIs, mobile, partner interfaces).
**Q3**: Hit, but the account has 2FA enabled.
**A3**: Password correct + 2FA in the way, pivot to the aforementioned 2FA bypass dimension; if it can't be bypassed, this credential still has value—it proves the password is correct, usable on other systems that reuse the same password (lateral to other assets of the target).
**Q4**: The passwords in the leaked database are all expired/hit rate is zero.
**A4**: Pivot to "password variant guessing": users often have patterns when changing passwords (old password + incrementing digits/year). Build a small variant dictionary based on the leaked old passwords, do targeted spraying. People's memory inertia for passwords is exploitable.
**Q5**: Credential stuffing completely misses, and risk control even banned the IP.
**A5**: Pivot to an orthogonal dimension: from "guessing the user's password" to "bypassing the password mechanism itself"—go back to SQLi/logic bypass/token forgery, paths that don't depend on the correct password; or pivot to "phishing/social engineering" to obtain real-time credentials (within scope). Credential stuffing is a probability game; if it misses, switch to deterministic technical bypass.

### Race Conditions Against Authentication/Authorization
**Q1**: I've tried conventional auth attacks, and I want to see if there are race conditions to exploit. Which points are worth trying?
**A1**: Find operations with a "time window between check and use": rate-limit counters, one-time validation of discounts/quota, account activation, 2FA attempt counts, one-time token use. Use high concurrency to send multiple requests simultaneously, see if the state check can be passed multiple times before the update. The criterion is "whether validation of the same resource is atomic."
**Q2**: I suspect the rate limiting on OTP/brute-force has a race.
**A2**: Concurrently fire a batch of requests before the rate-limit counter increments (single-packet multiple requests/parallel connections), possibly trying many more times before the counter reacts, effectively breaking the rate limit. If the rate limit isn't atomically incremented, there's an over-send window.
**Q3**: Concurrency didn't produce results, maybe the window is too narrow.
**A3**: Use synchronized packet-sending techniques to compress requests to the same instant (e.g., HTTP/2 single-connection multiple streams, or send headers leaving the last byte then release simultaneously), maximizing the number of requests falling in the same time window. Race success rate is extremely sensitive to synchronization precision.
**Q4**: The race does exist but is hard to reproduce reliably.
**A4**: Increase sample size + multiple rounds of attempts, record the success rate rather than requiring success every time—for auth bypass, an occasional success (e.g., creating one extra high-privilege account, passing validation one extra time) may be enough for a foothold. Unstable races also have value.
**Q5**: All validations across the target are atomic/locked, no race window.
**A5**: Pivot to an orthogonal dimension: races are attacks on the "timing" dimension; if they don't work, go back to "content" dimensions like "logic/injection/token." Or shift the race mindset to business logic rather than pure authentication (e.g., one-time operations after auth), change the battlefield rather than the technique.

### CSRF to Take Over Authenticated Operations
**Q1**: I can't break into the account, but I want the logged-in victim to perform operations on my behalf. Entry point?
**A1**: Find state-changing requests that "change account ownership/credentials": change email, change password, bind third-party, add trusted device. Determine whether they have CSRF protection (token/SameSite/custom header). If not, induce the victim to trigger it and change key attributes on their behalf, indirectly taking over. The criterion is "whether this high-risk operation can be initiated cross-site."
**Q2**: Key operations carry a CSRF token.
**A2**: See if the token is actually validated: can it be omitted, left empty, can someone else's token be used, is it not bound to the user. Many CSRF tokens are just formalities; the backend doesn't strictly validate their ownership.
**Q3**: Token validation is strict, but login itself has no protection.
**A3**: Pivot to "login CSRF": induce the victim to log into my account (initiate with my credentials), after which sensitive information he enters in "my account" (card numbers, uploaded documents) falls into my hands. Direction reversed—not taking his session, but stuffing him into my session.
**Q4**: Want to combine with other vulnerabilities to amplify CSRF.
**A4**: CSRF + itself: use CSRF to change the victim's email, then go through password recovery to complete full takeover; or CSRF triggers a stored XSS write. CSRF alone has limited value; chaining it is the takeover chain.
**Q5**: SameSite is strict, all state operations are CSRF-protected.
**A5**: Pivot to an orthogonal dimension: from "cross-site inducement" to "same-site execution"—if the target has XSS, same-origin scripts can read tokens and send requests with credentials directly, completely bypassing CSRF protection. When CSRF doesn't work, one XSS makes all CSRF protection moot.

### Logic Holes in Password Policy and Account Activation
**Q1**: In registration/password-change flows, besides mass assignment, what other logic holes are worth looking at?
**A1**: Look at the completeness of "state transitions": is the account pending activation or directly usable after registration, how is the activation token validated, does password change verify the old password, can the password policy be bypassed (empty password, ultra-short, same as username). The criterion is—is there a path that lets me "skip a validation that should be mandatory."
**Q2**: The account needs email activation to be usable, and I didn't receive the activation email.
**A2**: See if activation is really required: log in directly with an unactivated account to see if it's blocked, is the activation token predictable/forgeable, is there an interface for self-service activation. Some systems' activation is just formal; login doesn't enforce checking activation state.
**Q3**: The password-change interface requires the old password, which I don't have.
**A3**: See if the old password check can be bypassed: is an empty field treated as "skip," is the old password field not read by the backend at all, can the recovery flow bypass the old password check and set a new password directly. "Requires old password" is often just a frontend requirement.
**Q4**: Want to mass-register/abuse, but there's an email uniqueness constraint.
**A4**: Pivot to email normalization flaws: case, plus aliases (user+x@), dots, Unicode homoglyphs may be treated as "different emails" for registration but delivered to the same real mailbox, or vice versa bypass uniqueness/squat privileged mailboxes. Normalization inconsistency = blurred identity boundaries.
**Q5**: All state transitions are strictly validated, no logic holes to dig.
**A5**: Pivot to an orthogonal dimension: from "registration/password-change logic" to "the underlying capabilities these logics depend on"—if the email-sending point has a controllable recipient, SSRF/phishing is possible; if the template point is injectable, SSTI is possible. When logic is airtight, watch the dangerous functions it calls.

### Determining Whether an Endpoint "Fundamentally Needs No Authentication"
**Q1**: I'm mapping the attack surface and want to quickly find endpoints with no authentication at all. Method?
**A1**: Take a request corresponding to a known auth-required function, strip the authentication credentials (cookie/token/header) entirely and resend, see the response. Systematically do this "credential-stripped replay" for each endpoint class. The criterion is direct—if you can still get data/perform operations without auth, it's an unauthenticated endpoint. These bugs have the highest payout and should be scanned first.
**Q2**: Most endpoints return 401 after stripping credentials, but a few returned data.
**A2**: Immediately dig into those few: they may be internal endpoints the developers missed, debug endpoints, or backend interfaces "the frontend never calls directly so no one added auth." Expand along the data surface they can access, often yielding user lists/credentials/config.
**Q3**: Auth-required endpoints are all well-guarded, but I suspect hidden endpoints.
**A3**: Pivot to endpoint discovery: dig undisclosed paths from JS/mobile/docs/historical archives, try different version prefixes (/v1 /v2 /internal /admin), different HTTP methods (GET locked, try POST/PUT), try suffix bypass (.json, path case, double slashes). What's hidden is often what's unauthenticated.
**Q4**: An endpoint authenticates known paths, but changing method/case bypasses it.
**A4**: This is a path-matching flaw in the auth middleware: matching rules inconsistent with actual route parsing (case, encoding, trailing slash, HTTP method whitelist). Systematically fuzz these variants, specifically looking for the seam where "the auth layer and the business layer understand the same URL differently."
**Q5**: Site-wide endpoint auth is airtight, no missed endpoints.
**A5**: Pivot to an orthogonal dimension: admit the "unauthenticated access" path is dead, go back to "obtaining legitimate credentials" or "privilege escalation"—use a lowest-privilege legitimate account to probe each endpoint's boundary (IDOR/vertical escalation). When there are no naked endpoints, use a real identity to escalate rather than finding an identity-less entry.

### Passive Collection of Token Leaks (Pick Up Keys Before Attacking Login)
**Q1**: Rather than hammering login, I want to first see if there are tokens "ready for the picking." Where to pick?
**A1**: Systematically collect the leak surface: hardcoded keys/tokens in frontend JS, Git repo history, CI logs, error page stack traces, Wayback/public caches, public S3/storage buckets, mobile APK decompilation. The criterion is "any place where long-term credentials are written somewhere externally readable." Picking up keys is always faster than picking locks.
**Q2**: Found a suspected token/key in JS, but don't know if it has permissions.
**A2**: First determine type and scope: is it a frontend public key (like some SDKs' publicly exposable keys) or a server-side secret that shouldn't be exposed. Use it to call the corresponding service's interface to probe boundaries, confirm what it can read/write. Distinguish "public by design" from "accidentally exposed."
**Q3**: The found token seems expired or invalid.
**A3**: Pivot to corroborative value: even if invalid, it reveals token format, issuer, field structure, key id (kid) and other info, providing intelligence for forgery/understanding the auth system. An invalid sample is also material for analyzing the token mechanism.
**Q4**: Want to automate leak collection but the noise is too high.
**A4**: Focus on high-signal sources: prioritize the frontend main JS bundle, config-type files (.env, config.js), and paths known to store keys. Set regexes to match common token shapes (JWT three-segment, common key prefixes). Precision beats casting a wide net.
**Q5**: Searched all leak surfaces, didn't pick up a single usable credential.
**A5**: Pivot to an orthogonal dimension: when passive collection comes up empty, switch to active technical bypass (the aforementioned SQLi/token forgery/logic flaws). Or pivot to expanding the asset scope—other subdomains/systems of the same organization may have leaked credentials reusable laterally. This target being clean doesn't mean its sibling systems are clean.

### Tenant Boundary Crossing in Multi-Tenant Systems
**Q1**: The target is a multi-tenant SaaS, I have an account in tenant A, and want to cross to tenant B. Entry point?
**A1**: First figure out what tenant isolation relies on: a tenantId/orgId field in the request, a subdomain, or a tenant claim in the token. The criterion is "when the server does data queries, is the tenant boundary taken from my controllable input, or from the tamper-proof session context." The former is the opening for crossing.
**Q2**: The request carries an obvious tenantId parameter.
**A2**: Directly change it to tenant B's id and replay, see if you can read B's data. If successful, that's horizontal privilege escalation across tenants. If tenantId appears in multiple places (URL, body, header), note whether changing just one of them suffices (the backend may trust the one it shouldn't).
**Q3**: tenantId comes from the token, can't change it.
**A3**: Pivot to object id crossing: even if the tenant claim is fixed, if querying a resource directly by objectId doesn't validate "whether this object belongs to my tenant," changing objectId to tenant B's resource id still crosses (IDOR cross-tenant). Isolation is often done on "list endpoints" and missed on "detail endpoints."
**Q4**: Want to enumerate other tenants' resource ids.
**A4**: See if ids are predictable (auto-increment/short random), or collect real ids from public places (share links, emails, exported files). Predictable object ids turn cross-tenant crossing from "can I" to "mass harvesting."
**Q5**: Tenant isolation is strictly validated at every layer, crossing fails.
**A5**: Pivot to an orthogonal dimension: from "data crossing" to "control plane crossing"—shared admin interfaces, cross-tenant search/reports, platform-level super-admin functions, and caches/queues shared between tenants. Can also pivot to attacking the tenant's own users (privilege escalation within my own tenant). When the tenant wall is hard, find the public door in the wall or retreat to your own yard to escalate.
### Trust in third-party/internal services behind authentication
**Q1**: The application delegates authentication to some internal/third-party service, and I want to abuse that layer of trust. How do I look at it?
**A1**: Map the trust chain: frontend → gateway → auth service → business service. Look for the link where "one hop assumes the previous hop already authenticated, so it no longer validates itself." The criterion is — does the business service directly trust some header (e.g. X-User-Id, X-Authenticated-User) that I can inject from outside?
**Q2**: I suspect the business service trusts some identity header.
**A2**: Try adding such headers directly to external requests (common forms like X-User-Id, X-Forwarded-User, X-Auth-Request-User). If the gateway is supposed to strip/overwrite it but doesn't, the business layer will take my forged identity as real. This is the classic crack in gateway auth architecture.
**Q3**: The gateway strips these headers, so injection doesn't work.
**A3**: Switch to "bypass the gateway and connect to the backend directly": does the business service have a directly reachable address that doesn't go through the gateway (internal port, debug port, bypass domain)? When connecting to the backend directly, the gateway's stripping and authentication are both skipped, and forged headers work again. Find the path that doesn't go through the front door.
**Q4**: The backend isn't directly reachable.
**A4**: Switch to leveraging SSRF: if there's SSRF in the application, you can request these internal auth-free/internal-trusting interfaces from "the perspective of a trusted server," which is equivalent to standing inside the trust boundary. SSRF is the bridge that moves an external attacker into the internal trust zone.
**Q5**: Every hop in the trust chain validates independently, with no bypass and no SSRF.
**A5**: Switch to orthogonal dimensions: if trust bypass at the architecture layer doesn't work, fall back to conventional authentication/authorization vulnerabilities at the application layer (tokens, logic, injection). Or turn to the weakest service in the chain itself (some internal service may have its own N-day). When the trust chain is tight, attack some weak node that composes it.

### Weak second-factor verification like password-reset answers/security questions
**Q1**: The reset flow uses "security questions" or personal information as a second factor. How do I attack it?
**A1**: First assess the "obtainability" of these verification items: security questions (mother's maiden name, birthplace, pet name), ID/employee-number fragments, etc. are mostly weak secrets that are OSINT-searchable or enumerable. The criterion is — is this "only the person knows" information actually publicly searchable, or is its answer space very small?
**Q2**: I don't know the answers to the security questions.
**A2**: Two routes: one is OSINT (social platforms and public materials often leak these answers directly); the other is enumeration — many security-question answer spaces are tiny (yes/no, limited options, common surnames), so they can be brute-forced directly, and such verification often has no rate limiting.
**Q3**: The security questions have an attempt limit.
**A3**: Switch to logic bypass of the verification flow: can the return value of answer validation be tampered with, can this step be skipped to go straight to setting a new password, can multiple verification factors be satisfied by only the weakest one? Weak second-factor verification often comes with sloppy flow implementation.
**Q4**: Multiple pieces of information must be verified at the same time.
**A4**: Look for "OR" logic flaws: what should be "all must be satisfied" is implemented as "any one suffices," or a check is treated as passed when it's empty. In multi-factor implementations, the combination logic is the easiest to get wrong.
**Q5**: The second factor is strict and the information can't be found.
**A5**: Switch to orthogonal dimensions: give up on "answering the verification questions" and turn to the aforementioned reset vulnerabilities that don't depend on answering questions, such as predictable tokens, Host header injection, and unauthorized password changes; or switch tracks entirely to the login/token layer. Knowledge-based verification can't stop technical bypasses.

### Attacking passwordless/magic-link/OTP-only login
**Q1**: The target uses "magic links" or pure-OTP passwordless login, with no password to attack. What do I do?
**A1**: Reposition the attack surface: passwordless moves the "secret" from the password to the "delivery and validation of the link/code." The criterion is — is that one-time credential (magic link token / OTP) predictable, interceptable, replayable, enumerable. The secret changed carrier, and the weakness moved with it.
**Q2**: The magic-link token looks random.
**A2**: Switch to delivery and binding: is the link domain taken from the Host header (hijackable), is the token bound to the initiating device/session (if not bound, I initiate it, lure the victim to click, then use it), is the token one-time (if replayable, the window is larger). The fatal spot of passwordless systems is often in the token's binding relationship.
**Q3**: OTP-only login, 6-digit code.
**A3**: Go back to the OTP brute-force/rate-limit probing dimension: with no password, the OTP is the only gate; if rate limiting is insufficient, brute-force straight into the account, and the risk level is far higher than "password + OTP." Prioritize verifying whether it has strict attempt limits.
**Q4**: Token/OTP generation and validation are both rigorous.
**A4**: Switch to the "account identifier" link: passwordless login usually only needs an email/phone to send the credential. If I can make the system send the credential to an address I control (change the bound email/phone, exploit normalization so two identifiers point to me), I bypass the entire validation. Attack the delivery target, not the delivery content.
**Q5**: From generation and validation to delivery binding, everything is flawless.
**A5**: Switch to orthogonal dimensions: once a passwordless login session is established, subsequent session management/authorization is still a conventional surface, so go back to attacking session/IDOR/privilege escalation. Or turn to attacking the email/SMS channel it depends on (taking over the mailbox = taking over all passwordless accounts). When the front door is passwordless and tight, attack "the inbox that receives the credential."

### Deciding whether to keep digging into authentication or switch attack surfaces (meta-decision)
**Q1**: I've spent a long time on authentication bypass; should I continue or switch? How do I make this meta-decision?
**A1**: Do a cost-benefit assessment: list the orthogonal dimensions not yet tried (injection/logic/token/session/reset/OAuth/privilege escalation), and estimate the signal strength of each (are there already anomalous signs). The criterion is — are there still directions with "signs but not fully tried." If all dimensions have been tried with no signal, continuing to grind is sunk cost.
**Q2**: The authentication point looks really hard, but I haven't touched other functionality yet.
**A2**: Immediately switch to the realization that "authentication isn't the only entrance": the real breakthrough for many targets is in business functionality (file upload, export, SSRF, injection) rather than login. First use the lowest-privilege access you have to walk the entire application functionality surface, then come back and decide whether authentication is worth continuing.
**Q3**: I'm worried that switching means missing a hole in authentication here.
**A3**: Use a "record and shelve" strategy: write all observed anomalies, suspicious points, and half-finished payloads at the authentication point into a list, mark them "to revisit," then switch with peace of mind. Structured shelving isn't giving up; later new intelligence (e.g. leaked keys) lets you come back precisely.
**Q4**: After switching, I got a low-privilege foothold elsewhere.
**A4**: Use the new foothold to feed back into authentication: from an internal perspective you can see the auth service's config/logs/keys, read hashes in the database, and connect directly to bypass the gateway. Much authentication that can't be cracked from outside is wide open when viewed back from an internal low-privilege point. A foothold is a new lens for re-examining authentication.
**Q5**: All dimensions have been tried, the whole target won't budge, and I'm completely stuck.
**A5**: Make the final orthogonal switch: expand scope (other assets/subdomains of the same organization, move laterally to find weaker sibling systems), switch to the time dimension (wait for a new N-day or redo asset/intel collection), or switch to the human dimension (social engineering/phishing within the authorized scope). Once a single target's technical surface is exhausted, reopen the battlefield on the three larger orthogonal axes of "asset breadth, time, and people."

### Weak authentication at the WebSocket handshake
**Q1**: The target application uses WebSocket heavily, and I want to see whether its real-time channel authentication has holes. What do I look at first?
**A1**: Capture the WebSocket handshake (HTTP Upgrade) step: are authentication credentials carried with the handshake (cookie/token), or does it authenticate via an application-layer message after connecting. The criterion is — whether channel establishment and identity validation are decoupled. If the connection is established first and authentication comes after, messages between connect and auth may be unprotected.
**Q2**: The handshake carries a cookie for authentication.
**A2**: Note that the WebSocket handshake is by default not constrained by the same-origin policy or CSRF tokens (classic CSWSH, cross-site WebSocket hijacking): if the server relies only on cookies and doesn't validate Origin, I can initiate a handshake with the victim's cookie from any site and establish a channel communicating as the victim. First test whether Origin is validated.
**Q3**: The server validates Origin.
**A3**: Switch to the authorization granularity of in-connection messages: after the connection is established, does each message (subscribing to a channel, calling a method) re-validate permissions? Many implementations "connect = everything allowed," so you can subscribe to others' channels or call admin methods without authorization. Move the attack surface from the handshake to message-level authorization.
**Q4**: Message-level validation is also in place.
**A4**: Switch to how tokens are handled in the WS scenario: because browser WS can't customize headers, tokens are often stuffed into the URL query string, and thus into logs, referer, and proxy caches. Find these leak points to obtain the token and reuse it.
**Q5**: The WS channel is tight from handshake to messages.
**A5**: Switch to orthogonal dimensions: fall back to the HTTP authentication surface that carries it, or attack the message-processing logic behind the WS (message content injection, deserialization). When real-time channel authentication is tight, attack the data it transports itself.

### Session crossover caused by cached authentication responses
**Q1**: There's a CDN/cache layer in front of the target, and I suspect authentication-related responses may be cached incorrectly. How do I tell?
**A1**: Look for signs that responses containing personalized/authentication information (pages with usernames, Set-Cookie, private API returns) are cached: Cache-Control, Age, and X-Cache hit markers in response headers. The criterion is — whether "responses that should be private and differ per user" are stored by a public cache. If so, one user's session/data may be cached and served to others.
**Q2**: I found that responses with Set-Cookie appear to be cached.
**A2**: This can cause session crossover: A's Set-Cookie at login is cached, and when B requests the same URL, B gets A's session cookie. By constructing/waiting for such a cache hit, you can "pick up" someone else's authenticated session. First reproduce the cache key and hit conditions stably.
**Q3**: I want to actively poison rather than passively wait for a hit.
**A3**: Switch to web cache poisoning: find inputs that don't enter the cache key but affect the response (certain headers), contaminate a public cache entry, and make all subsequent users receive content I constructed (e.g. an injected script that steals tokens). Upgrade from "picking the cache" to "poisoning the cache."
**Q4**: The cache key design is rigorous and poisoning doesn't get in.
**A4**: Switch to cache deception: lure the victim to a URL that "looks like a static resource" (with a .css/.js suffix) but actually returns their private data, so the cache stores their private response as a static file, and then I read the same URL. The direction is to trick the cache into storing private pages it shouldn't store.
**Q5**: The cache layer handles authentication content properly, with no room for poisoning/deception.
**A5**: Switch to orthogonal dimensions: if the cache layer is clean, go back to the origin's authentication/session vulnerabilities themselves. The cache problem is the "infrastructure configuration" dimension; if it won't budge, fall back to the "application logic" dimension.

### Attacking deserialized session tokens
**Q1**: The session cookie decodes to what looks like a serialized object in some language (Java/PHP/.NET/Python structure). What does that mean?
**A1**: It means the server may be deserializing data I control — this is both an authentication bypass surface and an RCE surface. First confirm the format (Java's rO0/aced prefix, PHP's a:/O: structure, .NET's ViewState, etc.). The criterion is: is this token deserialized into an object and then used? If so, tampering with it threatens both "identity" and "code execution."
**Q2**: Confirmed it's a serialized object, and I want to do authentication bypass first.
**A2**: Change the identity/role fields in the object and re-serialize (if there's no integrity protection). Many frameworks serialize user information into the cookie without signing it, so just change role=admin. Try the lightest tampering first; if you can change identity, take privileges first.
**Q3**: The serialized data carries a signature/MAC (e.g. signed cookies in some frameworks).
**A3**: Attack the MAC key: framework default keys, weak keys, leaked keys (config/source leaks). Once you have the key, you can both forge identity and construct malicious serialized payloads. The strength of a signed token depends entirely on the secrecy of that key.
**Q4**: Since it can deserialize, what else should I do besides authentication bypass?
**A4**: Escalate to deserialization RCE: use the gadget chain for the corresponding language to construct a payload that makes the deserialization process trigger command execution. Authentication bypass only gets you an in-application identity, while RCE gets you the server directly — the same hole, the latter is far more valuable and worth trying first.
**Q5**: The object has integrity protection, the key can't be obtained, and both tampering and gadgets fail.
**A5**: Switch to orthogonal dimensions: when the key is a dead end, switch to the intelligence dimension of "obtaining the key" (source/config leaks), or fall back to other authentication vulnerabilities that don't depend on this token. When the lock on the deserialization door is stuck, the door's key (the secret key) is hidden elsewhere waiting for you to find it in another dimension.

### Trust bypass based on source IP / forwarding headers
**Q1**: Some interfaces/admin panels seem to be "auth-free from the internal network, auth required from outside," and I suspect they judge trust by source IP. How do I attack it?
**A1**: Determine whether the "source" it trusts is the real TCP IP or some forgeable header. The criterion is — whether the application reads forwarding headers like X-Forwarded-For, X-Real-IP, X-Client-IP to decide "whether you're internal/trusted." If it reads these headers without validating them, I can forge an internal IP to fool it.
**Q2**: I added X-Forwarded-For: an internal-range address, and it didn't work.
**A2**: Try various variants and multi-value constructions of the header (XFF can be a comma-separated list, and the application may take the first or the last), try other equivalent headers, try different casing. Different frameworks/proxies understand "which header, which segment" differently; enumerate these differences to find the one it trusts.
**Q3**: The application takes the real IP set by a trusted proxy, and forged headers don't work.
**A3**: Switch to "initiating from a trusted position": if SSRF exists, you can have an internal server request that internal-only interface on your behalf, naturally carrying a trusted source. SSRF turns "I'm on the external network" into "the request comes from the internal network." If IP trust can't be bypassed, borrow an internal mouth to speak for you.
**Q4**: There's no SSRF, and I can't get into the internal network either.
**A4**: Switch to finding interfaces that "are exposed outside but should be internal": ops/debug/monitoring endpoints are often configured with IP allowlists yet are unexpectedly reachable from outside, or the allowlist configuration has gaps (e.g. some intermediate node isn't in effect). Find the corner the allowlist doesn't cover tightly.
**Q5**: IP trust is strict, there's no SSRF, and the allowlist has no gaps.
**A5**: Switch to orthogonal dimensions: if network-position-based trust can't be broken through, go back to the credential-based authentication surface (tokens/passwords/logic). Position trust is the "where you are" dimension; once exhausted, return to the "who you are" dimension.
### Timing Side Channels in Token Comparison and Weak Randomness
**Q1**: There's an API key / token / reset code, and I suspect its validation method or length has weaknesses. How do I assess it?
**A1**: First assess entropy and length: how many bits the token has, how large the character set is, and whether there are predictable prefixes (timestamps / auto-increment segments). The criterion is — whether its effective space is small enough to brute-force, or whether its structure leaks derivable parts. Short or semi-structured tokens can be exhaustively enumerated or inferred within a reasonable time.
**Q2**: The token is long and random enough; brute-forcing is unrealistic.
**A2**: Shift to the timing side channel of the comparison method: if the server uses byte-by-byte short-circuit comparison (`==` rather than constant-time comparison), the longer the correct prefix, the slower the response. In theory the correct value can be measured byte by byte. The criterion is whether response time changes consistently with prefix correctness.
**Q3**: Network jitter is too large; the timing signal is drowned in noise.
**A3**: Improve the signal-to-noise ratio: take the statistical median over many repetitions, send packets from a nearby location, and use HTTP/2 to reduce connection overhead. But assess realistically — remote timing attacks are extremely hard; if jitter consistently overwhelms the signal, decisively conclude this path is a dead end and record it as "theoretically exists but infeasible" rather than grinding on it.
**Q4**: Timing doesn't work out — are there other angles to look at this token from?
**A4**: Look at the randomness source used to generate the token: whether a weak PRNG is used (seeded based on time/pid), and whether the seed can be reverse-derived from multiple sampled requests to predict subsequent tokens. Weak randomness makes "high entropy" merely superficial; if you can predict from the generation side, you don't need to brute-force from the comparison side.
**Q5**: The token is long, strongly random, and compared in constant time — no side channel at all.
**A5**: Shift to an orthogonal dimension: when the token itself is cryptographically impeccable, don't attack the token's "value" — attack the token's "flow" — where it is transmitted/stored/logged and may leak (the aforementioned token leak collection). A secret that can't be computed or measured may always have been written down in plaintext somewhere.
