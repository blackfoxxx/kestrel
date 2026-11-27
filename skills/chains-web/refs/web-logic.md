# Web · Business Logic & Broken Access Control

### Catching a request with a resource ID — first judge whether it's horizontal privilege escalation (IDOR)
**Q1**: I see requests like `GET /api/order?id=1024` in the traffic, and my gut says IDOR. How do I open?
**A1**: Don't rush to change the number. The first step is to confirm what this ID actually "represents whose resource" — is it an order of my own account, or a global object. Criterion: read it with the current identity and check whether the response body has an "ownership field" (userId/tenantId/owner). If there's no ownership binding in the response body at all, the server very likely just fetches data by ID without checking ownership — IDOR probability is extremely high.
**Q2**: I changed id to 1023 and got someone else's order back. Is that a confirmed hit?
**A2**: You need to rule out two false positives: "this was public data anyway" and "I happened to have permission too." The correct approach is a two-account comparison: use account A to obtain A's resource ID, then access that ID with account B's session. B reading A's private data = real broken access control. A single account changing numbers may look successful but might just be accessing public resources.
**Q3**: Broken access control can only read — can it write?
**A3**: Hit the write operations (PUT/DELETE/PATCH) on the same resource with B's session too. Many systems miss authz on read endpoints but check on write endpoints, and vice versa. Verify read and write separately; don't assume "can read means can write."
**Q4**: The ID is auto-incrementing, and I want to bulk-pull data to prove the blast radius.
**A4**: First enumerate a small range (±10) to confirm the pattern, then assess whether you need to run at scale. Before running at scale, think clearly: does the authorization scope allow it, and will it trigger rate limiting/risk controls. Proving impact with a few samples + noting it's enumerable is enough — you don't need to actually dump the DB.
**Q5**: After changing the number it returns 403. Is this path dead?
**A5**: Not dead — switch to orthogonal dimensions. A 403 may only block this one parameter location, so change the parameter-passing channel: move id from query to body, header, cookie, nested JSON, array form `id[]=1023`; or change the HTTP method; or try `id=1023.json`/path-style `/order/1023`. Inconsistent authz across multiple entry points is the norm.
**Q6**: All 403 — this object is genuinely locked down.
**A6**: Switch object types. IDOR in a system is often not an isolated case; orders being locked doesn't mean invoices, addresses, messages, attachments, and export endpoints are all locked. Scan horizontally across every "read/write endpoint with an ID" and find the entry point with the weakest authz, rather than hammering one spot.

### A normal account wants to reach admin functionality (vertical privilege escalation)
**Q1**: I have a low-privilege account and want to verify vertical privilege escalation. Where do I start?
**A1**: First map out "what the admin surface actually looks like." Grab the low-privilege account's frontend JS, route tables, and menu endpoint responses — many frontends deliver admin routes/buttons too, just hidden via CSS or not rendered by `if(isAdmin)`. Scrape the list of endpoints like `/admin/*`, `/manage/*` from the JS — this is your target library for vertical privilege escalation.
**Q2**: I scraped `/admin/userList` and requesting it directly with the low-privilege token returns 403.
**A2**: A 403 only means "this one endpoint has a check." The core of vertical privilege escalation is finding "sibling endpoints that miss the check." The same functionality often has multiple implementations: old version `/api/v1/admin/xxx`, internal `/internal/`, export `/export`, mobile `/m/`. Try them one by one — endpoints with incomplete authz coverage are the gaps.
**Q3**: Is there a cleverer criterion to judge which endpoints are worth hitting?
**A3**: Look at whether authz is "done uniformly at the gateway" or "done per endpoint." If authz is uniform at the gateway, vertical privilege escalation is hard; if you find some endpoints with wildly different response structure styles (written by different frameworks/teams), they're often bolted on later and most likely to miss authz. A sudden style change = signal of an authz fault line.
**Q4**: Requesting an admin endpoint returns data, but it's just an empty list — does that count as broken access control?
**A4**: An empty list may mean "passed authz but data is filtered by my identity." Construct an action that genuinely proves broken access control: call a "change state" admin operation (ban a user, change a config) and see if it takes effect. Being able to execute admin write operations is hard evidence.
**Q5**: The endpoint has a check, but it only checks a `role` field that comes from somewhere I control?
**A5**: Check whether the authz basis is client-controllable. If role/isAdmin comes from the JWT payload, cookie, or request headers and the server doesn't re-verify, just tamper with these fields and try. This "trusting the client-declared identity" is a high-incidence point for vertical privilege escalation.
**Q6**: All admin endpoints strictly check — vertical privilege escalation is a dead end.
**A6**: Pivot to "escalation paths" rather than "direct access": find logic that turns a low-privilege account into a high-privilege one — does the user-group edit endpoint let you add a role to yourself, can the invite/approval flow self-approve, can the role parameter be injected at registration. Move from "accessing admin functionality" to "tampering with your own permission attributes" — an orthogonal dimension.

### Broken access control looks plausible — how do I rule out "this is just my misjudgment"
**Q1**: I changed a parameter and got what looks like someone else's data, but I'm not sure it's a real vuln. How do I prove it?
**A1**: Set up a clean three-party control experiment: account A (victim), account B (attacker), anonymous session. Use A to create a private resource with a unique marker (e.g., a random string in the notes) and record its ID. Then access it with B and anonymously respectively. It only holds when "an identity that shouldn't see A's private string sees it." The unique-marker method rules out public-data false positives in one shot.
**Q2**: B can see it, but could it be that B happened to be authorized too (e.g., same team)?
**A2**: Ensure A and B have no business relationship: different tenants, different teams, not friends with each other. In relational systems, "visible to the same group" is by design, not a vuln. Isolation must be controlled when creating the accounts.
**Q3**: It returns 200 but the body is encrypted/encoded, and I can't tell if it's real data.
**A3**: Don't just look at the status code. Compare the response length, field structure, and timing difference between the "broken-access-control request" and a "normal request." If the length matches a legitimate response and it's not a fixed error page, it's very likely real data; then verify with the unique marker you planted earlier. Response diffing is more reliable than status codes.
**Q4**: Sometimes it reads, sometimes it doesn't — the result is unstable.
**A4**: Instability is often due to inconsistent authz config across instances behind a load balancer, or caching. Fix the session, pin the node (if there's stickiness), add a random parameter to bypass cache, then retest. Eliminate environment noise before concluding.
**Q5**: Can't reproduce it — was it just a fluke?
**A5**: Record the full request of every step (including header/cookie/timing). Reproduction failures are often because you missed a dynamic token or the step order. Archive the raw request of the successful attempt and replay it byte-for-byte, rather than reconstructing from memory. Reproducibility is the bottom line for a valid vuln.

### Business logic where payment/order amounts can be tampered with
**Q1**: In the order flow I see amount and quantity parameters submitted by the client, and I suspect price tampering. How do I test systematically?
**A1**: First map out "where the amount comes from and where it's finalized" for this transaction. The ideal system: the server looks up the price by product ID, and the client only sends product and quantity. The danger signal is the client directly sending price/amount/total. Intercept at the payment confirmation step and shrink each price-type field one by one (including 0, negative, decimals, overlong).
**Q2**: I changed price but the server re-verifies the price and it didn't take effect.
**A2**: Pivot to "other controllable variables in the price calculation chain": quantity, coupons, points deduction, shipping, currency, tax rate, discount thresholds. Total = f(multiple variables); the server may only verify the unit price but trust the discount rate or quantity. Attack the indirect factors like discounts/quantity, not the final total.
**Q3**: What happens if I put a negative quantity?
**A3**: Negative quantity is a classic logic flaw: `total = unit price × quantity`, and a negative quantity can make the total negative, even "refunding" money to the account. Likewise test huge quantities causing integer overflow to wrap negative. Boundary values (0, negative, extremely large, overflow point) are the main battlefield of business logic.
**Q4**: The amount is locked down, but payment redirects to a third-party gateway.
**A4**: Attack the consistency check between "order amount" and "payment amount." Classic flaw: the order records 100 yuan, but the amount sent to the payment gateway or in the callback can be changed, and the system only trusts the callback result without re-verifying the original order price. Test whether the amount, order number, and signature in the payment callback/async notification are strictly bound and verified.
**Q5**: The callback has a signature and can't be changed.
**A5**: Pivot to the state-machine dimension: can you "get a paid state without paying." For example, concurrently call the payment-success callback, replay an old success callback onto a new order, or call the "ship/activate" endpoint directly in the "pending payment" state to skip payment. Bypassing payment is more common than forging amounts.
**Q6**: All of these are protected — the amount logic is solid.
**A6**: Switch to the orthogonal "freebies/fund growth" side: refund flow (refund amount > actual paid, duplicate refunds), rounding errors in balance/points transfers, rounding arbitrage in currency exchange. Vulnerabilities in financial systems are often on the "refund and exchange" side, not the "buy" side.

### Coupon/points/freebie-type logic
**Q1**: The target is an e-commerce/marketing system and I want to find freebie points. What's the approach?
**A1**: Find the imbalance between the "issue" and "redeem" ends. List every action that conjures value out of thin air: claiming coupons, check-ins, invite rebates, first-order discounts, task rewards. For each, ask: can it be triggered repeatedly? Can I invite myself? Does reward issuance have idempotency/dedup? Attack "repeatable claiming" first.
**Q2**: The coupon-claim endpoint has a one-per-person limit.
**A2**: Test which dimension the limit is actually "locked to." If it's locked to userId, can you bypass with a different device/new account? If it's locked to phone number, can you bypass uniqueness with different prefixes, added spaces, case changes, alias emails? If it relies on a frontend disable button, just replay the endpoint. The limiting dimension and uniqueness determination are the crux of freebie hunting.
**Q3**: The backend has idempotency — a single account can't claim a second one.
**A3**: Pivot to the concurrency dimension — race conditions. There's often a time window between the idempotency check and the actual issuance; firing the same request N times concurrently may write them all after "found unclaimed," breaking the limit. Hit this TOCTOU window with concurrency/single-packet multiple requests.
**Q4**: Can the coupon stacking rules be played with?
**A4**: Test rule combinations: whether threshold discounts + percentage discounts + free shipping can stack unexpectedly, whether coupons can be used on excluded products, whether you can place an order with a coupon then change the product, whether coupons are refunded to the original path on refund and reusable. The combinatorial explosion of business rules is where leaked logic is most likely.
**Q5**: The coupon system is strict — can't exploit it.
**A5**: Switch to an orthogonal target: the fund loop of distribution/invite cashback. A invites B, B invites A to farm each other, or signup cashback > acquisition cost, forming a positive-return loop. Money leaks in marketing systems are often in the "person-refers-person" graph structure, not in a single coupon.

### Race condition determination and exploitation
**Q1**: I suspect an operation has a race condition but I'm not sure. How do I first judge whether it's worth hitting?
**A1**: Find operations that "check-then-use" and involve limited resources/counters: withdrawals, stock deduction, limited claims, voting, balance deduction. Criterion: does the operation "read a value → judge → write back," with the two steps non-atomic. This kind of TOCTOU is a race-condition breeding ground. Conversely, purely idempotent/stateless operations don't need hitting.
**Q2**: How do I actually hit this window?
**A2**: Send multiple identical requests concurrently so they land at the instant "check passed but not yet written back." Tooling-wise, use single-connection multiple requests (HTTP/2 single packet) or multi-threaded simultaneous sends. The key is compressing the arrival time difference — the closer to simultaneous, the bigger the window.
**Q3**: Fired dozens of concurrent requests with no effect.
**A3**: The time window may be extremely narrow. Strategy: first use massive concurrency to raise the hit probability; if still no hit, find a way to "slow down the critical section" — induce server processing delay (large payload, slow-query trigger), or exploit network jitter. It may also be that this point is genuinely atomic (DB row lock/unique constraint), in which case switch points.
**Q4**: Confirmed this endpoint has a DB unique constraint and is strongly atomic.
**A4**: Pivot to "cross-endpoint races": a single endpoint is atomic, but two different endpoints operating on the same resource have no global lock. For example, "withdraw" and "transfer" are each atomic, but running them concurrently can spend the balance twice. Find endpoint pairs that share the same state but each lock independently.
**Q5**: The race condition does exist but you can only claim one or two extra — low impact.
**A5**: Assess whether it's worth digging deeper. The value of a race condition lies in "whether it can be amplified": claiming one extra coupon is low impact, but if what's hit is withdrawal/balance, even a small window repeated dozens of times is real financial loss. Decide investment by the value of the target; abandon low-value races decisively and move to other logic surfaces.

### Password reset logic flaws
**Q1**: I want to go for account takeover and have my eye on the forgot-password flow. What do I look at first?
**A1**: Break down the "generate-deliver-verify" three stages of the reset token. First ask where the token comes from: sent to email/SMS (invisible) or right there in the endpoint response body (visible)? Then ask about token strength: is it a random long string, or a predictable timestamp/auto-increment/short numeric code. A predictable or visible token means direct takeover.
**Q2**: The token is a 6-digit numeric code sent to the phone, and I can't see it.
**A2**: Pivot to brute-force feasibility: 6 digits is only a million-space. Check whether the server has an attempt limit, code expiry, lockout mechanism. If the limit is missing or can be reset by changing IP/clearing session, brute-force it. The criterion is "whether the system behavior converges after wrong attempts."
**Q3**: There's a limit — locked after 5 attempts.
**A3**: Find a bypass for the "limit scope": is the limit bound to the code or to the account? Can you request a new code to reset the attempt counter (unlimited requests + a few tries per code = de facto unlimited)? Can you bypass the counter race with concurrent verification? The binding dimension of the limit determines whether it can be bypassed.
**Q4**: Different approach — can I bypass logically instead of guessing the code?
**A4**: Test validation logic flaws: does the response leak the token or leak a difference in whether it's correct (timing/length); can the reset request tamper with "who it's sent to" — change the phone/email field to the victim's but use my own token; does the HTTP host header affect the reset link domain (host injection to steal the token).
**Q5**: The token flow is strict — brute-force and logic both fail.
**A5**: Pivot to the "next step" of reset — whether the set-new-password step is independently vulnerable to broken access control. Some systems strictly verify the token but the "submit new password" endpoint only recognizes userId and not the token, or the token doesn't expire after use and can be replayed. Move the attack surface from "getting the token" to "the endpoint that uses the token itself."
**Q6**: Still no — the whole reset chain is solid.
**A6**: Completely switch takeover paths: the change-phone/email flow, OAuth binding hijacking, session-related vulns, or account preemption at registration (register with the victim's email and see if accounts merge). Account takeover has many paths; reset is just one.
### Multi-step flow step-skipping / state machine bypass
**Q1**: The target has a multi-step wizard (e.g. identity verification, account opening, settlement), and I suspect steps can be skipped. How do I test?
**A1**: First walk through the normal flow completely, recording each step's endpoint and the "state flag" it sets. The core question: when entering step N, does the server verify that "step N-1 is complete"? Test method: directly request the last step's endpoint, skipping all prior steps, and see if it's allowed through.
**Q2**: Jumping straight to the last step returns "please complete the previous step first".
**A2**: That means there's state validation, but you need to see where the validation basis lives. If state is stored client-side (cookie/hidden field/step parameter), just change step to the completed state. If it's stored in server-side session, try concurrent or out-of-order calls to push the state machine into an unexpected combination. Where state is stored determines the attack method.
**Q3**: State is server-side, can't change it.
**A3**: Look for "partially complete" intermediate-state flaws: after completing steps 1 and 2 you get an intermediate credential, but at step 3 you tamper with previously confirmed data (e.g. change the ID number during identity verification, change the bound card after account opening). The system trusts "already verified earlier" and doesn't re-check the changed values. Attack fields that are locked but still editable.
**Q4**: Want to verify skipping a key validation step (e.g. payment, review).
**A4**: Look for "branches" in the state machine: the normal path requires review, but there's another branch — "publish draft directly", "import skips review", "admin acts on behalf" — with looser permission checks. List all paths to the terminal state, and hit the one with the weakest protection.
**Q5**: All paths have strict serial validation.
**A5**: Shift to the timing/rollback dimension: after completing the flow, can you "roll back and change" so the terminal-state data decouples from the verified data; or can a submitted order still be modified; or exploit two flow instances concurrently so flow A's verified state is reused by flow B. Move from "step-skipping" to the orthogonal surface of "state confusion/reuse".

### JWT/token-related privilege escalation
**Q1**: Packet capture shows auth uses JWT, and I want to find privilege escalation from the token itself. What do I look at first?
**A1**: Decode the JWT and look at its three parts. The header's alg, and the payload's identity claims (sub/role/uid/tenant). First batch of test points: whether alg can be changed to none (strip signature), and whether the server re-checks role/uid after they're modified in the payload. If the server trusts the payload and signature verification is flawed, just change the identity to take over.
**Q2**: Tried alg:none and it was rejected; the signature is HS256.
**A2**: Test algorithm confusion: if the server supports both RS256 and HS256, it may use the public key as the HMAC key — take the public RSA key as the HS256 secret to re-sign, and the server verifies the HMAC with the public key and passes. Prerequisite is being able to get the public key (certificate/jwks endpoint). This is the classic RS/HS confusion play.
**Q3**: Algorithm confusion doesn't work either; might be a pure symmetric key.
**A3**: Move to weak-key brute force: if the HS256 secret is a weak password (e.g. secret/dictionary word), you can brute-force the signature offline. Run a JWT cracking dictionary. Crack the secret and you can forge any identity. The criterion is key entropy — common framework default keys and example keys should be tried first.
**Q4**: Key won't crack, it's very strong.
**A4**: Shift to token lifecycle and scope: whether the token still works after expiry, whether it's invalidated after logout, whether service A's token can be used on service B (aud not validated), whether a low-privilege token can be injected with a higher-privilege scope after refresh. "Where the token is used" is often looser than "whether it can be forged".
**Q5**: All very strict, the JWT path is closed.
**A5**: Switch to privilege escalation surfaces other than authentication. A hard JWT doesn't mean business endpoint authorization is hard — the token only proves "who you are", not "what you can access". Take the legitimate token and hit all the earlier IDOR/vertical privilege escalation. Strong authentication ≠ strong authorization; shift firepower from "forging identity" to "privilege escalation under a legitimate identity".

### Privilege escalation probing triggered WAF/risk-control interception
**Q1**: I suddenly got blocked while batch-testing privilege escalation, requests return captcha/IP ban. What do I do?
**A1**: First distinguish whether it's blocking "frequency" or "content". Slow down and send a few single requests: if it recovers = frequency risk control; if still blocked = content signature hit. For frequency issues, slow down, rotate IP pools, add random delays; only content issues require changing the payload. Don't just hammer the signature from the start.
**Q2**: It's frequency risk control, gets banned as soon as it's fast.
**A2**: Privilege escalation verification doesn't need high frequency — proving an IDOR only takes two or three control requests. Abandon "mass dumping" and switch to "precise sampling + logical argument for enumerability". Drop the pace to human-operation level, and risk control mostly won't trigger. Low-frequency precision is the optimal solution to bypass risk control.
**Q3**: It's content signature, certain parameter values get blocked as soon as sent.
**A3**: This looks more like SQLi/XSS signatures being blocked by WAF, rather than pure logic privilege escalation (logic privilege escalation changes legitimate numbers, generally without signatures). If it's really content-blocked, it means I may have injected attack signatures into parameters — go back to pure business values (legitimate-format IDs) to test privilege escalation, and strip out injection-type payloads to handle separately.
**Q4**: IP got banned, the whole test is stalled.
**A4**: Shift to the infrastructure dimension: change egress IP (residential proxies/multi-cloud nodes), change UA/fingerprint, bind a different egress per account. Also assess — if risk control is this sensitive, the target has mature protection, and the privilege escalation surface may also be uniformly closed off by the gateway; consider shifting the main attack direction to weakly protected subsystems/legacy endpoints.
**Q5**: Changing IP also gets quickly correlated and banned.
**A5**: Risk control is doing behavioral profiling (device fingerprint/operation sequence). Shift to "smuggling with real legitimate traffic": insert test requests in the gaps between normal business operations, simulating human rhythm; or simply switch the attack surface to internal/API direct-connect entry points that don't pass through risk control. When the outer risk-control layer is unsolvable, finding an entry that bypasses the risk-control layer is wiser than fighting it head-on.

### Privilege escalation "no echo", don't know if it worked
**Q1**: I called a privilege-escalation write operation, it returns 200 but I can't see the effect. How do I confirm whether it worked?
**A1**: Establish an out-of-band verification or second-read channel. After a write operation (changing someone's profile, deleting someone's data), switch back to the victim account or use another read endpoint to check whether that data was actually changed. Don't just trust the write endpoint's return code — it may "return success but be silently filtered". Judge by the observable result of the state change.
**Q2**: I don't have a victim account to verify the result.
**A2**: Use self-observable resources: make the privilege-escalation operation act on "objects I can read". Or use out-of-band (OOB) — if the operation triggers a notification/email/webhook, set up a controllable receiver to observe the callback. When there's no direct echo, the out-of-band channel is the decisive tool.
**Q3**: The operation is "trigger some backend task", completely black-box.
**A3**: Use timing/side-effect circumstantial evidence: after the operation, observe response-time changes, whether subsequent endpoints' returned counters/timestamps change, whether new resource IDs are generated. Logic flaw determination often relies on "observable perturbation of system state", not direct echo.
**Q4**: No circumstantial evidence at all, pure silence.
**A4**: Shift to blind-testing thinking: analogous to blind SQLi, construct a differential experiment of "if the operation takes effect then system behaves A, otherwise B". For example, after privilege-escalation deletion, create a resource with the same name and see if it conflicts. Use binarized observable differences to infer whether the operation landed.
**Q5**: Blind testing can't establish a differential either, this point is unobservable.
**A5**: Decisively switch to a privilege-escalation surface with echo. A black-box unobservable point has extremely low cost-effectiveness; invest time in read-type IDORs that can be verified immediately, and operations whose results are visible. Unobservable ≈ unprovable; red teams want provable results, switching is stopping the loss.

### Multi-tenant system tenant isolation privilege escalation
**Q1**: The target is SaaS multi-tenant, I registered a tenant. How do I find cross-tenant privilege escalation?
**A1**: The core is finding the "tenant identifier" and whether it's forcibly bound. Capture packets to see where the tenantId/orgId/workspace parameter is in the request and whether it's client-controllable. Test method: change my tenantId to another tenant's value and see if I can access their resources. If the tenant ID is enumerable/guessable and the server only fetches data by it, isolation is broken.
**Q2**: There's no explicit tenant parameter in the request, it's embedded in the token.
**A2**: Then the tenant is bound to the identity, and directly changing the parameter is useless. Shift to "resource ID cross-tenant": directly use the other party's resource ID (order/file/user ID) to access, and see whether the server verifies "this resource belongs to the current tenant" when fetching by ID. Many systems' authorization only goes as far as "logged in", missing the "resource belongs to tenant" layer.
**Q3**: Resource IDs are UUIDs, not enumerable, can't get others' IDs.
**A3**: Find ID leakage channels: invite links, sharing features, exported files, logs, error messages, search endpoints, autocomplete. Multi-tenant systems often leak cross-tenant IDs in "collaboration/sharing" features. Or register two of your own tenants to compare against each other, first prove the isolation mechanism is flawed, and argue the impact surface logically.
**Q4**: Data-plane isolation is done well.
**A4**: Shift to the control plane: tenant member management, role configuration, billing, subdomain/custom domain binding. Can you add yourself to another tenant, can you bind someone else's domain, can you escalate to change the other tenant's config. Control-plane isolation is often sloppier than data-plane.
**Q5**: Fully isolated, tenant boundary is hard.
**A5**: Shift to the shared infrastructure layer: multi-tenant systems often share caches, message queues, file storage buckets, search indexes. Test whether cache keys include the tenant dimension (cache cross-talk), whether uploaded files' storage paths are cross-tenant accessible, whether global search leaks other tenants' data. Isolation flaws often hide in "the overlooked shared foundation".

### Upgrading from "privilege-escalation read of a single record" to "account takeover"
**Q1**: I have an IDOR that can read any user's info, but it's read-only. How do I upgrade it to account takeover?
**A1**: Inventory what "takeover material" this IDOR leaks: email/phone (for reset), security questions, API key, session token, bound third-party info. If you can read token-type credentials, just use them directly. The value of an IDOR lies in whether the fields it leaks can plug into another takeover chain.
**Q2**: Can only read basic profile, no credentials.
**A2**: Feed the leaked info into the password reset/identity verification flow: knowing email + birthday + phone last digits may satisfy the "recover account" verification conditions. IDOR-provided info + weak secondary verification = combo takeover. If a single flaw isn't enough, find the second link that can be spliced on.
**Q3**: Is there a direct write-type privilege escalation that can change credentials?
**A3**: From the read-type IDOR, probe the corresponding write-type: same userId parameter, try the update-profile endpoint — can you escalate to change someone else's email/phone to mine, then go through the normal reset flow to take over. Read and write IDORs often appear in pairs; after reading the ID, focus on testing "change bound contact info".
**Q4**: The write endpoint has extra validation (changing email requires a verification code).
**A4**: Shift to session/token-layer takeover: can you escalate to reset the other party's session, can you read and reuse their active token, can OAuth binding be hijacked. The way around "changing credentials requires secondary verification" is to directly steal and use the existing session credential.
**Q5**: Credential layer can't be taken over either.
**A5**: Step back and re-evaluate the result. If you can only escalate to read a large amount of user PII, that itself is already a high-severity data leak flaw; no need to force an upgrade to takeover. The red team goal is the provable flaw with maximum impact — bulk PII leak + logical argument is deliverable; don't waste time on the "takeover" obsession.

### Frontend-hidden features/endpoints (client-side authorization trust)
**Q1**: The UI has few features, but I suspect the backend has more capabilities. How do I dig?
**A1**: Treat the frontend as a map, not a wall. Download all JS (especially the bundled main.js/chunk), extract the API paths, route definitions, and permission-check logic inside. To save requests, the frontend often hardcodes the complete endpoint list and role enumeration. This is the treasure map of hidden features.
**Q2**: The JS is minified and obfuscated, unreadable.
**A2**: Use tools to extract strings: regex-grab `/api/`, `http`, path patterns, role keywords. You don't need to understand the logic, just fish out the endpoints and parameter names. Obfuscation blocks logic but not string constants. Once you have the endpoints, send requests directly at the backend to test.
**Q3**: Dug up a bunch of endpoints, which to hit first?
**A3**: Priority: those with admin/internal/debug/export/delete/config in the name, those with id/user/all in the parameters, and the endpoints corresponding to features the frontend gates with `if(role===...)`. Features the frontend hides with conditionals = the backend likely has no secondary authorization. The most tightly frontend-gated features are often the loosest on the backend.
**Q4**: Found a frontend-disabled button, and the corresponding endpoint is directly callable.
**A4**: Client-side authorization trust confirmed. Immediately replicate this pattern horizontally to all "frontend-restricted" actions — test all disabled, hidden, greyed-out buttons. One point working means the system as a whole relies on frontend authorization; harvest in bulk.
**Q5**: The endpoints all require some signature/token passed by the frontend; calling them standalone errors out.
**A5**: Shift to reusing the frontend's legitimate context: in the browser's logged-in session, call the frontend's API wrapper functions directly from the console (carrying the signature it computes itself), rather than constructing requests from scratch. Let the frontend sign for me, bypassing the hurdle of "the endpoint requires complex frontend computation".

### GraphQL endpoint privilege escalation and info leakage
**Q1**: Found the target uses GraphQL. How is privilege escalation testing different from REST, and what to do first?
**A1**: First try the introspection query to get the complete schema — all types, fields, queries, mutations. This is equivalent to directly getting the API panorama. If introspection is on, pull out the entire mutation list; it hides admin/internal operations invisible in the REST UI. The schema is the starting point of GraphQL privilege escalation.
**Q2**: Introspection is disabled.
**A2**: Shift to field brute force/documentation inference: GraphQL error messages often suggest "did you mean X", so you can use a field-name dictionary to probe existing fields; or reverse the schema from query statements in the frontend JS. Introspection being off doesn't mean the schema is secret. Also try persistent-query leakage from common clients (Apollo).
**Q3**: How do I use GraphQL to do privilege escalation?
**A3**: GraphQL authorization is often done at the field level and easily missed. Test: can you nest access to someone else's object within one query (jumping to unauthorized data via node(id:) or relational fields), whether mutations verify object ownership. Nested queries can bypass the flaw of "entry-point authorization but no deep-field authorization".
**Q4**: Single-query authorization is all done.
**A4**: Shift to GraphQL-specific attack surfaces: alias batching (use aliases to send hundreds of variants in one request, bypassing rate limits to brute-force captchas/enumerate); overly deep query nesting causing DoS; batching bypassing per-request limits. GraphQL's "multiple operations per request" property is a sharp tool for bypassing limits.
**Q5**: All defended, the GraphQL layer is hard.
**A5**: Shift to the resolver logic behind GraphQL. GraphQL is just the entry; the resolvers behind it often directly concatenate SQL/call internal services. Test injection (GraphQL parameters into SQL), SSRF (some field triggers an internal request), and the resolver's pass-through of underlying IDOR. Sink the attack surface from "the GraphQL protocol layer" down to "the backend logic it calls".
### CAPTCHA/2FA (SMS, Image, OTP) Bypass
**Q1**: A critical operation requires a CAPTCHA/OTP and I want to bypass it. What should I check first?
**A1**: First determine whether the CAPTCHA is "mandatory or optional" in the flow. Capture the traffic and see: if you submit without the CAPTCHA field or with an empty value, does the server let it through? Many systems enforce it on the frontend but make validation optional on the backend. The criterion: the server's response after removing/emptying the CAPTCHA parameter. This is the cheapest first test.
**Q2**: The backend does validate, and empty values don't pass.
**A2**: Test common validation flaws: is the CAPTCHA single-use (replayable if it doesn't expire after use), does it have an unlimited validity period, is it bound to the operation/account (can A's CAPTCHA be used for B's operation), does the response leak the CAPTCHA or circumstantial evidence of "correct or not." Logic flaws are cleaner than brute forcing.
**Q3**: It's a 4-6 digit SMS/image code and I want to brute force it.
**A3**: Three factors determine brute-force feasibility: code space (4 digits = ten-thousand range, brute-forceable), attempt limit, and CAPTCHA refresh frequency. If there's no lockout or you can reset the counter, just brute force. For image codes, also try OCR auto-recognition or known fixed/weak codes. Small space + no limit = brute force viable.
**Q4**: There's a rate limit and the CAPTCHA is strong.
**A4**: Switch to "CAPTCHA doesn't refresh" race conditions or state flaws: submit the same CAPTCHA concurrently before the server clears it, or after requesting it, skip using it and go straight to the next step (some systems treat "requested" as "passed"). Also test "bypass the send" — directly call the verification endpoint after sending. Attack the CAPTCHA's state management rather than its value.
**Q5**: The CAPTCHA mechanism is solid overall.
**A5**: Pivot to whether the action the CAPTCHA protects has a bypass. The CAPTCHA protects login, but "remember me" tokens/OAuth login/API key login may skip it. The CAPTCHA guards this one entry point; finding a CAPTCHA-free channel to the same goal is far more efficient than breaking the CAPTCHA head-on.

### OAuth/SSO Single Sign-On Logic Flaws
**Q1**: The target uses third-party OAuth/SSO login and I want to attack account takeover from here. What should I focus on?
**A1**: Classic OAuth flaws cluster around a few parameters: redirect_uri (can it be changed to a domain I control to steal the code/token), state (if missing, CSRF account binding), and the trust issue of "linking accounts by email." First capture the full OAuth flow and mark whether these parameters are tamperable. Loose redirect_uri validation is the hardest-hit area.
**Q2**: redirect_uri has whitelist validation.
**A2**: Test the whitelist's loose matching: does it only validate the domain prefix (`evil.com/whitelisted`), does it allow sub-path open redirects, is there path traversal, can `whitelisted.evil.com` pass. Whitelists often use imprecise string matching — find the seam in the matching logic. Also test same-domain open redirect as a relay to steal the code.
**Q3**: redirect_uri is locked down tight.
**A3**: Pivot to the email trust chain: if the system matches an existing account using the email returned by OAuth and doesn't verify whether the email is verified, I can register an account on the third party using the victim's email (unverified email), then OAuth-login with it to take over the target account. Attack the trust in the "OAuth identity to local account" mapping.
**Q4**: state/CSRF protection is also in place, and email verification status is checked.
**A4**: Pivot to token/code reuse: is the authorization code single-use, can it be used across clients, is the implicit flow's token leaked in the URL/referer/logs, can the binding flow (linking a third-party account to a local one) be CSRF-hijacked into "binding the attacker's third-party account to the victim's local account." Binding-direction CSRF is often overlooked.
**Q5**: The OAuth flow is rigorous overall.
**A5**: Pivot to the coexistence of login methods outside OAuth. Systems often support both OAuth and password login — does an account registered via OAuth have a resettable empty password? Can you set a password on an OAuth account via "forgot password" to bypass OAuth and take over? Multi-login-method accounts often have seams at the method-switching points.

### Privilege Escalation Entry Points from API Version/Documentation Leaks
**Q1**: I'm testing the new API and protection is good, but I suspect old endpoints exist. How do I find them?
**A1**: Actively probe for version traces: change `/api/v3/` to v1/v2/v0/beta/internal, change `/api/` to `/api2/`, `/legacy/`. Old-version endpoints are chronically neglected and use old auth standards. Also look for self-describing docs like swagger/openapi/graphql schema/`.well-known` to get the full endpoint list directly. Old endpoints are backdoors around new protections.
**Q2**: I found the swagger docs. How do I use them efficiently?
**A2**: Filter the docs for "high-risk + possibly missing auth" endpoints: bulk export, admin operations, internal services, debug/test endpoints. Docs annotate parameters and whether auth is required — pick ones marked as no-auth or weak-auth and hit them directly. Docs are the attack surface priced out for you in plain sight.
**Q3**: Swagger requires auth to view.
**A3**: Pivot to other documentation leak channels: endpoint calls in frontend JS, endpoint lists from decompiled mobile apps, public Postman collections, code/docs leaked by the org on code-hosting platforms, old endpoints in web archives. If one doc channel is closed, switch to another — there's always a leak surface.
**Q4**: I found old endpoints, but they also require auth.
**A4**: The value of old endpoints is that "auth is implemented the old way": test whether they use deprecated weak auth (old signature algorithms, predictable tokens, weak basic auth passwords), or whether they trust things the new system no longer trusts (internal headers, debug parameters). Old endpoint + old auth = seam.
**Q5**: All old endpoints are decommissioned/strictly authenticated.
**A5**: Pivot to "data consistency/migration" flaws between versions: new and old versions share a database, and data written via old endpoints may bypass the new endpoints' validation rules. Or the migration-period compatibility layer trusts the old format. If all version entry points are closed, turn attention back to the new API's business logic itself — version probing is just a supplementary technique.

### Logic Privilege Escalation in File Upload/Download (Non-Webshell)
**Q1**: There's a file upload/download feature and I'm not chasing webshells yet — I want to find privilege escalation. What do I look at?
**A1**: Test the download side first: can the file ID/path in the download URL be changed, can you download others' files (file-based IDOR), can you path-traverse to read server files. Test the upload side: is the storage path returned after upload predictable, can others' file paths be enumerated. The file's "storage path + access control" is the core of privilege escalation.
**Q2**: Downloads require a token and the file ID is a UUID.
**A2**: Pivot to the binding check between token and ID: does the download token only validate "valid" without validating "this token corresponds to this file" — i.e., use the legitimate token for my own file to download someone else's file ID. Token-resource decoupling is a common flaw. Also find UUID leak channels (share links, list endpoints).
**Q3**: The binding is strict.
**A3**: Pivot to "privilege escalation consequences caused by upload": can upload overwrite others' files (same-name/same-path overwrite), do uploaded files enter a public space accessible to others, can avatar/attachment upload specify an arbitrary storage path (path traversal write) to overwrite critical files. Write-side privilege escalation is more damaging than read-side.
**Q4**: I want to test whether upload can affect other users.
**A4**: Test "who consumes the uploaded content": is the uploaded file previewed in the admin backend (XSS/SSRF against the admin), is it imported and parsed (XXE/formula injection into exported CSV), is it loaded as config/template by other users. Upload is the channel for "delivering controllable content into someone else's context."
**Q5**: Upload and download are well isolated.
**A5**: Pivot to the resource/logic side of file processing: can upload size/count limits be bypassed to hit quotas, can unlimited downloads after upload inflate traffic, can image processing be SSRF (remote URL fetching), does the filename enter a path/command. When access control is seamless, shift the attack surface to the orthogonal dimension of "the process by which files are handled."

### Privilege Escalation and Data Amplification in Batch/Export Endpoints
**Q1**: Single-record data has privilege escalation protection, but there are batch query/export endpoints — are they worth attacking separately?
**A1**: Absolutely. Batch endpoints are a high-incidence area for "inconsistent protection" — single queries check ownership, but batch queries (passing an ID array, a range, all=true) may only filter at the application layer or not at all. Test: pass an array containing others' IDs, pass empty filter conditions, pass an oversized page size, and see if out-of-bounds data is returned.
**Q2**: Batch endpoints filter out others' IDs.
**A2**: Test whether the filtering is thorough: pass a mixed array of "my ID + others' IDs" and see if only part is filtered; pass nested/encoding-deformed IDs to bypass the filter; use range queries (startId-endId) instead of explicit enumeration. Filter logic often has gaps for "mixed input" and "abnormal formats."
**Q3**: The export endpoint only exports my own data.
**A3**: Test whether the export's filter conditions are injectable: can filter/query/sort parameters be injected to disable the WHERE condition (logic injection or SQL injection), or can the export template/field selection specify out-of-bounds fields. Export endpoints often sit atop a controllable query construction — a compound point of injection + privilege escalation.
**Q4**: Export is secure, but I want to amplify an existing small privilege escalation.
**A4**: Use batch endpoints to amplify a single-point privilege escalation: if there's an IDOR that can read a single record out of bounds, find whether a batch version can pull the full dataset at once, turning "read one at a time" into "dump the whole database at once." Batch endpoints are the amplifier of privilege escalation impact.
**Q5**: No usable batch entry point — the batch surface is a dead end.
**A5**: Pivot to the implicit batch surface of "pagination/search": does the search endpoint return the whole database when passed a wildcard/empty keyword, can the pagination limit be set oversized, does the aggregate statistics endpoint leak the existence of hidden data (count leakage). When explicit export is closed, search and pagination are often disguised batch leak channels.

### Account Preemption and Identity Conflicts in the Registration Flow
**Q1**: I want to find logic flaws in the registration step. What angles are there?
**A1**: The core question is the robustness of the unique determination. Test: register with the victim's email/phone — does the system reject, overwrite, or merge? Can you bypass uniqueness with case/whitespace/Unicode homoglyphs/aliases (user+x@) to register "visually identical but actually different" accounts and cause confusion. Registration identity uniqueness is the foundation of account security.
**Q2**: Email uniqueness validation is strict.
**A2**: Pivot to "pre-registration preemption": before the victim first logs in via OAuth/SSO, manually register a local account with their email and set a password. When the victim later OAuth-logs in, if it's merged into my account, that's takeover. Attack the ownership attribution caused by "account creation order."
**Q3**: I want to test whether attributes can be set out of bounds during registration.
**A3**: Capture the registration request and try injecting extra fields: role=admin, isVerified=true, tenantId=someone else's, balance=999, referrer to farm rebates. If the backend uses mass-assignment to map the request body directly to the user object, registration is privilege escalation. Passing extra fields is a zero-cost probe.
**Q4**: Registration fields are strictly whitelisted.
**A4**: Pivot to the "initial state" flaw after registration: does a new account inherit certain permissions by default, does an invited registration inherit the inviter's permissions, do trial/free accounts and paid accounts differ only by a tamperable flag. Attack the permission-granting logic at "account initialization."
**Q5**: Registration is clean overall.
**A5**: Pivot to the "resource consumption/enumeration" side effects of registration: can the registration endpoint be used to enumerate existing users (error differences leak "this email is already registered"), can it be abused to bomb verification SMS/emails, can it be used for bulk registration to farm resources. When registration can't directly escalate privileges, it's at least an entry point for user enumeration and abuse, providing intel for follow-up attacks.

### Phone/Email Rebinding and Contact-Method Hijacking
**Q1**: The system allows rebinding phone/email and I suspect account takeover here. How do I test?
**A1**: Break down the verification requirements of the rebinding flow. Secure rebinding requires "verify the old contact + verify the new contact." Test: does rebinding only verify the new and not the old (then whoever logs in can change it to their own), can the target user ID in the rebinding request be changed out of bounds to someone else's. Missing old verification + controllable target = takeover.
**Q2**: Rebinding requires verifying the new phone's CAPTCHA.
**A2**: Then is the CAPTCHA bound to "the new phone" or "the rebinding action"? Test: I first send a CAPTCHA to my own phone and pass verification, then at final submission change the "new phone number" parameter to a number the victim doesn't know, or change userId to the victim. Whether the verification and the finally written data are consistency-checked is the key to rebinding flaws.
**Q3**: Parameter binding is strict and the target can't be changed.
**A3**: Pivot to race conditions/timing: between the "verify" and "take effect" steps of rebinding, can a concurrent insertion decouple the verified old number from the written new number. Or after "initiating rebinding" without completing it for a long time, is the account in an exploitable intermediate state. Attack the atomicity of the rebinding state machine.
**Q4**: I want to use rebinding in reverse for denial of service or squatting.
**A4**: Test whether rebinding can "preempt" a contact method someone else is using: change my account's phone to the victim's phone — if it succeeds and the system enforces "one phone can only bind one account," it may kick out the victim's binding, making them unable to log in/reset. The "release old binding" logic of rebinding can be weaponized.
**Q5**: The rebinding mechanism is solid and takeover is a dead end.
**A5**: Pivot to the downstream impact triggered by rebinding: does rebinding improperly invalidate old sessions (if old sessions remain valid, I changed someone's binding and they're still online), is the rebinding notification sent to the old contact (if not, the victim is unaware). Even without takeover, the "notification and session handling flaws" of rebinding are reportable security issues. Shift the goal from takeover to auditing flaws.

### Privilege Escalation from Permission Caching/Response Caching (Cache Poisoning/Data Crossover)
**Q1**: The target has a CDN/cache layer and I suspect caching causes privilege escalation. How do I approach it?
**A1**: The core question is "will a user's private response be cached and served to others." Test: does the private authenticated page's response header incorrectly allow caching in Cache-Control (public/no no-store). If private data is cached by the CDN, different users hitting the same cache = data crossover. Look at the response cache headers first.
**Q2**: How do I trigger someone else's private response to be cached?
**A2**: Cache key analysis: the cache keys on URL (+ some headers) but the response contains user-private data. If you can make a static-looking URL (e.g. `/profile.css?x=1`) return dynamic private content, or exploit header differences not included in the cache key (cache poisoning), you can poison it. Find the mismatch between "cache key" and "variables the response content depends on."
**Q3**: The cache key includes the user identifier, so no crossover.
**A3**: Pivot to Web Cache Deception: access `/account/profile/nonexistent.jpg` — if the server returns the account page and the CDN caches it due to the `.jpg` suffix, the next attacker visiting that URL can read the victim's data. Attack the mismatch between "URL suffix determines caching" and "the path actually returns dynamic content."
**Q4**: Cache deception is also defended against.
**A4**: Pivot to cache poisoning for other impacts: pollute the cache via unkeyed headers, inject XSS/redirects, and make all users visiting that URL fall victim. Now the goal shifts from "privilege escalation to read data" to "cache-amplified client-side attacks." The same cache flaw can hit different impact surfaces.
**Q5**: The cache layer is configured rigorously.
**A5**: Pivot to in-application caching: many privilege-escalation crossovers aren't in the CDN but in application-layer caches (Redis/local cache) whose key omits the user dimension — B's request after A's hits A's cache. Test method: have A and B rapidly alternate requests to the same endpoint and see if B occasionally gets A's data. Shift the cache attack surface from the edge CDN to the backend cache layer.
### Numeric Boundaries and Symbol Abuse (Negative Numbers, Overflow, Precision)
**Q1**: For any business involving quantities/amounts/quotas, I want to systematically test boundaries—what are the must-test values?
**A1**: Build a boundary dictionary and feed each one in: 0, negative numbers, extreme values (beyond int32/int64), decimals (passing floats to integer fields), overly long numbers, scientific notation, null/empty. Run every numeric parameter through it. Logic flaws are highly concentrated in "input domains the programmer didn't consider." This is a mandatory move in logic testing.
**Q2**: In which scenarios are negative numbers most likely to cause problems?
**A2**: Anywhere there's "quantity × unit price," "balance ± change," or "quota deduction": negative quantity → negative total → refund/extra money; negative transfer → reverse-deduct from the other party and credit yourself; negative top-up. Find the points where multiplication and subtraction involve controllable values—the minus sign is your crowbar.
**Q3**: Negative numbers are blocked (validation > 0).
**A3**: Switch to integer overflow: pass an extreme value close to the type's upper limit so that `a + b` or `a × b` overflows and wraps to a negative or small value, bypassing the `> 0` check. Exploitable when validation happens before the overflow but use happens after. Also try "extreme quantity" causing downstream calculation anomalies.
**Q4**: I want to exploit floating-point precision.
**A4**: If a financial/points system stores money as floats, test rounding arbitrage: repeatedly make small transactions that produce 0.5-cent rounding to accumulate profit, or use excessive decimal places so truncation introduces bias. Precision issues can be amplified into real gains when there's "high-frequency small amounts + fixed rounding direction."
**Q5**: Numeric validation is very complete.
**A5**: Shift from "the number itself" to "the semantics of the number": resubmit the same operation repeatedly (quantity of 1 but replayed N times = disguised over-quantity), accumulate across interfaces to bypass per-interface limits, use different units/currencies to create conversion flaws. When single-value boundaries are sealed, move to the orthogonal surface of "multi-time/multi-dimensional accumulation."

### After Finding One IDOR, How to Judge the Whole System's Authorization-Bypass Pattern
**Q1**: I confirmed an IDOR on one endpoint—how do I expand it into a judgment about the whole system?
**A1**: One IDOR is a signal of an "authorization architecture flaw," not an isolated bug. Immediately assume "object-level authorization is entirely missing in this system," then verify systematically: list all endpoints with object IDs and test each. The criterion is the vulnerability's "root cause"—if the root cause is "fetching by ID without checking ownership," then all endpoints with the same architecture may be affected.
**Q2**: Some endpoints are affected, some aren't—what's the pattern?
**A2**: Analyze the commonalities of affected endpoints: endpoints from the same dev team/same framework/same period/going through the same data-access layer tend to be affected or unaffected together. Find the "authorization fault line"—usually the boundary between old and new modules, a microservice boundary, or a route that bypasses the unified auth middleware. Patterns are more efficient than testing one by one by luck.
**Q3**: How do I verify at scale quickly without manual testing each one?
**A3**: Automate with the dual-account comparison method: record all legitimate traffic of account A, then replay those requests with account B's session—any endpoint where B's replay returns A's data is an authorization bypass. This "session-swap replay" can sweep the whole site's IDORs in one pass.
**Q4**: Won't this miss endpoints that require specific preconditions?
**A4**: Yes. Endpoints with state dependencies (need an object created first) will fail on replay. Supplement: for these, have A and B each create objects, then cross-access each other's object IDs. Don't misjudge "replay failed" as "no vulnerability"—distinguish "truly secure" from "merely state-unsatisfied."
**Q5**: After large-scale testing, only a scattered few points are affected.
**A5**: This means the system has unified authorization but with individual gaps. Shift to the "most recently changed/most peripheral" endpoints: newly launched features, canary endpoints, internal/ops endpoints, third-party integration callbacks. Flaws in a unified auth system always live at the edges "that didn't get onboarded in time." Redirect firepower from the main flow to the system's scraps.

### General Guide to Orthogonal Pivoting When Authorization Testing Stalls
**Q1**: I've tried every authorization bypass I can think of on a target and all failed—how do I decide the next step?
**A1**: First review "am I just repeatedly trying on one dimension." Authorization has multiple orthogonal axes: identity dimension (horizontal/vertical), object dimension (different resource types), operation dimension (read/write/delete), entry dimension (different endpoints/versions/protocols), state dimension (different process stages). Check which axes are uncovered rather than adding force to tried axes.
**Q2**: Feels like I've tried every axis.
**A2**: Switch to the "trust boundary" perspective: where does the system make "trust assumptions"? Trusting the frontend, trusting intranet headers, trusting third-party callbacks, trusting already-validated old data, trusting same-tenant. Re-examine each trust assumption as an attack point. Logic flaws are essentially "wrong trust"—finding trust is more fundamental than finding parameters.
**Q3**: Still no breakthrough.
**A3**: Switch to intelligence-driven: search for known logic flaws and default-config issues in the frameworks/components/SaaS products the target uses. Many business systems are built on mature products whose inherent authorization patterns (default permissions, sample configs, known CVEs) hit faster than blind testing. Move from "blind testing" to "targeting the known surface."
**Q4**: No matching intelligence either.
**A4**: Completely switch attack category. Business logic/authorization is just one branch of the web attack surface—if this line is exhausted, pivot laterally to injection (SQLi/SSTI/command injection), server-side request (SSRF/XXE), authentication, or infrastructure (component vulns/misconfig). A red teamer shouldn't grind on one category; switching categories in time is core discipline.
**Q5**: The entire web surface is hard.
**A5**: Pivot to the attack surface itself: redo asset mapping to find new entries—subdomains, sibling sites, direct-connect services outside the API gateway, mobile/mini-program-only endpoints, supply chain (third-party JS/dependencies). When the known attack surface is all hard, expanding the attack surface is more valuable than deep-diving a single point. Pivot to "finding new doors" rather than continuing to smash old walls.

### Self-Approval and Process Authorization Bypass in Approval/Workflow
**Q1**: The target has an approval flow (reimbursement/publishing/permission requests), and I want to find logic flaws—where to start?
**A1**: First clarify the role isolation between "applicant" and "approver." Core test points: can the applicant become their own approver (self-approval), can they call the approval endpoint out of turn to approve their own request, can they tamper with the "approver" field in the request to point to a controllable account. Failure of role separation is the number-one workflow vulnerability.
**Q2**: The approver is auto-assigned by the system per rules and can't be changed.
**A2**: Test the approval endpoint's authorization: directly call the "approve" action as the applicant and see if it only checks login and not "are you the designated approver." Workflows often implement permissions at the UI layer—only showing the approve button to the approver, but anyone can call the endpoint. Attack the endpoint, not the interface.
**Q3**: The approval endpoint validates the approver's identity.
**A3**: Switch to "post-approval tampering": after the request passes, can you modify its content so that "what was approved" and "what's actually executed" diverge (approved A's reimbursement of 100, changed to 10000 at execution). Are the fields locked by approval truly locked. Attack the data consistency between approval and execution.
**Q4**: I want to bypass approval and go straight to the terminal state.
**A4**: Find "approval-free branches": emergency channels, admin proxy submission, bulk import, API direct-connect—do they skip approval. Or make the request amount/level fall just under the "no-approval threshold," splitting a large request into multiple small approval-free ones. Attack the boundary of approval trigger conditions.
**Q5**: The approval flow is tight, no branches.
**A5**: Pivot to the approval's "withdraw/reopen" logic: can an approved request be withdrawn, re-edited, and then automatically reuse the old approval; can a rejected request be quietly changed back and reuse prior partial approvals; in multi-level approval, after the earlier level passes, can the later level approve based on tampered data. Move from "bypassing approval" to the orthogonal surface of "reversibility of approval state and data decoupling."

### Time/Validity-Period-Related Business Logic Flaws
**Q1**: The target involves validity periods (coupons, membership, tokens, limited-time events), and I want to find time-dimension flaws—what's the approach?
**A1**: Find "who determines the time." If the client can pass time parameters (order time, event timestamp) or relies on the client clock, just change them. If the server determines it, test boundaries: the exact moment of expiry, timezone differences, whether validity calculation has leap/month-end errors. The trust source and boundary of time is the entry point.
**Q2**: Time is determined server-side.
**A2**: Switch to "early-run/delay": can a limited-time event be joined early via a direct-connect endpoint before it starts (frontend not opened but endpoint ready), can it be joined after it ends using a still-valid old credential, can reservations/flash sales bypass the time window. Attack the time gap between "event state" and "endpoint availability."
**Q3**: I want to use the validity period to extend a resource's life.
**A3**: Test whether the validity period can be unexpectedly extended: can an operated object refresh its expiry (renew on each access → never expires), can a trial period be re-triggered via reset/rebind, does a token immediately become invalid after a limited-time permission is revoked. Attack whether the "expiry" action is reliably executed.
**Q4**: The validity mechanism is strict.
**A4**: Switch to race conditions and time windows: concurrent use within the window between expiry check and use (concurrently redeem an about-to-expire coupon multiple times at the moment of invalidation). Atomicity flaws at time boundaries. Also test whether server time can be indirectly influenced.
**Q5**: The time logic is overall hard.
**A5**: Pivot to "time-related info leak/enumeration": determine whether a resource exists based on response-time differences (timing side channel), whether token generation uses a predictable timestamp as seed (predictable → forgeable), whether validity calculation leaks server time for other attacks. When time can't be directly exploited, treat it as a side-channel intelligence source.

### Authorization Bypass and Injection Triggered by Search/Filter/Sort Parameters
**Q1**: The target has powerful search/filter functionality—what problems can I find here?
**A1**: The danger of search endpoints is "user-controllable query conditions directly constructing backend queries." First test authorization bypass: can the filter parameter be cleared/tampered to disable the default "self-only" filter, can you match objects you shouldn't see via search (permission filtering at the app layer rather than the query layer). Search often bypasses object-level authorization.
**Q2**: Search results are permission-filtered.
**A2**: Test whether filtering happens "before the query" or "after the results." If the query pulls everything and then filters for display at the app layer, you may exploit: pagination/count inconsistency (total leaks the number of hidden records), sort parameters leaking hidden records' field values via sort position, aggregate stats including unauthorized data. The post-filter pattern leaks "existence" and "aggregate values."
**Q3**: I want to test search parameter injection.
**A3**: Search is a high-incidence injection point: keywords into SQL (SQLi), into NoSQL queries (NoSQL injection, e.g. passing an object `{"$ne":null}`), into Elasticsearch/Lucene queries (query-syntax injection for unauthorized retrieval), into ORM's controllable field names/sort fields (sort=secret_column leaks fields). Test one by one which query engine the parameters land in.
**Q4**: The sort/field-selection parameters are controllable.
**A4**: Focus on controllable "column names/field names": if sort, fields, orderBy, groupBy parameters are directly concatenated into the query, you can specify unauthorized fields to leak via sort, or reference nonexistent fields to trigger errors leaking table structure. Field-name injection is easier to bypass WAF than value injection (no typical attack signatures).
**Q5**: The search endpoint is strictly protected.
**A5**: Pivot to search's "resource consumption and suggestion" surface: wildcard/regex search triggering ReDoS or slow-query DoS, autocomplete/suggestion endpoints leaking fragments of others' data, whether search history/hot words leak other users' input. When search can't directly bypass authorization or inject, its suggestion and performance characteristics remain an exploitable orthogonal surface.

### Finding Logic Flaws from the "Legitimate Feature Abuse" Angle
**Q1**: The system is well-protected with no obvious bugs, but I want to find problems from a "feature abuse" angle—how to think?
**A1**: Change your mindset: don't look for "program errors," look for "design used for unintended purposes." List all normal features, and for each ask: what if I use it far beyond the design intent? Share feature → unlimited sharing bypasses payment; export → repeated exports hammer traffic; notification → bombing; trial → unlimited renewal. Abuse isn't a bug but a design flaw.
**Q2**: Concretely, how do I "weaponize" a feature?
**A2**: Find the feature's "external side effects" as leverage: any feature that triggers "sending a message/request to a third party" (invites, notifications, webhooks, password-reset emails) can be abused for bombing or as an SSRF relay. Any feature that "consumes the other party's resources" can do DoS. Point the feature's side effects at the attack target.
**Q3**: I want to find "using feature A to achieve the effect that feature B is forbidden from."
**A3**: Find "permission inconsistency" between features: directly editing a profile requires review, but editing via "import/sync/restore backup" doesn't; direct privilege escalation is forbidden, but indirect escalation via "copy role/clone account/apply template" works. When an operation has multiple implementation paths with inconsistent permission checks, use the weak path to achieve the strong effect.
**Q4**: The features are all well-behaved with no obvious abuse surface.
**A4**: Switch to "combinatorial abuse": each feature is normal alone, but feeding feature A's output into feature B produces unintended results. For example, use the public share feature to generate a link, then use another feature to elevate that link's permission. Logic flaws often live in the cracks of "feature orchestration," not within a single feature.
**Q5**: Combinations don't yield anything either.
**A5**: Pivot to "economic flaws in business rules": analyze the system's value flows (money, points, quota, reputation) and look for "positive feedback loops" or "arbitrage paths"—where a combined operation's output > input. Such flaws violate no technical rule yet harm the business. When the technical surface is seamless, find the imbalance from the business economic model.

### Trust-Boundary Authorization Bypass in Microservices/Internal Endpoints
**Q1**: The target is a microservice architecture, and I suspect inter-service trust can be exploited—how to find it?
**A1**: Find "internal-facing trust markers": inter-service calls often rely on intranet IP, specific headers (X-Internal, X-User-Id, X-Forwarded-For), or shared secrets to trust each other, assuming these can't be forged externally. Test: inject these internal headers into external requests and see if the edge service passes them through and the internal service blindly trusts them. Forging internal identity is the core of microservice authorization bypass.
**Q2**: The gateway strips internally-passed headers from outside.
**A2**: Find direct-connect entries that bypass the gateway: are internal services exposing ports, management interfaces, health-check/debug endpoints, or can you initiate requests from inside via SSRF (with forged headers). Gateway stripping only protects "traffic through the gateway"—find paths that don't go through it. SSRF + internal trust is a perfect match.
**Q3**: I want to use X-Forwarded-For and similar headers to forge the source.
**A3**: Test whether the system uses XFF/source IP for authorization decisions (intranet IP exempt from auth, specific IP gets admin). Forge XFF/X-Real-IP as an intranet address or whitelisted IP. Many systems treat "intranet as trusted," and the IP in the header is client-controllable. IP trust is a common misconception.
**Q4**: Header forgery is all filtered.
**A4**: Switch to inter-service auth credentials: if services authenticate each other with fixed tokens/mTLS/JWT, are these credentials leaked (config files, logs, frontend, code repos), predictable, or never rotated on expiry. Obtaining inter-service credentials equals getting an "internal identity" pass.
**Q5**: Inter-service auth is strict.
**A5**: Pivot to the service mesh's "data plane vs control plane" and message queues: when services communicate via MQ/event bus, can you directly publish forged messages to trigger downstream operations (bypassing entry authorization), can you subscribe to event streams you shouldn't receive to leak data. When the trust boundary of synchronous calls is hard, pivot to the async message channel—a commonly overlooked orthogonal surface.
### Privilege Escalation to Sensitive Operations: From Data-Level IDOR to System-Level Impact
**Q1**: I have stable unauthorized read/write capability — how do I assess and escalate to "system-level" impact?
**A1**: Inventory the "high-value operations" the IDOR can reach: can you trigger command-execution-type features (script import, task execution, config updates), can you modify system configuration (SMTP, callback URLs, integration keys), can you perform other users' high-privilege actions. Look for the functions that lead from "data CRUD" to "code execution / configuration control". Logic flaws are the entry ticket; system impact is the endgame.
**Q2**: The IDOR lets me change config — how do I turn that into RCE or deeper intrusion?
**A2**: Look for "config-as-code" points: controllable templates (SSTI), controllable callback/webhook URLs (SSRF → internal network), controllable file paths (writing to dangerous locations), controllable script/formula fields, connection strings in integration config (changing DB/LDAP targets). Config items are often the channel that bypasses input validation and reaches the underlying layer directly.
**Q3**: The IDOR lets me set a webhook/URL — I want to break into the internal network.
**A3**: Use the controllable URL for SSRF: point it at internal services, cloud metadata endpoints (to grab temporary credentials), internal admin interfaces. An outbound-request feature set via IDOR is the bridge from the application layer into the infrastructure layer. The criterion is whether the URL is actually requested server-side and whether you can receive internal responses or callbacks.
**Q4**: The system validates config-type operations strictly — can't escalate.
**A4**: Pivot laterally instead of vertically: use the IDOR capability to take over more/higher-privileged accounts (find admin account data, change their bindings), then use the admin identity to gain system operation rights. When "vertical privilege escalation" is blocked, "lateral to a high-privilege user" then vertical is often smoother.
**Q5**: Can't reach high-privilege accounts — system impact has hit its ceiling.
**A5**: Recalibrate the objective and stop-loss. If the IDOR can only stay at the data layer, assess whether the severity of what you already have (large-scale PII/funds/business data) meets the delivery bar. Red team value is "the maximum provable impact", not "must get a shell". If data-layer impact is sufficient, solidify the evidence and deliver; if not, pivot to a completely different initial entry point and hunt for a vertical path again.

### Session Management Flaws: Fixation, Concurrency and Improper Invalidation
**Q1**: I want to find account security issues in the session itself — what do I look at first?
**A1**: Grab the session identifier changes before and after login. Core test points: is the session id regenerated after login (unchanged = session fixation risk, where the attacker presets a sid and shares the session after the victim logs in), is the session bound to IP/UA, is the old session invalidated server-side after logout (deleting the cookie on the frontend alone doesn't count). The three stages of a session — "generation, binding, destruction" — each have their own pitfalls.
**Q2**: The session does change after login, so fixation doesn't hold.
**A2**: Pivot to concurrent sessions and invalidation policy: are old sessions on other devices kicked after a password change/rebinding, can the same account be online on unlimited devices, do active sessions of banned/demoted users take effect immediately. Many systems "change permissions but old sessions keep running" — this is the flaw of privilege revocation failing to take effect.
**Q3**: I want to exploit a leaked session token.
**A3**: If you obtain someone else's session token via XSS/logs/referer/an earlier IDOR, just inject it into the cookie and reuse it to take over — provided the session isn't bound to a device fingerprint. Test the token's scope: whether it's HttpOnly (prevents XSS reading), whether it's Secure, the SameSite setting. The protection attributes of the session credential determine whether it can be stolen and reused.
**Q4**: The session is bound to device/IP and reuse is rejected.
**A4**: Test how strict the binding is: is the IP binding exact to the IP or only to the /24 subnet (same subnet can bypass), can the UA binding be forged/copied, can the fingerprint be extracted from the victim's environment and replayed. Bindings are often implemented loosely — copying the victim's environment characteristics is enough to bypass.
**Q5**: The session mechanism is solid overall.
**A5**: Pivot to "remember me"/long-lived credentials: remember-me tokens, API keys, refresh tokens often have looser strength and invalidation policies than the main session — predictable, long-lived, not invalidated on logout, unrevocable after leakage. When short sessions are hard, long-lived credentials are the softer alternative takeover path.

### CSRF and Triggering State-Changing Operations via IDOR
**Q1**: I want to test whether a victim can be made to "passively" perform an unauthorized operation (CSRF) — what do I determine first?
**A1**: Find operations that "change state and rely solely on cookie authentication": change password, rebind, transfer funds, add admin, change config. The criterion: does the request require an unpredictable CSRF token/custom header, or can it be executed with only the cookie the browser automatically attaches. Cookie alone = CSRF is feasible. Start with high-value state-changing operations.
**Q2**: The request carries a CSRF token, so direct forgery fails.
**A2**: Test the token's robustness: is the token actually validated (does removing/blanking it let the request through), is it bound to the user (does my token work against a victim), is it predictable/globally fixed, are GET requests also accepted thereby bypassing it. Many systems that "have a token" have validation that is effectively useless.
**Q3**: Token validation is strict.
**A3**: Pivot to SameSite and method bypass: if the cookie's SameSite is Lax, GET-type cross-site requests still carry the cookie — find state changes that can be triggered with GET; if it's None, it's fully cross-site capable. Also test Content-Type bypass (send JSON as text/plain to bypass preflight) and subdomain trust (send same-site requests from a controllable subdomain).
**Q4**: I want to combine CSRF with IDOR rather than plain CSRF.
**A4**: CSRF + logic flaw combo: use CSRF to make the victim (especially an admin) trigger an operation "executed with their privileges" — lure the admin into clicking a link that automatically adds me as admin, or triggers an operation containing my controllable parameters. CSRF is a delivery mechanism that "borrows the victim's privileges"; combined with IDOR the effect doubles.
**Q5**: Modern browsers default to SameSite=Lax, so the CSRF surface is narrow.
**A5**: Pivot to CSRF's close relatives — if the frontend is an SPA and stores tokens in localStorage, CSRF is inherently dead, so switch to XSS to steal tokens. Or pivot to clickjacking (if there's no X-Frame-Options, use an iframe to trick clicks on sensitive operations). When classic CSRF is sealed off by SameSite, move the "lure the victim into acting" idea to orthogonal means like XSS or UI-redress hijacking.
