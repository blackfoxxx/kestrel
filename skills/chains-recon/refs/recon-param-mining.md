# Information Gathering · Hidden Parameters & Unauthorized Endpoint Discovery

### For feature-sparse pages, first judge "is anything hidden here" before deciding how much to invest
**Q1**: A certain page on target X has only one or two visible parameters and looks like it has no attack surface at all — should I just give up or keep digging?
**A1**: Don't leave in a hurry. Few visible parameters doesn't mean the backend won't accept more. Do three low-cost things first: capture one full request and see whether the backend echoes back fields you didn't submit, check whether the response contains "missing param"-style errors, and look at the page's JS for key names that appear there but aren't carried in the request. If any of these hits, hidden parameters exist and are worth digging into.
**Q2**: How do I confirm "does the backend accept this key" at minimal cost?
**A2**: Controlled experiment. Send a baseline request and record response length/status code/latency, then add a key that is very likely meaningless (e.g. `zzz_probe=1`) and compare whether any dimension changes. If nothing changes, try another candidate key name; a change is a signal.
**Q3**: The backend shows "no change" for every key — does that really mean there are no hidden parameters?
**A3**: Not necessarily. Some frameworks silently swallow unknown parameters. In that case, change the criterion: don't look at "does it error" but at "does it change business behavior" — for example, add semantic keys like `debug`, `admin`, `format`, and observe differences in response content rather than length.
**Q4**: What if this purely guesswork path dead-ends?
**A4**: Switch to an orthogonal dimension — stop black-box guessing of keys and move to "source-driven": go into JS files, historical snapshots, and mobile app packages to fish out parameter names that really existed, replacing unfounded dictionary brute force with evidence-based targeted verification.
**Q5**: What's the convergence line for judging "worth continuing"?
**A5**: If targeted sources (JS/history) also yield no unused keys and none of the semantic guesses hit, then the expected value of hidden parameters on that page is low — record it and move to the next endpoint; don't burn sunk cost on it.

### Where the hidden-parameter dictionary should come from, instead of blindly running generic wordlists
**Q1**: To brute force hidden parameters, should I just use the tool's built-in big dictionary or pick the source first?
**A1**: Pick the source first. Generic big dictionaries have low hit rates and easily trigger WAFs. Priority should be: JS extracted from this site > historical snapshot (archive site) parameters > known parameter sets for the same framework/CMS > generic dictionary as fallback. The first three are evidence that "this target really used them."
**Q2**: How do I quickly build a targeted dictionary from this site?
**A2**: Crawl all JS and HTML across the site, use regex to extract `?key=`, `data-*`, form names, JSON keys, and string keys in function calls; after deduplication you have a high-hit candidate set. This fits the target better than any external dictionary.
**Q3**: Why are archive/historical sources valuable?
**A3**: Old versions often expose parameters later hidden by the frontend but still supported by the backend (e.g. old `uid`, `callback`, `redirect`). Backends rarely delete logic for compatibility, so historical parameters often still work.
**Q4**: After exhausting the targeted dictionary I still want to expand — how do I use a generic dictionary without crashing?
**A4**: Run in batches + rate-limit + layer by semantics (first run a few dozen high-value keys like debug/permission-related, then the big table), rather than ten thousand concurrent at once — this lowers WAF risk and lets you hit high-value results first.
**Q5**: What if all dictionaries are exhausted with zero hits?
**A5**: Switch dimensions — from "parameter name dimension" to "HTTP method/path/Header dimension." Hidden capability isn't necessarily triggered by parameters; it may hide in another method, another unlinked path, or some magic Header.

### Mining endpoints and parameters from JS is the main battlefield
**Q1**: The target is a heavy-frontend SPA with few links on the page itself — where are all the APIs?
**A1**: All in JS. Pull down every `.js` (including webpack chunks and map files) and extract path fragments, API bases, and parameter keys from string constants. An SPA's backend contract is almost entirely written into the build artifacts.
**Q2**: Chunk files are obfuscated and minified — how do I efficiently fish them out?
**A2**: Don't read the logic, just fish for evidence: regex for strings near `/api/`, `/v\d/`, `http(s)://`, `fetch(`, `axios`, `.get(`/`.post(`. If there's a sourcemap, restore it — you can directly see original paths and parameter naming.
**Q3**: I've fished out a pile of paths but don't know which are "unauthorized and attackable"?
**A3**: Classify: paths with `admin/internal/manage/debug` semantics first; then look at which APIs the frontend only calls after login — access them directly unauthenticated; if they return data, that's an unauthorized flaw.
**Q4**: What other easily overlooked high-value info hides in JS?
**A4**: Hardcoded third-party keys, internal service domains, feature flag key names, and "permission checks done in the frontend" (the frontend hides a button with an if, but the API still exists). Frontend auth = no auth; call the backend API directly.
**Q5**: JS fully extracted but all APIs are strongly authenticated and won't budge — how to switch?
**A5**: Switch to the orthogonal "version and environment" dimension — for the same API, find old implementations under `v1`/`beta`/`test.` subdomains, or find same-named APIs exposed by mobile/internal gateways; new versions added auth, old versions often didn't.

### Where to turn when parameter brute force is blocked by a WAF
**Q1**: Halfway through running the parameter dictionary, mass 403s/rate limiting start — judged as WAF intervention. What now?
**A1**: First confirm whether it's WAF or application rate limiting: does switching to a clean IP/changing UA restore it? If it's WAF, don't keep colliding — change "high-concurrency blind brute force" to "low-speed targeted verification" of a few high-value keys.
**Q2**: Still blocked after slowing down — is it content signature or frequency signature?
**A2**: Binary-search it: send a single benign key and see if it passes (rules out frequency), then gradually add suspected malicious keys. If a certain class of key names is always blocked, it's a content signature; if any key sent fast gets blocked, it's frequency. The playbook differs after distinguishing them.
**Q3**: How to bypass content-signature blocking?
**A3**: Change where the parameter is delivered (query→body→JSON→multipart), change encoding (URL encoding/case/parameter pollution), or use legitimate business parameters as a carrier. The goal is to keep the key-value out of the WAF's sensitive regexes.
**Q4**: How to bypass frequency signatures?
**A4**: Lengthen intervals, spread source IPs (proxy pool), reuse the same connection to reduce handshake fingerprints, and change "one request per key" to stuffing multiple keys into one request for batch probing.
**Q5**: Can't bypass any of it and the WAF is too hard — how to fully pivot?
**A5**: Switch attack surface — abandon this heavily protected web entry point and move to thinner-protected assets: API subdomains, old versions, mobile gateways, partner callback interfaces. The same backend logic often has multiple entry points with uneven protection.

### How to judge whether a hidden parameter is "really consumed by the backend"
**Q1**: I added a candidate parameter and the response seems to have changed but also seems not to — how do I confirm it's used by the backend?
**A1**: Establish a multi-dimensional baseline: length, status code, response time, key fields, error text. Compare each one; only when any dimension changes stably and reproducibly with that parameter does it count as "consumed." A one-off difference doesn't count.
**Q2**: Response length fluctuates a lot and the length criterion fails — what then?
**A2**: Switch to more stable criteria: timing side channel (a parameter triggering extra queries slows things down), error keywords (type mismatch triggers an exception), or boolean probing (give a valid value vs an invalid value and look at the two-state difference).
**Q3**: How to distinguish "the parameter was parsed" from "the parameter triggered sensitive logic"?
**A3**: Verify in stages. First prove it's parsed (changing the value has a reaction), then probe semantics: does it affect permissions (change id for privilege escalation), does it get stored/reflected (XSS/injection), does it initiate requests (SSRF), does it read files (path). Each stage corresponds to different follow-up attacks.
**Q4**: The parameter is consumed but I can't find a harm surface — what now?
**A4**: Record it for the file, and do parameter combination probing — a single parameter is harmless, but combined with another parameter (e.g. `format`+`file`, `debug`+`user`) it may unlock a hidden branch. Don't conclude from a single point.
**Q5**: Confirmed harmless and combinations are also harmless — this line is exhausted, how to switch?
**A5**: Switch to other parameters/endpoints. Shift the "deep-dive single parameter" budget to "breadth-scan endpoints," repeating this criterion across more APIs — higher probability.

### Unauthorized endpoints: try changing the HTTP method first
**Q1**: An API's GET requires login/returns empty, and I suspect it has more capability — what's the first thing to try?
**A1**: Change the method. For the same path try POST/PUT/PATCH/DELETE/OPTIONS. Many backends only put auth on GET or only implement read; changing the method may hit an unprotected write operation or a different handler.
**Q2**: What's the use of OPTIONS returning an Allow header?
**A2**: It directly tells you which methods the path supports, saving blind trial. If Allow includes PUT/DELETE that the frontend never uses, these "hidden methods" are prime unauthorized candidates.
**Q3**: All methods tried and all 405/401 — how to go further?
**A3**: Try method override: add `X-HTTP-Method-Override: PUT` or `_method=PUT`; some frameworks/gateways re-dispatch based on these, bypassing ACLs that only target the real verb.
**Q4**: Changing the method returns a different error (e.g. 500) — what does that mean?
**A4**: It means you hit a different code path and weren't stopped by front-line auth. A 500 often exposes stack info/framework/parameter requirements — use the error details to infer what parameters that handler needs.
**Q5**: All methods/overrides blocked by unified auth — how to switch?
**A5**: Switch to the Header/path bypass dimension — auth may be based on path prefix or gateway rules; try path normalization, case changes, adding suffixes, or `X-Original-URL`/`X-Rewrite-URL` to make the front proxy and backend disagree on path interpretation.

### Unauthorized: go straight for admin and documentation paths
**Q1**: To quickly judge whether exposed admin/documentation APIs exist, which paths to hit first?
**A1**: Hit a batch of high-value fixed paths: `/admin`, `/swagger-ui`, `/v2/api-docs`, `/actuator`, `/graphql`, `/.git`, `/metrics`, `/debug`. Hitting one may pry open a large surface.
**Q2**: Most of these paths are 404 — really absent or hidden?
**A2**: Don't just trust 404. Try case variations, adding a slash, changing version numbers (`/v3/api-docs`), trying gateway prefixes (`/api/swagger`). Also observe the 404 page itself: a custom 404 vs a framework default 404 exposes the tech stack and guides the next batch of paths.
**Q3**: Found swagger but opening it requires auth — what now?
**A3**: Go straight for the underlying JSON (`/v2/api-docs`, `/openapi.json`) — the UI has auth but the spec endpoint is often forgotten. Getting the spec equals getting the full API and parameter list.
**Q4**: The admin path returns 200 but it's a login page — does that count as a gain?
**A4**: Half a gain. Record the framework/version to find default credentials and known unauthorized routes; also check whether that admin's static resources and APIs can be accessed directly bypassing the login page (frontend login walls often don't block backend APIs).
**Q5**: Common paths all empty and no admin leakage — how to switch?
**A5**: Switch to "evidence-driven path discovery" — extract real routes from JS, sourcemaps, historical snapshots, and error stacks, rather than continuing to blindly hit generic dictionaries. Target-custom paths can only be mined from the target's own evidence.

### After getting Swagger/OpenAPI, how to squeeze it dry
**Q1**: I have the full OpenAPI spec — how do I exploit it systematically instead of clicking around randomly?
**A1**: Treat the spec as a map. First enumerate all path+method, marking: APIs with no security field (possibly unauthorized), APIs with write operations, those whose parameters have id/path/url/file semantics (IDOR/SSRF/file), and those named internal/admin. Verify one by one in order of harm.
**Q2**: The spec says auth is required, but I want to verify whether it's really enforced?
**A2**: Don't trust docs, trust testing. Hit APIs marked with security directly without a token — many are "docs say required, code doesn't check." The spec is only a declaration; auth truth must be verified by request.
**Q3**: How do parameter types/enum values in the spec help me?
**A3**: They give valid value samples, letting you quickly construct valid requests and avoid detours; values outside the enum often trigger unhandled branches (error leakage/logic bypass) and are high-value inputs for targeted fuzzing.
**Q4**: The spec only covers part of the APIs — how to fill in the gaps?
**A4**: The spec is often not fully consistent with real routes — use the path naming patterns in the spec (prefix, version, plural naming) to infer unlisted sibling APIs, then targeted-probe these "off-document APIs."
**Q5**: All spec APIs are strongly authenticated with none unauthorized — how to switch?
**A5**: Switch to the post-auth privilege escalation dimension — log in with a low-privilege account, take the spec and hit high-privilege APIs one by one to verify IDOR/function-level privilege escalation; authentication in place doesn't mean authorization in place.

### Unauthorized access returns 403 — try bypassing rather than giving up
**Q1**: Target path returns 403, clearly something is there but blocked — how to systematically bypass?
**A1**: 403 means "resource exists but denied" — very worth attacking. Systematically try: path case, trailing `/` or `/.`, adding `%2e`, double slashes, adding `..;/`, adding query strings, changing encoding. Make the front ACL and backend routing disagree on path parsing.
**Q2**: Path mutation doesn't work — what headers to try?
**A2**: Forge origin headers: `X-Forwarded-For: 127.0.0.1`, `X-Original-URL`/`X-Rewrite-URL` pointing to the forbidden path, `X-Forwarded-Host`. Many ACLs rely on "allow internal/local" or on the path passed by the front proxy, and can be fooled by these headers.
**Q3**: How to judge whether a bypass truly succeeded rather than getting a fake page?
**A3**: Compare content: success should return the resource's real data/structure, not another 200 error page or homepage. Check whether the response contains target-specific fields; don't be fooled by 200.
**Q4**: Does it matter whether the 403 is from the WAF or the application?
**A4**: It matters a lot. A WAF's 403 is bypassed by changing fingerprints/encoding/spreading sources; an application's 403 is bypassed by changing path/headers/method. First distinguish with "does changing IP restore it" and "response header fingerprints," then pick the corresponding technique — don't mix and try randomly.
**Q5**: All bypasses fail — how to switch?
**A5**: Switch to the identity dimension — a 403 may simply require a legitimate identity. Go find credential sources (leaked tokens, weak passwords, register a normal account then escalate), and approach the resource again with the lowest legitimate identity.
### The value of debug/test switches and how to probe them
**Q1**: I suspect the target has debug switches. Which keys should I try, and what should I expect?
**A1**: Try `debug`, `test`, `dev`, `trace`, `verbose`, `show_sql`, `_debug`, with values `1/true/on`. Expected returns: more detailed errors, SQL echo, internal variables, hidden fields, some validation disabled. Hitting one can turn the target into a white-box.
**Q2**: I added debug but see no obvious change—is it useless or just not triggered?
**A2**: The location/value may be wrong. Change the delivery location (header `X-Debug`), change the value (`2`, `full`), or it may require an environment check (internal IP header). It may also only take effect on specific endpoints—switch endpoints and retry.
**Q3**: Debug works but only adds a bit of logging—how do I amplify the payoff?
**A3**: Follow the trail: file paths in errors → source structure; SQL echo → injection points and table names; stack info → framework version mapped to known vulns. The value of debug is turning black-box into grey-box, feeding subsequent decisions.
**Q4**: Any risk? Could debug parameters be a honeypot?
**A4**: Possibly. If a "too good to be true" debug switch directly yields high-risk info with no protection at all, stay alert: read-only first, don't write, don't deliver real payloads, cross-verify the info's authenticity before going deeper.
**Q5**: All debug switches are ineffective—how do I pivot?
**A5**: Pivot to the "error induction" dimension—don't rely on switches; actively feed malformed input (oversized, wrong type, missing required fields) to induce the framework's default error page, which likewise yields stack and version info, achieving a similar white-box effect.

### HTTP Parameter Pollution (HPP) to unlock hidden behavior
**Q1**: A single parameter doesn't produce results—when should I bring in parameter pollution?
**A1**: When you suspect the front-end component (WAF/gateway) and the backend disagree on how to pick a value from "a parameter appearing multiple times with the same name." Send two same-named parameters (`a=1&a=2`) and observe whether the backend takes the first, the last, or concatenates—any inconsistency leaves room for bypass.
**Q2**: How do I quickly figure out which value the target takes?
**A2**: Probe with distinguishable values (`role=user&role=admin`) and see which one takes effect; then see which one the WAF blocks. If the WAF checks the first and the backend uses the last, you can hide the malicious value in the second to evade detection.
**Q3**: Besides bypassing WAF, what else can HPP do?
**A3**: It can trigger hidden logic: some frameworks parse duplicate parameters into an array, and the backend handles arrays and scalars via different paths, possibly entering untested branches; it can also override fixed parameters preset by the backend (e.g. overriding a server-side concatenated `internal=false`).
**Q4**: The backend errors out directly when I send polluted parameters—what do I do?
**A4**: The error is also information—it shows it parsed them as an array. Adjust: use different delimiters (`;`), different layers (one in query, one in body with the same name), or array syntax (`a[]=`), to find a combination that neither errors nor fails to override.
**Q5**: HPP is completely ineffective (value-picking rules are unified and strict)—how do I pivot?
**A5**: Pivot to the encoding/type-confusion dimension—change the content type to make the backend switch parsers (form→JSON), or use Unicode/case to make the WAF and backend disagree on key names; the idea is likewise "create a front-end/back-end parsing divergence."

### GraphQL endpoints require a different playbook
**Q1**: I found the target uses GraphQL (a single `/graphql` endpoint)—is conventional parameter brute-forcing still useful?
**A1**: No, you need to change your approach. GraphQL has no pile of REST endpoints; all capability lives in the schema. First try an introspection query—if it returns, you've got all types, fields, and mutations: the entire attack map.
**Q2**: What if introspection is disabled?
**A2**: Pivot to inference: use errors for field suggestions (many implementations hint "did you mean X") to gradually guess field names; or use a field brute-force dictionary. Also look in the JS for queries/mutations the frontend already uses—those are ready-made valid query samples.
**Q3**: With the schema in hand, what should I focus on?
**A3**: Look at mutations (write operations, where privilege escalation/data tampering are frequent), queries returning sensitive types (users, orders, tokens), and whether there are fields named `admin`/`internal`. GraphQL often does coarse-grained authz at the endpoint level, and field-level authorization is commonly missing.
**Q4**: What other GraphQL-specific pitfalls are there?
**A4**: Batch/alias queries bypass rate limits and authz (multiple calls in one request), nested queries cause DoS, and relationship fields bypass object-level authorization (traversing from an authorized object to an unauthorized one).
**Q5**: I have the schema but all fields are strongly authorized—how do I pivot?
**A5**: Pivot to the alias-batch and nested-traversal dimension—a top-level denial doesn't mean deep traversal through some related field is also denied; replay the same query with different roles/no token to verify whether authorization is consistent.

### Mining backend interfaces from mobile/APK
**Q1**: I've exhausted the web surface—what other interface sources are uncovered?
**A1**: Mobile. Apps often share the backend with the web but call a "more primitive, less protected" API set. Get the APK/IPA, decompile it, and extract the base url, interface paths, parameter names, even hardcoded keys.
**Q2**: What's most efficient to fish out of the package?
**A2**: Statically extract strings: domains, `/api/` paths, parameter keys, and signing/encryption-related constants. Then dynamically capture traffic to see the real request structure (how the signature is computed, how parameters are ordered). Mobile interfaces often expose fields not visible on the web.
**Q3**: The interface has signature validation (a sign parameter) that I can't crack—what do I do?
**A3**: Reverse the signing algorithm: usually parameters concatenated in order + a fixed salt + a hash. Find the concatenation logic and salt in the decompiled code; once you reproduce the signature you can freely construct valid requests—this is the key to mobile interface privilege escalation.
**Q4**: The app is hardened/packed and I can't extract anything—how do I pivot?
**A4**: Pivot to the dynamic dimension—unpack/hook at runtime to capture real requests, or capture HTTPS directly on the device (install a cert + handle certificate pinning). Getting actual traffic is faster than grinding on the static package.
**Q5**: Mobile and web interfaces have equally strong auth—what then?
**A5**: Then look for the difference surface: mobile often has features the web lacks (real-name verification, payment, push tokens), and these unique interfaces are new attack surface; or compare the parameter differences between the two for the same operation, to find fields one side fails to validate.

### Path clues in robots/sitemap/leaked files
**Q1**: I just got the target—what are the easiest path sources?
**A1**: Grab the low-hanging fruit first: `robots.txt` (often lists the admin/interfaces they want to hide), `sitemap.xml` (all known site URLs), `.git/`, `.svn/`, `.DS_Store`, `crossdomain.xml`. These take seconds to check, with an astonishingly high hit rate.
**Q2**: Are the Disallow paths in robots.txt directly treasure?
**A2**: Basically yes—an admin writing Disallow precisely exposes the sensitive paths they don't want seen. Visit each Disallow entry; there are often admin panels, backups, and internal tool entrances.
**Q3**: I found a `.git` leak—how do I maximize its use?
**A3**: Pull the entire `.git` down and restore the source for a direct white-box: look at route definitions, hidden parameters, auth logic, hardcoded keys, and sensitive info deleted in historical commits. With the source in hand, everything after is targeted strikes.
**Q4**: What's `.DS_Store` good for?
**A4**: It contains a list of filenames in the directory, letting you reconstruct the directory structure layer by layer and find unlinked backups, old versions, and internal files. It's a free, precise substitute for "directory brute-forcing."
**Q5**: All these leaked files are 404—how do I pivot?
**A5**: Pivot to the active directory/content discovery dimension—if there's no free map, draw your own: brute-force directories with a targeted dictionary, extract paths from JS, enumerate backup suffixes. When free intel runs out, switch to costlier but broader active scanning.

### Directory/interface brute-forcing: choosing tools and dictionaries
**Q1**: For directory brute-forcing, is it right to just fire up a big dictionary at high concurrency?
**A1**: No. Recon first, then choose: identify the tech stack (response headers/fingerprint) and pick the matching dictionary (PHP dictionary for PHP sites, look for `/actuator`-style paths on Java sites), which hits several times more than a generic big dictionary and is stealthier. Concurrency must also match the target's tolerance—don't crash it.
**Q2**: How do I configure it to reduce false positives?
**A2**: First test how the target responds to nonexistent paths (soft 404? uniform 302?). Set filters accordingly: exclude "fake 200s" by status code, response length, and characteristic strings. Brute-force results without baseline calibration are all noise.
**Q3**: I got a pile of 200s but they're all the same frontend route—what do I do?
**A3**: SPAs often return the same `index.html` for all paths. After identifying this: switch to brute-forcing the API prefix (`/api/*`), filter out that uniform response by length, or just abandon directory brute-forcing and pivot to JS interface extraction.
**Q4**: Brute-forcing is too slow/rate-limited—what do I do?
**A4**: Shrink the dictionary (targeted first), lower concurrency, add delays, change the recursion strategy (brute-force one layer, then recurse into subdirectories on hits), trading precision for blind breadth.
**Q5**: Brute-forcing is completely fruitless (all uniform responses or all blocked)—how do I pivot?
**A5**: Pivot to the passive intel dimension—historical snapshots, search engine site syntax, certificate transparency logs to find subdomains, public code repos to search the target domain. When active fails, switch to passive collection; there are often unexpected paths.

### Targeted guessing of backup/source-leak files
**Q1**: I know a file `config.php` exists—how do I conveniently dig up its backup?
**A1**: Enumerate backup suffixes for the known file: `.bak`, `.old`, `.swp` (vim crash residue), `~`, `.orig`, `.save`, `.1`, and archive names like `config.php.zip`. Devs/editors often leave these behind, giving you source or plaintext config directly.
**Q2**: What whole-package leaks should I try at the site root?
**A2**: Combine the site name/domain/`www`/`backup`/`web` with common archive suffixes (`.zip/.tar.gz/.rar/.sql`) and try the root. Ops slipping a source repo or DB export into the web root is a high-frequency accident.
**Q3**: I found a `.swp`—how do I use it?
**A3**: After downloading, recover with vim (`-r`) to get the original file content. Even if the original file is deleted or protected, the swap residue can still restore the source at that time, including parameters, keys, and logic.
**Q4**: How do I know which filenames to guess?
**A4**: Infer from already-exposed info: file paths in error stacks, the listing restored from `.DS_Store`/`.git`, server-side filenames referenced by JS. Evidence-based targeted guessing beats blind brute-forcing by far.
**Q5**: All backup guesses come up empty—how do I pivot?
**A5**: Pivot to the version-control and CI leak dimension—look for `.git`/`.svn`/`.hg`, CI configs (`.gitlab-ci.yml`), `.env`, and Docker-related files. These structured leaks are more valuable than scattered backups and worth prioritizing.

### API version enumeration: new interfaces patched the hole, old ones remain
**Q1**: The interface path has `/v2/`—should I only hit v2?
**A1**: No. Immediately enumerate `/v1/`, `/v0/`, `/v3/`, `/beta/`, `/internal/`, `/legacy/`. When vendors upgrade, they often only add auth/validation to the new version; the old version stays online for compatibility with weak protection—a rich vein of unauthorized access.
**Q2**: Old versions may be taken offline—how do I quickly verify liveness?
**A2**: Take a request known to work on the new version and replay it with only the version number downgraded. If the old version still returns data (even with an old structure), it's alive and hittable; only 404/410 means truly offline.
**Q3**: What are the typical hittable points for the same operation on an old version?
**A3**: Old versions often: lack newly added permission checks, have looser parameter validation (easier injection), return more fields (info leak), and use weaker signatures. Compare new vs. old response differences—the differences are the protection-degradation points.
**Q4**: What if the version number is in a Header rather than the path?
**A4**: Look for headers like `Accept: application/vnd.x.v2+json`, `X-API-Version`, and enumerate their values. Version control in headers is stealthier, and vendors are more likely to forget to add protection to the old version's header.
**Q5**: All old versions are truly offline—how do I pivot?
**A5**: Pivot to the environment dimension—if the version is gone, look for environments: `test.`/`staging.`/`dev.` subdomains, `-uat`-suffixed hosts. Test environments often run unhardened old code, equivalent to a "live old version."

### After a parameter is identified, infer whether it triggers SSRF/file read
**Q1**: A parameter value looks like it accepts a URL or path (`?img=`, `?url=`, `?path=`) —how do I determine the type of impact?
**A1**: See what it uses the value for. Feed it an external address you control; if the server actively visits it = SSRF; feed a local path/`../` and if it returns file content = arbitrary file read; feed an internal address and observe response differences = SSRF probing the intranet. Classify first with a minimal harmless probe.
**Q2**: The parameter is suspected SSRF but has no echo—how do I confirm?
**A2**: Use out-of-band (OOB): make it request an address you control that can log visits, and see whether you receive a callback from that server. Blind SSRF relies entirely on OOB confirmation—don't expect the page to tell you directly.
**Q3**: After confirming SSRF, which high-value targets do I hit?
**A3**: Hit the cloud metadata endpoint to get temporary credentials, hit unauthenticated internal services (databases/admin panels), probe internal ports. The value of SSRF is that it moves your probing point into the intranet.
**Q4**: The parameter has filtering (only allows specific domains/protocols)—how do I bypass?
**A4**: Try parsing divergence: `@`, `#`, DNS rebinding, `0`/decimal IP, switching protocol to `file://`/`gopher://`, adding a subdomain to spoof the whitelist. Filtering URLs is extremely hard to do completely—find gaps in parser differences.
**Q5**: Filtering is too strict, no OOB callback, SSRF won't budge—how do I pivot?
**A5**: Pivot to the other functional-parameter dimension—abandon this tightly-defended parameter and go back to the parameter list to find other keys whose "values look like resource identifiers" (`file/redirect/callback/template`); different parameters sit behind different implementations with varying depth of protection.
### Undocumented Framework Management Endpoints (actuator/env/metrics)
**Q1**: You identify the target as Spring/common frameworks. Which "easy-win" unauthorized endpoints should you try?
**A1**: Try the framework's built-in ops endpoints: Spring's `/actuator/*` (`env`, `heapdump`, `mappings`, `beans`), `/metrics`, `/trace`, `/env`, `/configprops`. They are often exposed by default and contain configuration, secrets, and all routes.
**Q2**: `/actuator` itself returns 403. Does that mean sub-endpoints definitely fail too?
**A2**: Not necessarily. Try each sub-path individually—auth is often configured on the parent path or only on some sub-endpoints, and `heapdump`/`env` may be missed. Also try different bases (`/manage/actuator`, `/admin/actuator`).
**Q3**: What is the use of getting `heapdump`?
**A3**: It is a memory snapshot from which you can extract plaintext passwords, tokens, sessions, internal configuration, and database connection strings. It is a key link in turning ops endpoints into a credential source and is worth downloading and analyzing first.
**Q4**: Why are `/mappings` or route endpoints important?
**A4**: They directly list all backend route mappings = a complete interface inventory, eliminating the need for brute force. Once obtained, compare which are sensitive/internal interfaces, then verify unauthorized access one by one. It is essentially an attack map provided by the vendor.
**Q5**: What if framework endpoints are all disabled/fully authenticated?
**A5**: Switch to the default endpoint dimension of other middleware/components—check database consoles, message queue panels, monitoring systems (Prometheus/Grafana), and unauthorized access to registries. Every component has its own "default exposure" checklist.

### Hidden HTML Fields and Comment Clues
**Q1**: The page looks ordinary. Are there clues hidden in the HTML worth checking first?
**A1**: Yes. View the source and look for: hidden inputs with `type=hidden` (often containing id, token, role, internal field names), HTML comments (debug notes left by developers, old links, TODO), `data-*` attributes, and form elements hidden by CSS. These are zero-cost parameter and logic clues.
**Q2**: How do you use the field names of hidden inputs?
**A2**: They are the real parameter names the backend recognizes. Try tampering with their values (change `role=user` to `admin`, change `price`, change `uid`) and submit, testing whether the backend trusts these fields that "should be fixed by the frontend"—a typical access control bypass/parameter tampering point.
**Q3**: What high-value information can be mined from HTML comments?
**A3**: Common finds: interfaces that are commented out but still present in the backend, internal system addresses, test account hints, framework/version, and entry points to "temporarily disabled" features. Developers write secrets in comments more often than you would imagine.
**Q4**: How do you discover hidden elements dynamically generated by frontend JS?
**A4**: They are not visible in static source; you need to inspect the rendered DOM or read the JS logic. Pay attention to field names appearing in `createElement`/template strings in JS—those are hidden parameters injected only at runtime.
**Q5**: What if you have searched HTML/comments thoroughly with no clues?
**A5**: Switch to the response headers and error response dimension—if clues are not in the page body, look at metadata: frameworks/middleware/internal hostnames exposed in response headers, and technical characteristics of custom error pages. Continue assembling the target profile from another information layer.

### Hidden Logic Triggered Only by Parameter Combinations
**Q1**: Testing single parameters one by one is harmless, but you feel there is still hidden functionality. How do you break through?
**A1**: Use combination probing. Some branches are entered only when multiple parameters are satisfied simultaneously (e.g. `action=export` + `format=raw` + `debug=1`). A single-parameter view will never see them; pair/triple-combine related keys semantically.
**Q2**: The combination space is too large. How do you avoid blind brute force?
**A2**: Use semantic clustering: group parameters by function (output class `format/type/output`, permission class `role/admin/is_*`, action class `action/op/cmd`), and prioritize combining keys across groups rather than exhaustively enumerating within a group. Semantics drastically reduce the space.
**Q3**: How do you recognize that "a combination entered a new branch"?
**A3**: Still multidimensional baseline comparison, but the object is before and after the combination: sudden response structure changes, new fields, new errors, and timing jumps all indicate that a code path not reached by single parameters has been triggered.
**Q4**: One parameter's value changes another parameter's meaning. How do you exploit this?
**A4**: This is stateful logic. For example, only when `type=admin` is the `id` parameter specially parsed. Systematize it: first fix "mode-class" parameters to different values, then retest other parameters under each mode; this can uncover conditional access control bypass/injection.
**Q5**: What if combination explosion testing becomes exhausting with no results?
**A5**: Switch to the white-box/semi-white-box dimension—when blind combination costs too much, go back to source clues (leaks, debug errors, JS logic) and let the code tell you which parameter combinations are meaningful instead of black-box brute forcing.

### Hidden Functionality and Auth Bypass in Headers
**Q1**: You have mined parameters and paths. Which input surface is still often ignored?
**A1**: HTTP headers. Backends often read custom/standard headers for logic branches: `X-Forwarded-For` (IP allowlist/rate limiting), `X-Original-URL`/`X-Rewrite-URL` (path override), `X-Forwarded-Host` (domain-related logic, cache poisoning), `Referer`/`Origin` (origin validation). Trying them one by one often unlocks hidden behavior.
**Q2**: How do you discover "which headers the target reads"?
**A2**: Probing method: inject suspicious headers one by one and see whether the response changes (`X-Forwarded-For: 127.0.0.1`—does it allow internal features?), and see whether headers are reflected into the response/page. Also infer from framework characteristics (a certain gateway recognizes a certain set of headers by default).
**Q3**: What exactly can `X-Forwarded-For` unlock?
**A3**: Forging an internal/local IP often bypasses admin interfaces that are "accessible only from the internal network", bypasses IP-based rate limiting/risk control, or forges the true source to pollute logs. It is a common lever for disguising external requests as trusted sources.
**Q4**: Why can headers like `X-Original-URL` bypass 403?
**A4**: The front-end proxy performs ACL based on the real request line (denying `/admin`), but the backend routes based on the path in the `X-Original-URL` header. Send a harmless path in the request line and put `/admin` in the header, causing a path perception discrepancy between frontend and backend and thus bypassing.
**Q5**: What if you have tried all kinds of headers and the target ignores them all?
**A5**: Switch to the Cookie/authentication state dimension—if headers have no entry point, look at the session: tamper with roles/flags in cookies, delete tokens to observe downgrade behavior, try fixed/predictable sessions. Move to the authentication layer and continue looking for hidden switches.

### Content-Type Switching Triggers Different Backend Parsing
**Q1**: The interface only accepts forms. You want to see whether it has other parsing branches. How do you test?
**A1**: Change `Content-Type`. For the same interface, change the body from `application/x-www-form-urlencoded` to `application/json`, `application/xml`, or `multipart`; the backend may have different parsers mounted, enter different code paths, and unlock JSON-specific parameters or XML features.
**Q2**: What additional attack surface does switching to XML bring?
**A2**: If the backend really parses XML, directly test XXE (external entity file read/SSRF). Many interfaces use JSON by default, but the underlying library also supports XML and has not disabled entity parsing; switching content-type opens the XXE surface.
**Q3**: After switching to JSON, how does the parameter structure become more aggressive?
**A3**: JSON supports nesting and types: you can send arrays/objects/booleans instead of only strings. This can trigger type confusion (`{"admin":true}` vs the string `admin=true`), array-based validation bypass, and object injection—expressive power that form encoding cannot provide.
**Q4**: The backend validates content-type strictly and rejects mismatches. What do you do?
**A4**: Try loose variants: add `;charset=`, change case, or use aliases tolerated by the backend library. Also try inconsistency between content-type and actual body format (declare form but send JSON), to see which layer validates and which layer actually parses, and find the discrepancy.
**Q5**: What if no matter how you change content-type it goes through the same logic?
**A5**: Switch to the parameter structure dimension—if the parser is fixed, work within the existing format: parameter pollution, oversized values, special characters, encoding nesting. If the parsing entry is sealed, look for gaps in the value handling after parsing.

### Continuous Reconnaissance After Rate Limiting/IP Blocking
**Q1**: During reconnaissance, your IP gets blocked or everything returns 429. How do you continue?
**A1**: Do not charge in headfirst. Determine whether the block is by IP, account, or fingerprint. If by IP: change egress (proxy pool/cloud function egress/legitimate CDN origin pull). At the same time, change the approach from "high-frequency broad scanning" to "low-frequency precision strikes", greatly lowering the trigger threshold.
**Q2**: Changing IP also gets blocked quickly. What does that indicate?
**A2**: It indicates finer fingerprinting or behavior detection (UA/TLS fingerprint/request cadence/no referer). Modify requests to look like a real browser: complete headers, randomize cadence, use a real TLS stack, and eliminate automation characteristics.
**Q3**: Is rate limiting global or per-endpoint?
**A3**: Test it—some interfaces have loose rate limiting (static, secondary interfaces). Spread heavy work across multiple equivalent entry points with loose rate limiting, or find other subdomains/versions of the same backend to bypass the endpoint that is heavily rate-limited.
**Q4**: Is there a way to get intelligence without sending so many requests?
**A4**: Yes, switch to passive: Certificate Transparency logs, search engine caches, historical snapshots, public code/API docs, DNS datasets. These can supplement a large amount of assets and paths without touching the target at all, saving the active request budget for key verification.
**Q5**: Time is tight and the block is severe, with active paths completely cut off. What do you do?
**A5**: Switch to lateral movement across the asset surface—if the current host is too well protected, do not attack it; spread out the organization-level intelligence already collected (subdomains, C-class ranges, supply chain) and restart information gathering from an entry point with weaker protection.

### Inferring Routes and Parameters from Error Pages and Stack Traces
**Q1**: The target gives a detailed error/stack trace. Besides looking for vulnerabilities, what else should you extract?
**A1**: Squeeze it dry as an intelligence goldmine: framework and version (corresponding to known vulnerabilities and default routes), source file paths and package names (infer directory structure), function/parameter names in the exception (expose which hidden parameters it expects), database type (determine injection dialect), internal host/middleware names.
**Q2**: How do you actively induce valuable errors?
**A2**: Feed malformed input precisely: empty required parameters, wrong types (array where a string is expected), oversized values, special characters, illegal encoding. The goal is to make the validation layer or underlying library throw an exception that is not gracefully handled, leaking internal details.
**Q3**: What does it mean when an error mentions a parameter name you did not submit?
**A3**: It means the backend expects it—this is direct evidence of a hidden parameter. Add the key mentioned in the error to the request; this often unlocks new logic or eliminates the error and enters a normal branch, allowing you to probe its role.
**Q4**: What if errors are normalized to "server error" with no details?
**A4**: Switch side channels: use response time differences, status code differences, and subtle differences in error text for boolean inference; or find non-production environments (test/staging)—they often have detailed errors enabled, get details there, then go back to production.
**Q5**: What if the target's error handling is very clean and leaks nothing?
**A5**: Switch to the fingerprint and passive intelligence dimension—if the body leaks nothing, identify the tech stack from response headers, cookie names, favicon hashes, and default resource fingerprints, then infer its routing and parameter conventions based on public knowledge of the stack, indirectly achieving "white-boxing".

### Inferring Backend API Structure from Frontend Routes
**Q1**: Can SPA frontend routes (`/user/profile`, `/admin/settings`) help infer backend interfaces?
**A1**: Yes. Frontend routes and backend API naming often align. Seeing an `/admin/settings` page, there is a high probability of an `/api/admin/settings` or `/api/settings` interface. Using the frontend route list to infer API paths is evidence-based targeted enumeration.
**Q2**: Where do you get the complete frontend route table?
**A2**: Read the route configuration in bundled JS (the routes array of Vue Router/React Router); it contains all frontend page paths, including those the current user cannot see (such as admin pages). The interfaces corresponding to these "invisible but existing" routes are the focus.
**Q3**: The frontend has an admin route but I lack permission to enter it. Is it meaningful?
**A3**: Very meaningful. The frontend blocking you only means it does not render the page; the corresponding backend interface may not enforce authorization. Directly construct `/api/admin/*` requests to test unauthorized access/access control bypass—this is a classic breakthrough point for frontend-authenticated sites.
**Q4**: What if frontend routes and backend naming do not match?
**A4**: Find mapping evidence: look at the XHR requests actually made by that page component (capture traffic or read the API calls in the component); that is the real backend path. Routes are clues, actual requests are the answer; rely on measured results.
**Q5**: What if all frontend route inferences fail?
**A5**: Switch to the API gateway pattern dimension—give up inferring from the UI and directly study the naming patterns of known interfaces (prefix, plural, verb, version), generate sibling interfaces according to the pattern for targeted probing; or go back to JS and directly extract hardcoded interface strings.

### Encoding and Filter Bypass During Parameter Fuzzing
**Q1**: A parameter is suspected of injection/command execution, but the payload is filtered as soon as it is sent. How do you continue verifying?
**A1**: First distinguish whether it is blocked by a WAF or filtered/escaped by the application. Then bypass accordingly: change encoding (URL double encoding, Unicode, HTML entities), mixed case, comment-split keywords, use equivalent syntax. The goal is to make the payload restore to a valid form when it reaches the backend while not matching the filter rules.
**Q2**: How do you locate exactly what the filter deletes/transforms?
**A2**: Probe character by character: send various special characters individually and see which are blocked, deleted, escaped, or accepted as-is. Draw the "character blacklist", then bypass using equivalent constructs not in the blacklist, avoiding blindly applying payloads.
**Q3**: What if keywords (such as `select`, `system`) are filtered?
**A3**: Try case variation, inline comments to split words, equivalent functions/syntax, encoding that the backend decodes, or exploit the filter's "replace once, non-recursive" flaw (nested writing so it still forms a word after replacement). The core is to understand the filtering mechanism and then break it at the right point.
**Q4**: What if filtering is fully done at the transport layer and all characters are blocked?
**A4**: Change the delivery channel: change parameter location (headers/cookies/JSON body often have looser filtering), change content-type to switch parser, use parameter pollution to hide the payload in a second same-name parameter. Change the entry point; filter coverage is often incomplete.
**Q5**: All bypasses fail and the filter is confirmed hard. What do you do?
**A5**: Switch to other parameters/vulnerability type dimensions—if this parameter is locked down, retest other keys in the parameter list; or change the vulnerability hypothesis (this parameter cannot be injected, but may allow logic access control bypass/SSRF). Do not exhaust yourself on a single parameter and single vulnerability type.
### Post-Authentication Functional-Level and Horizontal Privilege Escalation Probing
**Q1**: I registered a normal account and logged in — how do I systematically find privilege escalation endpoints?
**A1**: Run two tracks in parallel. Horizontal: any endpoint carrying an object id (`/order/{id}`) — swap in someone else's id and see if you can read/modify it. Functional-level: with a normal account, directly call endpoints only admins should use (get the list from JS/spec/frontend admin routes) and see whether the backend lets it through.
**Q2**: The id isn't a sequential number but a UUID — how do I still do horizontal escalation?
**A2**: Find id leak sources: list endpoints, search, share links, other people's ids echoed in other responses. Once you have a valid other-user id, escalate. UUID just means non-enumerable, not unobtainable.
**Q3**: How do I tell "escalation succeeded" rather than just getting my own data?
**A3**: Use a two-account control: account A requests account B's resource id; if it returns B's exclusive data (fields only B would know), escalation succeeded; if it returns your own or empty/denied, it didn't. You must be able to prove you got "content you shouldn't have seen."
**Q4**: The endpoint does ownership checks and rejects a direct id swap — how do I bypass?
**A4**: Try different postures: put the id in different parameter positions (body/header/nested JSON), parameter pollution with two ids, mix other users' ids into batch endpoints, or use the old version/mobile version of the same endpoint (checks may not be synced). Ownership checks often have coverage blind spots.
**Q5**: All escalation is blocked and authorization is very strict — where do I pivot?
**A5**: Pivot to the authenticated-state and identity-acquisition dimension — if authorization is strict, go after a higher identity: find privilege escalation endpoints, escalate to change your own role field, or get leads on high-privilege accounts via info leaks. Shift from "horizontal escalation" to "vertical escalation," an orthogonal direction.

### Cloud Metadata and Internal Endpoints (After Getting SSRF)
**Q1**: I have a confirmed SSRF — what's the first priority to hit?
**A1**: Hit the cloud metadata service (fixed internal address) and try to grab the instance's temporary credentials/role token. This has the highest payoff: credentials in hand may let you move straight to cloud resources, far beyond continuing to dig parameters at the web layer.
**Q2**: The metadata requires special headers/tokens (IMDSv2-style) — what then?
**A2**: See whether the SSRF can control request headers/method. If it's GET-only and can't set headers, you may not get v2; pivot to other internal targets: internal admin panels, unauthenticated databases, registries, other microservices' internal endpoints.
**Q3**: How do I find targets to hit inside the internal network?
**A3**: Use the SSRF as a port/host scanner: probe common internal ports (databases, caches, admin backends, service mesh), and judge liveness by response differences (connect success vs refused, timing). Treat the SSRF as an internal scanner.
**Q4**: The SSRF can only do HTTP, and internal services are non-HTTP protocols — what then?
**A4**: See whether you can upgrade the protocol: `gopher://` can craft arbitrary TCP payloads to hit Redis/databases/SMTP. If the protocol is locked to HTTP, focus on HTTP-type internal targets (admin panels, other APIs) and don't bang your head on non-HTTP services.
**Q5**: I probed the internal network and found no unauthenticated-exploitable service — where do I pivot?
**A5**: Pivot to other uses of the SSRF — settle for less: use it for internal asset mapping (paving the way for later attacks), hit cache poisoning, or combine with other vulns (read keys exposed by internal endpoints, then move laterally). If a single SSRF can't break through, turn it into an intel source to feed overall decisions.

### Hidden Exploitation of callback/jsonp-Type Parameters
**Q1**: I found an endpoint supporting `callback`/`jsonp` parameters — what attack surface does that imply?
**A1**: It implies possible cross-origin leakage of sensitive data: JSONP endpoints often wrap user data in the callback function name you specify and return it, and historically JSONP endpoints often lack referer/origin checks, so a malicious site can cross-origin read the victim's data.
**Q2**: How do I tell whether this jsonp endpoint can be abused cross-origin?
**A2**: See whether it validates the source: change `Referer`/`Origin` to any external domain; if it still returns a callback with sensitive data, it's a data-leak point hijackable cross-site. Also check whether the returned content contains privacy fields.
**Q3**: Can the callback parameter value be injected?
**A3**: Try it. If the callback function name is spliced verbatim into the response and the content-type is `application/javascript` or the browser executes it as script, it may constitute reflected XSS. Test whether special characters are filtered, and the response type.
**Q4**: The endpoint has callback but adds strict source validation — what then?
**A4**: Look at its non-jsonp mode: remove the callback parameter and it may return pure JSON; test that JSON endpoint for other issues (unauthorized, escalation); or check whether its CORS config is looser than the referer check (`Access-Control-Allow-Origin` reflection).
**Q5**: The jsonp angle yields nothing — where do I pivot?
**A5**: Pivot to the CORS misconfiguration dimension — jsonp is old-school cross-origin; modern endpoints are more likely to fall on CORS: test `Origin` reflection, `null` origin, subdomain wildcards allowing credentialed cross-origin data reads. Switch cross-origin mechanisms and keep digging the same class of leak.

### Mining Hidden Commands in WebSocket/SSE Real-Time Endpoints
**Q1**: The target uses WebSocket long connections and the usual REST digging fails — how do I start?
**A1**: Change approach: the WS attack surface is in "message types," not URLs. First capture a real connection and record the message structure the client sends (usually JSON of `{type/action/cmd: ...}`). These type values are the "hidden endpoints" — the backend dispatches by type to different handlers.
**Q2**: How do I discover hidden message types the frontend doesn't use?
**A2**: Extract from the frontend JS all message templates near `send(` and all `case '...'`/`switch` branches — that's all known types. Then semantically extend and guess these types (`admin_*`, `debug_*`), connect, and send them one by one to see whether the backend responds to commands not exposed in the UI.
**Q3**: How is WS auth usually done, and where are the pitfalls?
**A3**: Common pitfalls: identity is checked at handshake, but each subsequent message no longer checks authorization, letting a low-privilege account send high-privilege types; or the handshake doesn't check at all (relies on origin, which can be forged). Focus on testing "per-message authorization after connecting."
**Q4**: After sending a message there's no echo and no visible effect — what then?
**A4**: WS is often a broadcast/async model: effects may be pushed to other connections or arrive delayed. Open two connections and cross-observe, or confirm via out-of-band side effects (an operation triggered by some type is visible elsewhere) — don't just stare at the direct reply on the current connection.
**Q5**: The WS endpoint won't budge (strong auth + strict type whitelist) — where do I pivot?
**A5**: Pivot to its underlying REST dimension — alongside WS there are often companion HTTP endpoints for auth/connection setup/history fetch (`/ws/token`, `/history`); these ordinary endpoints are often protected more weakly than the main logic, so return to the familiar REST playbook and keep digging.

### Mining Unauthorized Access and Logic Flaws from OAuth/Third-Party Integration Callbacks
**Q1**: The target integrates third-party login/payment/OAuth — what's the dedicated digging ground here?
**A1**: The integration callback endpoints (`/callback`, `/oauth/redirect`, `/notify`) are the weak zone. Key parameters: `redirect_uri` (open redirect/token theft), `state` (is CSRF protection actually validated), `code` (replayable?), payment `notify` callback (is the signature validated, is the amount tamperable).
**Q2**: How do I test `redirect_uri` so it might yield a vuln?
**A2**: Test whether the whitelist is strict: swap subdomains, add paths, add `@`/`#`/parameters, open subdomain takeover points. If you can redirect the callback to your own domain, you can hijack the authorization code/token. This is the high-frequency unauthorized entry point of OAuth integrations.
**Q3**: How do I hit payment/async notification callbacks?
**A3**: See whether it trusts parameters without verifying the signature: forge a "payment success" callback straight to the `notify` endpoint, changing the order number/amount/status. Many backends lack source and signature validation for third-party callbacks, constituting unauthorized order modification/free orders.
**Q4**: The `state` parameter exists but I'm not sure whether it's validated — how do I test?
**A4**: Start the flow to get a legitimate state, then tamper with/blank/reuse an old state at callback and see whether it's still accepted. No validation = CSRF is exploitable (bind the attacker's account to the victim); also test whether the code can be used cross-session/repeatedly.
**Q5**: The integration endpoints all sign strictly and validate completely — where do I pivot?
**A5**: Pivot to the "trust boundary between integrator and this site" dimension — if this site's endpoints are strict, look at the third-party side or intermediate states: hidden parameters on the authorization page, escalation on bind/unbind endpoints, and parameter mixing between different integrators' callbacks. The seams of the trust boundary are more likely to break than a single point.

### Host Header and Virtual Host Enumeration to Find Hidden Apps on the Same IP
**Q1**: There's just this one site on an IP and it feels undiggable — could there be other apps hidden?
**A1**: Very likely. The same IP/frontend often routes by `Host` header to different backends (virtual hosts/multi-tenant/internal admin sites). Change the `Host` header to other known/guessed domains or internal names (`admin.internal`, `localhost`, the IP itself) and see whether it switches to another app.
**Q2**: I don't know what virtual host names exist — what then?
**A2**: Accumulate from evidence: all domains listed in the certificate SAN, DNS history, the org's subdomain list, and default names (`default`, `internal`, `test`). Send each as a Host header; a sudden change in response content/length means you hit another backend.
**Q3**: What high-value targets can changing the Host header pry open?
**A3**: Often pries open: admin backends meant only for internal access (distinguished by Host and assumed unreachable from outside), unlaunched test sites, other tenants' apps. These "cohabiting" apps are usually far more weakly protected than the main site — a side door around the main site's defenses.
**Q4**: After changing Host, the frontend directly rejects or force-redirects to the main site — what then?
**A4**: Try divergence tricks: make `Host` inconsistent with `X-Forwarded-Host`/the absolute URL request line, so the frontend and backend understand the target host differently; or mismatch SNI and Host. The core is still to create a parsing divergence at the routing layer.
**Q5**: I enumerated all virtual hosts and found no hidden app — where do I pivot?
**A5**: Pivot to the cache and frontend behavior dimension — no hidden vhost, so look at the frontend proxy itself: can the Host header trigger cache poisoning, is the domain in password-reset emails polluted by Host, can CDN origin fetch be bypassed. Turn the Host header from "find apps" to "hit frontend logic."

### Convergence Judgment: When to Stop Digging Parameters and Move to the Next Attack Surface
**Q1**: I've dug one endpoint for a long time — how do I judge it's time to stop and move on?
**A1**: Judge by output/cost ratio. Set clear signals: targeted sources (JS/history/spec) are exhausted, semantic guessing and combinatorial probing yield no new branches, and known vuln types have each been verified fruitlessly. When all three hold, the endpoint's marginal return approaches zero — move.
**Q2**: Afraid of missing something — how do I leave no regrets before moving?
**A2**: Do a structured wrap-up checklist: parameters (name/position/encoding), method, content-type, version, header, auth state — confirm each dimension is covered. If the checklist is done and still nothing, regrets drop to acceptable and you can move with peace of mind.
**Q3**: There are multiple candidate attack surfaces — which to move to first?
**A3**: Sort by "unexplored area × probability of weak protection × potential payoff": prioritize mobile/old versions/test environments/internal endpoints (weak protection), prioritize endpoints that can reach data or credentials (high payoff). Don't go by convenience — go by expected value.
**Q4**: After moving, the new surface is also hard — should I turn back?
**A4**: Set backtrack conditions rather than emotional flip-flopping. Only turn back when the new surface shows "stronger evidence" (e.g. leaked source pointing to a hidden parameter on the old endpoint); otherwise keep going forward. Avoid bouncing between two hard targets and wasting effort.
**Q5**: I've explored all known attack surfaces and still no breakthrough — how do I pivot completely?
**A5**: Pivot to the intel re-collection dimension — go back to the info-gathering source and expand the asset boundary: more subdomains, supply chain/third-party components, org personnel (social engineering surface), historically leaked credentials. When "depth" is exhausted, reopen the situation with "breadth" — info gathering is a cycle, not one-off.
