# Information Gathering · Extracting API Paths and Sensitive Info from JS and Frontend

### The target has only a login page / SPA white screen — where to start
**Q1**: The target opens to just a login box or a fully blank page, view-source has almost nothing, and all backend APIs are invisible. How do I begin?
**A1**: Modern SPA logic lives almost entirely in JS. Don't rush to attack the login box — first grab every `<script src>` and inline script in the homepage HTML, then follow the trail to the chunks they reference. A white screen usually means the frontend router didn't match anything; just look at the list of `.js`/`.mjs`/`.chunk.js` loaded in the Network panel — that's your treasure map of APIs and routes.
**Q2**: The HTML has only one `app.[hash].js` and nothing else?
**A2**: That's the entry bundle, which usually contains the webpack runtime and the chunk mapping table. It pulls other chunks on demand at runtime. Reading it manually is too slow — first run the page so the browser triggers all lazy loading (click through the nav / switch routes), and more `.js` files will progressively appear in Network.
**Q3**: Does the page require login to trigger most JS loading?
**A3**: The JS you can get in the unauthenticated state often already contains the full route table and API list (the frontend doesn't withhold code just because you're not logged in). So extract the entry JS and its statically referenced chunks in the unauthenticated state first — auth is the backend's job, the code is all handed out by the frontend.
**Q4**: This path is blocked — the JS builds URLs dynamically at runtime and can't be fully captured?
**A4**: Switch to the [dynamic dimension]: use a headless browser (katana/crawlee/puppeteer) to actually render and hook `fetch`/`XHR`/`import()`, recording every URL actually requested at runtime instead of relying on static regex. What static extraction misses, a dynamic run will reveal.
**Q5**: How do I know I've extracted everything?
**A5**: The criterion is chunk mapping table coverage — the entry JS usually has a chunkId→hash table like `{0:"hash0",1:"hash1"}`. Pull every chunk in the table and you have the complete code surface. If the count in the table matches the number actually downloaded, you've got it all.

### Systematically enumerating all JS resources
**Q1**: I want to make sure I don't miss any JS file, not just the ones the browser actively loads. How do I enumerate exhaustively?
**A1**: Three tracks in parallel: ① Passive — browser rendering + proxy (katana/hakrawler) to collect what's actually loaded; ② Historical — gau/waybackurls to pull historical URLs from public archives, often surfacing old JS that's offline on the frontend but still alive on the backend; ③ Mapping table — parse all chunk names from the webpack runtime and assemble/download each path.
**Q2**: I dug up a bunch of old-version-hash JS from historical archives — worth looking at?
**A2**: Extremely worth it. Old JS often retains old APIs that the frontend has retired but the backend hasn't deleted (`/api/v1/internal/...`). These legacy endpoints often have looser auth and are a goldmine of logic flaws. Diff old vs. new JS, focusing on "disappeared endpoints."
**Q3**: Chunk names carry hashes, and the historical hashes now 404. What do I do?
**A3**: A changed hash means changed content, but the route chunkId usually stays the same. Get the current hash table from the current runtime, then re-assemble the chunkIds found in history with the new hashes to hit the current version.
**Q4**: Full download gets rate-limited / IP-banned by the CDN?
**A4**: Switch to the [source dispersion dimension]: JS is a static resource — switching CDN edge nodes, going through search engine webcache, or using public URL scanning/archiving services' response archives all let you bypass direct high-frequency requests to the origin.
**Q5**: I extracted hundreds of JS files and can't read them all by hand?
**A5**: First automate a keyword pass (`api`, `token`, `secret`, `http`, `/v1/`), sort by hit density, and prioritize reading high-density files by hand. Tools cast a wide net; the human brain focuses on high-value samples.

### Regex and strategy for extracting API paths from JS
**Q1**: I've got a pile of JS and want to batch-extract all API paths. What do I grep for directly?
**A1**: Extract in layers: ① absolute URLs (`https?://[^"'\s]+`); ② relative path strings starting with `/`; ③ call sites like `.get("...")`/`.post("...")`/`axios({url:...})`/`request("...")`; ④ concatenated base addresses — look for `baseURL`/`API_PREFIX`/`endpoint` constants. LinkFinder/xnLinkFinder does this, but the regex must be customized per project.
**Q2**: A bunch of what I extract is static resource paths (`.png`/`.css`/fonts) — too noisy?
**A2**: Whitelist-filter out static resource suffixes, then score the remaining paths by "does it contain a verb / is it REST-style / does it have parameter placeholders." Prioritize ones containing `create/update/delete/admin/export/download`.
**Q3**: The API is built from runtime string concatenation (`"/api/"+module+"/list"`) and grep can't extract the full path?
**A3**: This is the ceiling of static extraction. Switch to the [AST/dynamic dimension]: either beautify and read by hand to reconstruct the concatenation logic, or dynamically hook the network layer to get the real runtime URL. Don't stubbornly use regex to stitch variables.
**Q4**: I extracted paths but don't know what parameters or method to use?
**A4**: Trace back the context in which this URL is called within the same JS — look at the adjacent `method`, `data`/`params` structure, and header settings. The frontend hardcodes the request body structure, field names, and even enum values — this is a ready-made template for crafting unauthorized requests.
**Q5**: I've extracted everything but it's all business APIs — I want to find ops/debug endpoints?
**A5**: Switch to the keyword dimension and extract specifically: `actuator`, `swagger`, `api-docs`, `debug`, `metrics`, `__` prefixes. These often aren't in the business route table, but the strings are scattered in JS or config.

### Sourcemap leaks to recover source code
**Q1**: I found a `.js.map` in the same directory as some `.js` — what does that mean?
**A1**: Sourcemap leak = the frontend's original source code (including directory structure, component names, comments, and even unobfuscated API logic) is almost fully leaked. Immediately use a recovery tool (like reverse-sourcemap/unwebpack) to split `sourcesContent` into the original file tree. This is an order of magnitude more efficient than reading minified JS.
**Q2**: `.map` returns 404 directly, but I suspect it exists?
**A2**: Three leads: ① the actual path pointed to by the `//# sourceMappingURL=` comment at the end of the minified JS; ② sometimes the map is placed at a separate path outside `/static/js/`; ③ build tool default naming. It may also only be exposed in test/staging environments — try subdomains (`test.`/`dev.`/`uat.`).
**Q3**: The `sourcesContent` in the map file is empty — only mappings, no source?
**A3**: Then you only get symbol name mappings (variable name recovery), not the source body. Value drops a notch, but restoring obfuscated variable names to meaningful names still greatly speeds up reading the logic by hand.
**Q4**: The target explicitly disabled sourcemaps — this path is dead?
**A4**: Switch to the [build residue dimension]: look for `.git` leaks, CI artifacts, `node_modules` leaks, backup files (`app.js.bak`/`.old`), container image layers — source can also leak through these side doors. Sourcemap is just one of many source leak vectors.
**Q5**: After recovering the source, what do I look at first?
**A5**: Prioritize ① route guards / auth-check logic (often exposing bypass points for fake frontend auth); ② API constant files (get the full API list in one shot); ③ comments and commented-out debug code. Once you have the source, information gathering goes from "guessing" to "reading."

### webpack chunk and lazy-loaded route discovery
**Q1**: I see webpack's chunk loading logic in the entry JS — how do I dig out all lazy-loaded routes?
**A1**: Find the chunk mapping object in the runtime (chunkId→filename hash), and the `component: () => import(...)` in the route config. Each dynamic import corresponds to a route page; pull all chunks and you have all pages (including ones not appearing in the nav).
**Q2**: The nav menu only shows a few pages, but there are dozens of chunks?
**A2**: The difference is hidden pages — often including admin backends, internal tools, and features hidden by frontend permissions. Find each chunk's route path and manually navigate directly to that frontend route to see whether the backend actually blocks it.
**Q3**: The chunks are obfuscated and I can't read the route paths?
**A3**: Chunks usually retain route string constants like `path:"/xxx"` — even if the code is obfuscated, string literals don't change. Just grep `path:` / `name:` / `meta:` to extract the route table.
**Q4**: I got the chunk hash wrong and everything 404s — can't get the files?
**A4**: Switch to [precise runtime parsing]: don't hand-assemble — read webpack's `__webpack_require__.u(chunkId)` function directly in the browser console. It's the official chunkId→URL generator; feed it an id and get the exact URL.
**Q5**: I found a hidden admin route, but entering it on the frontend bounces back to login?
**A5**: Frontend redirect ≠ backend block. Switch to the [hit the API directly dimension]: extract the backend APIs that chunk calls and request the APIs directly, bypassing the frontend page. Frontend route guards are paper-thin — the real criterion is what the backend API returns.

### Determining the validity of extracted hardcoded keys/tokens
**Q1**: I grepped a string in JS that looks like a key — how do I tell if it's a real credential and whether it's useful?
**A1**: Classify first: is it ① a third-party service key (maps/SMS/payment/cloud OSS), ② a static auth token for a backend API, or ③ a public key used purely on the frontend (like a payment public key or captcha sitekey — public by design). Look at how it's used in code: ones placed in the Authorization header are high-risk; ones concatenated as URL params to third-party SDKs are mostly public by design.
**Q2**: How do I quickly verify a suspected key is actually valid?
**A2**: Use the corresponding service's minimal non-destructive call to probe liveness: for cloud AK/SK use identity-query read-only APIs, for a map key call geocoding once, for an SMS key check the balance. Read-only probing — don't actually send SMS or delete resources.
**Q3**: The key looks base64/custom-encoded?
**A3**: Follow the decoding logic for it in the JS — if the frontend uses it, it must be able to decode it, so the decode function is definitely in the JS. Follow the variable flow to the decode point and get the plaintext. Frontend encryption is just a speed bump for someone reading the code.
**Q4**: Verification shows the key is expired/revoked?
**A4**: Don't discard it — switch to the [pattern reuse dimension]: an expired key reveals the naming convention and placement location. Go to historical JS, other subsystems, and mobile packages to find live ones by the same pattern. One leak point often implies a class of leak habits.
**Q5**: The key is valid but low-privilege and can't hit the core?
**A5**: Switch to the [lateral credential dimension]: a low-privilege key can often read higher-privilege credentials in config/logs/object storage, or list other resource names to feed the subsequent attack surface. Treat it as a reconnaissance tool, not the endpoint.

### Cloud AK/SK in JS pivoting to the cloud attack surface
**Q1**: I found what looks like a cloud provider AccessKey/SecretKey in the frontend config — how does the whole approach shift?
**A1**: This is the signal to jump from "attacking the web" to "attacking the cloud." First use the official CLI/SDK with the credentials to run an identity query (who am I) to confirm the account and determine whether it's a root account or a sub-account/RAM role. Don't rush to list all resources — map out the permission boundary first, then move.
**Q2**: Credentials confirmed valid — what do I list next?
**A2**: Prioritize read-only enumeration: object storage bucket list, the current user's policies/permissions, and whether metadata is readable. The goal is to draw the resource map these credentials can touch, not to make changes immediately. Leave mutating operations until after the authorization scope is confirmed.
**Q3**: The credentials are a sub-account with tightened permissions?
**A3**: Switch to the [privilege escalation/lateral dimension]: check whether its bound policies include `PassRole`/`AssumeRole`/policy-editing permissions — these are entry points to cloud privilege escalation chains; or see whether it can read higher-privilege credentials in other services (function compute/CICD).
**Q4**: The credentials expire / trigger a risk-control alert the moment I verify them?
**A4**: This means the target has cloud audit alerting. Switch to the [low-noise dimension]: use pure metadata reads, single calls, and a normal business UA from the target's region; or just abandon the cloud track and return to the web API dimension to avoid exposing the whole operation.
**Q5**: The bucket lists but everything is encrypted / has no sensitive content?
**A5**: Switch to the [indirect intel dimension]: bucket names, object naming conventions, and directory structure are themselves intranet asset naming intel — they can infer other system names and environment segmentation, feeding subsequent subdomain enumeration and API guessing.

### Frontend fake auth and hidden backend bypass
**Q1**: I found a page like `/admin` in the frontend routes, but entering it kicks me back to login — is it hopeless?
**A1**: The key criterion: is it the frontend JS doing `if(!isAdmin) redirect` itself, or the backend returning 403? The former is "frontend fake auth" and extremely common. Cutting the network / changing the JS variable / calling its internal APIs directly can all bypass it. The latter is a real block. Distinguish this first.
**Q2**: How do I quickly tell whether it's frontend or backend blocking?
**A2**: Check whether a backend request is actually sent when the redirect happens. If the page redirects before requesting any API, it's pure frontend blocking; if it sends an API request and only redirects after the backend returns 401/403, it's backend blocking. For frontend blocking, dig out the APIs that page corresponds to and hit them directly.
**Q3**: How do I bypass frontend blocking to see the backend UI?
**A3**: In the console, set the role variable controlling the redirect to true (e.g. `store.user.role='admin'`), or set a breakpoint to skip the route guard. But note: even if the UI renders, the data still has to come from the backend — successful rendering doesn't mean you got the data.
**Q4**: The UI renders, but all the APIs still return 403 from the backend?
**A4**: This path (frontend bypass) ends here — switch to the [API auth itself dimension]: test whether these admin APIs have privilege escalation/unauthorized points, whether they can be called with a low-privilege token, and whether there's a loosely-authed version parallel to `/admin` and `/internal`. The frontend has already given you the full API list — concentrate your fire on backend auth flaws.
**Q5**: The backend auth is strict with no gaps at all?
**A5**: Return to the [identity acquisition dimension]: get a legitimate low-privilege account elsewhere (registration/weak password/horizontal privilege escalation), then come back and test these admin APIs one by one with a real identity — far more effective than testing bare.
### Constructing Unauthorized Access Tests After Interface Discovery
**Q1**: I've extracted a batch of `/api/xxx` endpoints from JS and want to verify which ones allow unauthorized access. How do I test?
**A1**: Hit them in three groups: ① request directly with no token at all; ② with an expired/invalid token; ③ with a valid low-privilege token. Compare the three responses. Many endpoints only add a token on the frontend while the backend never validates it—no token still returns 200.
**Q2**: Most endpoints return 401 without a token, but a few return 200?
**A2**: Those few 200s are the focus. Check whether the response body is real data (not empty/error). If it's real data, that's an unauthorized access vuln; then follow the sibling endpoints of that one (same prefix, change the verb) and keep probing—missing authz often appears in clusters.
**Q3**: The endpoint requires a CSRF token / custom header before it responds?
**A3**: The frontend must set these too, so go back into the JS and find how it's generated / where it's pulled from (often a fixed value or fetched from some `/config` endpoint). Fill in the header and hit it again. These "preconditions" are paper doors, not walls.
**Q4**: Everything is strictly 401—is the unauthorized access path completely dead?
**A4**: Pivot to the [privilege escalation dimension] (needs a low-priv account): don't chase "access without login," chase "can a low-priv account access high-priv data"—change IDs, change tenants, change role params. When unauthorized access fails, horizontal/vertical privilege escalation often still has a chance.
**Q5**: How do I run these endpoints in bulk efficiently instead of clicking one by one?
**A5**: Export the endpoints extracted from JS along with their methods and param templates as a request collection, then use a script to replay in bulk and diff the "with token / without token" responses, auto-flagging anomalies. Humans only look at what's flagged red.

### Reversing Frontend Signatures/Encrypted Params
**Q1**: I want to call an endpoint directly, but it requires a `sign` param and any garbage value triggers a signature error. What do I do?
**A1**: The signing logic must be in the frontend JS (the frontend has to be able to generate it). Set a breakpoint where the request is sent, trace back which function computes `sign`—usually something like `md5(sorted params concatenated + fixed salt)`. Extract the algorithm and salt, and you can reproduce the signature offline and construct arbitrary requests.
**Q2**: The code is heavily obfuscated and I can't trace to the signing function?
**A2**: Use an XHR/fetch hook or set breakpoints on crypto library functions (e.g. CryptoJS method names) and let the browser stop you at the signing scene—read the call stack directly instead of statically reading obfuscated code.
**Q3**: I found the salt but it's dynamically issued at runtime from some endpoint?
**A3**: Then call that issuing endpoint first to get the salt, then compute the signature—forming a two-step chain. Script it and you can automate. A dynamic salt is just one extra hop.
**Q4**: Reversing the signature is too complex (white-box crypto/WASM) and the ROI is too low?
**A4**: Pivot to the [browser reuse dimension]: don't reproduce offline—load the target page directly with a headless browser and call its own signing function to generate the sign (treat the frontend as a signing black-box service). If you can't reverse it, borrow its hand.
**Q5**: Even borrowing doesn't work (strong environment detection)?
**A5**: Fall back and pivot to the [no-signature endpoints dimension]: not all endpoints verify signatures—old versions/internal/auxiliary endpoints often have no signing requirement. Shift your firepower to these soft targets; don't die on the hardest endpoint.

### Hardcoded Internal Network Clues in the Frontend
**Q1**: I found hardcoded internal IPs/internal domains/ports in the JS—what's the use?
**A1**: This is free intel for internal asset mapping. Note down all non-public addresses, internal service names (`xxx-internal`, `gitlab.corp`), and non-standard ports. They reveal the internal topology, naming conventions, and "which services exist." This saves a ton of blind scanning during lateral movement after you get an internal foothold.
**Q2**: These internal addresses aren't reachable from the internet right now—are they meaningless?
**A2**: Not reachable now doesn't mean useless. ① They may be reachable via SSRF from some public endpoint; ② naming conventions can help infer other public subdomains; ③ once inside, you can follow the map directly. Archive them during recon; no rush to use them.
**Q3**: I see internal paths pointing to `swagger-ui`/`/actuator`/`/druid`?
**A3**: These are high-value management endpoints. First try whether the same path is open on the public side (often forgotten to close externally); then make them the first targets after entering the internal network. actuator's env/heapdump often directly leaks config and credentials.
**Q4**: All internal clues are unreachable from the public side, and there's no SSRF either?
**A4**: Pivot to the [SSRF touchpoint mining dimension]: go back into the JS and look for "server-side URL fetch" type endpoints (import, preview, webhook, image proxy)—these endpoints + the internal address table you got earlier = a combo punch into the internal network. If there's no touchpoint, shelve this line for now.
**Q5**: How do I tell which internal address is most worth prioritizing?
**A5**: Rank by service type: config center/registry/CICD/database admin panel > business services > static services. Whatever can grab credentials or code in one shot goes first.

### JS Comments, TODOs, and Debug Residue
**Q1**: When reading JS, should I spend time on comments and commented-out code?
**A1**: Worth it, especially on un-obfuscated or restored source. Comments often contain TODOs (exposing unfixed known defects), temporary backdoor notes, test accounts, internal endpoint addresses, and live evidence like "disable auth for now, re-enable before launch." grep for `TODO`/`FIXME`/`test`/`temp`/`debug`.
**Q2**: I found a test account or default password written in comments?
**A2**: Try it directly, but don't just try it alone—it reveals the password naming habit (e.g. "test account name + weak numeric suffix" patterns), so generate a small targeted dictionary from it to spray other entry points. Credentials in comments often never change.
**Q3**: I see commented-out endpoint calls or debug switches?
**A3**: Commented out doesn't mean the backend deleted it. Take the commented-out endpoint and request it directly—the backend is likely still alive. Try passing debug switches (`debug=true`/`mock=true`) as params to endpoints; they may enable verbose errors or bypass validation.
**Q4**: All comments were stripped by the build tool—not a single one left?
**A4**: Pivot to the [sourcemap/source leak dimension]: original comments still live in the `.map`'s `sourcesContent`; or pivot to the [third-party library dimension]: dependency library comments and version numbers aren't necessarily cleaned during build.
**Q5**: I found lots of comments but they're all useless business descriptions?
**A5**: Don't get bogged down—comments are a bonus, not the main line. Quickly scan the keywords and return to the endpoint and credential main line; spend time where it directly advances things.

### localStorage/Cookie/token Logic Analysis
**Q1**: After login I want to see what sensitive data the frontend stores and where—what do I look at first?
**A1**: Dig through localStorage/sessionStorage/Cookie/IndexedDB. They often store access token, refresh token, user role, tenant ID, even the full user object. Seeing where the token is placed and how it's used determines whether you can later steal/forge it (e.g. a localStorage token readable by XSS).
**Q2**: The token is in localStorage rather than an HttpOnly Cookie—what does that mean?
**A2**: It means once there's an XSS you can steal the token directly. It also means you can read and copy this token right now to replay elsewhere, and analyze its structure and permissions. This is the entry point for escalating XSS impact and session analysis.
**Q3**: It stores a role field `role:"user"`—does the frontend control authorization based on it?
**A3**: Try changing it to `admin` and refreshing—if the UI changes and the backend doesn't re-validate, that's a frontend-controlled authorization vuln. But be sure to verify with backend endpoint responses; a frontend UI change is only a clue, not a conclusion.
**Q4**: Everything is stored in HttpOnly Cookies and the frontend can't read the token?
**A4**: Pivot to the [CSRF/session dimension]: you can't read it but the browser sends it automatically, so shift focus to CSRF feasibility, SameSite config, and session fixation. If you can't steal it, find a way to make the victim's session do the work for you.
**Q5**: I found the refresh token is also stored in plaintext on the frontend?
**A5**: High value—refresh tokens have a long lifecycle, and getting one lets you renew long-term. Analyze its refresh endpoint and rotation strategy to judge whether you can maintain access long-term. This is far more valuable than a short-lived access token.

### Frontend Framework Fingerprinting Determines Extraction Strategy
**Q1**: Why do I need to determine whether it's Vue/React/Angular or something else before extracting?
**A1**: Because different frameworks hide endpoints and routes differently, and the extraction strategy must match: Vue—look for the `vue-router` route table and `axios` instances; React—look for React Router config and `fetch` wrappers; Angular—look for `@Injectable` services and `HttpClient`. Identifying the framework right lets you go straight to where endpoints are hidden.
**Q2**: How do I quickly fingerprint the frontend framework?
**A2**: Look at global variables (`window.Vue`/`React`/`ng`), DOM attributes (`data-v-`/`ng-`/`_reactRootContainer`), bundling characteristics, and chunk naming. Browser extensions (like framework-detection add-ons) give results at a glance.
**Q3**: After identifying the framework, where do I find the endpoint wrappers?
**A3**: There's almost always a unified http wrapper module (interceptors set baseURL, add token, handle errors). Finding this module finds the baseURL and global auth logic; concatenate all relative paths with it to get complete endpoints.
**Q4**: It's an unfamiliar domestic/in-house framework and the patterns don't match?
**A4**: Pivot to the [generic dynamic dimension]: no matter the framework, it ultimately goes through the browser's `fetch`/`XHR`. Hook these two low-level APIs and no framework's requests can escape. If framework identification fails, drop to the network layer to capture.
**Q5**: Server-side rendering (SSR/Next/Nuxt)—lots of logic is invisible on the server side?
**A5**: SSR pages often have embedded `__NEXT_DATA__`/`window.__INITIAL_STATE__` JSON containing server-prefetched data and endpoint results; reading this JSON directly often yields endpoints and data that don't appear in the frontend JS.

### Fetching JS Directly Blocked by WAF/CDN
**Q1**: Requesting the target JS directly gets blocked by WAF, or the CDN returns a challenge page, and I can't get the source file. What do I do?
**A1**: JS is a public static resource with many bypasses: ① use a real browser UA and full headers (WAF often blocks bare UAs); ② grab the same file from search engine snapshots/public archives; ③ fetch from other CDN edge nodes or directly from the origin IP. Don't pull with a scanner's default fingerprint.
**Q2**: The archive doesn't have this new JS version either?
**A2**: Pivot to the [real browser loading dimension]: since the browser can render the page and load the JS normally, use a headless browser with a full session to load it, then dump the JS from memory/cache instead of hard-pulling with curl. Let the browser pass the WAF for you.
**Q3**: Even browser access is blocked by a human verification challenge?
**A3**: Then the target has strong protection. Pivot to the [bypass asset dimension]: test/staging/mobile API gateways/partner subsites often reuse the same frontend but with weaker protection; the JS endpoint list you get there applies equally to the main site's backend.
**Q4**: I want to pull all the site's JS in bulk, but get IP-banned as soon as I go high-frequency?
**A4**: Slow down + rotate egress + pull only necessary files. JS extraction doesn't need high concurrency; slow and steady is stealthier. Getting IP-banned during recon isn't worth it—better slow than cut off.
**Q5**: All bypasses are covered by the same protection?
**A5**: Fall back to the [passive intel dimension]: urlscan/public JS leak repositories/GitHub repos of the target's frontend or third-party integration docs—get the endpoint structure without touching the target at all. If you truly can't hit it head-on, go around.

### Handling JS Obfuscation/Packing and Abandonment Criteria
**Q1**: The core JS I extracted is heavily obfuscated (single-letter variables, control flow flattening)—should I still read it?
**A1**: Layer it first: is it ① ordinary minify (beautify restores readability), ② identifier obfuscation (readable but laborious), or ③ control flow flattening/string encryption (like obfuscator.io). The first two are readable after beautify + symbol restoration; the third needs a deobfuscator (e.g. an AST-level deobfuscator) run first.
**Q2**: Even after running a deobfuscator it's still a mess?
**A2**: Don't read it all—switch to [goal-driven]: you only care about endpoints and keys. Go straight for string constants (URLs, keys)—obfuscation often preserves string literals or has a centralized string decryption function; run the decryption function once and dump all plaintext strings, and the endpoints and keys come out without needing to understand the logic.
**Q3**: The strings are also encrypted and only decrypted at runtime?
**A3**: Pivot to the [dynamic dimension]: set a breakpoint or hook at the string decryption function's exit, let it decrypt itself, and collect plaintext on the side. Or hook the network layer directly to get runtime URLs. When static analysis faces strong encryption, dynamic is always the antidote.
**Q4**: The obfuscation is so strong that even dynamic is hard to follow, and the investment is huge?
**A4**: Abandon this hard bone when appropriate and pivot to the [orthogonal entry dimension]: an endpoint doesn't have to be mined from the hardest JS. Other frontends of the same backend (mobile, old pages, third-party), or direct directory brute-forcing/swagger, may bypass this obfuscated code and get the same endpoints.
**Q5**: How do I set the criteria for "should abandon"?
**A5**: The criterion is marginal return: if you've already gotten enough endpoint surface from other channels and this obfuscated chunk is likely just duplicates of the same batch of endpoints, it's not worth grinding; only keep investing if it clearly wraps unique high-value logic (payment/risk control/core signing).

### Third-Party JS Library Versions and Supply Chain
**Q1**: The JS references a bunch of third-party libraries—is there attack value here?
**A1**: Yes. Extract each library name + version (often in file header comments, `/*! jQuery v1.x */`, or the package's `version` field) and compare against known CVEs. Old versions of rich text editors, template engines, serialization libraries, and UI components often have XSS/prototype pollution/RCE. The frontend also has a supply chain attack surface.
**Q2**: How do I quickly get all libraries and versions?
**A2**: Tools like retire.js specifically scan frontend libraries for known vulns; manually, grep version comments and `package.json` (if leaked). The `node_modules` paths in sourcemaps can also list the full dependency tree and versions.
**Q3**: I found a library with a known XSS, but I'm not sure the target uses the vulnerable functionality?
**A3**: Go back to the code and look at this library's call sites, confirming whether the vulnerable API is actually used and whether the input is controllable. A library having a hole ≠ the app is exploitable; you need to find the actual path where "user-controllable input flows into the vulnerable function."
**Q4**: All libraries are the latest version with no known holes?
**A4**: Pivot to the [integration config dimension]: the library being secure doesn't mean it's integrated securely—CDN imports without SRI (tamperable), the library's init config enabling dangerous options, postMessage/callback config too loose. Vulns are often in "how it's used" rather than "what's used."
**Q5**: It references an internal/private in-house library?
**A5**: High value—in-house libraries have no public audit, are more likely to have holes, and their names/paths leak the internal tech stack and repo location. Focus on reading it and go find its source repo.
### GraphQL Endpoint Discovery and Exploitation
**Q1**: While extracting APIs, I find requests hitting `/graphql`. How should I adjust my approach?
**A1**: GraphQL differs from REST — it's not a pile of fixed paths but a single endpoint plus a query language. First try an introspection query (`__schema`); if enabled, you can pull the complete list of types, fields, and query/mutation definitions — equivalent to getting the full API documentation.
**Q2**: Introspection is disabled?
**A2**: Pivot to the [frontend query extraction dimension]: the frontend JS must have the query/mutation statements it uses hardcoded (often in `.graphql` files or template strings). Extract these to learn which fields and operations exist, then infer unexposed fields based on naming conventions.
**Q3**: Once I have the schema, what should I focus on?
**A3**: Look for sensitive queries (user info, internal config) and mutations (data modification, privilege escalation). Common GraphQL issues: missing field-level authorization (some fields bypass object-level permissions), batch query amplification, and aliases bypassing rate limits.
**Q4**: There's auth, and anonymous queries return nothing?
**A4**: Pivot to the [privilege escalation dimension]: use a low-privilege token to try querying high-privilege fields or other people's objects — GraphQL authorization is often implemented inconsistently at the resolver layer, and some nested field may be missing validation. Test field by field, not the whole query at once.
**Q5**: The target isn't GraphQL but I want to confirm?
**A5**: Try common paths (`/graphql`, `/api/graphql`, `/query`) plus a minimal introspection probe. If it returns GraphQL-style errors (with `locations`/`errors`), it's confirmed. Don't brute-scan GraphQL like ordinary REST.

### Credentials in Frontend Upload / OSS Direct-Upload Logic
**Q1**: The page has file upload, and the frontend uploads directly to object storage. What can I dig here?
**A1**: Direct upload means the frontend must obtain temporary upload credentials (STS token / presigned URL / policy). See which endpoint it calls to exchange for credentials and how broad the credential permissions are. Common mistakes: overly broad permissions granted (can write the whole bucket or even read), policy not restricting path/type.
**Q2**: The frontend gets a presigned PUT URL?
**A2**: Look at the URL's permission and path constraints. If the path can be changed, you may overwrite others' files or write to arbitrary keys; if the same mechanism can also generate GET signatures, you may read arbitrary objects. Test parameter controllability along the signature-exchange endpoint.
**Q3**: The frontend directly embeds long-term AK/SK to upload (rather than temporary STS)?
**A3**: Serious issue — long-term credential leakage. Pivot directly to the [cloud attack surface dimension] and use it for read-only enumeration to confirm permissions. Embedding fixed cloud keys in the frontend for convenience is a high-frequency, low-level mistake.
**Q4**: Uploads all go through backend relay, and the frontend gets no cloud credentials at all?
**A4**: Pivot to the [upload functionality itself dimension]: change file type/content/path to test SSRF (URL upload), XSS (HTML/SVG), path traversal, and backend parsing vulnerabilities. If you can't get credentials, attack the feature logic.
**Q5**: The credential-exchange endpoint requires login and is strictly restricted?
**A5**: Pivot back to the [low-privilege account privilege escalation dimension]: exchange a credential with your own account and analyze whether its policy can cross boundaries to access other users'/tenants' storage paths. A loose credential mechanism itself is more often the problem than endpoint auth.

### Parameter Enumeration on APIs to Find IDOR
**Q1**: I extracted an endpoint like `/api/order/{id}` from JS and want to verify privilege escalation. What first?
**A1**: First call it normally with your own account and note the response structure and your own resource ID. Then change the ID to an adjacent value / someone else's value. If you can get data that isn't yours, it's horizontal privilege escalation (IDOR). JS often also specifies the ID format (auto-increment/UUID/encrypted), which determines enumerability.
**Q2**: The ID is a UUID/encrypted string, can't simply +1 enumerate?
**A2**: Find where the ID comes from: many list endpoints return a batch of others' IDs (e.g. search, recommendation, comment endpoints). Use list endpoints to bulk-collect valid IDs, then feed them to the detail endpoint to test privilege escalation. UUIDs can't be guessed, but can often be "obtained" elsewhere.
**Q3**: Changing the ID returns 403, privilege escalation blocked?
**A3**: Don't just change one parameter. Try: change the ID while also changing the tenant/org ID, move the ID from body to query, wrap it in an array (`id[]`), switch the HTTP method. Privilege checks often have uncovered edge cases.
**Q4**: Even single-object endpoints are all blocked?
**A4**: Pivot to the [batch/export endpoint dimension]: find `export`/`batch`/`list`/`search`-type endpoints from JS. These aggregate endpoints often have looser auth than single-object endpoints and may leak large amounts of others' data at once. The coarser the granularity, the easier to miss validation.
**Q5**: Auth is strict across the board?
**A5**: Pivot to the [parameter injection dimension]: if enumeration fails, test the endpoints' parameters themselves — SQLi, NoSQLi, sort/filter field injection. Failed ID enumeration doesn't mean the endpoint has no other holes; switch attack types.

### Infrastructure Leaked by Frontend Analytics/Tracking SDKs
**Q1**: JS has a bunch of analytics/stats/monitoring SDK configs. Do these noisy bits have intel value?
**A1**: Yes. Analytics SDKs often configure: reporting domains (exposing other internal/cloud infrastructure domains), project IDs, error-monitoring platform addresses (e.g. self-hosted Sentry), and sometimes API keys. These are free clues for asset mapping, expanding more subdomains and platforms.
**Q2**: I found the DSN of a self-hosted error-monitoring platform (e.g. Sentry)?
**A2**: The DSN contains the project key and reporting address. Check whether this monitoring platform is externally accessible and whether its version has holes — error-monitoring platforms store large amounts of error data with stack traces, parameters, and even credentials. It's an intel goldmine.
**Q3**: The analytics reporting domain points to an unfamiliar internal domain?
**A3**: Add it to the subdomain list to resolve, probe liveness, and fingerprint. Analytics domains are often in a different segment from the main business, possibly with weaker protection — a lever to expand the attack surface.
**Q4**: These SDKs are all standard public-cloud-hosted, no self-built assets?
**A4**: Pivot to the [project ID/tenant intel dimension]: even hosted on public cloud, project IDs, org names, and environment tags (prod/staging) reveal organizational structure and environment segmentation, aiding social engineering and locating other environments.
**Q5**: Too much analytics info to tell what matters?
**A5**: Keep only three categories: non-public domains, self-built platform addresses, and any credential-like strings. Discard the rest of the business analytics (click event names) — don't drown in data volume.

### Beautify + AST Restoration Without Sourcemaps
**Q1**: No sourcemap, JS is one minified line. How to efficiently restore it to something analyzable?
**A1**: First beautify (prettier/js-beautify) to restore indentation and line breaks, making it readable. If variable names are minified to single letters, use AST tools to rename (inferring semantics from usage). The goal isn't perfect restoration but enough to read the endpoints and logic.
**Q2**: Still thousands of lines after beautify, don't know where to read?
**A2**: Don't read sequentially. Use AST to locate key nodes: all network calls (`fetch`/`axios`/`XHR`), all path string constants, all crypto calls. Work backward from these "anchors" to context, rather than reading start to finish.
**Q3**: Want to batch the same extraction analysis across multiple JS files?
**A3**: Write a small AST-based script (e.g. parse with babel/esprima) to uniformly extract URL arguments in CallExpressions and endpoint configs in object literals. Regex misses and false-positives; AST is more accurate — worth a one-off script for big targets.
**Q4**: AST parsing fails (syntax too new / deliberately broken)?
**A4**: Fall back to a [regex + dynamic] combo: regex for rough string extraction, then run dynamically in the browser to fill in. When the toolchain is stuck, combining low-tech means is often faster to results than obsessing over one high-end tool.
**Q5**: After restoration, I find the logic depends on backend-delivered config to be complete?
**A5**: Then first grab the response of that `/config`/`/init` endpoint — frontend behavior is often driven by backend-delivered switch/URL tables. Getting this runtime config reflects the real endpoint surface better than reading dead code.

### Feature Flags / Canary / Debug Switches
**Q1**: JS has a bunch of `if(featureFlag.x)` / `if(config.debug)` switch checks. Can I exploit them?
**A1**: Yes. Behind these switches often hide unreleased features, internal tools, or debug capabilities. First list all flag names and the code blocks they control, especially branches that are off but whose code remains — the feature isn't deleted, just switched off.
**Q2**: The flag is judged locally on the frontend?
**A2**: Then just flip it to true at runtime (modify the memory variable/localStorage) and see if it unlocks hidden features or UI. Frontend flags are switches handed to you — flip freely. But remember feature availability ultimately depends on the backend.
**Q3**: The flag is delivered from the backend `/config` endpoint?
**A3**: Try calling this config endpoint and look at all flags in the response — often including switches the frontend hasn't enabled but the backend recognizes. Some endpoints' behavior can be changed by flag parameters (pass `debug=1` for verbose errors, `preview=1` for unpublished content).
**Q4**: Changing the flag unlocks the frontend, but the corresponding backend endpoint doesn't recognize it?
**A4**: Pivot to the [direct endpoint access dimension]: the flag is just a frontend facade. Dig out the backend endpoints corresponding to flag-protected features and call them directly. If the backend doesn't re-validate the flag, the feature is usable.
**Q5**: No obvious flag mechanism?
**A5**: Pivot to the [environment parameter dimension]: try common debug/environment parameters (`debug`, `test`, `mock`, `env=dev`) as query params on main endpoints — they may trigger different code paths, verbose errors, or looser validation. Even if switches don't explicitly exist, blind testing is worthwhile.

### Frontend JWT Decoding and Structure Analysis
**Q1**: I got the JWT stored in the frontend. Besides using it as a session, what else can I analyze?
**A1**: The JWT header and payload are base64 plaintext — decode directly. Look at payload fields: role, permissions, user ID, tenant, expiry, and whether sensitive info is stuffed in directly. The `alg` in the header determines whether you can play with signatures later.
**Q2**: I see `alg` is HS256/RS256 and want to test signature bypass?
**A2**: Classic attempts: change `alg:none` (some implementations accept unsigned), downgrade RS256 to HS256 signing with the public key as the secret, and brute-force weak HS256 keys. Change role/ID in the payload and re-sign; if the backend accepts it, that's privilege escalation. This is a direct conversion from "information" to "exploitation".
**Q3**: The payload has a `kid` or a field pointing to a key?
**A3**: `kid` may be injectable (path traversal to read arbitrary files as the key, SQLi). This is an often-overlooked high-risk point in JWT, worth testing separately.
**Q4**: The signature is solid, can't bypass at all?
**A4**: Pivot to the [session lifecycle dimension]: analyze token validity, refresh mechanism, and whether it's invalidated after logout (many aren't). You can't bypass the signature, but session management flaws (long-lived tokens, ineffective logout) are equally exploitable.
**Q5**: It's not JWT but a custom token?
**A5**: Go back to the JS to find how it's generated/validated — custom tokens are often more fragile than standard JWT (predictable, weak crypto, containing plaintext info). Non-standard schemes are often better entry points; don't skip just because it's not JWT.

### Where to Turn When All Extracted Endpoints Return 401/403
**Q1**: I tested all endpoints in the JS and they're uniformly 401/403; unauthorized and bypass attempts all failed. Should I give up on this target?
**A1**: No. 401/403 only means "the current identity isn't enough", not "no holes". Systematically switch dimensions: ① first get a legitimate identity (register/weak password/OAuth) and come back; ② test different versions/prefixes of the same endpoint; ③ test parameter injection rather than auth. Strict auth ≠ secure endpoint.
**Q2**: Which dimension is most efficient to pivot to first?
**A2**: Prioritize "getting a low-privilege identity" — many targets have open registration or weak passwords. With a legitimate token, all previous endpoints upgrade from "unauthorized testing" to "privilege escalation testing", doubling the testable area. This is usually the highest ROI pivot.
**Q3**: Can't get any legitimate identity?
**A3**: Pivot to the [endpoint's own non-auth vulnerability dimension]: even if it returns 403, some endpoints process input before auth (e.g. parsing body/querying params), so you can test SQLi, SSRF, XXE, deserialization. Auth blocks "access" but can't block "holes in input processing".
**Q4**: Even input is processed only after auth — completely sealed?
**A4**: Pivot to the [orthogonal asset dimension]: the backend behind this frontend is only one attack surface. Return to asset mapping — subdomains, sibling sites, mobile, supply-chain third parties. Switch entry points. It's normal that a single frontend can't be broken through; red teams attack the whole surface.
**Q5**: How to avoid wasting too much time on a pile of 403s?
**A5**: Set a timebox: run one batch of endpoint tests (with/without token, switch methods, switch versions); if no progress, record and archive, move to the next asset. Info gathering should be breadth-first — don't grind on one dead point.

### Extracting Endpoints from Mobile/Mini-Program Packages
**Q1**: The web frontend is heavily protected and endpoints can't be reversed. Are there other frontends to dig?
**A1**: Yes — the same backend often has a mobile app, mini-program, desktop client. They're "another frontend" with largely the same endpoint list but often weaker protection. Take the app's APK/IPA, or unpack the mini-program package to get the endpoint addresses, signing algorithms, and even hardcoded keys inside, feeding back to the backend the web couldn't break.
**Q2**: How to extract endpoints from mobile packages?
**A2**: Decompile the Android APK (jadx/apktool) and search strings for URLs, hosts, keys; a decrypted mini-program package is just a pile of JS (same extraction as web, even less obfuscated). Mobile developers often hardcode more into the package.
**Q3**: Mobile has strong signing/certificate pinning (SSL pinning), can't capture traffic?
**A3**: If capture is blocked by pinning, pivot to the [static dimension]: don't capture traffic, decompile and read the endpoints and signing logic in code, reproduce offline. Or use frida hook to bypass pinning. If you can't get dynamic, read static — you get the same info.
**Q4**: Mobile endpoints and web endpoints are two completely isolated sets?
**A4**: Even better — mobile-specific endpoints (`/mobile/`, `/app/v2/`) are often an independent and looser attack surface that doesn't exist on web at all. Treat it as a new asset to test separately, not as a supplement to web.
**Q5**: Can't get the mobile package?
**A5**: Pivot to the [endpoint version inference dimension]: even without the package, if the known web endpoint is `/api/web/x`, blind-testing `/api/app/x`, `/api/mobile/x` often hits mobile variants. The very fact that mobile exists is itself an exploitable inference clue.
### Frontend WebSocket Connections and Protocol Analysis
**Q1**: Found that the frontend establishes a WebSocket long connection — how do I do information gathering on this?
**A1**: WebSocket is an often-overlooked attack surface. Start by finding the connection address in the JS (`ws://`/`wss://`), the auth carried during the handshake (is the token in the URL or in the first frame), and the message protocol format. Capture a few real messages to see the command structure (often JSON `{type, data}`).
**Q2**: WebSocket messages look like they can send commands?
**A2**: Analyze which message types exist and their respective parameters, then try constructing command types that don't appear in the frontend (the backend handler may support them but the frontend doesn't use them). Each WS message type is effectively an "endpoint," and it often lacks the per-request auth that REST has.
**Q3**: Can the handshake auth be bypassed?
**A3**: Test: whether the handshake succeeds without a token, whether every message after the handshake is permission-checked (often it's only checked once at handshake, then it's free rein), and cross-origin handshakes (CSWSH, the WS version of CSRF). Coarse-grained WS auth is a common weakness.
**Q4**: The WebSocket uses a custom binary protocol and I can't read it?
**A4**: Switch to the [frontend codec dimension]: the frontend must have encode/decode functions (protobuf schema or custom serialization) — extract them from the JS and you can parse and construct messages. You can't read the protocol because you haven't found its codec yet.
**Q5**: WS won't budge, or there's no WS?
**A5**: Switch back to the [regular HTTP endpoint dimension]. WS is a supplementary attack surface, not a mandatory path; once you confirm there's nothing there, return to the main line — don't over-invest in one long connection.

### .git / Backups / Source Code Leakage
**Q1**: The frontend JS is heavily obfuscated and I want the original source directly — what side doors are there?
**A1**: Try common source leaks one by one: `/.git/` (if the directory is downloadable, the whole repo can be restored), `/.svn/`, backup files (`.zip`/`.bak`/`.old`/`.swp`), `.DS_Store` (leaks filenames), and exposed `/node_modules/`. There are many paths to frontend source leakage — obfuscation can't stop these ops oversights.
**Q2**: `/.git/config` is accessible — how do I pull down the source?
**A2**: Use a git leak exploitation tool (GitHacker/dvcs-ripper) to pull the entire `.git` and restore the working tree and history. Historical commits often contain deleted keys, configs, and internal endpoints — more valuable than the current code.
**Q3**: The `.git` directory listing is disabled, but I suspect the files are there?
**A3**: A disabled directory listing doesn't mean files can't be read. Request known filenames like `.git/HEAD` and `.git/index` directly following the fixed structure. If you can read them, you can still restore. Don't give up just because the directory returns 403.
**Q4**: I've tried every source leak path and there's nothing?
**A4**: Switch to the [build artifacts/CI dimension]: check whether the CI/CD platform (Jenkins/GitLab CI) is exposed, whether artifacts are downloadable, and whether the Docker registry is open. If you can't get into the source, the build artifacts and image layers also contain code and configs.
**Q5**: After getting the source, how do I combine it with the endpoints extracted earlier?
**A5**: Use the source to fill in what the frontend can't reveal: backend route definitions (the complete endpoint list), auth middleware logic (to find bypass points), and credentials and internal network addresses in config files. The frontend lets you guess; the source lets you confirm — together they form the complete map.

### OSINT on Emails/Names/Organizations in the JS
**Q1**: Developer emails, names, and internal org names are scattered in the JS and comments — what can these be used for?
**A1**: This is fuel for social engineering and password attacks. Collect all emails (to infer the corporate email format), names (to generate username dictionaries), and internal system names. They feed: targeted phishing, the username list for password spraying, and looking up these emails' historical passwords in breach databases.
**Q2**: I've got a batch of corporate emails — what's next?
**A2**: First check public breach databases (HIBP-style) for historical password leaks on these emails — many people reuse passwords across sites, and old passwords from breach databases often still log into corporate systems. This is stealthier and more efficient than online brute-forcing.
**Q3**: Can the email format be reverse-engineered to find more accounts?
**A3**: Yes. Once the format is determined (e.g. `firstname.lastname@`), combine it with employee names found from other channels (LinkedIn/official site) to mass-generate valid emails/usernames and widen the spraying surface. A few samples in the JS reveal the entire organization's account naming convention.
**Q4**: The spraying/phishing social engineering line is blocked by security awareness/MFA?
**A4**: Switch back to the [technical dimension]: MFA blocks logins, but these emails/names are still intelligence for determining "which system is whose responsibility" and "internal naming habits," aiding technical attacks in targeting. When social engineering is blocked, the intelligence still feeds back into the technical line.
**Q5**: There are no names or emails in the JS at all?
**A5**: Switch to the [metadata dimension]: dig the same kind of intelligence from sourcemap paths (containing developer usernames like `/Users/zhangsan/`), the author fields of library files, and organization info in CDNs/certificates. Personal info hides in many inconspicuous metadata spots.

### Attack Surface Read from Frontend Resources: CSP/CORS
**Q1**: During information gathering, should I also analyze the target's CSP and CORS configs?
**A1**: Yes. The CSP and CORS in response headers directly expose the attack surface boundary: CSP's `script-src`/`connect-src` whitelist lists all the domains it trusts (if any are controllable/expired, CSP can be bypassed); if CORS's `Access-Control-Allow-Origin` is misconfigured (reflecting Origin + allowing credentials), that's a hole for cross-origin data theft.
**Q2**: The CORS header returns `Access-Control-Allow-Origin: *` or reflects my Origin?
**A2**: If it also has `Allow-Credentials: true` (when reflecting), that's high-risk — you can read endpoint data with the victim's session from any site. Test: change to a malicious Origin to see if it's reflected, and whether subdomains/similar domains are trusted. This turns the endpoints extracted earlier from "needs privilege escalation" into "can be stolen cross-origin."
**Q3**: The CSP `script-src` whitelist has a third-party CDN or JSONP endpoint?
**A3**: That's a CSP bypass entry — if the whitelist has a domain allowing JSONP/user uploads/expired-unregistered, you can load malicious scripts on it to bypass CSP. Treat the CSP whitelist as a "list of trusted but potentially exploitable domains" and audit each one.
**Q4**: Both CSP and CORS are configured strictly, no gaps?
**A4**: Switch to the [CSP report endpoint dimension]: CSP's `report-uri` exposes an internal endpoint; even strict CSP can be bypassed via missing `base-uri`/`form-action`, or nonce reuse. Strict config means looking for missing directives, not giving up entirely.
**Q5**: The target has no CSP?
**A5**: That's good news, not bad — no CSP means once you find XSS there's no mitigation. Turn your attention back to the [XSS input point dimension]: any endpoint extracted earlier that echoes user input is worth testing.

### Automated Toolchain for Endpoint Extraction vs. Manual Extraction Trade-off
**Q1**: Facing a big target, should I run the toolchain fully automated or extract endpoints manually?
**A1**: In stages: use automation for breadth (katana crawling + gau pulling history + LinkFinder extracting paths), covering the whole site in minutes; rely on manual work for depth (core business JS, signing logic, auth flows read by a human). Tools are responsible for "not missing," humans for "understanding." Going pure manual from the start will kill you; pure tools will miss the key logic that requires understanding.
**Q2**: Automation produces thousands of URLs — how do I dedupe and rank them?
**A2**: First normalize (strip hash params, merge same-pattern paths), then rank by value: those with sensitive verbs, non-public prefixes (`/internal`/`/admin`), and complex parameters first. Tool output is raw material — it must pass through a classification funnel before feeding a human.
**Q3**: Many paths extracted by tools are dead links/static resources?
**A3**: Add a step of liveness probing and content classification (response code + Content-Type) to filter out 404s and static resources. Don't treat noise as an endpoint list to test — it'll drown the real signal.
**Q4**: The tools have all run and still no valuable endpoints found?
**A4**: Switch to the [manual dynamic dimension]: walk through the key business flows (login, ordering, upload, backend operations) in the browser yourself while capturing traffic. Tools can't crawl endpoints that require interaction/specific state to trigger — manual walkthroughs fill this blind spot.
**Q5**: How do I merge the toolchain results with the manual extraction results?
**A5**: Build a unified endpoint list (path + method + params + source + auth status), fill it from both automated and manual, and after deduping use it as the single source of truth for subsequent testing. Avoid testing the same endpoint twice, or missing what one source found when in another phase.

### Endpoint Version Comparison to Find Legacy/Internal Endpoints
**Q1**: The extracted endpoints are all `/api/v2/` — how do I tell if there's an older or internal version to hit?
**A1**: The version number is an obvious clue. Since there's v2, blindly try v1, v0, v3 (unreleased), as well as `/internal/`, `/beta/`, `/legacy/`. Old-version endpoints are chronically unmaintained with looser auth and validation — a stable soft spot. The JS may only use v2, but the backend v1 routes are often still mounted.
**Q2**: v1 turns out to be accessible with looser auth?
**A2**: Focus your testing — take operations blocked on v2 and try them on v1. Common: v2 added permission checks, v1 forgot; v2 fixed an injection, v1 didn't. The old version of the same feature is a ready-made backdoor to bypass the new version's protections.
**Q3**: How do I systematically discover all version variants?
**A3**: Pull old JS from historical archives (wayback) — it contains the old endpoint paths used back then; then do version-number/prefix fuzzy substitution on current endpoints to mass-probe liveness. The "disappeared endpoints" from diffing old and new JS often still live on the backend.
**Q4**: All versions point to the same strict backend, no legacy?
**A4**: Switch to the [environment dimension]: the same endpoint on test/staging/dev subdomains is often older and looser. If versions don't differ, change environments to find differences. The same-named endpoint on `api-test.`/`api-dev.` may have a completely different protection level.
**Q5**: Found an `/internal/` endpoint but it's 403 from the external network?
**A5**: Record it and switch to the [SSRF/after-entering-intranet dimension]: internal endpoints are by design not exposed externally, but when reached from inside or via SSRF they're often zero-auth. Can't hit it now — archive it to hit first thing when you have an intranet foothold or SSRF.

### Sensitive Fields in Response Bodies Unused by the Frontend
**Q1**: The endpoint only shows a few fields on the page, but the captured response body has far more fields — is this worth looking at?
**A1**: Very much so. Backend "over-returning" is a high-frequency info leak: the frontend only renders username and avatar, but the response body may also carry phone numbers, ID cards, password hashes, internal state, and other users' fields. The frontend not displaying them doesn't mean they weren't sent. Read the raw JSON field by field, not just the rendered UI.
**Q2**: How do I systematically find this kind of over-returning?
**A2**: For each data endpoint, compare "the full set of returned fields" with "the fields actually used on the page." The difference set is the hidden leak. Especially look at user/order/detail endpoints, and list endpoints (leaking a whole batch of people's hidden fields at once).
**Q3**: I see fields resembling passwords/keys/tokens in the response?
**A3**: Even if the frontend never uses them, they're genuinely sent to the client. Password hashes can be brute-forced offline, internal tokens may be directly usable, and other users' sensitive fields are a data leak. Make a separate list of such fields to confirm the impact.
**Q4**: The returned fields match what the frontend uses, nothing extra?
**A4**: Switch to the [error response dimension]: a clean normal response doesn't mean a clean abnormal response. Deliberately pass bad parameters to trigger errors — the backend often spits out stack traces, SQL, internal paths, and configs in error messages. If over-returning fails, look at over-erroring.
**Q5**: I want to batch-find this kind of leak across many endpoints?
**A5**: Call all endpoints normally to collect response bodies, then scan all JSON with keywords (`phone`/`idcard`/`password`/`salt`/`secret`/`internal`). The value of frontend extraction closes the loop here — knowing which endpoints exist is what lets you audit each one for what it actually spits out.

### Judging Sensitive Data Under Frontend Client-Side Encryption
**Q1**: Captured traffic shows the request/response bodies are encrypted ciphertext — the frontend does client-side encryption, so how do I still analyze it?
**A1**: Client-side encryption means the encrypt/decrypt logic must be in the frontend JS (otherwise the frontend couldn't use it). Don't stare blankly at the ciphertext — go back to the JS to find the encrypt/decrypt functions, usually AES/RSA wrappers. Once you have the key/algorithm, you can decrypt in Burp to see plaintext and also encrypt to construct arbitrary requests.
**Q2**: How do I quickly locate the encrypt/decrypt functions?
**A2**: Set breakpoints on the APIs of common crypto libraries (CryptoJS/JSEncrypt/forge), or hook `JSON.parse`/the request-sending point to stop the browser at the encryption scene and view the call stack. You can also search for features in the ciphertext (base64 length, IV position) to reverse-infer the algorithm.
**Q3**: The key is a fixed value hardcoded in the JS?
**A3**: Then client-side encryption is basically useless — extract the fixed key, write a Burp plugin to auto-decrypt/encrypt all traffic, and subsequent testing is as if unencrypted. Client-side encryption with a fixed key only stops script kiddies, not people who read code.
**Q4**: The key is dynamically negotiated from the backend each session (like the frontend implemented its own TLS)?
**A4**: Switch to the [browser reuse dimension]: don't reproduce the negotiation offline — just load the page with a headless browser and use its already-negotiated key and encrypt/decrypt functions to process your payload. If the negotiation is too complex, let the frontend act as the encrypt/decrypt proxy itself.
**Q5**: Reversing the encryption is a big investment — is it worth it?
**A5**: The criterion depends on the goal: if you just want to see the data, there may be an easier path (the response is plaintext after rendering — read it directly from the DOM/memory); only if you need to actively construct attack payloads must you decrypt. First ask "do I actually need to construct ciphertext" — often there's a shortcut to read plaintext, and you don't need to hard-reverse the encryption.
