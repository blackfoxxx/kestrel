# Web · CMS General Playbook: Fingerprint → Known Vulns → Admin getshell

### When you get a Web target, should the first step be rushing to scan for vulns?
**Q1**: Facing an http://targetX, do I just fire up a vuln scanner, or do something else first?
**A1**: Don't rush to scan. Vuln scanning is "looking for nails with a hammer"—low efficiency and noisy. The first priority is **fingerprinting**: figure out "what this is" (CMS/framework/middleware/language) first, then decide "what to hit." Criterion: once you've confirmed the CMS brand + major version, every subsequent step (finding EXP, finding admin panel, finding upload points) collapses into a finite set, and decision cost drops sharply.
**Q2**: How do I quickly determine the CMS brand?
**A2**: Cross-reference multiple dimensions; don't trust a single feature. Look at: ① characteristic paths (/wp-admin, /administrator, /admin.php, ?s=module styles, etc.) ② static resource fingerprints (favicon hash, specific js/css paths, meta generator) ③ response headers (X-Powered-By, Set-Cookie names) ④ path conventions in robots.txt/sitemap/copyright strings.
**Q3**: What if multiple features contradict each other?
**A3**: It means possible secondary development/wrapping/reverse proxy. Go with the hardest-to-forge evidence: favicon hash and unique resource paths are more trustworthy than copyright strings. The contradiction itself is intel—wrappers often change the frontend but not the backend, so backend paths and default vulns may still be there.
**Q4**: What if the fingerprinting path yields nothing at all (everything heavily modified)?
**A4**: Switch to an orthogonal dimension—from "identifying brand" to "identifying behavioral traits": framework traces in error pages (404/500 stack traces), parameter styles, Cookie structure—infer the underlying framework rather than the top-layer CMS. If that fails too, enter pure black-box mode: "find generic vuln classes by input point," independent of brand.
**Q5**: After confirming the brand, what's the next decision?
**A5**: Immediately pursue the **exact version**. Brand + version is what maps one-to-one to known vulns; without a version, known vulns are just a probability game.

### CMS brand confirmed—how to pin down the minor version
**Q1**: I know it's some CMS, but the vulns are highly version-dependent. How do I determine the version?
**A1**: Version is worth more than brand. Avenues: ① version declaration files (CHANGELOG, README, version constants, composer.json/package.json) ② versioned resource paths or ?ver= parameters ③ existence probing of files unique to certain versions (A present, B absent → falls in a range).
**Q2**: Version files deleted/denied?
**A2**: Switch to "differential fingerprinting"—build a comparison library from static resources that change between versions (content hashes of js/css/images); a response-body hash hit pins the version. Passive, doesn't rely on sensitive files being readable.
**Q3**: Can only narrow to a range, not a specific point?
**A3**: Good enough—proceed. Vulns spanning the whole range: hit directly; vulns only in a sub-range: probe with harmless PoC in "if present, jackpot; if not, fall back" order.
**Q4**: Version looks new, like it's patched?
**A4**: Don't give up on known vulns. Many sites are "new version but patches not applied" or "only core patched, plugins not." Pivot to: ① check that version's **1day** (just disclosed, most sites unpatched) ② shift firepower from CMS core to **third-party plugins/themes/extensions**—version-independent, slow to update, a known-vuln disaster zone.
**Q5**: Can't confirm version at all, time is limited—where to go?
**A5**: Abandon "version-driven," switch to "input-point-driven." Regardless of version, enumerate all controllable inputs (search/login/register/password reset/upload/API) and black-box test each point by generic vuln class. Version is just a prior for efficiency, not a necessity.

### With brand + version, how to systematically find known vulns
**Q1**: Brand and version are both confirmed—how do I turn that into an executable attack list?
**A1**: Build a "version → vuln" mapping and sort by **gain/cost/stealth**. Priority: unauthenticated RCE > unauthenticated arbitrary file read/write > unauthenticated SQLi (can dump admin panel) > post-auth RCE > vulns requiring high privilege. The fewer preconditions, the more likely a one-shot hit.
**Q2**: Many vulns—which to hit first?
**A2**: Hit the **fewest-preconditions and stealthiest** first. A login-required RCE is less valuable than first checking for an unauthenticated config-file read—reading DB passwords/keys may change the whole game. Also assess noise: low-noise info disclosure to map the environment first, then decide the kill shot.
**Q3**: Is copying a public EXP directly reliable?
**A3**: Not reliable—you must understand the principle first. Public EXPs are often gutted of key payloads, hardcode another environment's paths, or carry backdoors. Understand the trigger chain and build your own payload; EXP is reference only—otherwise when it fails you can't tell "no vuln" from "broken EXP."
**Q4**: A known vuln hit with no response—no vuln, or environment issue?
**A4**: Separate the variables. First use **harmless probes** to confirm the vuln exists (time-based blind, DNSlog to confirm SSRF/command execution egress), then exploit. Distinguish "vuln doesn't exist" vs "exists but exploit conditions unmet (open_basedir, disable_functions, no output)"—the latter means change technique, not vuln.
**Q5**: All known vulns tried, all ineffective—what now?
**A5**: Switch orthogonal dimensions: ① from "CMS itself" to **runtime environment** (known vulns in middleware/interpreter/backend components) ② from "known vulns" to **config flaws** (directory traversal, backups, source leaks, default creds, unauthenticated endpoints) ③ from "generic vulns" to **business logic** (IDOR, flow bypass, captcha flaws). Real sites often die on config and logic, not CVEs.

### Unauthenticated attack surface first: what to check before the login box
**Q1**: I see the admin login page—should I go after the login?
**A1**: Don't dive into the login box yet. Before auth there's often an **unauthenticated reachable attack surface**: install page reinstall, unauthenticated APIs, static resource dirs, debug endpoints, forgotten setup/install. Anything "touchable without a password" comes before brute-forcing login.
**Q2**: How to enumerate the unauthenticated surface?
**A2**: ① Is the install/init path still open (reinstall = direct control) ② debug/dev endpoints (debug/test/phpinfo/actuator types) ③ unauthenticated data/admin APIs (REST/GraphQL IDOR) ④ paths with directory listing on ⑤ interface lists exposed by swagger/docs.
**Q3**: Found a suspected unauthenticated endpoint but it returns 403/401?
**A3**: Don't give up—try **auth bypass**: change HTTP method, change path case/trailing slash, path traversal (..;/ , %2e), forge origin headers (X-Forwarded-For/X-Original-URL), swap Accept/Content-Type. A 403 is often "front proxy blocked it but backend didn't."
**Q4**: Unauthenticated surface fully sealed—where next?
**A4**: Back to the auth boundary but carry intel: usernames, endpoint naming conventions, error messages gathered from unauthenticated enumeration feed into optimizing **auth attacks** (targeted weak creds, password-reset logic, SQLi login bypass). Unauthenticated recon output feeds the auth attack.

### Found the admin login page: brute-force or bypass trade-off
**Q1**: Located the admin login—is the first move brute-forcing?
**A1**: Brute-forcing is a last resort, not first choice. Try in order: ① default/weak creds (small high-frequency set, no lockout trigger) ② login logic flaws (SQLi bypass, auth defects, password-reset takeover) ③ universal password. Only then brute-force. Brute-forcing is noisy, lockout-prone, easily triggers risk control—highest exposure cost.
**Q2**: How to judge whether brute-forcing is viable?
**A2**: First probe **protection mechanisms**: captcha, failure lockout, rate limiting, IP ban. Deliberately fail 3-5 times and observe response changes. If lockout exists, blind brute-forcing locks the real account, making things worse.
**Q3**: Captcha/lockout makes brute-forcing basically walled off—where next?
**A3**: Switch orthogonal: ① attack **auth logic** not passwords—SQLi login bypass, JWT/session forgery, predictable "remember me" tokens, password-reset flow flaws. ② attack **other auth entry points**—API login, mobile endpoints, SSO callbacks, often lacking the frontend's captcha and lockout. ③ if unauthenticated reachable admin functions exist, hit **post-auth vulns** directly.
**Q4**: Don't even know usernames—how to shrink brute-force space?
**A4**: Do user enumeration first: **response differences** in login/password-reset (user-not-exist vs wrong-password error/timing), registration duplicate-name hints, article/comment authors, user objects returned by APIs. After enumerating real usernames, brute-forcing drops from "username × password" to password-only—success rate improves by orders of magnitude.
**Q5**: Got a frontend/low-priv account—can it pry open the admin panel?
**A5**: Try **password reuse** and **IDOR**: same password on admin panel/other systems; low-priv account accessing high-priv functions (change role, directly request admin APIs). Many CMSes share the user table between frontend and backend—a frontend weak password may be the breakthrough.

### Inside the admin panel, how to getshell (general playbook priority)
**Q1**: Already in the admin panel—how to get code execution fastest?
**A1**: Try by success rate: ① **template/theme editing** (write script directly into template files) ② **plugin/extension upload** (install a plugin carrying a webshell) ③ **file upload points** (avatar/attachment/media library + parse bypass) ④ **config-item file writes** (some settings land as scripts: site config, pseudo-static, cache) ⑤ **database operations** (into outfile where SQL executes, or modify config).
**Q2**: Many admin functions—how to locate "can write files/can execute" points?
**A2**: Watch three categories: anywhere that lets you **input code/templates/rules** (template engine, pseudo-static, custom tags), anywhere that **uploads files**, anywhere that **edits and saves to the server** (online editor, import/export, backup/restore). These are natural write primitives.
**Q3**: Template editing input is escaped/sandboxed?
**A3**: Try **SSTI** sandbox escape (identify the engine first, then target it). If truly sandboxed dead, switch to "upload + parse" chain: upload a non-executable-extension file, then use a parse vuln or .htaccess/config to make it execute as a script.
**Q4**: Got getshell but low privilege (www-data)—should I escalate immediately?
**A4**: Don't rush privilege escalation—first "root + expand": drop a stable stealthy webshell/memory shell, grab everything the current privilege allows (database, config, keys, intranet reachability). Privilege escalation is a separate later phase; the current goal is to stabilize the foothold and collect next-hop intel.
**Q5**: Admin panel has no file-write points at all (pure display admin)—what now?
**A5**: Switch to "**other post-auth vulns**": admin-reachable SQLi (→ write files/read config), admin-parameter-triggered deserialization/file inclusion, admin SSRF (hit intranet). getshell doesn't require "upload"—a post-auth SQLi plus DB file-write privilege works equally. If still nothing, fall back to using **sensitive info** read from the admin panel (DB config, keys, other systems' creds) for lateral movement—bypass this machine and hit what's behind it.

### Upload/file-write blocked by WAF—what now
**Q1**: Uploading a webshell is blocked by WAF—abandon this point?
**A1**: Don't abandon. First locate **which layer is blocking**: filename/extension? Content-Type? file content (eval/system signatures)? request structure? Test item by item with controlled variables—a clean legit file passing means content/name is blocked; a malformed request blocked means structure is blocked.
**Q2**: Content signatures blocked?
**A2**: Switch to **evasion/mutation**: webshell encryption/encoding, split keywords, obscure execution functions, dynamic concatenation, callback/variable functions. First upload a "harmless probe" (minimal script that only writes a timestamp) to confirm it passes, then progressively load the payload, binary-searching the blocked keyword.
**Q3**: Filename/extension blocked?
**A3**: Switch to **parse bypass + extension bypass**: case variation, double-write, obscure executable extensions, multi-extension, combined with middleware parse quirks. Or change approach: upload a legit extension (image/doc) containing code, then load it via file inclusion/parsing.
**Q4**: Request structure/parameters blocked?
**A4**: Switch to **HTTP-layer obfuscation**: malformed multipart boundaries, Content-Type forgery, parameter pollution, chunked transfer, case and whitespace perturbation. Many WAFs and servers have parser differentials.
**Q5**: Upload path welded shut by WAF—where to pivot overall?
**A5**: Bypass upload: ① switch to **non-upload file-write primitives** (SQLi file write, log inclusion, config write) ② switch to **memory shell/fileless landing** (deserialization to memory shell, no disk write to bypass file-based rules) ③ switch **target** (WAF usually only guards Web—hit other services/ports in the same subnet not covered).
**Q6**: Suspect it's a cloud WAF in front—can I bypass it itself?
**A6**: Try **tracing the real origin IP**: historical DNS, subdomains, same-cert assets, mail headers, SSRF callback, origin direct-connect misconfig. Find the real IP and hit the origin directly—the cloud WAF is useless. This is the classic orthogonal pivot when blocked by CDN/WAF.

### Target behind CDN/WAF: who to hit first
**Q1**: Target resolves to CDN, direct hits don't work—how to proceed?
**A1**: First decide whether to bypass the CDN. If it's acceleration-only, no protection—hit vulns as usual; if it's a security CDN/cloud WAF, prioritize **finding the origin's real IP**: global multi-region DNS history, subdomains (many not on CDN), SSL cert fingerprint search for same-cert assets, target's active egress points (mail/SSRF/webhook), C-segment association.
**Q2**: Found several candidate IPs—how to confirm the origin?
**A2**: Bind the Host header to candidate IPs and request directly, compare whether the response matches the main site (same title/same specific resource). Match = origin; hardcode into hosts, and all subsequent attacks go to the origin, bypassing protection.
**Q3**: Can't find the origin no matter what—must punch through the CDN?
**A3**: Switch to **low-signature attacks**: use vuln classes that don't trigger rules (logic, IDOR, info disclosure usually not covered by WAF rules), avoid high-signature SQLi/RCE payloads, or mutate payloads to bypass rules.
**Q4**: CDN also does rate limiting/IP banning?
**A4**: Switch to **slow-down + distributed**: drop frequency below threshold, rotate egress IPs (proxy pool), replace brute-force/enumeration with low-frequency precise operations, prefer "one-shot hit" vulns over blind injection/brute-force requiring many requests.
### Target Banned Your IP / Triggered Risk Controls — How to Continue
**Q1**: You're mid-attack and your IP gets banned (all timeouts / banned) — can it still be saved?
**A1**: First confirm the **granularity of the ban**: single IP? C-block? session/fingerprint? Try a clean egress IP — if it works, it's an IP ban; if not, it's a finer-grained fingerprint ban (UA/Cookie/TLS fingerprint/behavior).
**Q2**: Confirmed it's an IP ban — how do you switch?
**A2**: Rotate egress: proxy pools, cloud hosts, residential proxies (more like real users, harder to ban in bulk). Use expendable IPs during recon, clean IPs during precise exploitation — don't waste good IPs on high-noise operations.
**Q3**: Switched IPs and still got banned quickly — does that mean it's banning behavior?
**A3**: Switch to **reducing behavioral signatures**: slow the pace, randomize intervals, mimic normal browser fingerprints and access order, strip scanner signatures (default UA, specific headers, fixed path order). Disguise machine behavior as human behavior.
**Q4**: Risk controls are too strong, frontal cost is too high — where to pivot overall?
**A4**: Pivot to attack surface instead of hammering the entry point: ① Change **assets** (other domains/subdomains/adjacent sites/C-blocks — protection strength is uneven, find the weakest link) ② Change **channels** (pivot to other exposed ports: database/cache/management protocols/VPN/mail, often without web risk controls) ③ Change **paths** (in-scope supply chain/third parties/social engineering).

### Source Code Leak / .git / Backup Files: The White-Box Opportunity
**Q1**: Black-box is tough — is there a way to get the source and go white-box?
**A1**: Systematically hunt for **source code leaks**: .git/.svn/.hg leaks, backup files (.bak/.zip/.tar.gz/.sql/date-named), editor temp files (.swp/~), IDE configs (.idea/.vscode), vendor leaks, packaged releases shipped with source. Getting the source = black-box becomes white-box, and vuln-hunting efficiency changes completely.
**Q2**: Found .git accessible — how to exploit it?
**A2**: Use a git leak recovery tool to pull the full .git and rebuild the repo, getting all source + history. **Commit history is especially valuable**: developers often accidentally commit passwords/keys/internal addresses in historical commits, then "delete" them later but the history remains.
**Q3**: Got the source — what to look at first?
**A3**: ① Config files (database/Redis/keys/third-party credentials — may directly change the game) ② Auth and upload-related code (find bypasses and getshell points) ③ Dangerous functions (eval/system/deserialization/file operations) to reverse-locate entry points ④ Hardcoded keys (forge JWT/session/encrypted tokens).
**Q4**: Can't guess backup filenames and brute force yields nothing?
**A4**: Switch to **pattern inference + other leak sources**: build dictionaries from naming conventions (domain/project name/date format); check paths leaked in error pages/logs; check interfaces and paths in JS. If still nothing, abandon the source route and go back to black-box — source is an accelerator, not a necessity.

### All Known Vulns Tried and Ineffective: The 0day/Logic Divide
**Q1**: All public vulns for this CMS verified as absent — should you abandon this entry?
**A1**: First ask "is it really absent or did you not find them all." Blind spots: ① Third-party plugins/themes (separate vuln databases, easily overlooked) ② Custom features from secondary development (not in any CVE database, but may have obvious vulns) ③ The latest 1day/patch diff for this version. Real-world vulns often live in the seam of "CMS + the part the customer modified."
**Q2**: Suspect the secondary-development part has vulns — how to hunt black-box?
**A2**: Go back to "input-point driven": enumerate all custom feature inputs, systematically test each vuln class. Secondary-dev code usually hasn't passed security audit — it's the fattest hunting ground. If you already have the source, directly white-box audit the seam code.
**Q3**: The official latest patch is very recent — want to find a 1day?
**A3**: Switch to **patch diff**: compare code before/after the fix to locate the vuln point and reverse-engineer a PoC. If the target is "new version but hasn't followed the latest patch" or "has a virtual patch but source isn't fixed," the diffed vuln is still exploitable.
**Q4**: How to find logic vulns, and how do they differ from technical vulns?
**A4**: Logic vulns don't look at "is the function dangerous," they look at "**can the flow be disrupted**": privilege escalation, state skipping (skip payment/review/verification), race conditions, parameter tampering (change price/role/negative numbers), password reset/binding takeover. These can't be stopped by WAF and can't be found by scanners — the most orthogonal dimension to pivot to when an agent is stuck.
**Q5**: This CMS is a fortress — how to cut losses tactically?
**A5**: Shift targets rather than hammering: a hardened main site is worth less than a neglected adjacent site/subdomain/test environment/legacy system. If a single point makes no progress beyond a reasonable time, pivot laterally to other assets, mark that point "low priority, return when there's new intel."

### After getshell: Webshell Survival and Backdoor Strategy
**Q1**: Can I just use an uploaded webshell as a foothold directly?
**A1**: First assess **survivability and stealth**. A shell with obvious signatures can be killed/flagged by HIDS at any time — connecting exposes you. Strategy: ① Use an AV-evasion shell or **memory shell** (doesn't touch disk, can't be found by file checks) ② Hide the shell in an obscure location within a normal file rather than a standalone suspicious file ③ Add an access password to avoid takeover by peers/scanners.
**Q2**: How to tell if the landing environment has EDR/HIDS?
**A2**: Do low-key recon before landing: list processes to find security agents, check /etc or registry for traces of protection software, observe whether high-risk commands are blocked/delayed. If EDR is found, switch to "fileless + low-frequency commands" mode — don't use consecutive high-risk syscalls.
**Q3**: After connecting the webshell, command execution is blocked / no output?
**A3**: Separate the problem: confirm whether it's **commands blocked** or **output truncated**. No output → switch to **out-of-band** (DNS/HTTP egress) to confirm whether the command actually ran; commands blocked → switch to **AV-evasion execution** (encoded commands, swap execution components, use language built-ins rather than calling external commands).
**Q4**: Want long-term persistence — what besides a webshell?
**A4**: Deploy multiple orthogonal backdoors in layers: memory shell (stealthy), scheduled tasks/services (persistent but easily found), hidden management entry of a legitimate feature. Principle: different types back each other up — one gets cleaned, another remains; avoid losing all footholds when a single-point backdoor is cleaned.
**Q5**: The landing point was discovered and cleaned, and you can't get back in — what now?
**A5**: Return to intel gathered before getshell for orthogonal re-entry: database/other-system credentials read earlier, internally reachable services, keys. Don't rely on the same exposed web entry — it's being watched right now. Change assets, change credentials, change channels to re-establish a foothold.

### Directory/Path Enumeration: How to Scan Efficiently and Quietly
**Q1**: Need to do directory scanning — just throw a big dictionary at it for full brute force?
**A1**: No. A big full dictionary is slow, noisy, and easily triggers bans. Strategy: start with a **targeted dictionary** — if the CMS is confirmed, use that CMS's dedicated path dictionary, hit rate far higher than a generic one. Precise first, then generalize.
**Q2**: What's most valuable to scan for?
**A2**: Priority: admin entry > backup/source files > config/sensitive files > unauthenticated interfaces > upload directories > debug pages. The goal is to find "things that change the game," not to list every directory.
**Q3**: A pile of 200/302 responses, hard to tell real from fake — what to do?
**A3**: First test a **baseline**: request a random path that definitely doesn't exist, see what a normal "404/exists" looks like. If nonexistent paths also return 200 (fake 404), filter by **response length/content similarity** rather than status code alone.
**Q4**: Scanning blocked by WAF/rate limiting?
**A4**: Switch to **noise-reduced precise scanning**: lower concurrency, manually verify a small number of high-value paths based on intel, rather than full machine brute force. Or switch to orthogonal recon sources — passively extract paths from JS files, sitemap, robots, page links, historical archives, sending zero scan traffic.
**Q5**: Just can't scan out the admin entry?
**A5**: Switch to **passive intel**: capture post-login redirects, check hardcoded admin routes in frontend JS, check variants of the CMS's default admin path, check the redirect Location header. Admin panels are often renamed but frontend code or redirect logic leaks the real path.

### Reverse-Lookup Similar Assets via favicon / Resource Fingerprints
**Q1**: Have one target, want to quickly expand results by finding similar systems?
**A1**: Use **favicon hash / characteristic resource fingerprints** for internet-wide mapping reverse lookup: the same system often shares the same favicon and static resources — use this to reverse-lookup other assets of the same org/vendor. One vuln may hit a whole batch of identical systems.
**Q2**: Why look for similar assets?
**A2**: ① The same known vuln on an identical system is reusable — when the main site is hard, a nearby identical one may be unhardened ② Take down a weakly-protected identical one first, then pivot laterally back to the main target ③ Validate EXP: confirm a payload works on an identical one before using it on the main target, reducing exposure risk to the main target.
**Q3**: Fingerprint search returns a pile — how to filter the truly relevant ones?
**A3**: Filter by **ownership association**: same certificate, same IP range, same registration info, same subdomain naming pattern — those are the same org's assets; merely identical but different org are corroborating evidence, used to validate EXP rather than counted as results.
**Q4**: Fingerprint mapping yields nothing (resources changed / no unique favicon)?
**A4**: Switch to other association dimensions: same SSL certificate, same ICP/whois, same IP reverse lookup, subdomain enumeration, third-party analytics IDs in pages (the same ID often binds multiple sites of the same org). Asset mapping is multi-dimensional cross-referencing — don't hang yourself on the favicon tree.

### Install / Reinstall Page Still Open: Direct Takeover
**Q1**: Scanned and found the CMS install/setup page still accessible — what does it mean?
**A1**: High value. If the install flow isn't locked, possible **reinstall takeover**: re-run the install wizard, point the database at a controlled DB or reset the admin password, directly getting top admin privileges, bypassing all authentication. This is the shortcut from "unauthenticated → full control."
**Q2**: Install page exists but says "already installed" and is locked?
**A2**: Find the **unlock condition**: many CMSes use a lock file to mark installed — if you can delete/bypass the lock check (controllable path, logic flaw) you can reinstall. Or check whether the install flow has **unauthenticated sub-steps** (an interface at some step callable on its own) for partial exploitation.
**Q3**: Reinstalling destroys existing data — should red team do it?
**A3**: Carefully. Authorized red team should avoid destroying production data. Prefer **non-destructive exploitation**: only call sub-interfaces in the install flow that leak info or write files, rather than actually overwriting the database. If reinstall is necessary, first assess impact and authorization boundaries.
**Q4**: Install page was deleted, that route is gone — where to pivot?
**A4**: Pivot to **similar "initialization state" vulns**: config wizards, database connection test interfaces (often have SSRF/file write), import/restore features. These share the same origin as the install page — all "trust the initial config" logic, often lacking authentication.

### After Reading Database/Config Files: How to Use Credentials
**Q1**: Got the database password in the config file via arbitrary file read — next step?
**A1**: Don't fixate on just this one DB. Config files are a **credential goldmine**: database passwords, Redis/MQ passwords, object storage keys, third-party API keys, encryption salts/JWT keys, SMTP. Evaluate what each credential can unlock, exploit in order of "can directly RCE/pivot."
**Q2**: Got the database password but the DB port isn't externally exposed?
**A2**: Switch to **connecting via an existing foothold**: if you already have getshell, connect to the DB locally from the web machine (usually internally reachable). No shell → first get into the internal network by other means, then connect. The DB password's value is realized "when you can get into the internal network" — note it down for later.
**Q3**: Can connect to the DB — how to escalate to getshell?
**A3**: Try **database → filesystem**: write files to the web directory (needs FILE privilege + writable directory + knowing the physical path), UDF/stored procedures to execute commands, change the CMS admin password to enter the backend then getshell via the backend. Pick the path of least resistance.
**Q4**: Got a password hash, not plaintext?
**A4**: Switch to **cracking or reusing the hash**: offline cracking (dictionary/rules/rainbow tables), or some protocols allow direct pass-the-hash. If uncrackable, keep the hash as intel, combine with other clues (password reuse patterns) to narrow scope.
**Q5**: Tried all credentials in the config and none work — where to pivot?
**A5**: Pivot to **key-based exploitation** rather than password-based: JWT/encryption keys in the config can **forge legitimate credentials** (self-signed admin token/session) — this route bypasses the entire "account password" layer, often overlooked but extremely lethal.

### Got SQL Injection: Path Selection from Injection to getshell
**Q1**: Confirmed a SQLi — just dump data directly?
**A1**: Dumping data is the lowest yield. First plan the escalation path: ① Read **admin credentials** → enter backend → backend getshell ② If FILE privilege → **write webshell to web directory** ③ Read **config files/keys** → pivot or forge credentials ④ DBMS features → **directly execute commands**. Choose the escalation chain of least resistance for the target environment.
**Q2**: How to tell if you can into outfile a shell?
**A2**: Three prerequisites: DB account has FILE privilege, target directory is writable, know the web directory's physical path. Missing physical path → first find it from errors/phpinfo/config leaks; missing FILE privilege → abandon file writing, pivot to "read credentials into backend" route.
**Q3**: Injection is blind — can't pull data?
**A3**: Blind injection is slow but automatable. First blind-extract only **the highest-value small amount of data** (admin account password hash, one key), rather than full-table dump. Once you have backend credentials, leave the slow injection route and take the fast backend route.
**Q4**: Injection point blocked by WAF?
**A4**: Switch to **SQLi WAF bypass**: comment/case/encoding/equivalent function/inline comment obfuscation, parameter pollution, change injection location. Or switch **injection technique**: error-based blocked → time-based blind; union blocked → boolean blind. If still nothing, switch **injection point** — a site often has multiple injections, pick a weakly-protected one.
**Q5**: The database is in a restricted environment with no egress and can't write files — what use is injection?
**A5**: Return to the essence of "injection = read capability": read **credentials and config** for lateral movement, read **business data** to find logic breakthroughs, read **other tables** for other system info. Read capability itself is an intel entry — you don't necessarily need to getshell on this machine.
### No-Echo Scenarios: How to Confirm and Exploit Blind Injection / No-Echo RCE
**Q1**: You hit a suspected RCE point with no echo at all — how do you confirm whether it actually works?
**A1**: No echo doesn't mean no execution. Use **out-of-band confirmation (OOB)**: make the target actively reach out to a DNS/HTTP endpoint you control (e.g. run nslookup/curl against your unique subdomain). Receiving the request = the command really executed. This is the key criterion for distinguishing "the vulnerability doesn't exist" from "it exists but has no echo."
**Q2**: You can't even receive DNS/HTTP — the target has no outbound access?
**A2**: Downgrade the confirmation first: use **time delay** (execute sleep, watch the response slow down) to confirm code execution — this works even without outbound access. Once execution capability is confirmed, then solve the data exfiltration problem.
**Q3**: Execution is confirmed but you can't get the echo — how do you bring the results out?
**A3**: Switch to **blind exfiltration**: encode the command output into the domain or path of DNS queries/HTTP requests and bring it out. Or write the results to a web-readable file and then read it. The core of no-echo exploitation is "find another data exit," not waiting forever for the original path to echo.
**Q4**: The target has no outbound access at all and no readable landing spot — almost totally blind?
**A4**: Switch to **in-memory shell / reverse connection**: inject an in-memory shell directly at the exploitation point, then interact through it, bypassing "the original exploitation point has no echo." Or find a way to make the target connect back to you (requires the target to be able to reach some port outbound). Under total blindness, "establishing your own interaction channel" is more practical than fixing the echo at the original point.
**Q5**: Reverse connection is also blocked by outbound restrictions — completely blind, what now?
**A5**: Accept that this machine is a "dumb terminal" and switch strategy: use the blind capability only for **minimal necessary actions** — write a stable webshell to a known readable path, or land a persistence point reachable by other channels, turning "blind execution" into a "semi-blind file read/write channel," then expand gradually from there.

### File Inclusion (LFI/RFI): From Reading Files to getshell
**Q1**: You find a file inclusion point — what first?
**A1**: First confirm the **type and scope**: can it include remote files (RFI) or only local (LFI)? Are there path restrictions/suffix enforcement? RFI can directly include a remote script for getshell — the easiest; LFI requires finding a local file that "can be included and contains controllable content."
**Q2**: Only LFI — how do you escalate to code execution?
**A2**: Find **local files with controllable content** to include: uploaded image webshells, web/middleware **logs** (write the payload into the UA/request then include the log), session files, temp files, /proc-related. The core is "first get malicious content onto some local file, then include it."
**Q3**: There's suffix enforcement (auto-appends .php etc.) or path restrictions?
**A3**: Try **truncation/protocol bypass**: path traversal to locate, wrapper protocols (php://filter to read source, data://, php://input depending on config), encoding bypass. Even if you can't get a shell, at minimum you can **read source to go white-box** and read config files for credentials.
**Q4**: Nothing can be included, all exploitation conditions unmet — where to turn?
**A4**: Downgrade LFI to **arbitrary file read**: read configs for database/key credentials for lateral movement, read source to go white-box auditing for other bugs. Even if file inclusion can't getshell, its "read" capability is a high-value intelligence entry point — don't waste it.

### Deserialization Entry Points: Identification and Exploitation
**Q1**: You suspect deserialization somewhere — how do you confirm the entry point?
**A1**: Look for places that "**feed untrusted input into deserialization**": serialization signatures in cookies/parameters (PHP's O:/a:, Java's rO0AB/ac ed 00 05, .NET's signatures, Python pickle), obvious base64 serialized strings. Identifying the language and serialization format is the prerequisite for choosing a gadget.
**Q2**: Confirmed it's deserialization, but no ready-made exploit chain?
**A2**: Find a **gadget chain**: it depends on which libraries/components the target has loaded. First map the dependencies (errors, source, fingerprinting), then pick the corresponding public gadget. At the same serialization point, swapping different gadget chains is the key variable for "whether it can be popped."
**Q3**: The gadget fired but nothing happened — no chain, or blocked?
**A3**: First use a **probe gadget** (only triggers DNS/delay, no direct RCE) to confirm whether the chain is reachable. Reachable but RCE fails = gadget doesn't match the environment → swap chains; completely no reaction may mean the entry point isn't really deserializing → go back and verify the entry.
**Q4**: There's deserialization but all known chains are blocked by protections/version mismatch?
**A4**: Pivot: ① use deserialization for **non-RCE impact** (SSRF, file read/write, DoS) — that still advances the fight ② switch to **in-memory shell** exploitation to bypass file detection ③ abandon this point and pivot to orthogonal vulnerability classes. Deserialization gadgets are heavily environment-dependent; failing to pop is normal — don't burn your budget on a single point.

### SSTI: Identifying Template Injection and Escaping the Sandbox
**Q1**: Input is echoed to the page — you suspect SSTI, how do you confirm?
**A1**: Use a **math expression probe**: input syntax like {{7*7}} / ${7*7} / #{7*7} for various engines; if it echoes 49, the template is being evaluated server-side = SSTI. Which syntax works directly reveals the template engine type.
**Q2**: SSTI confirmed — how do you escalate to RCE?
**A2**: Pick the **escape chain** by engine: different engines have different paths from the template context object up to command execution (access built-in objects → reflection/introspection → obtain a command execution primitive). Determine the engine first, then apply that engine's mature escape payload.
**Q3**: The engine has a sandbox and the usual escapes are blocked?
**A3**: Switch to **sandbox bypass**: change access paths (different attribute chains to bypass blacklists), string concatenation to bypass keyword filters, encoding bypass. Sandboxes are usually blacklists — there's always some indirect path not sealed off; try object chains one by one.
**Q4**: The sandbox is strict and RCE just won't come out — where to turn?
**A4**: Downgrade the exploitation: even without RCE, SSTI often lets you **read server-side variables/configs/keys** (access config objects), do SSRF, read files. With keys you can forge credentials. Turn "RCE failed" into "info disclosure succeeded" — the fight still advances.

### SSRF: Making the Server Attack the Intranet for You
**Q1**: You find an SSRF (lets the server make requests) — how much is it worth?
**A1**: SSRF is an "intranet entry ticket." Its value lies in accessing, as the server, **things you can't reach externally**: intranet services, cloud metadata endpoints, management ports on localhost loopback. First probe whether the target can reach out and which intranet segments it can access.
**Q2**: What do you hit first with SSRF?
**A2**: Priority: ① in cloud environments, hit the **metadata endpoint** first (may yield temporary credentials/AK-SK, directly escalating cloud privileges) ② **unauthenticated management services** on localhost loopback (often bound to 127.0.0.1 with no auth) ③ unauthenticated services on other intranet hosts (cache/database/management protocols).
**Q3**: SSRF has protocol/domain whitelist restrictions?
**A3**: Switch to **bypass**: change IP notation (decimal/hex/omitted), DNS rebinding, URL parsing discrepancies, redirect following, swap protocols (gopher can construct arbitrary TCP to hit intranet services). gopher upgrades SSRF from "GET only" to "protocol-level interaction."
**Q4**: SSRF can only send requests but gets no echo (blind SSRF)?
**A4**: Switch to **blind hitting + exfiltration**: use DNS to confirm reachability, and use targets that "produce side effects from a single request" (e.g. writing data to unauthenticated Redis/intranet interfaces to trigger RCE) — exploitable without echo. Blind SSRF relies on "hitting targets with side effects" rather than "reading responses."
**Q5**: The intranet is fully isolated, SSRF can't get out and can't hit anything — where to turn?
**A5**: Use SSRF as an **intranet probe**: even if it can't be exploited, use its response differences/timing for **intranet port and liveness scanning**, mapping the intranet topology as intelligence. The scan results guide where to hit once you get a real foothold.

### XXE: Trade-offs in Exploiting XML External Entities
**Q1**: The target parses XML — you suspect XXE, what do you test first?
**A1**: First test **whether entity parsing is enabled**: inject a probe referencing an external entity that makes it request your server (OOB). Receiving the request = XXE holds and outbound access works. This step confirms both the vulnerability and the outbound capability at once.
**Q2**: XXE confirmed — what can you do?
**A2**: Three main categories: ① **arbitrary file read** (read configs/source/credentials) ② **SSRF** (hit the intranet as the server, same as the SSRF chain) ③ RCE in some environments (depends on special extensions). File read and SSRF are the most reliable gains — prioritize them.
**Q3**: With echo you read directly — what about no echo?
**A3**: Switch to **OOB exfiltration XXE**: use an external DTD to splice the read file content into a request to your server and bring it out. No-echo XXE relies on out-of-band channels to get data, same idea as blind injection.
**Q4**: The target disabled external entities / has protections, XXE won't work — where to turn?
**A4**: Pivot to other XML-related issues (XInclude, SOAP/SAML processing flaws) or simply to orthogonal vulnerability classes. Meanwhile, anywhere "the server parses user-supplied structured data" (not just XML, but all kinds of parsers) is the same attack surface — look laterally for similar entry points.

### Front-end Registration / Privilege Escalation: Prying from a Normal User to the Backend
**Q1**: The backend won't budge, but the front-end lets you register a normal user — useful?
**A1**: Extremely useful. Having an "authenticated identity" opens up the **post-auth attack surface**: a normal user can access far more interfaces than a guest, and among them there are often privilege escalations and uploads. Register first, then enumerate all post-auth functionality.
**Q2**: How does a normal user escalate to admin?
**A2**: Try **vertical privilege escalation**: request admin interfaces directly (not shown in the front-end doesn't mean unreachable in the backend), tamper with role/permission fields during registration/profile editing (mass assignment), change user id to access others'/higher-privilege data. Many systems do access control in the front-end but don't validate in the backend.
**Q3**: Privilege escalation is blocked by backend validation?
**A3**: Switch to **horizontal privilege escalation + feature abuse**: laterally access other same-level users' data for a breakthrough, or use features available to normal users (upload/import/share) to find injection or file write. If you can't pry the permissions, look for technical vulnerabilities within "allowed features."
**Q4**: Registration is closed / requires approval?
**A4**: Switch to **obtaining an existing account**: brute-force a normal user with weak credentials, take over via password reset, bypass the registration logic (call the registration API directly to skip front-end restrictions), or grab a set of credentials from info disclosure. The goal is "get any authenticated identity," source doesn't matter.
**Q5**: You really can't get any account — where to turn?
**A5**: Fall back to the **unauthenticated surface and guest-reachable vulnerabilities**, or pivot to other assets. The post-auth attack surface is fat, but the prerequisite is an identity; when you can't get one, don't get stuck on this path — go find an entry elsewhere, and after getting credentials/an intranet foothold you may come back and solve this in turn.

### CAPTCHA / token / SMS: Logic Bypass Approaches
**Q1**: A feature (login/password reset) is blocked by a CAPTCHA — how do you break it?
**A1**: Don't think "recognize the CAPTCHA" first — test "**whether the CAPTCHA is actually validated**": omit the CAPTCHA parameter, send empty, send an old value reused, send concurrent requests, and see whether the backend really validates. Many CAPTCHAs are "front-end decoration / not validated in the backend / generated once and reusable" — logic flaws are far more useful than image recognition.
**Q2**: The CAPTCHA is really validated, but you want to brute-force?
**A2**: Find **validation flaws**: does the CAPTCHA have attempt/expiry limits (no limit = brute-forceable), is it bound to the session, is it refreshed after an error (not refreshed = brute-force the password against the same CAPTCHA). Short CAPTCHA + no refresh + no lockout = directly brute-forceable.
**Q3**: How do you bypass SMS/email CAPTCHAs (password reset)?
**A3**: Attack the **verification logic** rather than guessing the code: is the CAPTCHA brute-forceable (4-6 digits, no lockout), does the response leak the correct code, are verification and reset **two independent steps** (call the reset API directly to skip verification), privilege-escalate to change others' phone/email, is the token predictable.
**Q4**: How do you attack the token (in the password reset link)?
**A4**: Look at the token's **predictability/privilege-escalation**: is it derivable from timestamp/auto-increment/weak randomness, is it bound to the user (unbound = use your own token to change others'), does it expire. Weak token generation is a high-frequency point for password reset takeover.
**Q5**: All bypasses fail, the CAPTCHA/token logic is solid — where to turn?
**A5**: Pivot orthogonally: switch to **entry points without CAPTCHA protection** (APIs/mobile interfaces often have none), switch targets (don't hit this protected feature, hit another). CAPTCHAs only protect specific features — if you can't bypass it, go around it: find where it doesn't cover.

### Middleware / Container Vulnerabilities: Entry Points Beyond the CMS Itself
**Q1**: The CMS itself is clean — where else can you get in?
**A1**: Look up at the **runtime stack beneath the CMS**: web middleware (Nginx/Apache/IIS/Tomcat), application containers, language interpreters, reverse proxies/load balancers, management panels. These are patched independently of the CMS and are chronically neglected — overlooked entry points.
**Q2**: How do you find middleware vulnerabilities?
**A2**: Fingerprint the middleware and version (response headers, error pages, default pages), map its known vulnerabilities: parsing flaws, directory traversal, auth bypass, known RCE, dangerous default configs (e.g. some management interfaces open by default). Middleware versions are easier to expose and easier to leave unpatched than the CMS.
**Q3**: The target runs on containers/cloud — is there extra attack surface?
**A3**: Yes. Container orchestration/management interfaces (unauthenticated orchestration APIs, container management ports), container escape, cloud metadata endpoints (grab cloud credentials). After getshell into a container, focus on evaluating **whether you can escape to the host or move laterally to other containers**, and whether you can grab cloud AK/SK.
**Q4**: The middleware is also all latest-version with no bugs — where to turn?
**A4**: Switch to the **config layer** rather than the version layer: middleware misconfigurations (directory listing, dangerous HTTP methods open, alias/rewrite misconfig causing path traversal or unauthorized access). No matter how new the version, misconfiguration is still exploitable. Config flaws don't care about versions.
### Adjacent Sites / C-Block / Subdomains: Which to Hit First for Lateral Movement
**Q1**: The main target is hardened; you want to break in from the periphery. Do you hit adjacent sites first or the C-block?
**A1**: First clarify the relationships: **adjacent sites** (other sites on the same server) — once taken, you're directly on the target machine, highest value; **subdomains** (other business of the same org) — high lateral value; **C-block** (other hosts in the same subnet) — looser relationship, need to confirm ownership and authorization. Priority: adjacent sites > subdomains > C-block.
**Q2**: How do adjacent sites help against the main target?
**A2**: getshell on an adjacent site on the same server = directly obtaining privileges on the machine hosting the main target, bypassing all of the main site's hardening. So when the main site is tough, treat the weakly-protected adjacent site on the same IP as a "side door" — taking it equals taking the main site's host.
**Q3**: Once a subdomain is taken, how do you get back to the main target?
**A3**: Subdomains are a **source of intel and credentials**: the same org often shares account systems, intranet access, SSO, databases, password reuse. Credentials/intranet footholds obtained from subdomains can be turned back against the main target's intranet side or authentication side, bypassing its frontal defenses.
**Q4**: The peripheral assets are all hardened too, and lateral movement is a dead end — where to turn?
**A4**: Turn to **other dimensions within the authorized scope**: supply chain (third-party systems/open-source components the target uses), social engineering phishing (within authorized scope), exposed non-Web services. Also re-check whether the **authorized scope** is limiting your asset choices — don't cross the line and hit C-block hosts outside authorization.

### JWT / session / keys: Forging credentials to bypass authentication
**Q1**: The system uses JWT/token for authentication — can it be forged?
**A1**: First analyze the token structure and signing mechanism. Common JWT flaws: ① alg=none bypasses the signature ② weak keys allow **offline brute-forcing of the HMAC key** then self-signing ③ algorithm confusion (RS256→HS256 using the public key as the key) ④ signature not verified. If any holds, you can forge any user (including admin).
**Q2**: You've obtained the signing key (leaked from source/config) — how to use it?
**A2**: Directly **self-sign any identity**: craft a token with an admin user/privilege-escalated claim, bypassing the entire login system in one step. This is why keys in config/source are more lethal than passwords — they grant the ability to "forge a legitimate identity."
**Q3**: It's a traditional session (server-side storage), not JWT — can it still be forged?
**A3**: Look at session generation/validation: is the session id predictable, is it bound to IP/UA, is it fixed/injectable. If session data is serialized client-side (with a signature), use the same JWT approach to find the key and forge. For server-side stored sessions, switch to **session fixation/hijacking** thinking.
**Q4**: The token mechanism is airtight and can't be forged — where to turn?
**A4**: Turn to **obtaining a real token** instead of forging: steal tokens via XSS, MITM, token leakage in logs/referer, tokens echoed by other endpoints. If forging fails, find a way to "borrow" a real one. If that fails too, return to the account/password dimension or other entry points.

### API / GraphQL: The attack surface of structured interfaces
**Q1**: The frontend is an SPA and the backend is an API — how does this differ from traditional CMS approaches?
**A1**: The attack surface shifts from "pages" to "interfaces." First **collect all interfaces**: grab routes and interface definitions from frontend JS, find swagger/openapi docs, GraphQL introspection. The more complete the interface list, the more you can test — many interfaces aren't used by the frontend but are reachable on the backend.
**Q2**: What to focus on testing in APIs?
**A2**: ① **Broken access control** (change id/remove auth headers to access others' or admin data — APIs are a hotspot for IDOR) ② mass parameter tampering (mass assignment to change role) ③ unauthenticated interfaces (some interfaces miss auth checks) ④ injection (interface parameters still have SQLi/NoSQLi/command injection).
**Q3**: It's GraphQL — how to attack it?
**A3**: First enable **introspection** to get the full schema (exposing all types and queries). Then look for: unauthenticated queries, broken access control, nested-query DoS, batch queries bypassing rate limits, dangerous operations in mutations. If introspection is disabled, grab the queries used by the frontend and reverse-engineer the schema.
**Q4**: All interfaces have strict auth and IDOR is closed off — where to turn?
**A4**: Turn to **technical vulnerabilities of the interfaces** rather than logic: parameter injection, file upload interfaces, SSRF-type interfaces (those accepting URL parameters), deserialization (interfaces receiving structured data). If logic won't budge, return to the black-box fundamentals of "every input parameter is a potential injection point."

### Password reuse and credential lateral movement: One key opens many locks
**Q1**: You've obtained a set of credentials (account/password from somewhere) — besides the current system, what else can you do?
**A1**: Immediately **reuse laterally**. People and organizations commonly reuse passwords: try the same password on admin panels, other subsystems, databases/SSH/email/VPN. The real value of a credential set often lies not in the system it came from, but in the other systems it can laterally open.
**Q2**: You've obtained a batch of user credentials (a dump) — how to use them efficiently?
**A2**: Do **credential spraying**: extract password patterns (company name + year, seasons, and other common constructions), and try them in bulk against users of other systems. Use "few high-frequency passwords × many users" rather than "many passwords × single user," avoiding lockouts while maximizing hits.
**Q3**: You only have hashes, no plaintext — is reuse still viable?
**A3**: Yes: ① crack offline to plaintext then reuse ② some protocols support **pass-the-hash** directly ③ the hash itself serves as a "same or not" criterion (same hash = same password, revealing reuse relationships). Uncrackable hashes are still intel — don't discard them.
**Q4**: Credential reuse fails entirely — where to turn?
**A4**: Turn to **trust relationships beyond credentials**: keys/tokens/certificates (forge identity rather than guess passwords), established sessions, passwordless trust between machines (common in intranets). Password reuse is one path for lateral movement, not the only one; trust relationships are worth more than passwords.

### Restricted after getshell: disable_functions / open_basedir bypass
**Q1**: You have a webshell but all command-execution functions are disabled (disable_functions) — what to do?
**A1**: Don't assume the shell is dead. There are multiple orthogonal paths to bypass disable_functions: ① find **non-disabled execution functions** (the disable list is often incomplete) ② exploit language/extension features (e.g. LD_PRELOAD combined with triggerable external calls, vulnerabilities in specific extensions) ③ use **in-memory shells** to execute within the process, not relying on the disabled command functions.
**Q2**: open_basedir restricts access to only the web directory?
**A2**: Try **traversal/bypass**: exploit functions not constrained by open_basedir, symlinks, or known bypass tricks to access the target directory. If you can't bypass, exploit **within the allowed range**: configs/credentials in the web directory can still be read and used for lateral movement.
**Q3**: Command execution can't be bypassed and the shell only has file read/write — can you still push forward?
**A3**: Yes. "Read/write" is enough to do a lot: read configs/keys/credentials for lateral movement, write files to locations that can be parsed or loaded by other processes, modify config files to influence application behavior. Treat the "restricted shell" as a "file read/write primitive" rather than a "command line."
**Q4**: All bypasses fail and this machine is completely locked down — where to turn?
**A4**: Turn to **trading your current limited capability for a better foothold**: use the credentials you read to connect to other unrestricted machines on the intranet, find other services on the same machine (with different permission configs). Accept that this machine is locked down, treat it as a "jump box/intel point" rather than a "combat platform," and move the battlefield to the next machine it can reach.

### After a low-privilege shell: Which direction to look during privilege escalation
**Q1**: getshell is a low-privilege user (www-data/apache) and you want to escalate to root/system — what to look at first?
**A1**: First do **systematic information gathering**, then act. Privilege escalation is "finding misconfigurations," not "memorizing exploits." Gather: OS version/patches, running high-privilege services, writable high-privilege files, scheduled tasks, sudo permissions, credential remnants. Use automated enumeration scripts to paint the full picture first, then pick the best.
**Q2**: Gathering is done — how to rank the escalation paths?
**A2**: Prioritize **low-risk, high-certainty** ones: misconfigurations (writable service files/scheduled tasks, improper sudo config, SUID abuse) > plaintext credential reuse (find the root password/key and use it directly) > kernel exploits (last choice, crash-prone and noisy). Misconfigurations are far more reliable than kernel escalation.
**Q3**: What's different to look at for Windows host escalation?
**A3**: Look at **services and tokens**: unquoted service paths, modifiable services, AlwaysInstallElevated, token privileges (SeImpersonate family → potato-family escalation), credentials (passwords and hashes in registry/files/memory). Machines in a domain environment also need evaluation of domain-level escalation paths.
**Q4**: All conventional escalation attempts fail — where to turn?
**A4**: Turn to **lateral instead of vertical**: you can't escalate locally, but the credentials you can read / intranet services you can access with current privileges might be **high-privilege directly on another machine**. The red team goal is to obtain key privileges, not necessarily to escalate vertically on this machine — moving laterally to a softer high-privilege target achieves the goal just the same.
**Q5**: It's a domain environment — is single-host escalation still meaningful?
**A5**: Depends on the goal. If the goal is the domain controller, single-host root/system is just a means to obtain local credentials; the focus shifts to the **in-domain attack chain** (Kerberoast, ADCS certificate attacks, delegation abuse, zerologon-class). Local escalation serves "obtaining credentials/machine identity that can attack the domain," not the endpoint.

### Evasion landing and traces: The trade-off between stealth and speed
**Q1**: Do you need evasion and trace cleanup at every step — won't it slow you down?
**A1**: Weigh it by phase. The **reconnaissance phase** can be a bit noisy (traffic is hard to avoid anyway), but the **landing and persistence phase** must be stealthy — this is the stage most easily caught by EDR/HIDS. Principle: high-value actions (dropping shells, escalation, lateral movement) must be low-signature; low-value probing can tolerate noise.
**Q2**: How to judge how stealthy to be?
**A2**: Look at **environment defense strength** and **mission objective**. In environments with EDR/situational awareness, a single alert may expose everything — must be extremely stealthy; in pure flag-capture scenarios you can be appropriately aggressive. Spend a little cost first probing defenses (is there a security agent, are commands logged), then set strategy accordingly.
**Q3**: You've already triggered one alert — how to stop the bleeding?
**A3**: Immediately assess **exposure level**: has the alert been responded to (IP blocked/shell cleaned/passwords changed). If responded to, the current entry is void — switch to **pre-reserved orthogonal backdoors/credentials** to recover quietly, and don't keep acting on the watched entry. The value of multi-point persistence pays off at this moment.
**Q4**: Should you clean logs? Won't cleaning make it more suspicious?
**A4**: Weigh it. **Authorized red teams usually don't delete business/system logs** (destroys forensics, easily noticed as anomalous). More reliable is "**leave fewer traces**" rather than "delete afterward": use non-landing techniques, avoid audited high-risk operations, reduce traces at the source — better than leaving the more conspicuous signal of "logs were cleared."
**Q5**: Stealth requirements are so high that progress nearly stalls — what to do?
**A5**: Recalibrate **goal and authorization**: what does the mission really need to prove? If it only needs to prove "can getshell/can obtain a certain privilege," stop once obtained — no need to go deeper and trigger more risk. When stealth and progress conflict, return to "the minimum success criterion for this operation," and wrap up once achieved rather than endlessly expanding the results.

### Global deadlock: How to judge when to switch dimensions and re-rank priorities
**Q1**: You've attacked a target for a long time with no progress — how to judge whether to "persist a bit more" or "switch direction"?
**A1**: Set a **stop-loss criterion**: when the same attack surface/same vulnerability class has been tried multiple times in a row with no substantive progress (not just no success, but "no new information produced"), it's time to switch. The criterion isn't time, it's "information gain" — as long as each attempt is still narrowing the unknown, continue; once you start going in circles, switch dimensions.
**Q2**: Which orthogonal dimension to switch to? Is there a systematic method?
**A2**: Go through the **attack surface matrix** dimension by dimension: identification layer (change fingerprinting/versioning methods) → vulnerability layer (known vulns/config flaws/logic flaws/0day) → entry layer (Web/other service ports/authentication entry) → asset layer (main site/subdomains/adjacent sites/C-block/supply chain). Whichever dimension you haven't seriously tried, switch to it. Deadlock usually comes from grinding away in a single dimension.
**Q3**: How to avoid the other extreme of "switching frantically and only skimming each"?
**A3**: Maintain an **attempt log**: for each attack surface, note "what was tried, the conclusion, whether there are remaining paths." Before switching, confirm the current surface is truly "exhausted"; after switching, you can return anytime to points with residual value. With records, you can neither grind nor switch blindly.
**Q4**: You've gone through all dimensions and still can't get in — is it truly unbreakable?
**A4**: Go back and **question the premises**: is the target scope correct (any missed assets/subdomains), is the intel fresh enough (any just-disclosed 1day), are there information blind spots (some leak source unchecked). Deadlock is often not "no vuln" but "incomplete intel." Supplementing intel (re-mapping, re-collecting) is often more effective than brute-forcing.
**Q5**: Confirmed the target is currently truly impenetrable — how to wrap up?
**A5**: Turn to the **time dimension and passive dimension**: mark the target as "awaiting new intel," set up passive monitoring (new vuln disclosures, asset changes, credentials appearing in other channels), and shift effort to more productive targets. Red teaming is a resource-allocation game; a temporarily unbreakable hard target isn't worth unlimited investment — record the intel and fight another day.
