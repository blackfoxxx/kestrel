# Information Gathering · External Asset Mapping and Attack Surface Determination

### Given a root domain/company name, where to cut first
**Q1**: The authorization only gives a primary domain and the company's full name, the attack surface is completely unknown — should I expand the surface first or start probing?
**A1**: Expand first, probe later. At this point any single-point attempt is blind men feeling an elephant. The correct order is "confirm the boundary → organizational association → asset convergence → liveness verification → attack surface clustering → only then pick a breach point." First nail down the boundary of the authorized scope (domains/IP ranges/whether subsidiaries are included) in writing, to avoid overstepping later.
**Q2**: How do I reverse-derive more attackable assets from a company name?
**A2**: Run three orthogonal lines in parallel: ① ICP filing/whois reverse lookup for other domains under the same entity; ② business registration info to find wholly-owned/controlling subsidiaries, then reverse-lookup each one's domains; ③ known IPs to reverse-lookup ASN/IP ranges. Cross-validate the three lines — a single source easily misses things.
**Q3**: What's the criterion — how do I know expansion is "enough"?
**A3**: When the increment of new assets from each new round of enumeration approaches zero, and the sources corroborate each other with no new entities appearing, it has converged. Don't expand infinitely — expansion serves finding a breach, not stamp collecting.
**Q4**: What if the company name is too generic (many same-named entities) and the associations are all noise?
**A4**: This "name reverse-lookup" path is polluted — switch to the [fingerprint anchor] dimension: use already-confirmed real assets (a known IP, a favicon hash, a specific certificate SAN, a unique page copyright string) as seeds for same-origin association, rather than relying on names.
**Q5**: The boundary is fuzzy and I'm unsure whether an asset is within authorization — what then?
**A5**: Exclude by default and record it as pending confirmation — never "hit it first and ask later." The cost of overstepping far exceeds missing one asset. List the suspected assets and ask the authorizer, rather than deciding on your own.
**Q6**: Time/energy is limited — how to balance expansion and probing?
**A6**: Use a "thin expansion + continuous background running" strategy: run active and passive enumeration in the background in batches, while manpower immediately moves to attack surface analysis of confirmed live assets — the two proceed in parallel without blocking.

### Subdomain enumeration: passive-first or active brute-force-first
**Q1**: To enumerate subdomains, which comes first — passive collection or active brute-force?
**A1**: Always passive first. Passive (CT certificate transparency, passive DNS, search engines, cyberspace mapping engines) is zero-touch, zero-alert, and covers historical assets — first eat clean all the free intel that doesn't touch the target.
**Q2**: How do passive sources complement each other — why not use just one?
**A2**: CT logs excel at assets that have had certificates issued; passive DNS excels at what has ever been resolved; cyberspace mapping engines excel at services exposed on the public internet; search engines excel at things with external links. Any single source has blind spots — you must merge and dedupe multiple sources.
**Q3**: After passive is done, is active brute-force still necessary?
**A3**: Yes. Passive can't cover internal/newly-launched subdomains that "never had a certificate issued, were never publicly referenced." At this point use high-quality dictionaries + target-customized words (company abbreviations, product names, region codes) for active brute-force to fill the blind spots.
**Q4**: Active brute-force gets rate-limited by the DNS server / returns lots of SERVFAIL — what then?
**A4**: This frontal brute-force is throttled — switch to the [resolver dispersion] dimension: rotate across multiple public recursive DNS servers, lower concurrency, or switch to passive DNS aggregation. Don't stubbornly hammer a single resolver and get your IP blacklisted.
**Q5**: Hundreds of subdomains enumerated — how do I tell which are actually alive?
**A5**: Layered verification: first DNS resolution to see if there's an A record, then for those with records do HTTP(S) liveness probing to get status code/title/fingerprint, finally cluster by fingerprint. Those with no resolution, or whose CNAME points to a defunct third party, mark separately (possible subdomain takeover points).
**Q6**: What if the whole root domain is fronted behind a CDN and subdomains generally resolve to CDN IPs?
**A6**: That means liveness verification must rely on HTTP-layer fingerprints rather than IPs. Switch to [application-layer differentiation]: use Host collision, certificate SAN, and page fingerprints to distinguish real backends — the IP layer carries no information anymore.

### Wildcard resolution pollutes all subdomain brute-force results
**Q1**: Almost every word in the subdomain brute-force results resolves successfully — clearly wildcard resolution. How to break it?
**A1**: First confirm wildcard: randomly assemble an absurdly long subdomain that definitely doesn't exist and see if it also resolves, and to which IP. If it does, record this "wildcard blackhole IP set" as the filtering baseline.
**Q2**: Once I have the blackhole IPs, how do I filter out real subdomains?
**A2**: Discard anything in the brute-force results that resolves to the blackhole IP set, keeping only those resolving to other IPs. But note real subdomains may happen to share the same IP — don't rely on IP alone; also layer in HTTP response content/title differences for a second judgment.
**Q3**: What if it's wildcard AND all subdomains return identical HTTP responses (a unified landing page)?
**A3**: The content layer is also generalized. Switch to the [certificate and passive sources] dimension: rely on the specific subdomain names actually issued in CT logs, and the historical real records in passive DNS — these are unaffected by the current wildcard.
**Q4**: Criterion: how to distinguish a "wildcard landing page" from a "real but similar-content business page"?
**A4**: Look at fine-grained response differences — response headers Server/Set-Cookie, existence of specific paths, favicon hash, whether the page has independent business identifiers. Wildcard pages usually 404 on all paths or all redirect to the same place.
**Q5**: Spent a lot of time and still can't tell — worth continuing?
**A5**: Not worth it. In wildcard scenarios subdomain brute-force has low ROI — pull out and switch to other asset dimensions (direct IP range scanning, cyberspace mapping engines by organization, favicon association). Treat wildcard as a "dead end" signal rather than a fortress to conquer.

### Deep-diving assets from Certificate Transparency (CT) logs
**Q1**: To expand subdomains via CT logs, is searching the primary domain enough?
**A1**: Not enough. Besides searching by domain SAN, also search by organization name (O=) and by the issuance context of known certificates — this can dig out assets using the same batch of certificates but with no literal domain association.
**Q2**: I find lots of historical subdomains in CT, many already offline — still valuable?
**A2**: Yes. Offline domains may: ① point to a defunct third party = subdomain takeover; ② correspond to old systems not fully migrated and still accessible; ③ expose naming patterns for inferring online assets. Don't just discard historical data.
**Q3**: Can CT reverse-derive internal naming habits?
**A3**: Yes — this is CT's hidden value. Observe subdomain naming patterns (environment prefixes, region codes, business line abbreviations, numbering patterns) and generate targeted brute-force dictionaries from them — far higher hit rate than generic dictionaries.
**Q4**: The target uses a wildcard certificate (*.target-domain) and CT shows no specific subdomains — what then?
**A4**: A wildcard certificate cuts off the CT line — switch to the [passive DNS + active brute-force] dimension: a wildcard certificate precisely means subdomain enumeration must rely on the DNS layer, and at this point the value of active brute-force actually rises.
**Q5**: Criterion: when is CT data considered fully mined?
**A5**: When multiple CT aggregation sources (different log providers) converge in results, and all three facets — by domain/by organization/by history — show no new additions, you can wrap up and move to the next dimension.

### Determining the target's ASN and IP ranges
**Q1**: To do IP-range-level mapping, how do I determine the IP ranges the target owns?
**A1**: Start from a confirmed public IP belonging to the target, reverse-lookup its ASN and the IP range/organization it belongs to. Then use the ASN to reverse-lookup all prefixes announced by that organization. Note the distinction between "self-owned IPs" and "rented cloud provider IPs."
**Q2**: Lots of assets are on public cloud, the ASN belongs to the cloud provider not the target, and IP ranges are meaningless — what then?
**A2**: Cloud IP ranges belong to the cloud provider and mix countless tenants — scanning by ASN is wasteful and noisy. Switch to the [domain-driven + cloud asset mapping] dimension: in cloud environments locate specific instances via domain resolution, and map via OSS/storage bucket/cloud function naming patterns rather than IP ranges.
**Q3**: Once self-owned IP ranges are confirmed, what's the scanning strategy?
**A3**: First do liveness probing across the whole range (a few high-frequency ports + ICMP/common web ports), circle out active hosts, then deep-scan the active hosts. Don't go all-ports on the whole range from the start — slow and noisy.
**Q4**: How do I judge whether an IP range truly belongs to the target rather than a neighbor in the same ASN?
**A4**: Cross-validate: do the certificate SAN/PTR reverse lookup/site content on IPs in that range point to the target entity? An ASN may be shared by multiple organizations — reverse lookup and certificates are stronger ownership evidence.
**Q5**: The IP range scan gets no response at all, as if the whole thing is dropped by a firewall — what then?
**A5**: Possibly the egress is banned or the range is simply silent. Switch to [change egress + change protocol]: rotate scanning egress IPs, use stealthier scan rates, or just abandon the IP layer and enter from the application layer (web services of known domains).

### CDN identification and real origin location
**Q1**: The target's web is behind a CDN, so hitting it frontally hits CDN nodes — how to find the real origin?
**A1**: First confirm it's a CDN: resolve from multiple locations to see if IPs are dispersed, check whether the CNAME points to a known CDN vendor, check response headers for CDN signatures. Only after confirming do you talk about bypassing — don't treat CDN nodes as the target.
**Q2**: What orthogonal methods exist to find the real IP?
**A2**: Run multiple in parallel: ① historical DNS records (A records before going on CDN); ② subdomains not behind CDN (mail/admin/test domains often connect directly); ③ SSL certificates associated across the internet with the same cert's bare IP; ④ favicon/content internet-wide mapping to match bare IPs; ⑤ actively trigger the target to make outbound connections (email, SSRF, subscription callbacks).
**Q3**: Tried all the above and still can't find the real IP — what then?
**A3**: Stop agonizing over the origin IP — switch to the [bypass rather than penetrate] dimension: find a breach directly at the application layer (business logic, authentication, APIs), or attack sister assets not on the CDN. The real IP is not a necessity — many breaches don't need it at all.
**Q4**: Found a suspected bare IP — how to confirm it's the origin?
**A4**: Verify with Host collision: send a request to that IP with the target Host header; if it returns business content consistent with behind the CDN, it's confirmed. Merely being reachable doesn't mean it's the origin — it could be an unrelated host in the same subnet.
**Q5**: Found the origin IP but it only allows the CDN's back-to-origin IPs — what then?
**A5**: That means the origin has back-to-origin auth/whitelisting and direct connections are rejected. This path is closed — go back to hitting the application layer frontally through the CDN, or find other ports/services on that origin not protected by the whitelist.
**Q6**: Criterion: when to stop looking for the real IP?
**A6**: When the application layer already has higher-value breach leads, or multiple origin-finding methods have all failed. Finding the real IP is a means, not an end — pull out when ROI is low.

### Port scanning: all ports or top ports, and how to avoid being banned
**Q1**: For confirmed live hosts, how should I scan ports — all 65535 or top 100?
**A1**: In stages: first quickly scan top common ports to get the surface services, while running a full-port scan in the background to fill in obscure services (non-standard-port web, hidden admin ports often live here). Don't scan only top ports and miss key services, nor go all-ports from the start and slow the pace.
**Q2**: Mid-scan the results all turn into "no response/timeout," as if rate-limited or banned — what then?
**A2**: Likely triggered protection. Switch to [slow down + change egress]: drastically lower scan rate, randomize port order, rotate source IPs. Better slow than burning the egress IP and paralyzing the whole mapping effort.
**Q3**: How to tell whether it's firewall dropping packets or the port is truly closed?
**A3**: Look at response type: a clear RST = port closed but host up; no response at all and no ICMP unreachable either = mostly filtered/dropped. The whole range going silent at once strongly suggests firewall intervention; a single port going silent is more likely genuine filtering.
**Q4**: The target is suspected to have IPS and you get blacklisted the moment you scan — how to still probe ports?
**A4**: Switch to the [passive mapping] dimension: use cyberspace mapping engines (third-party already-scanned public port data) to look up the target IP's open ports — zero touch on your side. It may not be real-time, but it avoids exposure and is good enough for picking points.
**Q5**: Criterion: are scan results trustworthy — should I rescan?
**A5**: For key judgments on key hosts (e.g. whether a high-risk port is truly open), re-verify with different tools/different source IPs, to prevent a single packet-loss-induced false "closed" from missing a breach point.

### Service fingerprinting inaccurate or disguised
**Q1**: The port is open but the banner is altered/empty and I can't identify the service — what then?
**A1**: Don't trust a single banner. Cross-probe: send different protocol handshakes and observe response characteristics, look at TLS certificate content, look at default error pages, look at response timing. Disguise usually only alters the surface banner — deep protocol behavior is hard to fully change.
**Q2**: A non-standard port runs web but the fingerprint shows a generic HTTP server — how to dig deeper?
**A2**: Switch to application-layer fingerprints: grab favicon hash, check specific paths (/robots, framework default routes, admin entries), check response header details, check cookie naming. The middleware may be disguised, but the upper application framework often gives it away.
**Q3**: Suspect this "service" is actually a honeypot — how to judge?
**A3**: Look for anomaly signals: one host opening too many unrelated high-risk ports, all services being default weak configs like "bait," banner version combinations that don't coexist in reality, responses that are too "accommodating." Hitting multiple = highly suspect honeypot — go around it.
**Q4**: Fingerprinting just won't identify it and I'm stuck — what then?
**A4**: Switch to [behavior observation rather than static fingerprinting]: actively send several kinds of malformed/boundary inputs and see how it errors — error messages, exception stacks, timeout behavior often expose the real tech stack better than normal responses. If still no luck, mark it low priority and attack something else first.
**Q5**: Criterion: to what degree of identification is it enough to choose an attack technique?
**A5**: Identifying down to "tech stack category + rough version range" is enough to start targeted attempts — no need to be precise to the minor version. Fingerprinting serves weapon selection; enough to choose is enough — don't fall into fingerprint perfectionism.

### Web application fingerprinting: identifying CMS/framework/middleware
**Q1**: Facing a web site, how do I systematically identify its tech stack?
**A1**: Peel layer by layer: frontend framework (JS signatures, build artifacts), backend language (extensions, cookie names, error signatures), web middleware (response header Server, error pages), CMS/framework (distinctive paths, meta, static resource fingerprints). Record every layer, and expand the attack surface layer by layer.
**Q2**: Why is identifying the CMS/framework so critical?
**A2**: Because a known framework = known vulnerability library + known default paths + known default configs. Identifying the specific framework lets you directly cross-reference its historical CVEs, default admin panels, default credentials, and known exploit chains — turning the attack from "blind trial" into "targeted."
**Q3**: The site uses a self-developed framework with no public fingerprint — what then?
**A3**: Switch to the [feature-point-driven] dimension: self-developed means no ready-made vulnerability library, so return to the application logic itself — enumerate feature points, parameters, uploads, authentication flows, and verify one by one with generic vulnerability classes (injection/privilege escalation/deserialization/SSRF). Self-developed often has more logic flaws instead.
**Q4**: Framework identified but the version is hidden — how to pin the version?
**A4**: Use version-difference features: static resource hashes across versions, existence of specific paths, error formats, files introduced/removed in changelogs. Use differentials like "this file exists in v2, removed in v3" to binary-search the version.
**Q5**: Fingerprinting all done but no known vulnerabilities found — what then?
**A5**: That means the "known vulnerability" shortcut is gone — switch to the [configuration and logic] dimension: check default passwords, directory listing, backup files, debug interfaces, error message leakage — the framework itself having no holes doesn't mean this deployment has none.
### Directory/File Brute-Forcing: Wordlists and WAF Blocking
**Q1**: To brute-force directories on a Web target, how should wordlists be chosen—don't go all-in with a huge wordlist right away?
**A1**: Tiered progression: first use a small, curated general wordlist to gain coverage, then switch to specialized wordlists based on the identified tech stack (framework-specific paths, language-specific extensions), and finally combine targeted business terms. Save large wordlists until you have a targeted need, to avoid massive requests triggering protections.
**Q2**: Brute-forcing starts and soon there are lots of 403/429 or WAF blocks—what now?
**A2**: Switch to [noise reduction + mutation]: lower concurrency, add random delays, rotate UA and egress, and mutate blocked paths with case/encoding/trailing slash to bypass WAF. The core is to turn brute force from a "flood" into a "trickle", or switch directly to passive methods.
**Q3**: WAF completely blocks directory brute-forcing—are there other discovery paths?
**A3**: Yes, switch to the [non-brute-force path discovery] dimension: extract real endpoints/paths from JS files, check sitemap/robots, check old paths in historical snapshots (wayback), and crawl page links. These do not generate high-frequency anomalous requests and bypass brute-force protections.
**Q4**: Brute-forcing yields a bunch of 403s—does that mean no permission or something valuable?
**A4**: 403 is a strong signal—the path exists but access is forbidden. For 403 paths, try: different HTTP methods, path mutation bypass, adding specific headers, finding readable files in the same directory. 403 is often more worth digging into than 404.
**Q5**: Criteria: what to prioritize in brute-force results?
**A5**: Priority: backup/source leak (.bak/.zip/.git) > admin/debug interfaces > config/log files > upload directories > others. Sort by "distance to sensitive data or code execution", not alphabetically one by one.

### Sibling Sites and C-Segment: Is It Worth Attacking?
**Q1**: The main target is hardened; should you attack sibling sites (other sites on the same IP) and the C-segment (neighboring IPs)?
**A1**: First determine ownership and authorization. Sibling sites/C-segments may belong to other organizations; if outside authorization, do not touch them at all. When within authorization and the main target is stalled, sibling sites are a reasonable lateral expansion dimension.
**Q2**: When are sibling sites especially valuable?
**A2**: When the target and sibling site share a host/database/internal network, and the sibling site has weaker protection. Compromising a weak sibling site may yield same-server privileges or database credentials, then pivot to the main target. This is the classic "go after the soft target and pivot" path.
**Q3**: Is the C-segment worth scanning, and how to do it efficiently?
**A3**: Self-owned C-segments are worth it; cloud C-segments (neighbors are other tenants) are basically meaningless and out-of-scope. For self-owned C-segments, do quick liveness probing + Web fingerprint clustering to find hosts with the same tech stack as the main target or clearly internal systems (monitoring/OA/testing).
**Q4**: You scanned sibling sites and C-segments but found no relation—was it wasted effort? What now?
**A4**: Cut losses in time and return to the main target. Sibling sites/C-segments are a "pivot option when the main target is stuck", not the main line. If there is no relation, this pivot is dead; return to deeper application-layer digging on the main target or switch to other asset dimensions.
**Q5**: Criteria: how to quickly judge whether a sibling site is same-origin with the main target?
**A5**: Look at shared fingerprints: same login box, same error page, same cookie domain, same ICP registrant, same ops characteristics. The more same-origin signals, the higher the value of pivoting from the sibling site.

### Cloud Asset Mapping (Storage Buckets/Cloud Functions/Cloud Databases)
**Q1**: The target has a lot of business on the cloud; how to map cloud assets?
**A1**: Change approach: cloud assets are not found by IP ranges but by naming. Based on company/product names/common suffixes, enumerate object storage bucket names, CDN domains, and cloud function domains. Cloud vendors' bucket names are globally or regionally unique, so they can be enumerated and verified.
**Q2**: How to enumerate bucket names, and what to look at after a hit?
**A2**: Generate candidates using "company root word × environment/business suffix × separator variants", and probe whether they exist and whether they are listable/readable/writable. After a hit, first check whether directory listing is enabled (information leak), then whether sensitive files are readable and whether writable (malware hosting/overwrite).
**Q3**: Buckets are all private (403), and you can't probe content—what now?
**A3**: Switch to the [indirect exposure] dimension: find hardcoded bucket URLs and temporary credentials (AK/SK/STS token) from pages/JS/APP, and find cloud credentials from code leaks. A private bucket with leaked keys can still be read; keys are more direct than brute-forcing bucket names.
**Q4**: How to discover cloud function/Serverless interfaces?
**A4**: Identify cloud vendor gateway characteristics from API domains called by the frontend, and extract cloud function trigger URLs from JS. Cloud functions often lack authentication or have weak authentication, and expose internal logic; they are an easily overlooked attack surface.
**Q5**: Criteria: found a readable bucket, how to evaluate its value?
**A5**: Look at content sensitivity: source/backup/database export > internal documents/logs > user uploads > static resources. Also check whether it contains credentials usable for lateral movement, internal network information, or clues to other assets; one bucket may be the starting point of the entire chain.

### OSINT: Employee Emails and Credential Leaks
**Q1**: Want to expand surface from the "people" dimension—how to collect employee emails/identities?
**A1**: Multi-source puzzle: search engines, professional social platforms, commit emails on code platforms, infer company email format (firstname.lastname@domain). First determine the email naming pattern, then batch-generate candidates and validate their validity.
**Q2**: With emails in hand, how to correlate them to leaked credentials?
**A2**: Use the emails to query public leak databases/credential aggregation data, and see whether there are historically leaked plaintext/hash passwords. After a hit, note: the leaked password may have been changed, but its "password construction habits" can be used for targeted brute force against the current system.
**Q3**: Directly using leaked credentials to log into the target system—what are the risks and criteria?
**A3**: First confirm it is within authorization, and probe at low frequency to avoid triggering lockout. Criteria: prioritize entry points without lockout policy (email, VPN, SSO); hitting one validates the "credential reuse" chain. Avoid high-frequency credential stuffing that locks accounts and tips off the target.
**Q4**: The leak database has nothing, and the OSINT chain is broken—what now?
**A4**: Switch to the [technical interface credentials] dimension: if the people chain has no credentials, find machine credentials—API keys leaked in code repositories, database passwords in config files, CI/CD tokens. The attack surface shifts from "human passwords" to "system keys".
**Q5**: How to collect employee information without crossing boundaries or violating rules?
**A5**: Use only publicly available information, centered on the purpose of "can it be used to validate a technical entry point", and do not deep-dive personal privacy unrelated to the authorized target. Scope is always locked to the attack purpose defined in the authorization letter.

### Collecting Leaks from Code Hosting Platforms
**Q1**: Want to find target leaks from code platforms—how to set search keywords?
**A1**: Combined search: company domain, internal system names, specific variable names (api_key/password/secret), internal domain suffixes, unique code comments. Cross "sensitive word × target identifier" to narrow down to leaks that actually belong to the target.
**Q2**: Found a suspected leaked repository/snippet—how to confirm it belongs to the target and is valid?
**A2**: Verify ownership (committer email domain, internal domains/project names in the code) + verify timeliness (whether credentials are still valid, low-frequency probing). Keys "deleted" in historical commits are often still valid; be sure to check commit history rather than only current files.
**Q3**: Found hardcoded credentials—how to use them next?
**A3**: Target by credential type: cloud AK/SK → access cloud resources; database password → connect to the database; API token → call internal interfaces; private key → SSH/decrypt. Each is an independent deep chain; choose the lowest-risk and closest-to-target one to validate first.
**Q4**: Code platforms yield no target leaks—what now?
**A4**: Switch to the [build artifacts and frontend] dimension: if source code has not leaked, mine hardcoded keys and interfaces from published frontend JS, decompiled mobile APP, and public build packages (sourcemap). Production artifacts often contain sensitive information too.
**Q5**: Criteria: when is leaked information considered high-value and must be used immediately?
**A5**: Highest value when credentials can directly reach code execution/database/cloud management plane, and consider timeliness—once the target discovers the leak, it will be rotated; high-value credentials should be validated and access solidified within authorization as soon as possible.

### Too Many Assets: How to Converge the Attack Surface and Prioritize
**Q1**: After mapping, you hold hundreds or thousands of assets and don't know where to start—how to converge?
**A1**: Don't push through one by one. Sort by two dimensions: "breakthrough probability × breakthrough value": probability looks at tech stack age/protection strength/exposure sensitivity; value looks at whether it directly reaches the core/whether it contains credentials/whether it can be used for lateral movement. Attack high-probability, high-value assets first.
**Q2**: Which assets specifically should be looked at first?
**A2**: Priority template: admin/ops systems (OA/monitoring/bastion/CI) > old edge systems (long unmaintained) > test/staging environments (weak protection, real data) > self-developed business APIs (logic flaws) > standard CMS (may be patched). Go through the list in this order.
**Q3**: How to quickly tag hundreds of assets as "new/old/soft/hard"?
**A3**: Batch fingerprint clustering: cluster by middleware version, TLS configuration, framework version, certificate update time. The older the version, the weaker the TLS, and the longer since the certificate was changed, the more likely it is unmaintained = soft target. Use automated tagging; humans only look at the top-ranked.
**Q4**: Attacked a batch by priority and none were breached—what now?
**A4**: Don't keep grinding along the original order; switch to the [reordering dimension]: reorder along an orthogonal sorting axis—for example, from the "tech stack" axis to the "low business importance but high exposure" axis, or from Web assets to non-Web assets (email/VPN/API). Changing the axis often reveals soft spots buried by the original ranking.
**Q5**: Criteria: how long without progress on an asset before it should be skipped?
**A5**: Set a time box. If surface probing of a single asset (fingerprint + known vulnerabilities + basic configuration) yields nothing, mark it and withdraw; before entering deep water, sweep the shallow opportunities across all assets first. Breadth-first sweeping of shallow pits is more efficient than depth-first grinding on a single point.

### Identifying Old/Edge/Forgotten Assets
**Q1**: Why specifically look for old edge assets, and how to find them?
**A1**: Because they are "protection lowlands"—deployed early, unmaintained, outside security monitoring coverage, and running old versions. How to find: look for ones whose certificates/content have not been updated for a long time, names containing old/bak/v1/legacy, historical assets removed from the main site but still online, and systems under non-primary domains.
**Q2**: How to locate historical assets (taken offline from the main site but still accessible)?
**A2**: Use historical DNS records, historical snapshots (wayback), and old subdomains in CT, and compare with current online status. Those that "once existed, are no longer mentioned by the main site, but whose IP still responds" are forgotten entry points.
**Q3**: Found an old system but it is hidden behind a CDN/unified entry and doesn't look old—what now?
**A3**: Switch to [bypass the unified entry and connect directly to the backend]: old systems are often hastily wrapped in a unified gateway but the backend is not hardened. Find its direct IP, non-standard ports, and old interfaces, bypass the frontend, and directly probe the backend's real version.
**Q4**: Old system identified but no corresponding public vulnerability—what now?
**A4**: The value of old systems is not limited to public vulnerabilities; switch to the [weak configuration dimension]: default passwords unchanged, directory listing enabled, debug mode enabled, backup files in the root directory, logs readable. Long-neglected systems have far more configuration issues than code vulnerabilities.
**Q5**: Criteria: how to quickly judge that a system is "unmanaged"?
**A5**: Signal stacking: TLS certificate near or past expiration, very old page copyright year, dependency component versions no longer updated, exposed error messages, no WAF/protection characteristics at all. The more hits, the more likely it is an unmonitored soft entry; max out its priority.

### VPN/Remote Access Entry Mapping
**Q1**: Want to find the target's remote access entry (VPN/portal)—how to locate it?
**A1**: Find characteristic ports and paths: mainstream VPN/remote gateways have fixed login paths, certificate characteristics, and ports. Filter these characteristics in IP range scans and subdomain enumeration results (vpn./remote./portal. subdomains, specific login page fingerprints).
**Q2**: Found a VPN entry—what should be the first step, without rushing to brute force?
**A2**: First fingerprint precisely to product and version. VPN/gateway products historically have frequent high-risk RCE/auth bypasses; identifying the specific version lets you check whether it matches known unauthenticated/pre-auth vulnerabilities, which is much more efficient and lower-noise than blind password brute force.
**Q3**: VPN only exposes a login page and has no known vulnerabilities—what now?
**A3**: Switch to the [credential dimension]: use OSINT-collected employee emails + leaked passwords for low-frequency credential stuffing (first confirm accounts without lockout/2FA), or try default/weak passwords on the admin entry. VPN is a high-value target for credential attacks—once entered, it often leads directly to the internal network.
**Q4**: VPN has MFA, and credential stuffing can't get in—what now?
**A4**: This frontal authentication is blocked by MFA; switch to the [bypass the auth plane] dimension: find pre-auth vulnerabilities in the gateway (triggerable without login), find its admin interface, find bypass services of the same product. Or switch entirely to other entries (exposed Web applications, email systems); MFA only protects login, not vulnerabilities.
**Q5**: Criteria: tradeoff standard for investing in a VPN entry?
**A5**: If the version matches a known pre-auth vulnerability → high priority, validate immediately; if it can only rely on credential stuffing and has MFA/lockout → low priority, switch to other entries. VPN value is extremely high, but it is often also the thickest protection; decide investment depth by "whether there is a vulnerability shortcut that avoids brute force".

### Email System Mapping (OWA/Exchange/Mail Gateway)
**Q1**: How to locate the target's email system, and why is it worth attention?
**A1**: Find MX records, mail-related subdomains (mail./owa./mx.), and mail Web entry fingerprints. Worth attention because: the email system holds all employee accounts, is often exposed externally, historically has many auth bypasses/RCEs, and is a landing point for phishing and credential attacks.
**Q2**: After finding the mail Web entry, what to do first?
**A2**: Fingerprint the product and version + probe whether a user enumeration point is exposed. Email systems can often enumerate valid usernames through response differences in login/autodiscover interfaces; build a valid account list before brute forcing, to avoid wasting attempts on nonexistent accounts.
**Q3**: Want to enumerate users but there is no obvious enumeration point—what now?
**A3**: Switch to [naming pattern inference]: use the known email naming format (first.last, etc.) combined with OSINT-obtained employee names to batch-generate, and validate validity through bounce/auto-reply/interface timing side-channel differences.
**Q4**: Email system password brute force triggers lockout/alerts—what now?
**A4**: Switch to the [password spray] dimension: no longer try many passwords at high frequency against a single account; instead try 1–2 high-frequency weak passwords across many accounts, avoiding the per-account lockout threshold. Spraying is the standard pivot around lockout policy.
**Q5**: Criteria: value anchors after taking down the email system?
**A5**: One mailbox = contacts (expand people) + historical emails (find credentials/internal network info) + internal trust (phishing jump host) + SSO reuse (pivot to other systems). Therefore email system breakthrough priority should be very high; its value far exceeds an ordinary Web site.
### API and Mobile Endpoint Discovery
**Q1**: The frontend is an SPA/APP, so there are no traditional pages to look at—how do I discover the attack surface?
**A1**: The attack surface is in the API, not the pages. Capture the frontend JS/APP traffic and extract all API endpoints, parameters, and authentication methods. An SPA's routes and interfaces all live in the JS; an APP's interfaces live in the decompiled code and captured traffic—this is the main battlefield.
**Q2**: How do I systematically extract endpoints from JS?
**A2**: Download all the JS (including chunk-loaded files), regex-extract URLs/paths/parameter names/keywords, and reconstruct the API inventory. Pay special attention to: commented-out legacy endpoints, admin interfaces inside conditional branches, and hardcoded keys and intranet addresses.
**Q3**: When capturing APP traffic, I hit certificate pinning (SSL Pinning) and can't capture anything—what do I do?
**A3**: Switch to the [static decompilation] dimension: if you can't capture dynamic traffic, reverse it statically—decompile the APP to extract endpoint URLs, keys, and encryption logic. Or bypass pinning first, then capture. Static and dynamic are complementary paths; when one is blocked, take the other.
**Q4**: The endpoints all have signature/encrypted parameters, so I can't test them directly—what do I do?
**A4**: First reverse the signature/encryption algorithm (usually in the JS or APP code), reproduce the signing logic, then perform parameter tampering tests against the endpoints. Encryption only raises the bar; if the algorithm is on the client, it's always reversible. Once you reverse the algorithm, the endpoints are "naked."
**Q5**: Criterion: which endpoints should be tested first?
**A5**: Prioritize: those callable without authentication, those with an id parameter enabling privilege escalation (IDOR), upload/import types, those involving internal system calls (SSRF), and legacy endpoints from old versions. Sort by "closest to data/execution and weakest authentication."

### Lightweight App Assets: Mini Programs / Official Accounts
**Q1**: The target's main business is in a mini program—how do I bring it into the attack surface?
**A1**: A mini program is an independent attack surface. Obtain the mini program package, unpack it to extract the backend APIs it calls, the AppID, hardcoded keys, and page logic. Its backend interfaces are often different from the main site, less protected, and more loosely authenticated.
**Q2**: What high-value information can I dig out of a mini program?
**A2**: Common finds: hardcoded API keys/AK-SK, internal endpoint addresses, unauthenticated data interfaces, and cloud development environment IDs (which allow direct manipulation of the cloud database). Developers often let their guard down, mistakenly believing mini program code is invisible.
**Q3**: The mini program package is encrypted/obfuscated and I can't unpack it—what do I do?
**A3**: Switch to the [runtime traffic capture] dimension: if you can't unpack it statically, capture it dynamically—run the mini program and capture its network requests; you can still get the endpoints and parameters, though the keys may not be visible. Static and dynamic serve as backups for each other.
**Q4**: The mini program's interfaces require authentication, and I have no valid login state—how do I test?
**A4**: First go through a normal login to get a low-privilege state, then test privilege escalation against that state (change the id to access others' data), and test whether the interfaces validate the role/permission fields passed from the frontend. Lightweight app backends often pin their authentication hopes on the frontend—they're a hotspot for privilege escalation.
**Q5**: Criterion: is a mini program asset worth digging into deeply?
**A5**: If unpacking immediately yields internal endpoints/keys/cloud environment IDs → dig in immediately; it's often a shortcut. If it's just a shell around the main site sharing the same protection → limited value. See whether it exposes an "independent backend invisible from the main site's web."

### Supply Chain and Third-Party Assets
**Q1**: The main target is hardened, and I want to pivot through the supply chain—how do I identify its third-party/vendor assets?
**A1**: First clarify the authorization boundary—third-party assets are usually outside the scope and can't be attacked directly. What you can attack are "third-party systems deployed/hosted by the target itself" (e.g., self-built open-source systems, products purchased then self-deployed); these belong to the target and are within scope.
**Q2**: The target uses some third-party SaaS/component—where's the attack surface?
**A2**: The attack surface is in "the target's deployment and configuration of that component," not the component vendor. Find instances the target self-deploys (specific paths/subdomains) and test whether they use default configs, are unpatched, or expose admin interfaces. The same component may be riddled with vulnerabilities at the target's deployment.
**Q3**: How do I discover which third-party components with known vulnerabilities the target has introduced?
**A3**: Fingerprint the third-party component signatures in pages/interfaces (frontend libraries, upload components, editors, customer service systems, monitoring probes) and cross-reference their known vulnerabilities. Third-party components are often treated as a "black box" by the target and never updated—a stable soft spot.
**Q4**: The supply chain route has high out-of-scope risk, and I can't find a self-deployed instance—what do I do?
**A4**: Decisively switch back to the target's own assets dimension. Supply chain attacks are authorization-sensitive, easy to overstep boundaries, and low cost-effectiveness in most authorized tests. Unless authorization explicitly covers it, treat it as a last option rather than the main line.
**Q5**: Criterion: what third-party assets count as "attackable"?
**A5**: The sole criterion is ownership + authorization: deployed under the target's own IP/domain, operated by the target, and explicitly within scope. If ownership is doubtful or it points to the third party's own platform, exclude it.

### Correct Usage of Cyberspace Mapping Engines (Fofa/Shodan/Hunter-type)
**Q1**: When using a cyberspace mapping engine to look up a target, is searching the domain enough?
**A1**: Far from enough. Use combined syntax across multiple facets: by domain, by certificate (cert/SAN), by favicon hash, by body keyword, by title, by organization (org), by IP range (cidr). A single condition covers narrowly; only the union of multiple conditions is complete.
**Q2**: What's the greatest value of a cyberspace engine?
**A2**: Zero-touch access to "what services the target exposes on the public internet"—including assets you can't scan yourself (blocked by a firewall) and assets you haven't enumerated. It's a whole-internet scan done for you by a third party, used for selecting points rather than replacing verification.
**Q3**: The engine's results are mixed with lots of non-target assets—what do I do?
**A3**: Tighten the correlation anchors: switch to strong ownership conditions (target-exclusive certificates, exclusive favicon, exclusive body fingerprints) rather than weak conditions (broad keywords). Weak conditions expand recall, strong conditions ensure precision—first expand weakly, then filter with strong anchors.
**Q4**: The engine data is a historical snapshot, and the assets found are actually offline—what do I do?
**A4**: The engine gives leads; liveness is determined by your own real-time verification. Switch to [real-time liveness probing]: verify each engine result with current HTTP/port checks, distinguishing "still online" from "offline." Don't attack based on historical data as if it were a real-time conclusion.
**Q5**: Criterion: how do I use favicon hash to expand assets?
**A5**: Compute the hash of the target's unique icon and reverse-look-up all IPs with the same hash across the internet—this can uncover same-origin assets that changed domains, hide behind bare IPs, or bypass the CDN. Favicon correlation is a sharp tool for piercing CDNs and discovering hidden assets—be sure to use it.

### The Whole Site Is Fronted by WAF/CDN, Frontal Attack Won't Work
**Q1**: All the target's web is behind WAF+CDN, and every payload is blocked—how do I break through?
**A1**: Don't bang your head against WAF bypass first. Order three orthogonal directions: ① find assets the WAF doesn't cover (subdomains/ports/endpoints missing the WAF); ② find the origin server behind the WAF for direct connection; ③ only then bypass the WAF itself. The first two cost far less than byte-by-byte WAF fighting.
**Q2**: How do I find assets "missing the WAF"?
**A2**: The WAF often only protects the main site. Test/API/old subdomains/non-standard ports/mail systems are often directly connected and unprotected. Probe each asset's WAF signature one by one, find the entry that "forgot to wrap the WAF," and entering through it is far more efficient than hard-bypassing the main site's WAF.
**Q3**: There really are no missed assets, and I can only bypass the WAF—what's the approach?
**A3**: Try WAF bypass by dimension: encoding transformation, case variation, comment interference, parameter pollution, protocol-layer differences (chunked/malformed packets), switching attack position (the WAF only checks common parameters). Probe the WAF's rule blind spots dimension by dimension, finding expression forms it hasn't rule-ified.
**Q4**: The WAF is too strong and every bypass fails—what do I do?
**A4**: Switch to the [non-injection attack surface] dimension: the WAF mainly blocks injection payloads and is basically blind to business logic flaws (privilege escalation/payment/captcha/account takeover), authentication defects, and information disclosure. Shift the attack type from "what the WAF is good at blocking" to "the logic layer the WAF can't understand."
**Q5**: Criterion: when do I give up on the WAF bypass line?
**A5**: When missed assets, origin direct connection, and bypass techniques have all been tried and the logic-layer attack surface has been opened up. WAF fighting is a war of attrition; once there's a less effortful entry (unprotected assets/logic flaws), switch—don't sink into an arms race with the rule engine.

### Honeypot Identification and Evasion
**Q1**: An asset looks too "easy to hit"—I suspect it's a honeypot. How do I judge?
**A1**: Judge by stacking honeypot traits: an unreasonable bunch of high-risk ports open, all services with default weak configs, banner version combinations that don't coexist in reality, responses that are overly accommodating, no real business content, suspicious IP ownership (independent of the target's real asset group). Hitting multiple items is highly suspicious.
**Q2**: Why must I identify honeypots—what are the consequences of stepping on one?
**A2**: A honeypot is the defender's alert and traceback trap; once you interact, you expose your techniques, tools, and egress IP, triggering a response and possibly reverse traceback. The worst thing for a red team is having the whole process lit up by a honeypot—identifying honeypots = protecting your own stealth.
**Q3**: I'm not sure if it's a honeypot but want to verify—what do I do?
**A3**: Low-interaction probing: use the smallest, most harmless probe (rather than going straight to an exploit) to observe behavioral consistency. A real system has business logic coherence; a honeypot often "succeeds" at any input or has a rigid response pattern. Probe lightly first, then decide whether to go deeper.
**Q4**: I've confirmed or highly suspect it's a honeypot—what do I do?
**A4**: Bypass it immediately and mark it, switching to the real asset group. At the same time, be wary: since there's a honeypot, the target has active defense, so actions against other assets should also be stealthier (slow down, change egress, leave fewer traces). The honeypot's existence is itself intelligence that "someone is watching here."
**Q5**: Criterion: distinguishing a honeypot from "a genuinely badly configured old system"?
**A5**: Look at business authenticity and correlation: an old system has real business data, sits within the target asset group's naming/network segment system, and has traces of historical evolution; a honeypot is isolated, has no real business, and is "perfectly fragile" in configuration. Authenticity and ownership consistency are the key dividing line.

### Continuous Mapping After Egress IP Is Blocked/Banned
**Q1**: While scanning, my egress IP gets blacklisted by the target and all requests are rejected—what do I do?
**A1**: First confirm whether it's an IP-level ban (recovers on IP change) or an account/fingerprint-level ban. If changing IP recovers it, switch to [egress rotation]: switch to an egress IP pool and continue, and change the previously IP-burning high-frequency behavior to low-frequency to avoid the new IP repeating the mistake.
**Q2**: How do I avoid burning the egress IP from the start?
**A2**: Tier your IPs from the very beginning of mapping: use disposable temporary egress for high-noise actions (brute force/full-port scan), and clean egress for low-noise reconnaissance and final exploitation. Isolate "recon egress" from "exploit egress" so burning one doesn't affect the other.
**Q3**: All available egress is banned—what do I do?
**A3**: Switch to the [zero-touch passive mapping] dimension: stop all active scanning and use third-party data like cyberspace mapping engines, passive DNS, CT, and historical snapshots to continue attack surface analysis. What's banned is "active contact"; passive intelligence is unaffected.
**Q4**: Criterion: when should I proactively slow down rather than wait to be banned?
**A4**: Watch for early signals of response degradation—slower responses, sporadic timeouts/429s starting to appear, returned content turning into a challenge page. Once they appear, immediately slow down and change strategy; don't wait for a hard ban. The cost of preventive slowdown is far lower than rebuilding egress after a ban.
**Q5**: After being banned and reconnecting, how do I reduce re-triggering?
**A5**: Change the behavioral fingerprint along with the IP: adjust the UA, request rhythm, and randomize scan order, so the defender can't identify you again by behavioral traits (rather than IP). Both IP and behavior dimensions must change, otherwise changing IP will still get re-banned by the behavioral fingerprint.

### ICP Filing/Whois Reverse Lookup for Related Entities
**Q1**: I want to expand the target's assets via ICP filing/whois—how do I do it?
**A1**: Look up both ways: forward lookup (target domain → registrant/ICP filing unit) to confirm ownership, reverse lookup (entity name/filing number → all domains under that entity) to expand scope. Then reverse-look-up IP ranges and subdomains for each new domain, snowballing the asset group.
**Q2**: The whois info is masked by privacy protection—what do I do?
**A2**: Switch to [historical whois + other ownership signals]: check historical whois snapshots (registration info before privacy protection often has real emails/names), or use ICP filing data, certificate organization fields, page copyright entity, and other corroborating evidence to correlate. Current whois being masked doesn't mean ownership can't be found.
**Q3**: Reverse lookup turns up a bunch of related domains—how do I confirm they really belong to the target rather than being same-name/agent-registered?
**A3**: Cross-verify ownership: consistent ICP filing entity, page content pointing to the same group, shared infrastructure (same IP range/same certificate/same CDN config). Agent registrars/cloud vendors may register massive unrelated domains—don't be misled by the same registration email; look at business ownership.
**Q4**: ICP filing reverse lookup has no data on overseas targets—what do I do?
**A4**: ICP filing is a region-specific system and is invalid overseas. Switch to the [whois+ASN+certificate] dimension: overseas, rely on whois registration info, ASN organization, certificate SAN, and DNS infrastructure for entity correlation—use a methodology adapted to the local context.
**Q5**: Criterion: should I attack the subsidiary assets I expanded to?
**A5**: Only look at authorization. Whether the subsidiary/related entity is within the scope delineated in the authorization letter. Technically correlatable ≠ authorized to attack. Correlation info is for understanding the target's full picture, but the attack target must be strictly locked within the authorization boundary.

### Favicon and Page Fingerprints for Same-Origin Asset Correlation
**Q1**: I want to find the target's same-origin assets scattered everywhere with changed domains—which fingerprint is most effective?
**A1**: Favicon hash first—it's stable, unique, and invariant across domains and IPs. Compute the hash of the target site's favicon and reverse-look-up all IPs/domains with the same hash in a cyberspace mapping engine; this can uncover same-origin assets behind bare IP direct connections, behind CDNs, and under alias domains.
**Q2**: Besides favicon, what other same-origin fingerprints are there?
**A2**: Unique page title, specific body keywords/copyright text, characteristic paths of self-developed frameworks, the same certificate, the same error page, the same JS build fingerprint. Use multiple fingerprints together—assets correlated by one fingerprint are then re-diffused with others.
**Q3**: The favicon is a generic icon (e.g., some framework's default icon), and a lookup correlates unrelated sites across the internet—what do I do?
**A3**: That fingerprint has no discriminative power—discard it. Switch to [more unique anchors]: use the target's exclusive body text, exclusive certificate, exclusive JS paths, and other highly unique fingerprints. The premise of fingerprint correlation is "uniqueness"; a generic fingerprint only introduces noise.
**Q4**: Criterion: how do I confirm a bare IP correlated by favicon really belongs to the target?
**A4**: Secondary verification: do a Host collision against that IP to see if it returns the target's business, and check whether its certificate/PTR/other ports point to the target. The same favicon is a strong lead but not ironclad proof (it could be the same framework under a different entity)—ownership review is needed.
**Q5**: Same-origin correlation uncovers lots of assets—how do I avoid falling into infinite diffusion?
**A5**: Each diffusion round keeps only assets that "pass ownership review" as seeds for the next round; noisy assets don't enter the seed pool. Set a convergence condition of "stop when newly added ownership-confirmed assets approach zero," preventing fingerprint correlation from snowballing into internet-wide noise.
### Deep Analysis of JS Files to Extract Hidden Attack Surface
**Q1**: A modern web site has only a few features on its pages—where does the attack surface come from?
**A1**: From JS. SPAs bundle routing, APIs, and logic into JS. Download all JS (including dynamic chunks) and systematically extract: API endpoints, parameter names, route tables, auth logic, hardcoded secrets, internal network addresses, and commented-out legacy features. JS is the attack surface map of modern web.
**Q2**: What if the JS is minified and obfuscated and you can't read it?
**A2**: You don't need to understand all the logic—just do pattern extraction: use regex to pull URLs/paths, pull secrets in key=value form, and pull characteristic strings (internal domains/AK/token). Obfuscation protects logic readability, but URLs and hardcoded strings can still be extracted with regex.
**Q3**: You've extracted a batch of endpoints from JS—how do you decide which are worth testing?
**A3**: Prioritize: admin/internal/debug paths, those callable without authentication, those with id parameters (IDOR), upload/export types, those pointing to internal services (SSRF), and "hidden" endpoints not exposed in the current UI at all. Endpoints invisible in the UI but present in JS = soft spots the developers thought they had hidden.
**Q4**: You find suspected secrets/tokens in JS—can you use them directly, and what should you do?
**A4**: Classify and validate: distinguish those that are publicly acceptable on the frontend (e.g., analytics IDs) from those that should never leak (cloud AK/backend token/private key). For sensitive secrets, probe their validity and permission scope at a low frequency. High-privilege secrets hardcoded in the frontend are a common and fatal leak.
**Q5**: What if you find nothing in the JS?
**A5**: Pivot to the [historical JS + sourcemap] dimension: check old JS in historical snapshots (old endpoints/old secrets may still be valid), and look for leaked sourcemaps (which can restore the full source code). Current JS being clean doesn't mean historical versions and build artifacts are clean.

### Mining Offline Endpoints from Historical Snapshots (Wayback)
**Q1**: You want to find old endpoints/pages that the target has taken offline but may still be accessible—what do you use?
**A1**: Historical archives (Wayback-like). Pull all historical crawled URLs for the target domain to get a list of "paths/parameters that once existed." It contains old endpoints, old parameters, and old pages removed from the current site but possibly not yet cleaned up on the backend.
**Q2**: How do you use the historical URL list?
**A2**: Probe each historical path for current liveness: many old endpoints are offline on the frontend but their backend routes still exist, and they are often unmaintained old versions with looser auth. Historical parameters can also reveal hidden parameters of endpoints for parameter mining on current endpoints.
**Q3**: What if there's nothing valuable in the historical snapshots?
**A3**: Pivot to the [other historical sources] dimension: use different historical archive sources, search engine caches, and historical DNS. A single archive has limited coverage; multi-source historical data complements each other. If still fruitless, the asset has a small historical footprint—switch to another dimension.
**Q4**: Criterion: what should you prioritize looking at in historical data?
**A4**: Prioritize: historically exposed backup/config file paths, old admin/API endpoints, historical parameter names (which expose internal field structure), and sensitive URLs that were once leaked. Sort by "whether it reveals attack surface currently invisible."
**Q5**: You found an old endpoint but it currently returns 403/404—was the mining wasted?
**A5**: Not necessarily. 403 means it exists but access is forbidden—try method changes/path mutation/direct backend access to bypass; 404 may also just be the front gateway blocking it, and switching to a direct IP or changing the Host may get through. Historical clues + current bypass techniques combined are what create value.

### Host Collision to Discover Hidden Virtual Hosts
**Q1**: The web on an IP only returns a default page or 403, but you suspect it hosts the target's business—what do you do?
**A1**: Host collision. The same IP returns different virtual host content depending on the Host header. Send requests to that IP using the target's various domains/subdomains as the Host header and observe response differences—you may collide with an internal system that has no public DNS resolution and only responds to a specific Host.
**Q2**: Where does the Host collision wordlist come from?
**A2**: Use all collected subdomains, internal domains (internal-suffix domains obtained from JS/certificates/leaks), and common internal system names (oa/test/admin.target-domain) as Hosts. The key to collision is having a good "target-specific Host candidate list"; generic words have a low hit rate.
**Q3**: In what scenarios is Host collision especially effective?
**A3**: When the target binds internal systems to a public IP but deliberately does not do public DNS resolution (access relies on Host). Such systems can be seen by port scanning but direct access only gives the default page; they only appear with the correct Host—a sharp tool for bypassing CDN and discovering hidden backends.
**Q4**: You collided a large batch of Hosts with no differences—what now?
**A4**: It means the IP does not split traffic by Host (or is a single site). This path is dead—pivot to [other hidden asset techniques]: use favicon/content-wide correlation, non-standard port probing, or simply abandon the IP and move to other assets. Host collision is only effective for "virtual host splitting" deployments.
**Q5**: Criterion: how do you confirm that what you collided with is a real hidden system rather than a false positive?
**A5**: Compare the substance of the response difference: whether the collided content is an independent business system (with login/features/independent fingerprint), not just a different error page. A real hidden system has a complete business appearance; mere slight differences in status code/length may just be default virtual host behavior differences.

### Locating Test/Dev/Staging Environments
**Q1**: The production site is heavily protected, and you want to find weakly protected test/staging environments—how do you find them?
**A1**: Rely on naming patterns. Test environments often use fixed prefixes (test/dev/uat/stage/pre/beta.target-domain) or separate ports. Use these prefixes to brute-force subdomains, filter collected assets for such naming, and check historical DNS for test domains. Test environments are the "soft shadow of production."
**Q2**: Why do test environments have high priority?
**A2**: Because they often: have weaker protection (no WAF/no MFA), use weak passwords/default credentials, have debug mode enabled, connect to real or near-real data, and expose detailed errors. Functionality is the same as production but the barrier is much lower—an ideal entry point.
**Q3**: The test environment is deeply hidden and regular naming doesn't find it—what now?
**A3**: Pivot to the [non-naming clues] dimension: find URLs pointing to test environments in JS/config, find deployment addresses from CI/CD leaks, find non-production domains in certificate SANs, and look at "temporary" services on non-standard ports. Developers often leave test addresses in code.
**Q4**: You found a test environment but it is equally protected/has no vulnerabilities—what now?
**A4**: Don't fixate on one test environment. Pivot to [multi-environment sweep]: a system often has multiple non-production environments (one each for dev/test/uat), and probing each will eventually find one with configuration oversights. Also, test environment credentials/endpoints may be transferable to production (shared backend/SSO).
**Q5**: Criterion: how do you quickly determine that an environment is "test" and worth attacking?
**A5**: Signals: domain contains a test prefix, pages have test/placeholder data, errors expose internal paths, no WAF characteristics, debug endpoints present, TLS uses self-signed/temporary certificates. The more hits, the more likely it is an unmonitored soft environment—prioritize it.

### Determine Asset Ownership Boundaries to Avoid Scope Violations
**Q1**: As reconnaissance expands, a batch of assets of uncertain ownership appears—do you attack them or not?
**A1**: If uncertain, don't attack. The first red line for red teams is the authorization boundary. Put suspected assets on a "to be confirmed" list, evaluate them with ownership evidence (ICP registrant/certificate organization/whois/business association), and exclude any with insufficient evidence or pointing to a third party, then ask the authorizer.
**Q2**: In shared hosting/cloud environments, an IP hosts both target and non-target assets—what do you do?
**A2**: Be precise down to application-layer ownership; don't treat the whole IP as one. Only touch the virtual hosts/ports/paths on that IP that definitely belong to the target, and firmly avoid assets clearly belonging to other tenants. In shared environments especially, "hit points, not the surface" to avoid collateral damage.
**Q3**: Assets of the target's subsidiaries/acquired companies found through association—are they within scope?
**A3**: Look at the wording of the authorization letter; don't assume. If the authorization only names the parent company entity, subsidiaries may not be included. If ambiguous, confirm in writing, and never expand scope on your own with "they're all one family." Always interpret scope strictly.
**Q4**: You've already made contact before realizing an asset doesn't actually belong to the target—what now?
**A4**: Immediately stop all actions on that asset, record the contact already made, and report to the authorizer. Scope violations discovered should be proactively reported, not concealed. Return to confirmed authorized assets and continue, keeping accidental contact to a minimum and leaving evidence to prove it.
**Q5**: Criterion: what kind of ownership evidence is sufficient to "confirm in scope"?
**A5**: Multiple consistent strong evidence: ICP/whois entity matches the authorized entity + business content points to the target + infrastructure is homologous with confirmed assets, and it falls within the explicit scope of the authorization letter. If any link is doubtful, treat it as "out of scope." Better to miss attacking than to exceed scope.

### Mapping Non-Web Attack Surface (Databases/Middleware/Service Ports)
**Q1**: The web surface is all hardened, and you want to see if any database/middleware ports are directly exposed—how do you check?
**A1**: In the full-port scan results of live hosts, specifically filter for characteristic ports of non-web high-risk services (various databases, caches, message queues, management protocols, RPC, etc.). If these services are directly exposed to the public internet, they often lack authentication or use weak passwords—a shortcut around the entire web layer.
**Q2**: You find an exposed database/middleware port—what do you do first?
**A2**: First fingerprint the product and version + probe whether authentication is required. Many such services default to no authentication/weak authentication; first try connecting without credentials to see if it is directly readable, then try default/weak passwords. An unauthenticated database port may directly give you all the data.
**Q3**: The port is open but connections are refused/authentication is required and you don't know the password—what now?
**A3**: Pivot to the [credential sources] dimension: go back to existing intelligence to find credentials for that service—DB passwords in JS/config leaks, connection strings in code repositories, passwords reused by other systems of the same target. Non-web service passwords are often hardcoded elsewhere; don't just blind brute-force the port.
**Q4**: All high-risk ports are blocked by the firewall—what now?
**A4**: It means direct connection is closed—pivot to the [reach via the web layer] dimension: use web SSRF/file read/injection to access these internal services, or first take a web foothold and then connect to these ports from inside. External unreachability doesn't mean unreachable after gaining a foothold.
**Q5**: Criterion: how do you prioritize when non-web ports are exposed?
**A5**: Sort by "likelihood of unauthenticated access × data/privilege value": unauthenticated databases/storage > weak-password management protocols > middleware requiring auth but with known vulnerabilities. Those that directly give data or command execution go first—validate them first.
