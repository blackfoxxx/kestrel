# Information Gathering · Judging "Do I have enough info, and when should I act"

### When to stop scanning and switch to manual verification
**Q1**: Automated scanning has already produced a pile of results, the dashboard is all red, should I keep expanding the scan surface or stop and go hands-on?
**A1**: The criterion isn't "are there still ports I haven't scanned," but "among what I've already got, is there a single clue that can form an attack hypothesis." As soon as a suspicious version number, an error echo, or a non-standard service appears, you should pause the broad horizontal spread and switch to digging deep on that one item. The marginal return of scanning decays sharply after the first round; continuing to scan is just psychological comfort.
**Q2**: But I'm afraid of missing a better entry point—what if the point I'm manually verifying is a dead end?
**A2**: Sort by "minimum verification cost": prioritize verifying points that "can be proven true/false with a single request" (like a probe request for a known CVE). A dead end should be judged dead within minutes, not agonized over. The criterion for judging it dead is getting a clear negative echo, not "it didn't work."
**Q3**: If three or four manually verified points are all dead ends, does that mean the info isn't enough?
**A3**: Not necessarily "not enough"—it could be "wrong angle." At this point don't blindly go back and add scan threads; instead switch to an orthogonal dimension: from "service vulnerabilities" to "asset relationships"—look at subdomains, sibling sites, the same C-segment, certificate SANs, and other assets correlated via favicon hash. The attack surface is often on the machine you didn't scan.
**Q4**: What if switching to the asset dimension also yields nothing new?
**A4**: Switch to yet another orthogonal layer: from the "technical side" to the "human side"—the target's exposed emails, employee naming patterns, GitHub/cloud drive leaks, historical backup files (.bak/.swp/.git). These often bypass all vulnerability scanning and hand you an entry point directly.
**Q5**: How do I know "info is sufficient to act"? Give me a hard standard.
**A5**: When you can write a complete attack hypothesis: "The target X's service P has vulnerability V, and using method M I expect to get result R"—subject, verb, object all present, falsifiable—then it's time to act. If you can't assemble that sentence, it means a key link is still missing; keep gathering, but gather with the gap in that sentence in mind.
**Q6**: The attack hypothesis is written but I'm only 50% confident—do I act or not?
**A6**: It depends on the cost. For low-noise, rollback-able verification that doesn't trigger alerts (GET probes, error triggering), act at 50% confidence—the act of attacking is itself the best information gathering. For high-noise actions that might get your IP banned or trigger defenses (brute forcing, uploading a webshell), don't move until you're 70–80% confident; do another round of targeted reconnaissance first.

### Judging when ports are all open or all closed
**Q1**: After scanning I find the target only has 80/443 open, everything else closed—is it hopeless?
**A1**: Quite the opposite—the fewer the ports, the higher the information density. Focus all attention on these one or two Web services: fingerprint, routes, parameters, errors, hidden interfaces. Fewer ports means the defender has narrowed the attack surface, but it also means this Web service must be carrying business—so the probability of business-logic vulnerabilities actually rises.
**Q2**: I've looked at the Web too—it's just a static site or a login box, nothing clickable.
**A2**: Don't stop at the visible surface. Switch to the "hidden surface": directory brute-forcing to find admin panels/interfaces/docs, parameter fuzzing, looking at hardcoded interfaces and paths in the JS, capturing traffic to see XHR. The real attack surface of modern applications is in the front-end JS and back-end API, not the homepage.
**Q3**: And if it's the reverse—dozens of ports open?
**A3**: More ports doesn't mean more opportunity—don't get excited yet. Sort by two dimensions, "high value + low protection": prioritize services on non-standard ports (often internal/test systems with weak protection), prioritize services with an administrative nature (databases, middleware consoles, CI, monitoring). Standard Web ports go last.
**Q4**: Among a sea of ports, how do I quickly find the "soft target"?
**A4**: Look at the "staleness" and "non-conventionality" of the version fingerprint. A clearly outdated middleware version, a default service on a default port, a service that self-reports its banner—that's the soft target. Use "is there a public EXP" as a secondary sort.
**Q5**: All port services are the latest version, fully patched, walled off tight—where do I turn?
**A5**: Turn to the "configuration surface" rather than the "vulnerability surface": weak passwords/default credentials, unauthorized access, directory listing, backup leaks, misconfigured CORS/permissions. Patches can't fix configuration errors. If that fails, turn to "people and supply chain": phishing, third-party components, upstream/downstream associated assets.
**Q6**: I've tried a round of weak passwords with no luck—should I give up on this target?
**A6**: Before giving up, do one last "information review": put together all the banners, errors, paths, and naming you've collected, and look for correlations you might have missed by looking at single points. Many entry points only hold when "two weak pieces of info stack" (e.g. a certain path + a certain default account). Only after the review still yields no hypothesis should you move to another target.

### After getting the Web fingerprint, which direction to dig
**Q1**: Fingerprinting identified that the target uses a certain CMS/framework—next step, look for its CVEs first or feel out its structure first?
**A1**: First confirm version precision. A fingerprint only tells you "what it is," not "which version," and CVEs are highly version-dependent. Spend a few minutes pinning the version down to the minor version number from static resource hashes, changelog, README, and specific path echoes, then match against CVEs—this saves a lot of futile attempts later.
**Q2**: Version is pinned, matched a CVE for an RCE, but there's no ready-made EXP.
**A2**: Judge in two steps: first see if there's a PoC (proving reachability) even if not a full EXP; then look at the vulnerability's preconditions (requires authentication? requires a specific plugin?). If you don't satisfy the preconditions, this CVE is a paper opportunity—don't burn time on it, go back to the fingerprint to find other components.
**Q3**: This CMS has a bunch of plugins/themes installed—how do I decide the attack point?
**A3**: The main program is often heavily audited; plugins are the disaster zone. Enumerate plugins and their versions—plugin CVE density and update lag are usually far higher than the main program. Prioritize third-party, niche, and obviously under-maintained plugins.
**Q4**: Plugins enumerated too but can't break through, official components all green—what now?
**A4**: Turn to "this CMS's common misconfigurations": upload points, default admin paths, debug mode enabled, leftover installation files, downloadable database backups. The framework having no holes doesn't mean ops didn't dig pits.
**Q5**: Even the configuration layer is clean, this framework path is completely dead—where to turn?
**A5**: Turn to the orthogonal "carrying layer": Web server/middleware/language runtime/reverse proxy/CDN origin. A clean CMS doesn't mean the underlying Nginx/Tomcat/PHP versions are clean, nor that the real origin behind the CDN isn't exposed. Go dig for origin IPs and middleware.
**Q6**: How do I know I've "dug enough" on this framework and can stop?
**A6**: When you've gone through "main program version, plugin list, and the four configuration categories—upload/auth/debug/backup"—and falsified them all, that's dug enough. Don't fuzz parameters endlessly; that's the diminishing-returns zone—switch to the asset dimension.

### Having a suspected vulnerability point, how far to verify before acting
**Q1**: Found a parameter injection error, looks like SQLi—should I just fire up sqlmap and blast all parameters?
**A1**: First manually confirm "whether this error is actually a controllable injection." A 500 triggered by a quote might just be dirty-input validation. Manually send a pair of "true/false" payloads to see the response difference, confirm boolean or error echo exists, then go automated. Blasting right away is both slow and noisy, and might misjudge a logic vulnerability as SQLi, wasting half a day.
**Q2**: Manually confirmed it's boolean blind injection—is the info enough to start dumping the database?
**A2**: Enough, but first calculate the cost: blind injection dumping is slow and noisy. Before acting, judge "is there a faster path"—can the error echo be upgraded to union, can it read files, can a stacked query give direct RCE. "Enough info to act" doesn't mean "should use this action"—pick the shortest path.
**Q3**: This injection is blocked by a WAF—payload gets 403 the moment it's sent.
**A3**: Don't mindlessly swap encodings and hard-fight the WAF on the same point. Do orthogonal reconnaissance first: switch to an entry "not covered by the WAF"—other interfaces on the same backend, API version paths, mobile interfaces, internal origin addresses—these often share the same vulnerability but bypass the WAF. Bypassing the WAF is the inferior strategy; bypassing the layer where the WAF sits is the superior one.
**Q4**: All entries go through the same WAF, can't bypass it—is this vulnerability dead?
**A4**: Downgrade the exploitation goal: if you can't get RCE, get information first. Even if you can only blind-inject a few config items, a few usernames, a path segment—these are all nutrients to feed the next step. Turn the obsession with "getting a shell" into "getting intel," and the vulnerability still has value.
**Q5**: After switching to getting intel, how do I know the intel is enough to switch attack surfaces?
**A5**: When the info you've squeezed from this constrained vulnerability can support another shorter attack hypothesis (e.g. reading a credential that lets you directly log into another service), switch over immediately. Don't drag slow blind injection to the end—the value of intel is in opening new paths, not squeezing the old one dry.
**Q6**: How do I judge when the dumped info is contradictory/untrustworthy?
**A6**: Cross-validate: confirm the same fact via two independent channels (error echo vs time-based blind injection, or interface A vs interface B). The red team's biggest taboo is betting heavily on an unverified "fact." When contradictory, go with the one that is "reproducible and explainable."

### After getting a machine, should I go lateral immediately or dig into the local host first
**Q1**: Just got normal privileges on a host—do I immediately scan the internal network for lateral movement, or first rummage around the local machine?
**A1**: Local machine first. The first thing after landing is "information gathering, not expansion": current privileges, process services, network connections, command history, config files, credential caches. The ammunition for lateral movement (credentials, internal topology, trust relationships) is mostly hidden in this machine; lateral movement without ammunition is blind scanning—slow and loud.
**Q2**: Rummaged the local machine, got a few credentials and an internal network segment map—enough to go lateral now?
**A2**: Enough to start, but first define the "anchor for lateral movement" rather than scanning blindly. Use the credentials you got to hit the highest-value targets (domain controller, file server, jump host), not scan from .1 to .254. The sign of sufficient info is: you know "which machine to hit and with what identity," not "what machines are on the internal network."
**Q3**: The local machine is normal privilege, privilege escalation is stuck—should I escalate first or go lateral with low privileges?
**A3**: Don't obsess over privilege escalation. The criterion: can the credentials/network reachability in low-privilege hands directly trade for higher privileges on another machine? In an internal network, "pivot to the neighbor then escalate vertically" is often faster than "obsessing over local privilege escalation." Privilege escalation and lateral movement are two orthogonal paths that can bypass each other.
**Q4**: The internal network is segmented and isolated, lateral movement is blocked at the first step by ACL/firewall—where to turn?
**A4**: Turn to the "trust and identity" dimension rather than the "network reachability" dimension: network-isolated, but domain credentials, Kerberos tickets, and shared accounts may be valid across segments. Attack with identity rather than connectivity. If that fails, turn to the "data plane": machines in isolated segments often call back to some shared log/monitoring/update server—follow the data flow in reverse.
**Q5**: During local information gathering, how do I judge "rummaged enough" and stop?
**A5**: Converge by checklist: credentials (memory/config/browser/tickets), network (connections/routes/hosts/domain info), privileges (users/groups/privileges/scheduled tasks), software (escalatable services/AV/EDR). Going through all four categories once is rummaged enough—don't fall into endlessly digging through files. Leave deep digging beyond the checklist for when there's a clear need.
**Q6**: When rummaging the local machine, look at AV/EDR first or grab credentials first?
**A6**: Probe AV/EDR first. Grabbing credentials (especially touching memory) without knowing the defenses may directly trigger an alert and get you kicked out. The ordering principle of information gathering: first figure out "what actions are safe," then do "high-value high-risk actions." Reconnoitering the defenses is itself the most important piece of information.

### In a domain environment, how much to gather before launching an attack
**Q1**: Got into the domain, enumerated a ton of users, groups, machines—a sea of info, and instead I don't know where to start.
**A1**: Converge the massive enumeration data with "attack paths," not by reading item by item. Run the relationship graph (who can control whom, who is whose local admin, who has delegation), and find the shortest path from "current identity" to "target identity (domain admin/key server)." The standard for enough info is: is there an edge on the graph leading to the target, not how many objects you enumerated.
**Q2**: There are several paths to domain admin on the graph—which to take first?
**A2**: Sort by "noise × preconditions." Prioritize the one that doesn't touch high-risk detection and whose preconditions are already met (e.g. an existing Kerberoastable service account vs an ADCS attack requiring extra privileges). Both lead to domain admin, but the cost can differ by an order of magnitude.
**Q3**: There's no direct path on the graph at all, the current identity is trapped—where to turn?
**A3**: Turn to "supplementary enumeration dimensions": the current enumeration may not cover ACL/GPO/certificate templates/trust relationships. A broken attack path is often because some class of objects wasn't fully enumerated. Targetedly supplement ACL abuse points, abusable certificate templates (ESC series), cross-domain trusts—broken links often reconnect in these obscure dimensions.
**Q4**: Supplementary dimensions also find no path—is this domain unpwnable?
**A4**: Turn to the "credential surface": the path is broken but credentials can continue it. Go back and collect more credentials on controlled machines (other users' tickets, caches, plaintext), switch to another identity and re-run the path graph—the new identity may have new edges. Change the identity, and the graph changes.
**Q5**: How do I know the domain enumeration is "sufficient" and I can focus on attacking?
**A5**: When "every link in the attack chain from me to the target has a known technique and clear preconditions," that's enough. As long as one link in the chain is still "there should be a way here but I don't know how to get through," it means enumeration is still missing that link's info—supplement targetedly, rather than broadly re-scanning the whole domain.
**Q6**: Does the enumeration action itself trigger alerts? How to weigh gathering against exposure?
**A6**: Yes. Large-scale LDAP/SMB enumeration is a classic alert source. Weighing principle: first assemble hypotheses from info "obtainable quietly with existing identity" (single-point queries, necessary attributes), and only do targeted, small-scope deep enumeration when the hypothesis needs it—avoid one-shot full-domain pulls. Information gathering should be on-demand and targeted, not "stockpile first, use later."

### When hitting external targets, breadth-first or depth-first
**Q1**: The target has a large swath of assets (dozens of domains/IPs)—do I shallow-scan each one, or pick one to dig deep?
**A1**: Do breadth first to build an "asset profile," then go deep on a single point. The first round only does low-cost fingerprinting, the goal being to find "the weakest one" rather than breaking through all of them. With many assets, the entry point is almost always on the most inconspicuous, least-maintained edge asset (test site, old system, a service someone forgot to take offline)—breadth scanning is precisely to filter it out.
**Q2**: Breadth scan done—how do I pick "the weakest one" from a swath of assets to dig deep?
**A2**: Sort by three signals: stale (old version/old framework), non-conventional (test/temporary/internal naming), edge (not on the main business line, easily forgotten by ops). The more hits, the higher the priority. The main site is usually the hardest—don't plunge headlong into it.
**Q3**: Picked a weak point, dug for half a day with no progress—go back and switch assets or keep going?
**A3**: Set a "time box." If digging a single asset exceeds the preset time with no substantive progress (can't get a new hypothesis), go back to the breadth layer and switch to the next candidate. The red team's biggest waste is the "sunk cost effect"—over-investing in a point you yourself picked. Switching points isn't giving up; it's resource reallocation.
**Q4**: All edge assets hit for a round with no breakthrough, breadth and depth both exhausted—where to turn?
**A4**: Turn to the possibility that "asset discovery itself wasn't done fully": passive mapping (certificates, DNS history, passive DNS, code leaks, cloud assets) often digs up shadow assets that active scanning can't see. The attack surface is bigger than you think. Then turn to supply chain/subsidiaries/affiliated organizations' assets.
**Q5**: How do I judge "asset collection is complete enough" to stop discovery and focus on attacking?
**A5**: When multiple independent mapping sources (active scanning, certificate transparency, passive DNS, search engine syntax) start to highly overlap in the asset sets they produce, with almost no new entries—that's converged. If new assets are still constantly popping up, discovery isn't done—don't rush to close it out.
**Q6**: Found edge assets but they're all behind the internal network/VPN and unreachable—what now?
**A6**: Turn to the "credential entry" rather than the "vulnerability entry": if unreachable, find a way to get the key to go in—weak passwords for VPN/email/SSO, leaked credentials, phishing. When there's no hole on the external network, a legitimate entry (logging in with someone else's account) is often far more realistic than finding a 0day.
### Judging Recon When Interfered With by Defensive Devices (WAF/CDN/Honeypot)
**Q1**: Scan results all return identical responses, as if uniformly blocked by a CDN/WAF, and the information obtained is hard to tell true from false.
**A1**: First "prove who you're actually talking to." Determine whether the response comes from the origin server or an intermediary device: look at response headers, error page signatures, TLS certificates, response times. The first principle of information gathering is to distinguish "am I seeing the protection layer or the real target," otherwise all subsequent judgments are built on illusion.
**Q2**: Confirmed there's a CDN in front, with the real origin hidden behind it—how do I reach the origin?
**A2**: Switch to the orthogonal recon dimension of "bypassing the front layer": historical DNS resolution records, certificate SAN associations, subdomain direct connections, origin IPs leaked in mail headers, SSRF callbacks, favicon/content hash global correlation. Once you have the origin IP and connect directly, a lot of protection instantly fails.
**Q3**: I suspect I've stumbled into a honeypot (ports too neatly open, services too tempting)—should I continue?
**A3**: Honeypot signals: abnormally "perfect" vulnerabilities, service combinations that don't match real business logic, responses too fast and too accommodating. When suspicious, reduce interaction depth, do read-only passive confirmation, don't deliver real payloads or real credentials. Better to abandon a suspicious point than to feed intel to the defenders. The criterion is "this entry point is too good to be true."
**Q4**: Can't tell whether it's a honeypot or a real weakness—how do I decide?
**A4**: Use "business plausibility" as the judge: real system vulnerabilities always sit where there's business context. Isolated high-risk services with no business bearing and abrupt context have a high honeypot probability. When plausibility is in doubt, probe with the lowest cost and the least exposure of your own TTPs, keeping risk at a disposable level.
**Q5**: Confirmed the whole site is wrapped in strong protection and all conventional recon has failed—which dimension do I switch to?
**A5**: Switch to the "people and process" dimension: when the technical surface is welded shut, social engineering, phishing, supply chain, physical/wireless, third-party access—these don't pass through the WAF/CDN. Defensive devices defend against traffic, but can't stop "an employee clicking a link."
**Q6**: How do I know "recon that bypasses protection" is enough and I can switch back to frontal attack?
**A6**: When you obtain a "direct channel not covered by protection" (origin IP, internal interface, legitimate credentials), the purpose of recon is achieved—immediately launch the attack from this clean channel, don't keep fighting the frontal protection wall.

### When You've Collected Lots of Data but Can't Form an Attack Hypothesis
**Q1**: I have a pile of scan reports, fingerprints, directories, parameters—not a small amount of information—but I just can't piece together "how to attack."
**A1**: This is the classic "lots of data but little intelligence." Stop collecting and do a forced hypothesis generation: ask of each piece of information "what dangerous thing can this let me do." Discard information that can't answer. The value of information lies only in whether it can be converted into action; data hoarded without producing hypotheses is noise.
**Q2**: Each piece looks useless on its own—does that mean the information itself has no value?
**A2**: The key is "combination." Red team breakthroughs often come from the superposition of two or three weak pieces of information (a certain path + a certain default config + a certain version feature). Pair information up and ask "what can these do together." A single point being harmless doesn't mean the combination is harmless—the attack surface is at the connections.
**Q3**: I've tried combinations too, still no hypothesis—should I keep collecting or switch targets?
**A3**: First determine the type of gap. Is it a lack of "breadth" (haven't covered a certain asset/service type) or "depth" (haven't dug a certain point through)? If breadth is lacking, switch to orthogonal dimensions to fill in (the asset/people/supply chain mentioned earlier); if depth is lacking, return to the most suspicious single point for targeted deep digging. Blind broad collection fills neither breadth nor depth.
**Q4**: I find I'm actually "not knowing what I'm missing"—how do I break through?
**A4**: Use "attack chain reverse-engineering": from the goal (get a shell / get data / get domain admin), list every necessary link in reverse, compare each link against existing information, and the first link that doesn't match is the clear information gap. With a concrete gap, collection has direction; otherwise you're groping in the dark.
**Q5**: I've reverse-engineered the gap, but the information for that link just won't come—stuck.
**A5**: Switch to an alternative technique that "achieves the same link." Each link in the attack chain usually has multiple implementation paths (e.g. "obtaining credentials" can come from memory/config/phishing/brute force/leak). If this path won't yield, switch to another orthogonal path for the same link, rather than stubbornly hammering the original one.
**Q6**: When should I admit "information will never be enough" and strategically give up or pivot?
**A6**: Only when a necessary link in the attack chain has all known alternative techniques falsified and no new orthogonal dimension can be opened is it truly dead. All prior "stuck" moments were just "this path is stuck," not "there's no path." Distinguish "one path dead" from "the whole thing dead," avoiding both premature abandonment and pointless stubbornness.

### Trade-offs in Information Gathering Under Time/Stealth Constraints
**Q1**: With time/stealth constraints, can't do slow full-scale recon—how do I set a "good enough" collection floor?
**A1**: Reverse-derive the minimum information set from the goal: to achieve this objective, what's the least I need to know? Collect only those. Under constraints, information gathering switches from "as complete as possible" to "stop when sufficient"—every extra bit collected is exposure risk and time cost. The criterion is "will collecting this piece change my next action"—if not, don't collect it.
**Q2**: When stealth is the priority, active scanning is risky—can I still collect enough information?
**A2**: Prioritize passive collection: passive DNS, certificates, search engines, code/document leaks, public intelligence—you can piece together a considerable profile with almost zero contact. Only when passive information is insufficient to support key hypotheses do you do minimal-scope, lowest-frequency targeted active probing.
**Q3**: Passive information is insufficient and I must actively probe—how do I minimize exposure?
**A3**: Single point, low frequency, realistic. Probe only the one or two points your hypothesis directly needs, with rates close to normal traffic, disguised as routine access. Don't brute-force all ports and all directories. The exposure of information gathering should be proportional to the necessity of the information; unnecessary broad scanning is pure risk.
**Q4**: Time is almost up and information is still incomplete—do I grit my teeth and act, or hold back?
**A4**: Look at the hypothesis's "falsifiability" and "rollback-ability." Even with incomplete information, as long as there's a low-risk action that won't expose you on failure and can quickly confirm true/false, act—the action itself will complete the information. For high-risk, non-rollbackable actions, better not to act when information is incomplete.
**Q5**: Stealthy collection was noticed (triggered an alert)—what now?
**A5**: Immediately switch to "changing characteristics" rather than "stopping": change source, change TTPs, change time window, change target assets to disperse actions. Being noticed means the fingerprint of your current collection mode was caught—switch to another fingerprint and continue, rather than standing still waiting for the heat to pass (it won't pass on its own).
**Q6**: Under constraints, how do I avoid crashing on both ends—"under-collecting" and "over-collecting"?
**A6**: Always anchor on "the next action": for each piece collected, ask "which specific action does this directly serve." Don't collect what serves nothing (prevents over-collection); must fill what the action lacks (prevents under-collection). Let information gathering be driven throughout by "what am I about to do," not by "I want to know everything."

### Picked Up a Batch of Credentials—Validate First or Plan the Attack First
**Q1**: I've fished a bunch of suspected credentials from memory/config/leaks—do I go hit services one by one, or plan first?
**A1**: First do low-cost "classification" before hitting: classify credentials into plaintext/hash/ticket/API key, and into personal/service/system. Classification determines usage (hash → pass-the-hash, ticket → pass-the-ticket, plaintext → spraying). Hitting blindly right away is both exposing and inefficient; classification itself is the fastest information gathering.
**Q2**: Classified—which credential do I use to hit which machine first?
**A2**: Sort by "privilege expectation × reachability": prioritize service/admin accounts (high privilege) hitting the service where they're most likely to work (reachable). Don't use a low-privilege user's credential to hit the domain controller—first think "which door is this key most likely to open," rather than trying every door.
**Q3**: Tried a round and all failed—are the credentials expired or am I using them in the wrong place?
**A3**: Don't discard them yet. Switch to the "reuse dimension" to verify: the same credential may work on other services/protocols (SMB/WinRM/RDP/DB/Web); plaintext may be an old password from elsewhere but follows the password pattern, usable for spraying variants. Credential failure is often "used on the wrong service," not "invalidated."
**Q4**: They really are all invalidated—are these credentials completely worthless?
**A4**: Switch to the "intelligence dimension": the usernames, naming patterns, and password construction patterns (company name + year + symbol) in the credentials are themselves intelligence—feeding them to password spraying can generate high-hit candidates. Invalidated credentials still leak "how people set passwords."
**Q5**: How do I judge "credential intelligence is enough" to stop searching and start exploiting?
**A5**: When you have "one verified usable key + one high-value target it can open," that's enough—act immediately. Don't delay an already-valid attack just to "fish a few more credentials."
**Q6**: Credential-stuffing actions may trigger account lockout/alerts—how do I weigh it?
**A6**: Low speed, small quantity, off-peak. First try one or two most-likely-hit combinations in a targeted way, rather than full spraying. In a domain especially, watch the lockout threshold—better slow than locking a batch of accounts and drawing attention. Information (which key opens which door) takes priority over brute force.

### Got Source Code/Backup Leak—How Deep to Audit
**Q1**: Found a .git leak or site backup—do I do a full audit or a quick scan?
**A1**: First quickly identify "high-value files" before deciding on deep audit: config files (database/keys/third-party credentials), deployment scripts, route definitions. These immediately give you entry points or credentials—highest return. Full code audit is slow work; squeeze the quick wins first.
**Q2**: Got the credentials/keys from config—do I still need to keep auditing code?
**A2**: See whether the credentials are enough to form an attack hypothesis. If the database/cloud keys in config can already connect directly, act on them first, leaving code audit as backup. When information is enough to act, don't delay because "the audit isn't finished."
**Q3**: No ready-made credentials in config—is auditing code for logic flaws worth it?
**A3**: Yes, but be targeted: go straight for high-risk patterns—authentication/authorization, upload, command concatenation, deserialization, SQL concatenation—using keywords/dangerous functions to locate quickly, rather than reading line by line. The advantage of white-box auditing is precisely the ability to jump to danger points.
**Q4**: The leaked source is an old version that doesn't match what's running online—is it still useful?
**A4**: Useful but shift perspective: vulnerabilities in old code may be unfixed (still hit online), and may expose "hidden interfaces/internal paths/historical logic" as a map for online black-box testing. Treat old source as a "structural map," not an "exact copy."
**Q5**: Audited for ages—code is full of holes but online everything has protection/patches—where do I turn when this path is dead?
**A5**: Switch to "keys and trust": source code often hardcodes JWT secrets, encryption IVs, API signing keys, internal service credentials—these can directly forge identity/decrypt/pivot even if the code logic has no holes. No code holes doesn't mean no secrets leaked.
**Q6**: How do I know source code is "dug enough" to stop?
**A6**: When "high-value files + high-risk code patterns + hardcoded secrets" have all been gone through, that's enough. The remaining line-by-line deep audit is in the diminishing-returns zone—unless a clear hypothesis points to a certain piece of code, switch to other attack surfaces.

### Discovering Subdomain Takeover/DNS Dangling Clues
**Q1**: While enumerating subdomains I found a CNAME pointing to a defunct third-party service, looks takeover-able—worth pursuing?
**A1**: First verify "whether it's truly registrable for takeover": confirm the pointed-to service indeed allows claiming and is currently unowned. Only takeover-able is valuable; otherwise it's just a dead record. This step needs only one query—don't imagine it.
**Q2**: Confirmed takeover-able—what can I get after takeover, worth acting?
**A2**: Assess the subdomain's "trust value": is it used for Cookie scope, OAuth callback, CORS whitelist, internal redirects. A high-trust subdomain takeover can leverage the main site's session/OAuth—huge value; an isolated marketing subdomain has limited value. Decide investment by trust level.
**Q3**: Takeover value is low—was it a wasted discovery?
**A3**: Switch to "information value": that defunct third-party service name itself tells you what tech stack/vendor the target used—a piece of the asset profile puzzle. Low-value vulnerabilities are often high-value intelligence.
**Q4**: Tried a bunch of subdomains, none takeover-able—where do I turn when this path is dead?
**A4**: Switch to "subdomains as an attack surface map" rather than "takeover vulnerability": behind each subdomain is a service—return to the earlier "pick the weakest asset" logic. The real output of subdomain enumeration is an asset inventory; takeover is just a bonus easter egg.
**Q5**: How do I count subdomain recon as "enough"?
**A5**: When multiple enumeration methods (certificates, passive DNS, brute force, search) produce highly overlapping results, no new subdomains emerge, and every live subdomain has been fingerprinted and classified—that's enough. Move to deep digging on the weakest subdomain.

### Cloud Asset (Object Storage/Metadata/IAM) Recon
**Q1**: Target is on the cloud, found the object storage bucket naming pattern—where should recon focus?
**A1**: First test "bucket accessibility and permissions": can it be listed, read, written. Cloud entry points are often not vulnerabilities but misconfigured permissions. A listable bucket may directly leak backups, credentials, source code—extremely high return and almost zero confrontation.
**Q2**: The bucket is private and unreadable—where else can cloud recon go?
**A2**: Switch to the "identity and metadata" dimension: if you've already got SSRF or a shell on one of the target's cloud hosts, the metadata service may spit out temporary credentials, then traverse the entire cloud account. The cloud boundary is IAM, not the network—focus on obtaining a set of cloud credentials.
**Q3**: Got a set of cloud temporary credentials—is the information enough to act on privilege escalation?
**A3**: First enumerate the permission boundary of this credential set (what it can do, which resources it can read), then act. Blind calls on the cloud trigger CloudTrail alerts. First confirm permissions in a targeted way, then do shortest-path privilege escalation/pivoting along the permissions.
**Q4**: Cloud credential permissions are extremely low, can barely do anything—where do I turn?
**A4**: Switch to "config enumeration" to find escalation paths: abusable IAM policies, passable roles (PassRole), modifiable functions/instances. Cloud privilege escalation is mostly policy misconfiguration rather than vulnerabilities. The value of a low-privilege credential lies in "whether it can see an escalation chain."
**Q5**: How do I judge cloud recon is "enough" to stop and act?
**A5**: When you can draw a permission path from "current cloud identity → target resource," that's enough. If you can't draw it, you're still missing permission enumeration—fill it in a targeted way; if still no path after filling, switch back to the host/application-layer attack surface.

### When to Stop OSINT and Switch to Technical Recon
**Q1**: Public intelligence (employees, emails, leak databases, code platforms) keeps piling up—when should I stop and switch to the technical side?
**A1**: OSINT's stop-loss point is "marginal output no longer produces actionable clues." When newly dug information no longer changes any technical attack plan (gives no new entry, no new credentials, no new assets), stop. OSINT paves the way for technical attack—it's not the destination.
**Q2**: How do I judge which OSINT clue is worth converting into a technical action?
**A2**: Three high-value types convert directly: leaked credentials (go hit logins), exposed assets/interfaces (go scan), tech stack intelligence (go match CVEs). The rest (company news, org structure) is kept as social engineering ammunition, not taking technical recon time.
**Q3**: The leaked credentials dug up by OSINT are all expired—wasted effort?
**A3**: Not wasted—switch to the "password pattern" use: old passwords reveal naming/construction habits, feed to spraying. Meanwhile the email format in the leak database confirms the account naming rule, paving the way for enumerating valid users.
**Q4**: OSINT and technical scanning are both done and still no entry—is it worth going back to dig OSINT deeper?
**A4**: Yes, but switch dimensions: from "organization" to "individual" (key admins' social footprints, reused passwords), from "company" to "supply chain" (outsourcing, third-party access, subsidiaries). Entry points often lie in the blurred zones of organizational boundaries.
**Q5**: How do I avoid getting sucked into "information overload" during the OSINT phase?
**A5**: Carry a "target question list" throughout (who are the people? what are the assets? what are the technologies? any leaks?), and stop once the four questions are answered. Open-ended browsing extends infinitely; a checklist forces convergence.
### Internal Network Liveness Discovery: Active Scanning vs. Passive Listening
**Q1**: Just got into the internal network and want to map the topology — should I directly scan for live hosts/ports, or observe passively first?
**A1**: Passive first: check the local ARP cache, routing table, hosts file, established connections, DNS cache, and mounted shares. These sketch out "the active neighbors and who they're talking to" with zero active traffic, often more precisely than scanning whole subnets and without triggering alerts. Active scanning is the last resort.
**Q2**: Passive info isn't enough and I must actively probe — how do I minimize noise?
**A2**: Scan "target-oriented" rather than "whole-subnet": only probe the high-value targets you hypothesize you need (domain controllers, file servers, DBs), use common ports rather than all ports, and go slow. Internal IDS/EDR is extremely sensitive to fast full-subnet scans.
**Q3**: One active scan triggered an alert and now I'm being watched — what do I do?
**A3**: Switch to "riding existing connections": instead of scanning yourself, look at who the current machine/account "is supposed to access anyway," and reach targets along existing trust relationships and sessions, disguised as normal business traffic. Inside a network, blending in is safer than stealth.
**Q4**: The internal network is strictly segmented and liveness discovery only sees a few hosts in my segment — where do I pivot?
**A4**: Pivot to "hub machines": find machines that can communicate across segments (jump boxes, admin machines, monitoring/update servers); taking one gives you cross-segment visibility. In a segmented network, a hub is far more valuable than an ordinary host. The focus of information shifts from "scan more" to "find the hub."
**Q5**: How do I know internal reconnaissance is "enough" to start lateral movement?
**A5**: When you have the four elements — "who the target is, where to strike, with what identity, and which path is reachable" — that's enough. If any is missing, fill in that specific one rather than continuing to indiscriminately scan the whole network.

### When Multiple Vulnerabilities Are Found, Which to Hit First
**Q1**: After a round of reconnaissance I've accumulated several possible vulnerability points — which do I hit first?
**A1**: Rank by three dimensions — "gain × success rate ÷ noise" — not by order of discovery. Prioritize points that "directly give a shell/credentials, have a high success rate, and are quiet." One reliable RCE beats three flaky injections. Don't let emotion make you hit "the first one you saw."
**Q2**: The highest-gain vulnerability has an uncertain success rate — should I use it as the opening shot?
**A2**: No. Pick the "most reliable" one for the opening shot to establish a foothold; once you have a foothold, then hit the high-gain, high-risk points from the inside — the internal perspective greatly raises the latter's success rate and information yield. Order: establish a foothold first, expand after.
**Q3**: The top-ranked vulnerability failed when I hit it — keep tuning it or move to the next?
**A3**: Set a failure threshold: if the same vulnerability still makes no progress after several attempts (no new feedback), switch to the next in the queue and suspend the failed one rather than grinding on it. The value of running multiple points in parallel is not being dragged down by any single one.
**Q4**: I've hit every vulnerability in the queue and all failed — where do I pivot?
**A4**: Pivot to "combined exploitation" and "information review": vulnerabilities that fail individually may succeed when chained (low-severity info leak + medium-severity upload = getshell). Go back to collected information to find combinations that stack, rather than hunting for the Nth new vulnerability.
**Q5**: How do I judge that "the vulnerability list is enough to work with" and I don't need to find new ones?
**A5**: As long as the list has one point that forms a complete, falsifiable attack hypothesis, that's enough — act immediately. Accumulating vulnerabilities isn't the goal; "gathering a few more" is often procrastination to avoid acting. One is enough to hit one.

### All Targets Timing Out/Unresponsive: Dead or Blocked
**Q1**: Mid-reconnaissance, all targets suddenly time out — am I blocked or did the targets go down?
**A1**: First do attribution: try accessing from a clean egress/IP; if it works, I'm blocked (IP-level ban); if it still fails, the target side is abnormal (down/maintenance/fully offline). Don't blindly tweak payloads before attributing — you don't even know the direction yet.
**Q2**: Confirmed my IP is blocked — how do I resume reconnaissance?
**A2**: Pivot to the "change identity" dimension: switch egress IP/proxy pool, lower frequency, change User-Agent and request characteristics. Being blocked means the current behavioral fingerprint is recognized; changing IP without changing the fingerprint will get you blocked again quickly. Change both behavior and IP.
**Q3**: Changed IP and got blocked again quickly — the defenders are watching me. What now?
**A3**: Shift from "speed of confrontation" to "stealth of confrontation": slow down drastically, mimic realism, spread across multiple sources and time windows, prioritize passive intelligence. When actively watched, slow is fast — drop the tempo to blend into normal traffic rather than continuing high-frequency brute force.
**Q4**: Confirmed the target side is offline/under maintenance, not my problem — wait or pivot?
**A4**: Don't just wait — pivot to other assets or offline analysis: use the downtime to organize collected info, review downloaded source code, plan next steps. Meanwhile monitor the target's recovery. Don't waste time refreshing a dead service.
**Q5**: How do I avoid "mistaking being blocked for the target being dead, or vice versa" and going off course?
**A5**: Always keep a "control channel" (clean egress + a known-stable third-party site). On anomaly, use the control channel for three-way comparison before judging. Misattribution makes you spend all your effort in the wrong place — this step can't be skipped.

### Version Numbers Don't Match Known CVEs (Rebuilds/Backports)
**Q1**: The version number from fingerprinting doesn't match the CVE database — no vuln, or did I misjudge?
**A1**: Don't trust version numbers blindly. Distros often do security backports (old version number but patched), and vendors may modify things. Shift the criterion from "version number" to "actual behavior": use harmless probe requests to verify whether the vulnerability truly exists, rather than inferring purely from version.
**Q2**: Behavior probing shows a CVE's characteristics are still present, but there's no ready-made EXP — continue?
**A2**: Continue, but first confirm preconditions are met. With a PoC but no EXP, assess your cost to reproduce; if the vulnerability mechanism is clear and preconditions are met, it's worth investing in manual construction. If the mechanism is complex and preconditions are harsh, suspend and pivot to other points.
**Q3**: The version number is vendor-modified and no public CVE matches — where do I pivot?
**A3**: Pivot to "generic weaknesses" rather than "specific CVEs": modified products may have no official CVEs, but misconfigurations, default credentials, logic flaws, and new vulnerabilities introduced by the modification still exist. Obscure/in-house systems especially often have low-level configuration issues.
**Q4**: Even behavior probing can't confirm the vulnerability, and the version line is completely blurred — what now?
**A4**: Pivot to information actions that "obtain a more precise fingerprint": find specific static resource hashes, version leaks in error pages, admin interface banners, changelogs — pin the version to a precision you can judge. When information is fuzzy, adding precision is more valuable than guessing at exploitation.
**Q5**: How do I avoid wasting time on "version number misleading"?
**A5**: Establish a principle: version numbers are only for "ranking candidates," never for "judging presence." Any version-based vulnerability conclusion must be confirmed with one actual behavior probe before acting. Treat version as a clue, not a conclusion.

### After SPN Enumeration, Kerberoast or Not
**Q1**: I enumerated a batch of service accounts with SPNs in the domain — should I Kerberoast and request tickets for all of them?
**A1**: First filter "whether it's worth cracking": look at the account's group and privileges (only high-privilege service accounts are worth cracking), and the likely password strength (machine account passwords are super strong and not worth cracking; human-set service accounts may be weak). Indiscriminately requesting all tickets is both noisy and mostly unbreakable strong passwords.
**Q2**: Filtered out a few high-value weak accounts, requested tickets and got hashes — enough info to start offline cracking?
**A2**: Yes — offline cracking doesn't touch the target and is zero-alert, a low-risk action you can run confidently. But advance other paths in parallel too; don't pin all hope on the uncertain outcome of "whether it cracks."
**Q3**: Tickets requested but offline cracking fails (strong password) — this path is dead, where do I pivot?
**A3**: Pivot to other ticket-attack dimensions: AS-REP Roasting (accounts without pre-auth), delegation abuse (constrained/unconstrained/resource-based), ADCS certificate attacks (ESC series). In the Kerberos ecosystem, Kerberoast is just one path; if tickets won't crack, there are several orthogonal paths.
**Q4**: Requesting SPN tickets at scale itself triggers alerts — how to balance?
**A4**: Targeted rather than bulk: only request tickets for the few filtered high-value accounts, with realistic encryption types and request tempo. Bulk ticket requests are a classic detection signature; narrowing the action to "a few target accounts" greatly reduces exposure.
**Q5**: How do I judge that "the AD credential attack surface is sufficiently explored" to focus on one path?
**A5**: When you've gone through all four categories — SPN, AS-REP, delegation, certificate templates — and marked each feasible/infeasible, that's enough. Pick the one with preconditions met and lowest noise to act on, keeping the rest as backup.

### Found an Unauthenticated Interface — At What Point of Information Do I Act
**Q1**: Found an interface accessible without authentication — start calling it to mine data right away?
**A1**: First probe "what the interface can do" before acting: is it read-only query or can it modify/delete? How are parameters constructed? Use read-only, harmless calls to understand semantics first, then decide the exploitation method. Calling dangerous methods right away may corrupt data, trigger alerts, and expose intent.
**Q2**: Confirmed it's a readable data interface — enough info to bulk-pull?
**A2**: Yes, but assess value and noise: before bulk-pulling, use a small sample to confirm the data's worth (any credentials/PII/internal info); only scale up if worthwhile. Large batch requests are an obvious anomaly — don't draw attention for low-value data.
**Q3**: The unauthenticated interface is just an insignificant query, low value — was it a wasted discovery?
**A3**: Pivot to "the interface as a map": an unauthenticated interface exposes the backend API's naming/structure/parameter style; follow it to infer other interfaces in the same series (change verbs, resource names, version numbers). The truly high-value unauthenticated points are often right next to it.
**Q4**: The inferred interfaces all require auth now — this path is dead, where do I pivot?
**A4**: Pivot to the "auth bypass" dimension: the existence of an unauthenticated interface shows auth implementation is inconsistent — try privilege escalation (change IDs/access others' resources), try different HTTP methods, try old API version paths. Inconsistent auth is itself an attack surface.
**Q5**: How do I judge I've "mined enough" on this set of interfaces?
**A5**: When you've gone through "accessible unauthenticated interfaces + privilege-escalatable authenticated interfaces + structural intel exposed by the interfaces," that's enough. Either you've got exploitable data/entry and act, or you confirm no result and pivot to other attack surfaces.

### After Finding an Upload Point, At What Point of Verification Do I Attempt getshell
**Q1**: Found a file upload feature — upload a webshell directly or probe the rules first?
**A1**: First probe two things — "filtering and landing": is filtering frontend or backend? Does it restrict extension/content/size? Is the landing path accessible and parseable? Uploading a shell without understanding this will likely be blocked and expose intent. Probe the rules with harmless files first.
**Q2**: Probed and found the backend only validates extension — enough info to attempt getshell?
**A2**: Still missing the "landing is parseable" link. Being able to upload doesn't mean it can execute — confirm the file lands in a directory the web server parses and that the middleware will parse it. Act only when both links are confirmed; otherwise it's a dead file even if uploaded.
**Q3**: File uploads but the landing directory doesn't parse scripts — getshell is stuck, where do I pivot?
**A3**: Pivot to "other harms of upload": even without direct getshell, the upload point may combine with parsing vulnerabilities, race conditions, path traversal, or overwriting key files (config/.htaccess) to achieve exploitation. If this path fails, pivot to "what else can be uploaded to cause other damage."
**Q4**: All upload bypasses are blocked dead — completely stuck, what now?
**A4**: Pivot to orthogonal attack surfaces: the storage service behind the upload feature (object storage bucket permissions), file-processing components (vulnerabilities in image/document parsing libraries like ImageMagick), filename injection. The attack surface shifts from "the upload itself" to "the downstream components that process the upload."
**Q5**: How do I judge "the upload point is sufficiently researched" and it's time to stop?
**A5**: When the four points — "filter rules, landing path, parsing conditions, downstream processing components" — are all understood and each judged feasible, that's enough. Exploit if possible, pivot if not; don't endlessly try extensions on the same upload box.

### Judging Exploitability After Deserialization Clues Appear
**Q1**: Caught suspected serialized data (specific magic headers/encoding characteristics) — how do I judge whether it's worth digging into?
**A1**: First establish "three elements": what language/format is the serialization? Is the data controllable? Will the server deserialize it? Only when all three are present is exploitation possible. Just seeing a base64 doesn't mean deserialization — first confirm it will actually be deserialized.
**Q2**: Confirmed it's a controllable deserialization point — enough info to attempt RCE?
**A2**: Still missing the "gadget chain" link. Whether deserialization can RCE depends on whether the target's classpath/dependencies contain a usable gadget chain. Probe dependencies first (errors, fingerprints, known frameworks), confirm a usable chain exists before acting; otherwise it may only yield DoS or probing.
**Q3**: Deserialization point confirmed but can't achieve RCE (no usable gadget) — where do I pivot?
**A3**: Downgrade exploitation: even without RCE, deserialization may achieve SSRF, arbitrary file read, DoS, or internal network probing. Pivot to "what else this point can do" — even just gaining internal probing capability is fodder for lateral movement.
**Q4**: Completely unexploitable, this line is dead — which orthogonal surface do I pivot to?
**A4**: Pivot to "other known vulnerabilities of the same framework" and "upstream of the data flow": being able to construct serialized data means you control some entry point, and that entry may also have injection/SSRF/logic flaws. The attack surface shifts from "deserialization" back to "all possibilities of this controllable entry."
**Q5**: How do I avoid over-investing in deserialization?
**A5**: Constructing deserialization gadget chains is high-cost work. Set a principle: if "controllable + will deserialize + known framework gadget" aren't all present, suspend and pivot to more cost-effective points; don't burn the whole session on a theoretically possible chain.

### After Finding SSRF, Where to Expand Information
**Q1**: Confirmed an SSRF that lets the server make requests — what to probe first next?
**A1**: First probe "where it can reach": internal reachable range, whether it can access cloud metadata, which protocols it supports (http/file/gopher/dict). SSRF's value depends entirely on its "range and ammunition" — test the boundaries before discussing exploitation.
**Q2**: Probed and found it can access the cloud metadata service — enough info to act?
**A2**: Yes — this is usually SSRF's highest-gain path: directly grabbing cloud temporary credentials. Prioritize this path; after getting cloud credentials the attack surface expands from a single machine to the entire cloud account. Don't linger on low-value internal probing without reaching for metadata.
**Q3**: Metadata unreachable (protected/non-cloud) — how else can SSRF be used?
**A3**: Pivot to "internal probing and protocol exploitation": use SSRF to scan internal liveness/ports (based on response differences/timing), hit internal unauthenticated services (Redis/middleware consoles), use gopher to construct complex protocol requests. SSRF is an eye and a hand into the internal network.
**Q4**: SSRF is restricted to only access specific whitelisted domains, basically useless — what now?
**A4**: Pivot to the "bypass" dimension: DNS rebinding, parser differences, redirect following, open redirects on whitelisted domains. Restricted SSRF can often extend its range through these techniques. If truly unbypassable, pivot to using it as "information leak" (probing liveness/errors).
**Q5**: How do I judge "SSRF is squeezed dry" and it's time to stop?
**A5**: When you've obtained something from SSRF that opens a new path (cloud credentials/internal entry/key intel), that's enough — immediately advance along the new path. SSRF is a springboard, not a destination; once you have the springboard's value, jump — don't repeatedly probe in place.
### After Getting a webshell: Stabilize Access First or Probe the Internal Network First
**Q1**: Just got a shell with web privileges — is the first step hardening/persistence or immediately probing the internal network?
**A1**: Do "minimal stabilization + rapid reconnaissance" in parallel, rather than going to either extreme. First confirm current privileges, whether EDR is present, and whether the connection is stable (avoid dropping on a refresh), while quickly checking local credentials and network position. Running in the open and going deep risks losing everything on a disconnect, but over-hardening also slows the pace and increases landing artifacts.
**Q2**: The environment has EDR, and hardening actions (dropping tools/persistence) are risky — what to do?
**A2**: Shift to the "fileless/leverage" dimension: drop fewer tools, use the target's own legitimate programs (living off the land) for collection, and prioritize in-memory operations. With EDR present, information gathering should be "light-touch," and persistence deferred until truly necessary and evadable.
**Q3**: Web privileges are too low to even read local info fully — privilege escalation first or lateral movement first?
**A3**: Refer to the earlier principle: don't get stuck on local privilege escalation. First see whether the low-priv shell can read credentials/configs/network reachability that lead "elsewhere." Web service accounts often carry credentials to databases/middleware/other services — that's direct ammunition for lateral movement, faster than local privilege escalation.
**Q4**: The webshell suddenly drops/gets cleaned and the foothold is gone — what now?
**A4**: Shift to "multiple footholds" thinking: a single webshell is inherently fragile. If collection was sufficient beforehand, you should already hold credentials/other vulnerabilities to re-enter; on a drop, re-enter via a backup entry rather than frantically trying to restore the same shell. Footholds need redundancy — don't put all eggs in one basket.
**Q5**: How to judge that "the host is stable and info is sufficient" to formally pivot to lateral movement?
**A5**: When "connection stable / defenses clear / local credentials and network mapped / clear lateral anchor" are all in place, it's time to pivot. Fill whatever's missing — no need to wait until the host is "squeezed dry"; lateral movement itself fills in information.

### Recon Focus When the Target Is a Pure API/SPA
**Q1**: The target is an SPA/pure frontend with nothing visible on the homepage — where should recon focus?
**A1**: Put the entire focus on "frontend JS and backend APIs." An SPA's business logic and endpoints are all in the JS — pull the JS down and analyze it: hardcoded endpoint paths, keys, internal addresses, hidden features, auth logic. Traditional directory brute-forcing yields little on an SPA; reading code yields a lot.
**Q2**: Mined a batch of API endpoints from the JS — is the info enough to start testing?
**A2**: Yes — test the APIs directly (IDOR, injection, unauthenticated access, parameter pollution). The API attack surface is often far larger than the pages and more thinly protected. Prioritize unauthenticated/weakly-authenticated endpoints and those involving sensitive operations.
**Q3**: The JS is heavily obfuscated/minified and unreadable — what to do?
**A3**: Shift to "dynamic observation" rather than grinding through static analysis: operate the app directly, capture all XHR/fetch requests, and reverse-engineer endpoints and parameters from the traffic — far faster than de-obfuscating code. Combine dynamic and static; when static is unreadable, use dynamic traffic to fill in.
**Q4**: All APIs require token auth, and without a token you can't test — where to turn?
**A4**: Turn to the prerequisite problem of "getting a token": registration/login flows, OAuth flows, token leakage (in JS/in logs), weak token generation (predictable/forgeable). Also probe error messages and differences when calling endpoints without a token — auth may be bypassable.
**Q5**: How to judge that "SPA recon is sufficient" to focus on attacking?
**A5**: When you have "an endpoint list + each endpoint's auth requirements + a usable identity (token)," that's enough. With all three, shift attention to actually testing endpoint logic flaws — stop endlessly enumerating endpoints.

### Judgment After Discovering CI/CD or DevOps Components
**Q1**: During recon you stumble on CI/CD, artifact repos, container registries, code platforms, etc. — should you prioritize attacking them?
**A1**: Yes, raise their priority. DevOps components are "hubs of trust and credentials": they hold deployment credentials, cloud keys, source code, and can push to production. Taking down a CI often means indirectly taking down every environment it can deploy to. The payoff far exceeds ordinary business systems.
**Q2**: The discovered CI component requires auth and you can't get in — where to look for a breakthrough?
**A2**: Turn to "the classic weaknesses of such components": unauthenticated APIs, default credentials, anonymous registration, readable build logs (often leaking secrets), public pipeline configs. DevOps tools, being "internal use," are often lax on hardening — the config surface is fatter than the vulnerability surface.
**Q3**: Got in but only with a low-privilege view — is the info enough to start escalating?
**A3**: First see what you can read: build logs, environment variables, and pipeline definitions often have cloud credentials/deploy keys/internal addresses lying in plaintext. Low-privilege "read" access may be enough to extract high-value credentials. If so, use the credentials to move laterally — no need to force privilege escalation within this platform.
**Q4**: All DevOps components are unassailable and this line is dead — where to turn?
**A4**: Turn to the other side of "supply chain poisoning" or back to the main attack surface: if you can modify any link in code/dependencies/pipeline, you can poison downstream production (high-risk, be careful); if not, feed this line's intelligence value (which environments it connects to, what tech it uses) back into the main attack chain.
**Q5**: How to judge that such components are "sufficiently mined"?
**A5**: When you've obtained "credentials or access leading to production/cloud/more systems" from them, the goal is met — immediately push along the credentials. The value of a DevOps hub lies in the downstream it connects; once you have the key to the downstream, it's time to move on.

### Whether to Password-Spray After Email/Account Enumeration
**Q1**: Enumerated a batch of valid emails/domain accounts — spray passwords directly or wait?
**A1**: First prepare to lower risk: confirm the account lockout policy (threshold/time window) and pick high-hit candidate passwords (season+year, company-name variants, default weak passwords). The iron rule of spraying is "one password against all accounts per round," never "many passwords against one account," to avoid lockouts. The info is enough to act, but the action must be carefully designed.
**Q2**: Before spraying, how to know the account list is "valid" and not waste effort on dead accounts?
**A2**: First do harmless account-validity verification (user-existence differences in the login endpoint, directory service queries) to narrow the list to genuinely existing active accounts. Spraying against a pile of invalid accounts just adds noise and exposure.
**Q3**: A full spray round hits nothing — keep swapping passwords or pivot?
**A3**: After one or two more rounds of high-quality candidates (different patterns) with no result, pivot rather than spray endlessly. Turn to "single weak account" (there may be one unlucky user with a weak password worth extra tries, still bound by lockout) or to "bypassing passwords" (SSO flaws, tokens, other auth entry points).
**Q4**: The spray triggers lockouts/alerts and defenders are alerted — what now?
**A4**: Stop spraying immediately and shift to low-confrontation dimensions: passive intel, other non-auth attack surfaces. Once you've tipped them off, continuing to spray only accelerates the ban. Spraying is a one-shot opportunity — if wasted, switch tracks, don't force it.
**Q5**: How to judge that "account intel is sufficient" to warrant launching a spray?
**A5**: Only when you have all three — "a verified valid account list + a clear lockout policy + a batch of high-hit candidate passwords" — is it time to spray. Spraying rashly without a lockout policy is turning a good hand into a mass-lockout alert.

### Mobile/Applets as a Recon Entry Point
**Q1**: The target's web is hard, and you recall it has an App/applet — worth pivoting to recon it?
**A1**: Worth it — this is a classic orthogonal entry. Mobile often calls different or older backend endpoints than the web, and developers hardcode keys, internal addresses, and debug endpoints assuming "the client is invisible." Reverse-engineering the App/applet package often uncovers attack surface the web can't see.
**Q2**: Reverse-engineered the App and mined a batch of endpoints and hardcoded info — is the info enough to act?
**A2**: Yes — prioritize testing two kinds: hardcoded keys/credentials (use directly) and mobile-exclusive endpoints (often weaker auth). These endpoints' servers may share a database with the main site — an injection in a mobile endpoint can pry open the entire backend.
**Q3**: The App has hardening/packing/certificate pinning, blocking both reverse-engineering and traffic capture — where to turn?
**A3**: Turn to "bypassing client protections" or "downgrading the target": unpack, bypass certificate pinning to get plaintext traffic; if too costly, fall back to analyzing the unhardened parts of static resources (configs, string constants), or pivot to the applet (usually easier to unpack than an App).
**Q4**: The mobile line is completely unassailable — which orthogonal surface to pivot to?
**A4**: Back to the main attack surface but carrying mobile intel: even without taking down mobile, the endpoint naming, domains, and tech stack glimpsed during reverse-engineering are a map to feed web/API attacks. Also pivot to "mobile distribution and backend" (app management platforms, push services).
**Q5**: How to judge that "mobile recon is sufficient"?
**A5**: When you've extracted "an endpoint list + hardcoded secrets + backend structure intel" from the client and assessed their usability, that's enough. Exploit what's directly usable; otherwise fold the intel into the main attack chain — don't sink into endless reverse-engineering.

### Third-Party/Supply Chain Components as Pivot Points
**Q1**: The target's own assets are all unassailable — when should you pivot to the supply chain?
**A1**: When the direct attack surface (the target's own assets) is fully falsified and no new orthogonal dimension can be opened, pivot to the supply chain. The supply chain includes: third-party software/components, outsourced developers, upstream providers, trusted partners. The target may be impregnable, but some third party it trusts is the soft spot.
**Q2**: The supply chain is huge — which third party to start with?
**A2**: Sort by "depth of trust × weakness of protection": prioritize third parties that are "highly trusted by the target (internal network access/shared accounts/callback permissions) but weak in their own security (small vendors/outsourcers)." The deeper the trust and the weaker the protection, the more ideal the springboard.
**Q3**: How to judge whether a given third-party component is worth deep vulnerability hunting?
**A3**: Look at its "position and privilege" in the target environment: a component embedded by the target, running with high privilege, and network-updatable is a direct line once it has a flaw. Peripheral, isolated, low-privilege third parties yield limited payoff even with flaws.
**Q4**: The chosen third party is also unassailable and the supply chain highway is dead too — what now?
**A4**: Turn to the "human supply chain" and "trust abuse": outsourced/partner employee accounts, shared VPN/collaboration platforms, trusted access channels. Beyond technical components, "trust relationships in people and processes" are supply chain weaknesses harder to patch.
**Q5**: When pivoting to the supply chain, how to avoid going off-target (hitting irrelevant parties or overstepping)?
**A5**: Always validate with "does the trust chain really lead back to the target": only chase third parties with a genuine trust relationship that actually leads to the target. Attacking for attacking's sake, chasing a third party with no substantive trust relationship to the target, is both wasteful and an overstepping risk.

### Judgment After Discovering Exposed Direct Database Access
**Q1**: Scanned an externally exposed database port — what first?
**A1**: First test "unauthenticated/weak passwords" rather than immediately thinking of dumping the DB. Many exposed databases have anonymous access or default weak passwords. Use harmless connection attempts to confirm reachability and auth requirements. A directly connectable DB is often an ops oversight — extremely high payoff and almost no vulnerability needed.
**Q2**: Successfully connected — is the info enough to act, and what first?
**A2**: Enumerate first rather than rummaging: see which DBs/tables exist, how much privilege, whether you can read/write files/execute commands. Database value has three tiers — the data itself (credentials/PII), as a lateral springboard (read/write files, UDF/command execution to escalate to the host), and intel (connection info for other systems). Plan accordingly.
**Q3**: Connected with very low privilege, can only read a few irrelevant tables — where to turn?
**A3**: Turn to "credential intel in the DB": even with low privilege, the user-table hashes and other services' credentials in config tables you can read are lateral ammunition. The value of low-privilege DB access often lies in "it stores the keys to elsewhere," not this bit of data.
**Q4**: The database requires strong auth and won't connect — this direct path is dead, where to turn?
**A4**: Turn to "hitting the database through the app": if you can't connect to the direct port, operate the same DB indirectly through the front-end web app (SQLi, injection, the app's own DB credentials). The DB's front door is locked; the app is its open back door.
**Q5**: How to judge that "the database is sufficiently squeezed"?
**A5**: When you've obtained "exploitable data + lateral credentials + host-level exploitation potential" from the DB and assessed each, that's enough. Either you've already used it to open a new path, or you've confirmed it's an isolated dead pool — pivot to other attack surfaces, don't endlessly flip tables in one DB.

### Where to Look When Re-Collecting After a Round With No Breakthrough
**Q1**: A whole attack round yielded nothing and you're preparing to re-collect — should you rescan from scratch?
**A1**: Don't rescan from scratch (you'll get the same results). First do a "failure post-mortem" then targeted top-up: list why each hypothesis failed this round; the information gap each failure points to is the direction to fill this round. Re-collection must be driven by the previous round's failures, not mechanical repetition.
**Q2**: The post-mortem finds the hypotheses all "look right but won't budge" — where's the problem and how to fix it?
**A2**: Mostly it's "insufficient precision": versions not pinned down, defenses not mapped, preconditions not verified. Shift to "raising the precision of existing info" rather than "collecting more kinds." Nailing down each fuzzy key piece of info one by one often breaks through better than spreading to new surfaces.
**Q3**: The post-mortem finds "the attack surface never covered a whole class of things" — how to fill it?
**A3**: Turn to filling "ignored orthogonal dimensions": review whether this round only watched web vulnerabilities and missed config surface/human surface/supply chain/mobile/cloud. Getting nothing often means an entire dimension was untouched. Systematically check against a dimension checklist to find the blanks.
**Q4**: Re-collection ran another round with still no breakthrough — is it really time to give up?
**A4**: Before giving up, pivot to "lowering the goal": if you can't get domain admin, get one machine first; if you can't get RCE, get info disclosure first; if you can't get the big target, expand a foothold first. Break a grand goal into achievable small goals — a small breakthrough brings new info and reopens the situation.
**Q5**: How to distinguish "this round's method is wrong (should change)" from "the target is really hard (should withdraw)"?
**A5**: Look at "whether orthogonal dimensions are exhausted": as long as a whole class of attack surface (human/supply chain/physical/new assets) hasn't been seriously touched, it's a method/coverage problem — change dimensions and continue; only when all orthogonal dimensions have been targeted and falsified is the target truly hard — consider strategic retreat or escalation.

**Q6**: When re-collecting, how to avoid falling back into the "endless collection without acting" loop?
**A6**: Set "one clear hypothesis to verify" as the exit for each re-collection round: this round's info-gathering is to verify this one hypothesis — act to verify as soon as the info is in place, then post-mortem and set the next hypothesis. Drive with a "hypothesis—verify" closed loop, not open-ended "learn a bit more."

### Judgment on Extracting Value From Error/Stack/Debug Info Leaks
**Q1**: Triggered the target to return a detailed error/stack and a flood of info — how to extract value from it?
**A1**: Read with questions rather than reading through. In errors, look for four high-value classes: absolute paths (exposing directory structure and system), component versions (against CVEs), internal IPs/hostnames/connection strings (topology and credentials), SQL/code snippets (injection evidence and logic). Ask of each "which hypothesis does this advance," and skip irrelevant error noise.
**Q2**: The error exposed the framework and version — is the info enough to act?
**A2**: Enough to form hypotheses: use the version against CVEs, the paths to craft file read/write, the internal addresses to plan SSRF/lateral movement. The error itself isn't a vulnerability, but it's often the ruler that "pins fuzzy recon into a precise hypothesis" — once obtained, pivot to the corresponding concrete exploitation.
**Q3**: You want more errors but the target only spits them under specific input — what to do?
**A3**: Actively "manufacture errors" as a recon technique: craft type errors, overlong/special characters, and inputs that break the expected format to induce the server to expose more. This is a targeted information-gathering action — trading controllable abnormal input for internal info, more efficient than blind scanning.
**Q4**: The target turned off debug mode and all errors are a uniform generic page — this line is broken, where to turn?
**A4**: Turn to the "side channel" dimension: response-time differences, response-length differences, HTTP status-code differences, subtle behavioral differences between errors. When explicit errors are off, blind injection/blind oracles (boolean, time, out-of-band) are the substitute information channel. Shift from "reading errors" to "reading behavioral differences."
**Q5**: How to judge that "enough info has been squeezed from errors" to stop inducing?
**A5**: When the errors have given key items sufficient to support the next exploitation step (one of version/path/internal address/injection evidence), stop inducing and pivot to exploitation. Continuing to manufacture errors only adds noise and exposure — when info is enough, use it; don't collect for collecting's sake.
### Out-of-Band (OOB/DNS Exfiltration) Channels: When to Set Up, When to Tear Down
**Q1**: You hit a suspicious "no-echo" vulnerability (blind injection/blind SSRF/blind command execution) — should you bring in an out-of-band channel?
**A1**: First determine whether it's *truly* no-echo. Many so-called blind spots actually have covert echo (timing differences, status codes, secondary responses). Only when you've confirmed there's no direct echo whatsoever but suspect the server has outbound network capability is it worth setting up an out-of-band (DNS/HTTP) channel. Don't break out the heavy gear the moment you see a blind spot.
**Q2**: You've decided to use out-of-band — what must you confirm before setting up the channel?
**A2**: First confirm "can the target initiate outbound connections" and "which protocol can get out." Use the simplest probe (trigger a single DNS query) to verify outbound capability — DNS exfiltration has the highest success rate and is the hardest to fully block. Only once outbound is confirmed does an out-of-band channel mean anything; otherwise you're building it for nothing.
**Q3**: Out-of-band testing confirmed the target can initiate DNS, but HTTP egress is blocked by a firewall — what now?
**A3**: Just use the DNS channel to exfiltrate data (encode the information you want to extract into subdomain queries). HTTP being blocked doesn't mean out-of-band has failed — downgrade to DNS exfiltration. When protocols are restricted, pick the least-restricted channel rather than abandoning the out-of-band approach altogether.
**Q4**: The target has no outbound network access at all (fully blocked) — the out-of-band route is dead, where do you pivot?
**A4**: Pivot to the "pure blind oracle" dimension: go back to oracles that don't depend on outbound access, like time-based blind injection and boolean-based blind injection — slow but workable. Or pivot to "is there any controllable echo point inside the target" (write the results somewhere you can access). When there's no outbound access, swap "exfiltration" for "internal landing + I go read it."
**Q5**: The out-of-band channel is up and running — how do you judge that "verification is sufficient" and it's time to move to actual exploitation?
**A5**: The purpose of out-of-band is exactly one thing: "prove the vulnerability is reachable." Once you receive the out-of-band request confirming the vulnerability is real, the verification phase is over — immediately move to "use this vulnerability to obtain actual value" (data/shell/internal network). Don't treat out-of-band as the end goal of exploitation; it's just the starting pistol that proves it's real.
**Q6**: The out-of-band server/domain may be logged and expose you — how do you weigh that?
**A6**: Use disposable out-of-band infrastructure with no attribution characteristics, and enable it only for the necessary blind-spot verification — tear it down the moment you get confirmation. An out-of-band channel leaves your callback domain in the target's logs; it's an action that exposes your TTPs, so use it briefly as needed, don't leave it hanging long-term.
