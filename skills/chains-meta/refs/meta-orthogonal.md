# Meta-decision · Switching dimensions: enumerating orthogonal paths

### Grinding a single point: when to judge "time to switch dimensions"
**Q1**: I've been grinding on the same injection point / same vulnerability for ages, tried dozens of payload variants with no progress — keep grinding or switch?
**A1**: First set a threshold for "grinding". The most expensive thing in red teaming isn't failure, it's repeating on the same dimension with no information gain. Criterion: N consecutive attempts (empirically 15–25) yield completely homogeneous responses/errors, with no new status codes/lengths/timing differences — that means this dimension's information is exhausted, and you should pivot. Don't keep it alive on the feeling that "I'm almost there".
**Q2**: How do you distinguish "one step away" from "this road is fundamentally blocked"?
**A2**: Look for a "signal gradient". As long as each attempt still shows subtle differences (errors change, latency changes, behavior forks), you're climbing an information gradient and it's worth continuing; if all inputs map to the same output, the gradient is zero — it's a flat plain, and lateral enumeration is meaningless.
**Q3**: What should you leave behind before switching dimensions?
**A3**: Record a "suspend marker": where this point is stuck, what you've tried, and under what conditions it's worth coming back (e.g. "come back and try authenticated state after obtaining some kind of credential"). Orthogonal pivoting isn't giving up, it's scheduling.
**Q4**: This path has completely failed / is walled off — which orthogonal dimension do you pivot to?
**A4**: Pivot to "another attribute axis of the same target". If you've been hitting this service's "exploitation" axis, switch to the "credentials/config/trust relationships" axis; if you've been at the application layer, switch to the network/protocol layer; if you've been on the technical side, switch to the human/process side. Mantra: you switch the dimension (axis), not the parameter values on the same axis.
**Q5**: How do you keep switching dimensions from becoming "jumping around everywhere, going deep nowhere"?
**A5**: Maintain an "axis × depth" matrix, give each orthogonal axis only a limited probing budget, and rotate rather than jump randomly. First do one shallow pass across all axes to get a signal ranking, then press the budget onto the strongest-signal axis for deep hits. Breadth scouts the way, depth breaks through.

### Orthogonal dimension checklist: enumerate "which axes exist" before choosing
**Q1**: Facing a target, how do I systematically know "which orthogonal paths exist in total" instead of hitting whatever comes to mind?
**A1**: Build the axis checklist before acting. Common orthogonal axes: ① attack surface axis (network/application/protocol/dependencies/human) ② means axis (exploitation/credentials/misconfiguration/trust abuse) ③ layer axis (network/transport/application/business logic) ④ time axis (instant brute force/persistent camping) ⑤ channel axis (in-band/out-of-band) ⑥ data state axis (in transit/at rest) ⑦ identity axis (current context/other users/service accounts). Project the target onto each axis once.
**Q2**: Too many axes to cover — which first?
**A2**: Sort by "information availability × ROI". Prioritize axes where "low cost yields high signal" for reconnaissance projection first; don't go all-in on the heaviest exploitation axis right away.
**Q3**: How do you know whether two paths are "truly orthogonal" (not old wine in a new bottle)?
**A3**: Criterion: if the reason path A fails would also make path B fail, they aren't orthogonal (they share the same root cause of failure). Truly orthogonal paths depend on different preconditions and bypass different defenses. Example: switching encodings behind the same WAF ≠ orthogonal (both are governed by the same WAF); switching to a protocol port that doesn't traverse the WAF is orthogonal.
**Q4**: What if I sweep all these axes once and get no signal at all?
**A4**: That means the "axis checklist" itself lacks dimensions. Switch to "meta-dimensions": re-question the target boundary — is the scope drawn wrong? The real entry point may be upstream of the target (CI/supply chain), on a sibling site, or on the ops/management plane. Expanding the target definition is itself a dimension switch.
**Q5**: How do you prevent missing an entire axis?
**A5**: Force a pass with the checklist method. Intuition systematically ignores axes you're not good at (Web-biased people chronically ignore protocol/lateral/out-of-band). The checklist is a tool against blind spots.

### Attack surface: vertical deep-dive vs horizontal spread
**Q1**: I found a suspicious feature point — dig deep in place (vertical), or first spread across all the application's feature points (horizontal)?
**A1**: Horizontal early, vertical later. In the recon phase, first enumerate all entry points/parameters/interfaces horizontally into a graph and build an "attack surface map"; deep-diving without a panorama easily plunges you into a suboptimal point and misses softer targets.
**Q2**: When spreading horizontally, how do you mark which points are worth coming back to for a vertical deep-dive?
**A2**: Give each point an "anomaly score": error leakage, non-standard responses, suspected template/serialization traces, timing anomalies, permission inconsistencies. High-anomaly-score points go to the front of the vertical queue.
**Q3**: Stuck halfway through a vertical dig — keep digging or go back horizontal?
**A3**: Look at "this point's theoretical ceiling". If breaking it through only yields same-privilege information disclosure, while the horizontal queue still has suspected RCE/auth-bypass points, go back horizontal. Decide by potential payoff, not sunk cost.
**Q4**: Horizontal spread done, vertical dig-through done, both dead ends — where to pivot?
**A4**: Orthogonally jump from the "in-application attack surface" plane to the "out-of-application attack surface": other services on the same host, sibling sites, host/container, CI/CD, ops channels. You've been searching in a 2D plane; the exit may be on the third axis (infrastructure depth).
**Q5**: How do you keep horizontal spread from becoming mindless full-port full-dictionary scanning?
**A5**: Spread "with hypotheses". Every widening should answer "what class of thing am I looking for" (auth points? uploads? deserialization entry points?). Aimless breadth wastes budget.

### Exploitation vs credential acquisition: two orthogonal trunks
**Q1**: Attacking a service — go "find its code vulnerabilities" or go "get its credentials"?
**A1**: These are the two most commonly conflated orthogonal trunks and should be evaluated in parallel. The exploitation axis depends on the target having exploitable flaws; the credential axis depends on you being able to pick up/brute-force/reuse login credentials elsewhere. The credential axis is often more stable, stealthier, and less likely to trigger defenses — don't fixate on exploits from the start.
**Q2**: When to prioritize the credential axis?
**A2**: When the target is well-patched and hardened on the public internet, but you already have a foothold in the environment (can dig through configs, memory, command history, backups) — credential reuse/spraying usually has far higher ROI than gnawing on exploits.
**Q3**: How exactly do you unfold the credential axis?
**A3**: Sub-axes: landed credentials (configs/logs/memory/browser/credential managers), network credentials (packet capture/MITM/protocol downgrade), brute force and spraying (low-frequency cross-account password spraying to avoid lockout), trust credentials (tickets/certificates/keys/session tokens). Project onto each sub-axis.
**Q4**: The exploitation axis is completely dead (everything patched) — how to pivot?
**A4**: Orthogonally pivot to the credential axis and the "config/trust" axis. Patches fix code flaws, but they don't fix weak passwords, excessive authorization, reused keys, or wrong trust relationships. Strong defense on the exploit axis ≠ strong on the identity axis — that's exactly the value of switching dimensions.
**Q5**: Both axes have some progress but neither is there — how to combine?
**A5**: Let the two axes feed each other: small information leak (exploit axis) → get usernames/paths → feed to credential-axis spraying; weak credentials (credential axis) → log into the backend → expand the testable surface of the exploit axis. The product of orthogonal axes is often greater than each alone.

### Network layer vs application layer: sink/float when stuck
**Q1**: I've tried everything at the application layer (HTTP business logic) with no breakthrough — should I look at the network layer?
**A1**: Yes, the layer axis is the most classic orthogonal dimension. When the application layer is filtered/hardened, sinking to the transport/network layer often brings surprises: unencrypted protocols, direct intranet service connections, management ports, authentication flaws in the protocols themselves. Conversely, when the network layer is sealed off, float up to business logic flaws.
**Q2**: How do you quickly judge whether sinking to the network layer is worth it?
**A2**: See whether the target exposes "non-Web things": databases, caches, message queues, RPC, management protocols, ops agents. These are often overshadowed by Web attention and are far more weakly protected.
**Q3**: The network layer shows ports but all require authentication — what now?
**A3**: Pivot to the "protocol weaknesses/default config" sub-dimension: default credentials, anonymous access, unauthenticated commands, protocol downgrade, old-version auth flaws. Authentication on many infrastructure services is "configured in", and defaults are often wide open.
**Q4**: Both network and application layers hit walls — which orthogonal plane next?
**A4**: Pivot to the "inter-layer trust" plane: how does the application layer connect to the backend? That internal connection is often undefended (plaintext, passwordless, strong trust). If you can't break north-south (outside→inside), get a foothold and then hit east-west (inside→inside) — a completely different trust model.
**Q5**: How do you avoid wasting time hopping back and forth between layers?
**A5**: Every sink/float must bring back a "layer-specific artifact" (a port, a protocol fingerprint, an error). Round trips empty-handed mean you didn't really project onto that layer — better to leave the budget to layers that produce artifacts.

### Technical side vs human/process side
**Q1**: The system is technically hard — patches complete, config strict — should I consider the human dimension?
**A1**: The technical axis and the human/process axis are naturally orthogonal. However hard the system, the people who operate it, the processes that deploy it, and the credential-management habits that maintain it are another plane. Red teams often break through after exhausting the technical axis by exploiting the rule that "people cut corners" (weak passwords, hardcoded keys, leaked internal docs, config leakage).
**Q2**: Within scope, what does the human dimension concretely mean (not necessarily phishing)?
**A2**: Not just phishing. It includes: personnel traces in public information (repo commits, docs, tickets), naming patterns (account/host naming habits), process assumptions (ops assumes the intranet is trusted, temporary backdoors forgotten, test accounts left behind). These are technical projections of "the human factor".
**Q3**: How do you turn "human patterns" into executable probing?
**A3**: Turn habits into dictionaries and hypotheses: naming patterns → generate account/host/path dictionaries; corner-cutting → test default credentials/reused passwords; rushing → look for leftover debug interfaces/test environments/backup files.
**Q4**: Technical side and information gathering both done, and the human side has no handle either — where to pivot?
**A4**: Pivot to the "time/process node" dimension: release windows, ops operation periods, temporarily opened channels. Defense strength fluctuates over time; a normally closed channel may briefly open during deployment/troubleshooting. Switch from "finding holes in space" to "camping windows in time".
**Q5**: How do you avoid over-relying on human factors and neglecting technical verification?
**A5**: Clues from human factors (say a suspected password) must go back to the technical axis to verify and close the loop. The two axes are complementary evidence chains, not either-or.

### Front-door authentication vs side-door unauthenticated interfaces
**Q1**: The login page is hard (lockout, captcha, MFA), frontal brute force is hopeless — how to think about it?
**A1**: Don't just stare at the "front door". Authentication is one layer, but business systems often have plenty of "side doors" — interfaces without auth attached, internal APIs, static resources, debug endpoints, old-version routes. The orthogonal question isn't "how do I break this lock" but "how many unlocked doors does this building still have".
**Q2**: How do you enumerate side doors?
**A2**: Project along the "route/interface space": hidden endpoints in frontend JS/API docs, versioned paths (/v1 /v2 old versions), internal/admin prefixes, direct object access (changing IDs for IDOR), places where auth and authz are separated (authenticated but no permission check).
**Q3**: Found an unauthenticated interface but it's pretty useless — worth digging?
**A3**: See whether it's a "lever for information/identity". A useless interface that lists usernames can feed front-door spraying; one that reads config can feed the credential axis. The value of useless interfaces often lies in feeding other axes.
**Q4**: Front door and back door both locked down — which orthogonal dimension to pivot to?
**A4**: Pivot to the "post-auth lateral assumption" — find a gap that gets you any legitimate session (self-service features, registration flow, third-party login callback), get in with a legitimate identity, then hunt for IDOR/logic flaws on this new plane, the "post-auth attack surface". Switch the battlefield from "can I get in" to "what can I abuse once inside".
**Q5**: How do you keep from getting lost in side-door enumeration?
**A5**: Record with an "auth/authz matrix": each interface → requires auth? → checks authz? → response sensitivity. The two cells "requires auth but doesn't check authz" and "no auth at all" are your breakthrough schedule.

### Data in transit vs data at rest
**Q1**: I can't get the sensitive data — should I intercept it in transit or find it at rest?
**A1**: Data state is an independent orthogonal axis. In transit: packet capture, MITM, protocol downgrade; at rest: files, databases, backups, caches, logs, memory snapshots. If one is dead, switch to the other — the same data often has wildly different protection strength in different states.
**Q2**: Transport encryption is hard (TLS site-wide) — is the transit state still viable?
**A2**: Pivot to the "endpoint state" rather than breaking encryption: data is necessarily plaintext before entering encryption and after decryption — go find the decrypting endpoint's memory, temp files, logs, debug output. Bypassing encryption beats going around to both ends of the encryption.
**Q3**: What if data at rest is all encrypted?
**A3**: Find "places that must be able to decrypt": the application at runtime necessarily holds keys or can invoke decryption. Pivot to process memory, key-management calls, service account permissions. Encrypted data turns the problem into "find the key / find an identity with decryption rights" — that's an identity-axis problem now.
**Q4**: Both transit and rest hit walls — where to pivot?
**A4**: Pivot to "upstream in the data lifecycle": where does the data come from? The service that generates it, the pipeline that syncs it, the job that backs it up, the report that exports it. The primary storage is heavily guarded, but data "on the way through" (ETL, backup, export, third-party sync) often runs naked.
**Q5**: How do you choose transit or rest first?
**A5**: Look at your foothold. No foothold, on the network path → transit first; already have a host foothold → rest/memory first. Your current position determines which data axis is cheaper.

### One service won't budge: switch ports, switch services
**Q1**: The service I'm staring at on host A is impervious, and the host has other ports open — what now?
**A1**: A service is an orthogonal unit. Every listening port on the same host is an independent attack surface with varying protection levels. Don't die on the most conspicuous (usually hardest) service — treat every open port as an independent target and do one fingerprint and known-flaw projection on each.
**Q2**: How do you rank which service to hit first?
**A2**: By "softness": old versions, non-core-business, ops/management, in-house small tools are usually softer than core external services. Obscure port = obscure attention = often-forgotten patches.
**Q3**: Ports scanned but many unrecognized — what now?
**A3**: Pivot to the "protocol fingerprint/active interaction" dimension: send probe packets and watch responses, grab banners, compare against signature databases. Identifying what the service is, is itself the unlock — an unknown port isn't a dead end, it's information awaiting translation.
**Q4**: All services on this host won't budge — where to pivot?
**A4**: Orthogonally jump from the "single-host service axis" to the "inter-host relationship axis": who is this hard host connected to? Who does it trust? Who can connect to its management port? Hard targets are often managed by a soft neighbor (jump host/bastion/ops machine). Switching dimensions = switching host perspective.
**Q5**: How do you avoid wasting time on a pile of irrelevant ports?
**A5**: First tag all ports with low-cost fingerprinting, and only invest deep budget into "service types with a known attack history". Identification is cheap, exploitation is expensive — identify cheaply first, then decide where to invest.
### Current User Context vs Other Identities
**Q1**: I've got a low-privilege shell/account, done everything I can do, what next?
**A1**: Identity is an orthogonal axis. Don't just spin in "what can I do as this identity," ask "what other identities live on this machine"—other logged-in users, service accounts, scheduled task identities, processes running with higher privileges. Your predicament is identity-limited, not necessarily host-limited.
**Q2**: How do I discover other identities I can seize?
**A2**: Project along "identity residue": high-privilege processes, sessions/tokens, cached credentials, leftovers in other users' home directories, run accounts in service configs, tickets/keys in memory. Each one is an opportunity to "lateral to another identity."
**Q3**: Privilege escalation (vertical identity change) keeps failing, what do I do?
**A3**: Switch to "lateral identity" rather than "elevated identity": you don't necessarily need root/admin—a peer-level service account that can read the target data or connect to the next machine may be more useful than grinding on local privilege escalation. What you're changing is the identity's "capability direction," not its "height."
**Q4**: All local identities can't reach the target, which orthogonal dimension do I pivot to?
**A4**: Pivot to the "remote identity" dimension: credentials this machine holds that can be used elsewhere (domain credentials, API keys, SSH keys, cloud credentials). Once the local identity axis is exhausted, jump to the lateral identity axis of "log in elsewhere using identities picked up on this machine."
**Q5**: How do I systematically manage "which identities do I hold"?
**A5**: Maintain an identity ledger: each identity → privilege scope → reachable resources/hosts → source. The ledger lets you see which identity is the shortest hop to the target, instead of staring at the current shell and grinding.

### Active Exploitation vs Passive Waiting
**Q1**: I've been attacking actively (sending payloads, scanning, brute-forcing), should I consider "waiting"?
**A1**: Time/active-passive is an orthogonal axis. Active triggers defenses and leaves noise; passive waiting (waiting for callbacks, waiting for credentials to land, waiting for scheduled tasks to fire, waiting for admin actions) is often low-noise and high-quality. When active paths are all hard, setting traps and waiting for the other side to "come to you" is another dimension.
**Q2**: How do I set up passive paths concretely?
**A2**: Within authorization, set up "collectors": listen on channels that can be triggered, place bait that high-privilege processes can read/execute, wait for periodic tasks, observe ops login timing. Turn static attacks into "waiting by the stump."
**Q3**: How long is reasonable to wait without just idling?
**A3**: Passive must run in parallel with active, not pure idling. Set up "passive channel + active probing" dual lines; passive runs continuously as a low-cost background process, the active line keeps advancing, and any trigger yields gains.
**Q4**: Active is all blocked, passive hasn't caught anything, where do I pivot?
**A4**: Pivot to the "manufacture events" dimension: rather than waiting for natural events, induce an event within authorization scope (trigger a workflow, create a situation requiring ops intervention), upgrading "waiting for passive signals" to "actively inducing passive signals." This is a dimension shift combining the time axis with the interaction axis.
**Q5**: What's the biggest risk of passive means?
**A5**: Forgetting what you planted → loss of control/leaving traces. Every passive collector must be registered and recoverable; red teams must be able to clean up their placements.

### Single Host vs Lateral Then Loop Back
**Q1**: Target host T can't be cracked head-on, but I'm already into host A on the same subnet, how do I use A?
**A1**: Switch the "attack position" dimension. Attacking T from the internet (north-south) and attacking T from A (east-west) are two completely different trust and protection models. From an internal perspective, T may trust A without auth/strongly/with management ports open. Position itself is an orthogonal axis.
**Q2**: With internal foothold A, what do I do first before hitting T again?
**A2**: First do "T-oriented reconnaissance" on A: which of T's ports A can see (internal exposure is usually larger), whether A has credentials/keys/sessions that connected to T, whether A and T are in the same domain/trust. Internal recon often directly hands you the key to T.
**Q3**: A can't reach T (network isolation), what then?
**A3**: Pivot to the "pivot host/multi-NIC" dimension: find a host straddling both subnets as a jump box, or find the direction T actively connects out and exploit it in reverse. Isolation is a wall in the network dimension; switching to a connected host is switching a network axis.
**Q4**: Lateraled through several hosts and still can't reach T, where do I pivot overall?
**A4**: Pivot to the "control plane/management plane" dimension: no matter how isolated T is, something must manage it (domain controller, config management, bastion host, virtualization platform, cloud console). Abandon host-by-host lateral movement, go straight for the hub that "commands a whole fleet of hosts"—one breach and everything falls. Jumping from "point-by-point lateral" to "control hub" is a dimension upgrade.
**Q5**: How do I not get lost during lateral movement?
**A5**: Draw a "reachability graph": nodes = hosts, edges = reachable/loggable. Update the graph with each host taken; the shortest path from target T to your current position is clear at a glance, avoiding blind hopping.

### Time Dimension: Instant Brute-Force vs Persistent Staking Out
**Q1**: I want to take it down immediately, but every hard push triggers alerts/lockouts, should I slow down?
**A1**: Treat "speed" as an adjustable dimension. High-speed hard pushes are efficient against weak protection, but against lockouts/rate limits/alerts, low-speed persistence (slow spraying, long-period staking out, off-peak operations) is the orthogonal strategy. When fast can't crack it, switch to slow grinding.
**Q2**: How do I implement the slow dimension concretely?
**A2**: Drop frequency below thresholds (below account lockout thresholds, below alert frequency thresholds), spread across long time windows, ride normal business hours to hide in the noise. Break "one-shot" into "a steady trickle."
**Q3**: Slow is slow but still no progress, any other plays in the time dimension?
**A3**: Pivot to the "timing dimension": it's not a fast-slow problem, it's "at what moment to strike." Deployment windows, maintenance windows, shift handovers, holidays—protection and response capability fluctuate over time. Pick the moment of weakest defense for key actions.
**Q4**: Tried the whole time dimension (fast, slow, timing) and none work, where do I pivot?
**A4**: It means the bottleneck isn't on the time axis—go back to the space/means axis: the target itself lacks the kind of weakness you're hitting. Stop tuning parameters on the time axis, switch back to the attack surface/means list and pick another orthogonal path. Recognizing "this axis is fundamentally unsolvable" is itself a key meta-decision.
**Q5**: How do I keep slow staking out from going out of control/overrunning?
**A5**: Set explicit time boxes and exit conditions. Staking out requires the discipline of "withdraw if not triggered by the deadline," otherwise it occupies budget indefinitely.

### Known CVEs vs Misconfigurations/Weak Passwords
**Q1**: I checked the target version, no publicly available exploit, is it unsolvable?
**A1**: Don't treat "no CVE" as "no vuln." Known vulnerabilities are one axis; misconfigurations/weak passwords/defaults/over-permissioning are a completely orthogonal axis, and the latter can never be fully patched. Fully patched ≠ correctly configured.
**Q2**: How do I systematically find misconfigurations?
**A2**: Reverse-check item by item along "the service's security baseline": are default credentials changed? Is anonymous/guest enabled? Is least privilege applied? Are debug/management interfaces closed? Are dangerous features disabled? Every "not done" is a hole.
**Q3**: Configs look pretty standard, weak passwords didn't crack either, what then?
**A3**: Pivot to the "trust/authorization design" dimension: even if every host is configured correctly, inter-system trust relationships may be designed too broadly (who can connect to whom without auth, whose privileges are excessive). Correct point configs ≠ correct global trust design.
**Q4**: CVE, config, weak password all three come up empty, where do I pivot?
**A4**: Pivot to the "unknown/logic vuln" dimension: business logic flaws, races, broken access control—no CVE, unscannable, only found by understanding the business and manual digging. From the automation axis of "query databases/scanners" to the analysis axis of "understand the business then hand-craft."
**Q5**: How do I decide whether to go the CVE axis or the config axis first?
**A5**: Config/weak passwords first (low cost, controllable noise, often surprisingly effective); CVE exploitation (especially memory corruption) is high cost, high risk, prone to crashing services—keep as backup. Pick the low-hanging fruit first.

### Content Layer vs Metadata/Out-of-Band Channels
**Q1**: I suspect injection, but I see no results in the page echo, is there no vuln?
**A1**: No echo ≠ no vuln. Echo (content layer) is just one observation dimension; there's also the orthogonal observation dimension of "out-of-band/blind": time delays, DNS/HTTP exfil, error behavior differences. Blind injection/OOB is the dimension you switch to when the content channel shuts up.
**Q2**: How do I establish out-of-band channels?
**A2**: Make the target actively "signal outward": trigger a DNS query, an outbound HTTP connection, a measurable delay. You move the observation point from "content the target returns to me" to "actions the target sends to a third party."
**Q3**: The target doesn't egress at all, out-of-band is dead too, what then?
**A3**: Pivot to the "pure timing side-channel" dimension: even if not a single bit can get out, response time differences can infer information bit by bit (boolean blind/timing). When spatial channels (content, network) are all sealed, the time channel is often still open.
**Q4**: Content, out-of-band, timing all fail, where does the whole injection path pivot?
**A4**: Pivot to the "stored/second-order" dimension: input may not trigger in the current request but be processed later by another component/background task (second-order injection). Or switch vuln class entirely—abandon this parameter, go back to the attack surface map and pick the next orthogonal entry.
**Q5**: How do I judge early that I should go out-of-band?
**A5**: As soon as injection seems to hold but is "mute" (no echo), first reaction should be out-of-band/timing, not continuing to tune content-layer payloads. The default response to mute vulns is to switch observation dimension.

### Control Channels: Forward / Reverse / Out-of-Band (Including Egress Blocked)
**Q1**: I can execute commands, but can't get an interactive shell / data can't get out, what do I do?
**A1**: Control channel direction is an orthogonal axis; try degrading step by step down the ladder: forward (I connect to target) blocked by inbound firewall → switch to reverse (target connects to me) → reverse blocked by egress policy → switch to out-of-band (direct TCP → HTTP/HTTPS proxy → DNS → ICMP → authorized business egress → domain fronting/CDN). Command execution is just the starting point; don't conclude "no egress" just because direct connection fails—egress policies almost always leave a crack for business use.
**Q2**: Which direction/sub-channel do I try first?
**A2**: First try "what the target is already allowed to egress": what does it normally use to get online (updates, reporting, DNS resolution, accessing external dependencies)—parasitize control/exfil traffic into that legitimate channel. No new holes opened, more likely to work, and stealthier.
**Q3**: Conventional channels all sealed, only DNS resolution left, what then?
**A3**: Pivot to the "DNS/out-of-band" dimension: domain resolution requests can often be forwarded out layer by layer, extremely low bandwidth but enough to transmit key info and maintain control. When all direct channels are sealed, DNS is often the last crack.
**Q4**: Completely no egress (pure internal island), how do I control it?
**A4**: Pivot to the "in-band/landing/relay" dimension: abandon real-time interaction, switch to the async mode of "deliver task—land result—retrieve," ferrying via shared storage/semi-connected intermediate hosts. Downgrade the "real-time channel problem" to a "file/task exchange problem."
**Q5**: All reverse shells/tunnels are choked by EDR/firewall, which orthogonal dimension do I pivot to overall?
**A5**: Switch the "carrier" dimension: no longer pursue an independent C2 channel, encode commands/exfil into protocol fields, DNS names, HTTP headers the target already allows, parasitizing legitimate business flows. When the "add new channel" axis is sealed, "reuse authorized channels" is a completely different axis.
**Q6**: I have command execution but can't get a stable channel, what should I do first?
**A6**: Don't rush to pop a shell: use no-callback "blind execution" to complete key info gathering (land results where they can be retrieved), and use low-cost probes to test connectivity per protocol/port/direction, draw an "egress feasibility table," then decide which channel to deliver—rather than blindly trying heavy channels one by one.

### Four Orthogonal Faces of Privilege Escalation: Kernel/Service/Config/Credential Reuse
**Q1**: I need to escalate privileges on a machine, which orthogonal directions do I think from?
**A1**: Privilege escalation isn't one axis but four orthogonal faces: ① kernel/system vuln face ② high-privilege service/process face ③ misconfigured file/service/permission face ④ reusable high-privilege credential face. Don't only know one (many only know how to find kernel exploits)—rotate through all four.
**Q2**: What do I look at first on the kernel exploit face?
**A2**: Precise fingerprinting (kernel/OS version, patch level) → match known local privilege escalation → assess stability (will it crash). Kernel exploits are strong but fragile; prefer one-shot/recoverable environments, use cautiously in production.
**Q3**: Kernel escalation crashed or no usable exploit, which face do I pivot to?
**A3**: Pivot to the "config/service" face: writable high-privilege service paths, weakly permissioned scheduled tasks, dangerous SUID/service account permissions, hijackable load paths. Config-type escalation is stable, quiet, doesn't crash services—priority should often actually be higher than kernel exploits.
**Q4**: All three technical faces fail, what's the last orthogonal face?
**A4**: The "credential reuse" face: high-privilege credentials in local memory/files/history, directly used to "log in as" high privilege rather than "escalate to" it. This path bypasses all local vulns—using identity instead of vulns is a completely orthogonal idea to the first three faces.
**Q5**: How do I prioritize the four faces?
**A5**: Generally credential reuse > config-type > service-type > kernel exploit (ordered by stability↓, noise↑, crash risk↑). First look for "picking up keys" and "exploiting mismatches," only go to crash-prone kernel exploits if there's really nothing else.

### Web Three States: Input Point / Output Point / Storage Point
**Q1**: I'm staring at one input parameter hitting injection without success, from which orthogonal angle can I still cut into Web vulns?
**A1**: A piece of data has three attackable states: the input point entering the system, the output point rendered to the user, the storage point landing in the database. The same vuln class behaves differently in different states (reflected vs stored vs DOM). Input point filters strictly, output point may not encode.
**Q2**: Input point is strictly filtered, where do I pivot?
**A2**: Pivot to the "output point/context" dimension: data may only cause problems when retrieved and rendered elsewhere—focus on what context it ultimately lands in (HTML/JS/attribute/URL/SQL). Filtering happens at the entrance, vulns often happen at the exit.
**Q3**: Input and output are both clean, how do I exploit the storage state?
**A3**: Find the "only explodes after storage" second-order path: data is harmless when stored, triggers when retrieved and used by another feature/background task/management plane. Storage-state vulns have observation delay—don't conclude "no vuln" at the moment of submission.
**Q4**: Tried all three states on this data flow with no luck, where do I pivot?
**A4**: Switch the "data flow" itself: abandon this data chain, go back to the attack surface map and find another orthogonal data flow from a different entry to a different sink. The three states of one data flow are one connected domain; switching data flow is switching dimension.
**Q5**: How do I systematically cover the three states without missing any?
**A5**: For each controllable input, annotate all its sinks (where it's retrieved and used), forming a "source→sink" table. Each "source to sink" in the table is an independent test path, preventing you from thinking you've tested everything just because you tested the entry.
### Authentication Bypass vs Post-Authentication Feature Abuse
**Q1**: I'm stuck at "can't get in," constantly trying authentication bypass — are there other major directions?
**A1**: Yes, and it's often overlooked. "Can you get in" (authentication) and "what can you do once inside" (authorization/feature abuse) are two orthogonal axes. Many systems have rock-solid authentication but are riddled with privilege escalation once authenticated. First find a way to get a lowest-privilege legitimate identity, and the battlefield changes.
**Q2**: How do I get a legitimate identity at low cost?
**A2**: Look for "self-service identity acquisition" entry points: open registration, trials, third-party login, password reset flows. Even a lowest-privilege account turns you from an "external attacker" into an "internal low-privilege user," and the testable surface explodes.
**Q3**: With a low-privilege account, what do I hit first post-authentication?
**A3**: Hit the "authorization boundary": horizontal privilege escalation (accessing peers' data at the same level), vertical privilege escalation (reaching admin functions), direct object references, hidden high-privilege interfaces. Systems that do authentication well often do authorization sloppily.
**Q4**: I've tried both authentication bypass and post-auth privilege escalation with no breakthrough — where do I turn?
**A4**: Turn to the "upstream of the trust chain" dimension: who does this application trust to issue it identity (SSO/identity provider/gateway)? Attack the upstream identity source, or exploit the trust assumptions between the app and the identity source — more orthogonal than attacking this app's authentication head-on.
**Q5**: How do I decide whether to invest in authentication or authorization first?
**A5**: If you can get a legitimate identity at low cost, prioritize the authorization axis (high ROI); only if even getting an identity is hard should you invest more in the authentication bypass axis. Don't burn your budget on the hardest authentication wall.

### Supply Chain/Third-Party Components vs In-House Code
**Q1**: The target's in-house code looks rigorous with no obvious holes — what other orthogonal axis is there?
**A1**: Turn to the "third-party/supply chain" axis. 90% of a modern system's code is imported components, frameworks, libraries, images. No matter how rigorous the in-house part is, one outdated third-party component can open the door. Don't just stare at business code — stare at its "ingredients."
**Q2**: How do I find weaknesses in third-party components?
**A2**: First fingerprint components and versions (framework signatures, error messages, static asset hashes, dependency manifests), then match known vulnerabilities for that version. In-house code requires digging for 0days; third-party components often have ready-made 1days.
**Q3**: The components are all new versions with no known holes — where do I turn?
**A3**: Turn to "further upstream in the supply chain": build pipelines, dependency repositories, image sources, CI/CD credentials. If you can't hit the runtime components, you may be able to hit the "pipeline that produces this runtime." Switch from "hitting the product" to "hitting the production line."
**Q4**: Both supply chain and in-house code hit walls — any orthogonal direction left?
**A4**: Turn to the "integration/glue layer": the glue code between in-house and third-party, configuration, deserialization, data format conversion points — a no-man's-land both sides neglect to defend. Vulnerabilities often aren't in the two components but in their seams.
**Q5**: Facing an unfamiliar system, do I invest in the in-house or third-party axis first?
**A5**: Third-party first (fingerprinting + checking known vulns is extremely cheap, and a hit is high-yield), then deep-dive in-house (time-consuming, requires understanding the business) as follow-up. First use the pits others have stepped in, then dig your own.

### The Target Itself vs the Target's Dependencies/Upstream
**Q1**: Target X itself is well-defended — am I stuck grinding on it?
**A1**: No. The target is a bounded system, but the things it depends on (the databases it connects to, the APIs it calls, the services it trusts, its ops channels) are often valid paths within your scope too. If you can't hit X, hit what X can't live without.
**Q2**: How do I enumerate the target's dependencies?
**A2**: Observe the directions X actively connects out to: which data source it queries, which internal service it calls, where it pulls config/updates from, who it sends logs/data to. Every outbound connection is a potentially softer orthogonal path.
**Q3**: The dependency services are also out of reach — what then?
**A3**: Turn to the "shared infrastructure" dimension: does X share the same foundation with other systems (same database instance, same auth center, same cluster, same credentials)? Compromising the shared foundation equals bypassing all of X's own defenses.
**Q4**: The target itself, dependencies, and shared foundation all hit walls — where do I turn?
**A4**: Turn to the "downstream that trusts X" dimension: who trusts X's output, who automatically consumes X's data? Reverse-exploit others' trust in X (if you can influence X's output) to poison downstream. Flip the attack direction from "break into X" to "use X to attack others."
**Q5**: With so many dependencies, how do I avoid going off on tangents?
**A5**: Only follow dependencies that "lead to the final target data/privilege," and draw a path from the dependency back to what you actually want. Dependency enumeration must serve the objective, not diverge for divergence's sake.

### Protocol Dimension: HTTP vs Other Protocols
**Q1**: I've been attacking from an HTTP perspective, but the target has a bunch of non-HTTP ports open — should I care?
**A1**: Yes. Protocol is a severely neglected orthogonal axis. Red teams are trained by HTTP into path dependency, while protocols like SMB/LDAP/RPC/SNMP/databases/message queues have their own authentication models and historical vulnerabilities, and their defenses are generally weaker than external Web.
**Q2**: Facing an unfamiliar protocol port, what do I do first?
**A2**: First identify the protocol and implementation (actively interact to see responses, grab banners, compare fingerprints), then check known weaknesses and default configs for that protocol + implementation. Identification is the first step to unlocking an unfamiliar protocol — don't skip it just because "you haven't seen it."
**Q3**: The protocol requires authentication and has no known vulnerabilities — what then?
**A3**: Turn to the "protocol crossover/credential reuse" dimension: in many environments the same set of credentials works across multiple protocols, and credentials obtained on one protocol may directly feed another protocol's login. Also check whether the protocol supports downgrading to weaker authentication.
**Q4**: All protocols are unbreakable — which orthogonal dimension do I turn to?
**A4**: Back to the "application/human" dimension: when the protocol layer is all hard, it means the infrastructure is hardened, and weaknesses are more likely in upper-layer business logic or the human factor. Exhausting the protocol axis is a signal: move budget back to application logic or the credential/social-engineering surface.
**Q5**: How do I avoid getting led astray by a pile of protocol ports?
**A5**: First rank ports by "protocol's historical danger + whether auth is required + version age," and only deep-dive the top ones. The protocol axis is broad — you need priorities, not equal effort.

### Encrypted Traffic: Cracking vs Side-Channel/Downgrade/Endpoints
**Q1**: The target's communications are all encrypted and the packets I capture are all ciphertext — is it hopeless?
**A1**: Don't crack the crypto head-on (nearly infeasible). "Cracking encryption" is a dead axis; the orthogonal axis is "bypassing the necessity of encryption": downgrade to weak encryption/plaintext, grab plaintext at the endpoints before encryption/after decryption, use metadata (packet size/timing/destination) for traffic analysis.
**Q2**: Can I induce a downgrade?
**A2**: Check whether the negotiation process allows falling back to weak suites/old versions/plaintext. Many implementations keep weak options for compatibility — if you can negotiate to weak, you don't need to break strong. This is the "make them voluntarily use weak encryption" approach.
**Q3**: Downgrade is also blocked — what then?
**A3**: Turn to the "endpoint state" dimension: data is plaintext at the sender before encryption and at the receiver after decryption. Abandon the ciphertext on the wire and attack the endpoints holding the keys (memory, logs, temp files). Encryption protects "on the road"; both ends are plaintext.
**Q4**: Endpoints are also out of reach — what else can I squeeze from encrypted traffic?
**A4**: Turn to the "traffic analysis/metadata" dimension: even if content is unreadable, who talks to whom, frequency, data volume, timing patterns can still reveal topology, identity, behavior, trigger relationships. Ciphertext metadata is not encrypted.
**Q5**: When do I just abandon the encrypted traffic line?
**A5**: When there's no endpoint foothold, no way to downgrade, and metadata yields no actionable intel, the encrypted traffic axis has extremely low ROI — shelve it and turn back to other orthogonal axes: endpoints/identity/application.

### Information Gathering: Asset Breadth vs Single-Asset Depth
**Q1**: In the recon phase, should I spread assets as wide as possible first, or grab one and dig hard?
**A1**: This is the orthogonal trade-off in recon. Breadth (how many assets/subdomains/ports/interfaces) determines attack surface size; depth (a single asset's fingerprint/version/config details) determines single-point exploitability. Breadth-first early to build the panorama, then switch to depth once soft spots are found.
**Q2**: To what extent should I gather breadth before switching to depth?
**A2**: When obvious "soft signals" appear in the asset inventory (old versions, non-standard services, suspected test/temporary assets), immediately switch to depth on that asset — don't miss the time window just to complete breadth.
**Q3**: Deep fingerprinting gets stuck (can't get more details) — what then?
**A3**: Turn to "authenticated/interactive state" depth: many details are only exposed after login or deep interaction. Also turn to the "historical dimension": the asset's past forms (history records, caches, old version remnants) may leak information now hidden.
**Q4**: I've done both breadth and depth and still found no entry — where do I turn?
**A4**: Turn to the "correlation dimension": do correlation analysis on the collected assets — naming patterns, shared certificates/infrastructure, account reuse patterns. A single asset may have no holes, but the "relationships" between assets often hide entries (one asset's info unlocks another).
**Q5**: How do I prevent recon from expanding endlessly out of control?
**A5**: Recon needs a "good enough" criterion: when the existing attack surface is sufficient to support the next action, stop collecting and act. Information gathering serves decisions, not itself.

### Scanning Yields Nothing: Change Scanner/Change Wordlist/Change Perspective
**Q1**: I scanned directories/vulns/ports with tools and got nothing — is there really nothing there?
**A1**: "Nothing scanned out" has three orthogonal causes: insufficient tool capability, mismatched wordlist/rules, wrong perspective (unauthenticated vs authenticated). Don't just swap payloads — first diagnose which layer the problem is at, then switch to the corresponding orthogonal axis.
**Q2**: Which do I suspect first?
**A2**: Suspect "perspective" first. On the same target, anonymous scanning vs scanning with a legitimate identity yields vastly different results. After getting any low-privilege identity, rescan — often a swath of previously invisible interfaces/directories/functions appears.
**Q3**: Changed perspective and still empty — what do I change?
**A3**: Change the "targeting of the wordlist/rules": generic wordlists are often useless against specific tech stacks/naming conventions. Customize wordlists based on the identified tech stack, language, framework, and the target's naming patterns, rather than blindly throwing a big wordlist.
**Q4**: Changed tools, wordlists, and perspective and still zero results — where do I turn?
**A4**: Turn to the "manual/protocol-native" dimension: automated tools have systematic blind spots (non-standard responses, multi-step interaction, context-dependent logic). Interact manually in a protocol-native way and observe subtle differences tools ignore. It's also possible the attack surface simply isn't here — go back up and re-select the orthogonal axis.
**Q5**: How do I avoid "blindly trusting the scanner's empty result"?
**A5**: Always remember scanners only cover patterns they know. An empty result only proves "known patterns didn't hit," not "there are no vulnerabilities." Treat empty results as a "switch dimension signal," not an "end signal."

### Payload Blocked by WAF/Filter: Change Encoding vs Change Dimension
**Q1**: My payload gets blocked by the WAF the moment I send it — do I keep mutating to bypass, or change approach?
**A1**: First distinguish two layers. "Change encoding/mutate" is still on the same axis (dueling with the WAF's rule base), often falling into an arms race. The real dimension change is making the payload not pass through the WAF at all, or switching to a class of attack the WAF doesn't detect. Set a cap on bypass attempts first.
**Q2**: Should I try mutation bypass, and to what extent?
**A2**: Worth quickly trying a limited few rounds (encoding, case, comments, chunking, parameter pollution), but if the signal doesn't change at all, the rules are hard — stop in time. Don't burn the whole budget head-butting the rule engine.
**Q3**: How do I "make the payload not pass through the WAF"?
**A3**: Turn to the "path/entry" dimension: WAFs usually only block certain entries (e.g., external Web). Find paths that don't go through the WAF — internal interfaces, other ports, other protocols, direct origin connection, non-standard entries. Hit the same vulnerability through an undefended entry.
**Q4**: All entries have a WAF — which orthogonal dimension do I turn to overall?
**A4**: Change the "vulnerability class" dimension: WAFs are good at matching injection-type signatures, but nearly blind to business logic flaws, privilege escalation, race conditions, authentication defects. Abandon the injection class the WAF is good at blocking and switch to the logic class the WAF can't see.
**Q5**: How do I judge early that I should change dimension rather than keep bypassing?
**A5**: If after the first few rounds of mutation "the blocking behavior is completely identical with no sign of any pass-through," judge that the rule base covers it sufficiently and immediately change entry or vulnerability class — don't enter an endless loop of encoding variants.

### Credentials in Hand but Can't Log In: Change Authentication Dimension
**Q1**: I got a set of seemingly valid credentials, but the target's login point just won't accept them — what do I do?
**A1**: Don't rush to judge the credentials invalid. "Can't log in" may be "logging into the wrong door." The same set of credentials is accepted differently across protocols/services/entries — if not accepted here, try another entry/protocol that accepts the same identity source.
**Q2**: What do I change first?
**A2**: Change the "authentication entry" first: the same identity may work on Web, admin ports, remote management protocols, APIs, other services in the same domain, and each entry's policy (MFA, source restrictions, lockout) differs. Find the entry with the loosest policy that also accepts this set of credentials.
**Q3**: Every entry requires MFA/extra factors — what then?
**A3**: Turn to the "non-interactive authentication" dimension: many systems' service-to-service auth, API tokens, keys, tickets don't go through MFA. Use the credentials to exchange for a non-interactive credential (token/ticket/key), then use that to access — bypassing the human-interaction second factor.
**Q4**: Credentials rejected at every entry — where do I turn?
**A4**: Turn to the "credential form conversion" dimension: maybe what you have is a hash/ticket/key rather than plaintext, and needs to be used by "passing" rather than "typing" (pass-the-hash/ticket-style thinking); or it belongs to another identity domain. What you change is the "how to use this credential" dimension, not abandoning it.
**Q5**: How do I tell whether credentials are truly invalid or just used wrong?
**A5**: Look at the differences in error feedback: "account doesn't exist," "wrong password," "this account not allowed here," "extra verification required" are completely different signals. The feedback difference tells you the credential itself is valid but the usage/entry is wrong — then you should change the authentication dimension rather than discard the credential.

### Target Unreachable: Change Network Path Dimension
**Q1**: The target host/service can't be pinged/connected from my current position at all — is that the end?
**A1**: "Unreachable" is a network path dimension problem, not that the target doesn't exist. Change path: change source address/egress, go through a proxy/pivot, find an intermediate host that can reach it, or exploit the direction it actively connects out. Reachability is relative to "where you're standing."
**Q2**: How do I first tell whether it's filtered or truly absent?
**A2**: Cross-check with multiple probing methods (different protocols, different ports, different sources) to distinguish "host doesn't exist," "host exists but port is filtered," "entire network segment is isolated." Only after diagnosing clearly do you know which path dimension to change.
**Q3**: Confirmed network isolation — how do I bypass it?
**A3**: Turn to the "jump host/pivot" dimension: find a host that can see both you and the target (multi-NIC, cross-segment, VPN node, bastion), and use it as a relay to establish a path. Unreachability is often just a missing transit point.
**Q4**: Can't find any host that can relay — which orthogonal dimension do I turn to?
**A4**: Turn to the "reverse reachability" dimension: you can't reach the target, but the target may be able to reach you or some public point. Exploit connections the target actively initiates (its outbound connections, callbacks, reporting) to flip "I connect to it" into "it connects to me," bypassing inbound unreachability.
**Q5**: How do I avoid wasting effort on unreachable targets?
**A5**: If there's neither a relay, nor any outbound behavior from the target, and it's not on the critical path, shelve it, attack other nodes you can reach, and gradually change "your current position" via lateral movement before coming back. Reachability changes with your foothold.
### Exhausting a Single Vulnerability Class: Switch Classes and Enumerate
**Q1**: I've tried the injection class (SQLi/command injection, etc.) from top to bottom and found nothing. What next?
**A1**: You've only exhausted one class within the vulnerability-class space. Switching classes is the most direct orthogonal enumeration: injection class → auth/session class → authorization/privilege-escalation class → logic/business class → deserialization/file class → config/info-leak class. When a class is empty, jump to the next; don't loop within one class.
**Q2**: How do I decide which class to try next?
**A2**: Choose by "match with the target's tech stack": whatever language/framework the target uses, prioritize the vulnerability classes most prevalent in that stack (e.g. some stacks are prone to deserialization, others to template injection). Match vulnerability classes to the tech stack rather than blindly iterating.
**Q3**: I've tried all the common classes and still nothing. Are there more classes to switch to?
**A3**: Shift to the "combination/chaining" dimension: no single class yields a high-severity bug, but two or three low-severity bugs (info leak + privilege escalation + logic flaw) combined may form a chain. Stop looking for "one big bug" and start looking for "small bugs that can be strung together."
**Q4**: I've enumerated all vulnerability classes and there really is nothing. Where do I turn?
**A4**: This means the big axis of "finding bugs in the target itself" is basically exhausted, and you should jump to a completely different big dimension: the credential/identity axis, the supply-chain axis, the people/process axis, or switch targets (dependencies/upstream/sibling sites). Exhausting vulnerability classes is the signal to "switch attack surface rather than switch vulnerabilities."
**Q5**: How do I keep records to avoid re-enumerating?
**A5**: Maintain a "vulnerability class × entry point" coverage table, marking whether each cell was tried and what the result was. The table prevents you from anxiously going back to re-try classes you've already tried, and forces your attention toward uncovered cells.

### Black-Box Deadlock: Shift to White-Box/Source/Documentation Dimension
**Q1**: I've been guessing for ages in pure black-box and can't figure out the target's internal logic. Is there an orthogonal information source?
**A1**: Yes. Black-box (observing only external behavior) is one information dimension; white-box (source code/binaries/documentation/config) is an orthogonal other. Within authorized scope, if you can obtain the target's open-source component source, client code, API docs, or error details, turn "guessing" into "reading."
**Q2**: How do I move toward white-box from black-box?
**A2**: First squeeze out "semi-white-box" information: front-end JS, mobile/client decompilation, public source of the same open-source components, leaked docs/config, detailed error messages. These let you see part of the internal structure and greatly shrink the black-box guessing space.
**Q3**: After getting source code/client, what should I focus on?
**A3**: Look at what black-box can't see: hidden endpoints and parameters, implementation details of auth/authorization, dangerous function calls, hardcoded path/key clues, the specific logic of input validation. Source code directly marks "where bugs might be."
**Q4**: I can't get any white-box information at all (closed source, no leaks). Where do I turn?
**A4**: Shift to the "behavioral differential" dimension: use large amounts of controlled input to observe subtle differences in output and infer internal logic (black-box reversing). You can also pivot to attacking a similar open-source implementation, using its known issues to infer likely similar flaws in the closed-source target. Substitute "obtainable white-box" for "the target's white-box."
**Q5**: Can white-box information mislead?
**A5**: Yes. Source/docs may not match the actual deployed version online. White-box gives hypotheses; you must return to black-box to verify real online behavior. The two dimensions cross-check each other; don't trust only one.

### Strong Static Defenses: Shift to Runtime/Memory/Process Dimension
**Q1**: Everything on the target's disk (files, binaries) is protected by signature verification/read-only, and can't be modified statically. What do I do?
**A1**: Switch to the "runtime" dimension. Static defenses protect "what's landed on disk," while the program's runtime in-memory state, loaded modules, inter-process communication, and temporary data are often undefended. Files can't be touched, but memory/processes often can.
**Q2**: What exactly do I attack in the runtime dimension?
**A2**: Plaintext data/keys/sessions in process memory, hijackable dynamic loading (libraries/paths/environment), inter-process communication channels, runtime-injectable extension points. Static is dead; runtime is alive, and living things have more seams.
**Q3**: What if runtime is also watched by EDR (behavior monitoring)?
**A3**: Shift to the "abuse of legitimate functionality" dimension: don't inject, don't do anomalous behavior, but use the target's own provided, permitted functionality (built-in scripts, plugins, config, normal management interfaces) to achieve the goal. EDR watches for "anomalies," so you work with "normal" things (living-off-the-land).
**Q4**: Static, runtime, and EDR are all hard. Which orthogonal dimension do I shift to?
**A4**: Shift to the "people/credentials" dimension: when endpoint defenses are maxed out, the softest thing is often the person using that endpoint and the credentials they hold. Give up technically breaking the endpoint; instead obtain legitimate credentials and operate "as a normal user," leaving defenses unable to distinguish you.
**Q5**: How do I judge whether to attack static or runtime?
**A5**: Look at whether the target's value is in "what's stored" or "what's running." If you want landed files/persistence → static axis; if you want running keys/sessions/decrypted data → runtime axis. The target's form determines which axis to attack.

### Restricted Userland: Shift to Kernel Mode or Other Userland Services
**Q1**: I'm tightly restricted in userland by a sandbox/permissions, with very little I can do. How do I break out?
**A1**: Two orthogonal directions: downward (kernel mode/system layer) to break the isolation boundary, or laterally (other userland services/processes at the same layer) to find a less-restricted execution body. You don't necessarily have to poke the kernel downward; a loose service next door may be easier to take.
**Q2**: Lateral first or downward first?
**A2**: Lateral first (low cost, low risk): is there a higher-privilege, less-restricted service/process on the same host you can interact with or hijack? If you can borrow its hand to do the work, you don't need to hard-break the boundary yourself.
**Q3**: No service to borrow laterally. How do I go downward?
**A3**: Shift to the "boundary vulnerability" dimension: implementation flaws in sandbox/container/permission isolation, high-privilege interfaces exposed to low privilege, the escape surface of a shared kernel. Breaking downward is hard but high-yield; assess stability before acting.
**Q4**: Kernel/boundary can't be broken either. Which orthogonal dimension do I shift to overall?
**A4**: Shift to the "lateral to another execution environment" dimension: if this restricted environment is a dead end, treat it as a springboard and find a way to reach another less-restricted host/container/environment, and re-expand there. Changing environments is more practical than hard-breaking inside a dead one.
**Q5**: In a restricted environment, what should I collect first to make this decision?
**A5**: First map out "the shape of the restriction": what can I read, what can I connect to, what neighboring processes/services exist, can I initiate outbound connections. Once the boundary of the restriction is drawn clearly, which of the three orthogonal paths—lateral/downward/change environment—is feasible becomes clear.

### Meta-Level: Recognizing "False Paths," When to Abandon an Entire Direction
**Q1**: I've invested a long time on one line and am starting to suspect it's a "rabbit hole" (looks promising but is a dead end or decoy). How do I judge?
**A1**: This is the highest-level dimension-switching decision. Criteria: ① continuous investment but information gain trending to zero; ② every "progress" points to more subtasks that require investment yet don't approach the goal; ③ clues are too smooth/deliberate (suspected honeypot luring). If satisfied, suspect the entire direction rather than doubling down.
**Q2**: How do I distinguish "hard but real" from "false path"?
**A2**: Ask "even if this path works, does it really get me closer to the final goal." Every step of a real path shortens the distance between you and the goal; a false path keeps you busy without getting closer. Use "is the distance to the goal monotonically decreasing" as a health check, not "do I have something to do."
**Q3**: What if I suspect a honeypot/decoy?
**A3**: Cross-validate: honeypots often have inconsistent details (too open, unrealistic data, style mismatched with the rest of the environment, lacking real business noise). Examine it through the "environment consistency" dimension—a "soft target" that clashes with the overall environment deserves high vigilance; don't plunge in and expose yourself.
**Q4**: I've confirmed this whole direction is a dead end/trap. Where do I turn?
**A4**: Return to the original "orthogonal axis list," cross out this entire direction (along with all its sub-paths), and pick an axis from the list unrelated to its root cause of failure to restart. The key is "abandon the whole thing" rather than continuing to look for variants within the dead direction—that's exactly what the rabbit hole wants you to do.
**Q5**: How do I institutionally avoid falling into false paths?
**A5**: Set a "stop-loss contract" in advance: before starting each big direction, write down "what phenomenon appearing means abandon it." With preset abandonment conditions, when you're in the middle and held hostage by sunk costs, you can pull yourself out with prior rationality.
**Q6**: Will frequent suspicion lead to being afraid to go deep into anything?
**A6**: Balance with "milestones": set several checkpoints on each path for "real progress that must appear by this point." If there's progress at the checkpoint, go deep boldly; if not, decisively switch dimensions. Neither blindly grinding nor neurotically switching—manage orthogonal pivoting through the rhythm of checkpoints.
