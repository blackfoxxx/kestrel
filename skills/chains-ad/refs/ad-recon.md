# AD Internal Network · Internal Network Mapping and Host Classification and Prioritization

### After Getting the First Foothold, Which Map Do You Draw First?
**Q1**: Just got a shell on a domain host—what to collect first, and what not to rush into?
**A1**: First do "zero active traffic" local host introspection: `whoami /all` (SID/groups/integrity level), `ipconfig /all` (subnet/gateway/DNS; internal DNS is often the DC), `net config workstation` (domain/logon server), routing table, `arp -a`, `netstat -ano` (existing connections reveal peer servers). These are information the host already has and generate no new probe packets. Don't start with an nmap sweep of the entire subnet—that's the loudest action.
**Q2**: How do you expand from a "point" to a "surface" without exposure?
**A2**: Use the host's built-in passive information: `net view /domain`, `net group "Domain Computers" /domain` to get a machine list without scanning; `nslookup -type=srv _ldap._tcp.dc._msdcs.<domain>` directly locates all DCs. The domain itself is a prebuilt asset inventory; querying it is faster and quieter than sweeping subnets.
**Q3**: When Are You Allowed to Start Active Scanning (Criteria)?
**A3**: Once passive information can answer the four questions—domain name, where the DC is, which subnet I'm in, and whether there are domain credentials—then decide. Most of the time passive is enough to determine the next hop; active scanning wastes stealth budget.
**Q4**: What If This Machine Isn't in the Domain at All (Workgroup)?
**A4**: Switch to a "boundary-host mindset": it may be a DMZ jump host. Focus on its dual NICs, hosts file, saved RDP/credentials, and internal addresses referenced by ops tools—infer the internal network from whom it has connected to, not from domain structure.
**Q5**: What If the Passive Path Is Exhausted and Information Is Too Sparse Because of a Wall (Pivot)?
**A5**: Switch to an orthogonal dimension—from "network mapping" to "credential mapping": dig through LSASS, DPAPI, browsers, `cmdkey /list`, and plaintext passwords in ops scripts. One usable set of credentials can legitimize all subsequent LDAP queries and is an order of magnitude more efficient than brute-force scanning.
**Q6**: How Do You Avoid Local Introspection Actions Themselves Being Logged by EDR?
**A6**: If a shell built-in works, don't launch PowerShell; if reading a file works, don't call WMI. Classify whoami/route/arp as low-noise, and nltest, net group /domain, and similar DC-touching commands as medium-noise; do them in batches, and don't fire ten domain commands in one second (behavioral clustering will alert).

### Stealthy Passive Mapping Without Credentials
**Q1**: With no domain credentials yet and only network reachability, how do you map the structure without spraying packets?
**A1**: First consume broadcast and protocol self-disclosure: passively listen to LLMNR/NBT-NS/mDNS to see hostnames on the same segment; capture ARP/DHCP to get live hosts; check the SMB master browser list. The network is shouting; you only need to listen.
**Q2**: Without an account, which openings are "anonymously queryable"?
**A2**: Try LDAP/SMB anonymous or null session: RID cycling to enumerate users, anonymous share enumeration; if DNS allows AXFR, pull the entire zone; SNMP (public community string) and NTP are often overlooked goldmines. First probe whether anonymity is allowed; if not, think of something else.
**Q3**: Want to passively obtain a set of hashes without actively attacking anyone?
**A3**: Switch to responder/relay thinking: poison LLMNR/NBT-NS so hosts deliver NetNTLM to you. This is ambush-style mapping—not whom I scan, but who comes to authenticate; suitable when active scanning is guaranteed to get caught.
**Q4**: What If Passive Listening for a Long Time Yields No Valuable Broadcasts (Stuck)?
**A4**: It means broadcast suppression may be in place, or it's simply a quiet segment. Switch to "minimal active": only do single-point TCP probes against DNS-known DCs/key SRVs, replacing "sweeps" with "point probes."
**Q5**: When Do You Abandon Pure Passive and Accept Active (Criteria)?
**A5**: When 30–60 minutes of passive work still can't locate a DC, obtain any credential, and the time window is limited, accept "low-rate active." The essence of stealth is rate and selectivity, not absolutely sending no packets.
**Q6**: What If You Can't Even Receive Layer 2 Broadcasts (Isolated by the Switch)?
**A6**: Switch to Layer 3/application layer: go through the gateway and do slow point probes of known service ports; or abandon the network dimension and return to the host dimension to find hardcoded server addresses in config files.

### With a Set of Domain Credentials, LDAP First or Scan First?
**Q1**: Just obtained a set of ordinary domain user credentials—active scan first or LDAP query first?
**A1**: Almost always LDAP first. An ordinary user can read almost the entire AD: all computer objects (including OS version, last logon, DNS name), users, groups, SPNs, trusts. This is the official asset ledger—more complete and accurate than a day of scanning, and it's legitimate authentication traffic.
**Q2**: Which Object Types Are Most Cost-Effective to Query First?
**A2**: ① All DCs and related SRVs; ② computer object OS fields (filter old systems and servers in one pass); ③ users with SPNs (Kerberoast targets + service distribution); ④ privileged group members; ⑤ hosts/accounts configured for delegation. These five categories directly feed subsequent attack decisions.
**Q3**: Will LDAP Queries Themselves Alert?
**A3**: Yes, especially a one-shot full pull (SharpHound-style) is very loud when AD auditing/honeypot attributes are present. If the environment is sensitive, paginate, query slowly, and fetch only needed fields; if lax, do it in one shot. First probe with a small query to see the reaction, then scale up.
**Q4**: What If LDAP Is Rate-Limited/Blocked by RODC/Errors Out (Pivot)?
**A4**: Switch protocol dimension: the same information can be partially covered by SMB (net/shares), DNS (SRV/A records), and ADWS. Try another writable DC; don't get stuck on one.
**Q5**: After Getting Full LDAP Data, Is Active Scanning Still Necessary?
**A5**: Necessary but narrowed: LDAP tells you "which machines exist and what OS they run," not "which ports are open on which machine right now and who is logged in." Active scanning is only for confirming the already-filtered high-value hosts.
**Q6**: What If the Credential Is a Low-Privilege User and Some Fields Can't Be Read?
**A6**: Very few are unreadable (except LAPS passwords and some sensitive ACLs). Record them as gaps to "backfill after privilege escalation"; first finish the map with what you can read, and don't get stuck on a single field.

### How to Quickly and Reliably Locate Domain Controllers
**Q1**: Fastest and Least Deceptive Way to Find DCs?
**A1**: Trust SRV records, not port guessing: query `_ldap._tcp.dc._msdcs`, `_kerberos._tcp`, `_gc._tcp`. This is the domain's own authoritative DC list, more reliable than "see who has 389/88 open"—ordinary machines may also open these ports for forwarding or honeypots.
**Q2**: How to Locate Without DNS to Query?
**A2**: Use `nltest /dclist`, `nltest /dsgetdc`, or check `%LOGONSERVER%`, `net time /domain` (points to the PDC). Cross-verify from multiple sources; a single signal may be forged.
**Q3**: How to Prioritize Multiple DCs?
**A3**: By role: PDC emulator (password changes/time/many attack key points) highest; GC for cross-domain queries; RODC is read-only, often in branches and weakly protected, usable as a soft target for foothold but won't yield all passwords. Distinguish with FSMO queries.
**Q4**: What If All Ports Are Blocked When Probing DCs (Pivot)?
**A4**: Don't batter the network layer. Switch to the authentication layer: as long as domain credentials can successfully `klist`/log on locally, there is a path to a DC; the one Kerberos goes through is the reachable DC. Use "authentication succeeds" to infer reachable DCs.
**Q5**: How to Confirm a Real DC Rather Than a Honeypot (Criteria)?
**A5**: A real DC simultaneously satisfies: in the Domain Controllers OU, machine account is of DC type, holds FSMO/GC, SYSVOL/NETLOGON shares exist with reasonable content, and is relied on by many client authentications. Honeypots often only open ports and have no real authentication traffic. Trust only when multiple dimensions agree.
**Q6**: In a Multi-Domain Forest, Which Domain's DC to Hit First?
**A6**: First test trust direction. Prioritize the current domain's DC (shortest path), then decide based on trusts whether to hop to the parent domain/forest root—the forest root DC is the ultimate goal but the path is long; don't launch an expedition at the start.

### Host Liveness Detection Blocked by Firewall/EDR
**Q1**: ICMP Is Completely Blocked—How to Determine If a Host Is Alive?
**A1**: Change channel: use TCP SYN against common ports (445/135/3389/22/80/443); any response means alive; on the same segment, use ARP (Layer 2 is almost impossible for a host firewall to block). "Alive or not" needs multi-protocol voting; don't veto based on ping alone.
**Q2**: TCP Also Largely Unresponsive—Really Dead or Packet Loss?
**A2**: Look at the pattern: RST clearly means "alive but port closed"; only timeout with no reply may be silent drop by a firewall or a dead machine. Large-scale timeouts + occasional RSTs mean alive behind a wall; switch to "point-probing known service ports."
**Q3**: Is There a Way to Know Who's Alive Without Scanning?
**A3**: Go back to AD data: filter out stale machines with computer object `lastLogonTimestamp`/`pwdLastSet`; those with DNS A records updated recently are likely online. First narrow the "possibly alive" set, then precisely probe the small set.
**Q4**: EDR Alerts on Any Probe and the Whole Segment Can't Be Swept—What Then (Pivot)?
**A4**: Switch to "borrowing the knife"—use legitimate internal discovery mechanisms: check the DC's DNS dynamic update records, check asset management/patch distribution system inventories, read file server connection logs. Let management systems answer "who is online" for you, with zero probe packets.
**Q5**: How to Set Probe Scope Between Stealth and Completeness (Criteria)?
**A5**: Layer by value: spend stealth budget on precise confirmation for a few high-value hosts; for massive ordinary workstations, accept "infer liveness from the ledger" and don't burn budget on them.
**Q6**: Want to Probe but Afraid Rate Triggers Clustering Alerts?
**A6**: Slow down + scatter: randomize target and port order, lengthen intervals, distribute across multiple sources. Make probes not form a "neat patch" in time or space, destroying clusterability.

### Port Scanning Rhythm and Stealth Trade-offs
**Q1**: When You Really Need to Scan Ports, How to Decide "How Wide and How Fast"?
**A1**: Three tiers: ① recon tier scans only a few high-value ports (445/3389/135/1433/5985/389/88/443) to identify roles in seconds; ② confirmation tier deep-scans a small set of locked targets for versions; ③ avoid the "whole subnet, all ports" tier—slow, loud, low return. Start from the recon tier by default.
**Q2**: How to Choose Between SYN Scan and Full Connect Scan?
**A2**: With raw privileges, use SYN (half-open, no handshake completion, faster and quieter); limited by a proxy/no raw privileges (e.g., through a tunnel), you can only full-connect scan, which is louder, so narrow targets and ports even more.
**Q3**: What If Service Versions Don't Match Ports in Scan Results?
**A3**: Don't trust default port mappings. 3389 may be moved elsewhere; 1433 may be a honeypot. Confirm the real service via fingerprint/banner/protocol handshake; the port number is only a clue, not a conclusion.
**Q4**: IDS Alerts Mid-Scan and the Source Is Blocked—What Then (Pivot)?
**A4**: Change foothold as the scan source (distribute across multiple points), or switch to slower passive/semi-passive means. Also reflect: was the scan too broad? Narrowing to "only confirm known high-value targets" often stops triggering.
**Q5**: Scanning Through a Tunnel/Proxy Is Extremely Slow—How to Optimize (Criteria)?
**A5**: Under a tunnel, bandwidth is the bottleneck; don't scan broadly. Use LDAP to first narrow targets to within dozens of machines, and probe only 3–5 decisive ports per machine. Better to have less information than to expose yourself through tunnel congestion.
**Q6**: Scanning Finds a Segment Anomalously "Neat" (Same Ports All Open)?
**A6**: Highly suspect a honeypot subnet or probe trap. Stop going deeper into that segment, mark it isolated, and pivot to real business subnets—anomalous consistency is usually a trapping characteristic.

### Inferring the Entire Internal Network Topology from a Single Host
**Q1**: Only on One Segment—How to Infer What Other Internal Segments Exist?
**A1**: Extract the local routing table and gateway info, `arp` cache, reverse-resolution ranges from DNS servers, and Sites and Subnets objects in AD (the domain itself has registered all subnets!). AD site subnet information is a topology goldmine; one query beats a day of scanning.
**Q2**: How to Use AD Site Subnet Objects for Prioritization?
**A2**: Site names often imply geography/function (HQ/branch/DMZ/production). Production and HQ site hosts are high value; branch sites are often weakly protected and suitable for footholds. Use site structure to indicate "which subnet to move laterally into."
**Q3**: What If a Route Points to a Segment I Can't Ping?
**A3**: Unreachable by ping doesn't mean unreachable—an ACL may only allow specific ports/hosts. Switch to "secondary probing from a reachable host": find an intermediate host that can reach both segments as a jump host, and view that segment from its perspective.
**Q4**: No Routing Clues and Topology Is Blank—What Then (Pivot)?
**A4**: Switch to application-layer topology: look at internal service configurations—database connection strings, proxy configuration (PAC), monitored target lists in monitoring systems, backup task destination addresses. Business configs hide a truer "who connects to whom" than routing tables.
**Q5**: How to Determine Which Segments Are "Server Zones" and Which Are "Office Zones" (Criteria)?
**A5**: Server zone traits: hostname patterns (with SRV/DB/APP), many service ports open, Server-version OS, few interactive logons; office zone: workstation OS, 445/3389 open, many user logons. Distinguish in one pass using LDAP OS fields + OU structure.
**Q6**: Topology Inferred but Too Large—Where to Cut In?
**A6**: Narrow to "the nearest layer my current credentials can directly reach." Don't covet remote segments; first take the one-hop-reachable and high-value ones. The full topology is for planning, not immediate execution.

### Choosing How to Collect Data with BloodHound
**Q1**: To Run Relationship Graphs, How to Choose Collection Method?
**A1**: Weigh stealth vs completeness: ① LDAP-only collection (doesn't touch each machine) is quietest but won't get sessions/local admin; ② collection including sessions/local groups (requires connecting to each machine's SMB/RPC) is most complete but loudest. In sensitive environments, run LDAP-only first, get the structure, then decide whether to supplement sessions.
**Q2**: Which Identity to Collect With?
**A2**: Any ordinary domain user can get most of the graph. Don't use a freshly stolen high-value account to run full collection—that exposes a precious identity to the loudest action. Collect with a low-value account; save high-value accounts for execution.
**Q3**: Collection Triggers Many Alerts—What Then (Pivot)?
**A3**: Stop full collection and switch to "targeted queries": you often only need to answer a specific question (e.g., "who is local admin on a high-value machine"), using targeted LDAP/RPC queries for single-point retrieval instead of full graph collection. The graph is a luxury, not a necessity.
**Q4**: Collection Data Is Incomplete (Missing Session Info)—How to Supplement?
**A4**: Sessions are point-in-time snapshots; if one collection misses them, collect across multiple time windows: there are more sessions during work hours, making it more likely to catch an admin logged on to a machine. Or switch to the "event log" dimension—when privileged, read 4624/4672 logon events on target machines to supplement sessions.
**Q5**: Collection Is Slow and Thousands of Machines Can't Finish (Criteria)?
**A5**: First collect only LDAP structure (seconds), and limit machine collection to the high-value subset already filtered by LDAP. Don't do session collection on all workstations—low return, slow, and loud.
**Q6**: What If the Environment Doesn't Allow Uploading/Running Collectors at All?
**A6**: Switch to manual + offline: use native LDAP queries to export objects and build the graph externally yourself; or use a pure-LDAP lightweight collection approach to avoid dropping binaries. Tools aren't essential; relationship reasoning is.
### Finding a Path to Domain Admin from the Relationship Graph
**Q1**: The graph is generated—how do I find the shortest path to DA?
**A1**: Run shortest-path queries from "nodes I already control" to high-value groups (DA/EA/DC local admins). Pay attention to edge types: AdminTo, HasSession, CanRDP, GenericAll, WriteDACL, AddMember—different edges correspond to different exploitation techniques.
**Q2**: I found a path, but one hop in the middle requires a credential I don't have—what then?
**A2**: That hop is the subgoal. Determine what it needs: a user's session (go capture it on the machine where they log in), an ACL (go modify it), or local admin (go relay/PTH). Break "reaching DA" into the smaller problem of "taking this hop."
**Q3**: There is no direct path and the graph is full of isolated islands—what now (pivot)?
**A3**: The graph is incomplete (sessions are point-in-time, ACLs may not be fully collected). Pivot along two orthogonal dimensions: ① supplement data (collect sessions at different times, fill in ACLs); ② leave the graph and take non-relational paths—Kerberoast, ADCS ESC, delegation, credential reuse—these may not appear in the standard graph.
**Q4**: The "shortest path" given by the graph is actually noisy (requires touching many machines)—how do I weigh it?
**A4**: Shortest ≠ quietest. Estimate a "noise cost" for each edge and choose the second-shortest path that is overall stealthier. Sometimes a slightly longer path that only touches low-monitoring hosts is better than a short path straight through high-monitoring hosts.
**Q5**: How do I use the graph to prioritize hosts (criteria)?
**A5**: Look at a node's "control value": a machine where high-value accounts frequently log in (HasSession to privileged users) = capture one hash and you're golden; a machine hosting an account that is local admin on many machines = a pivot. Sort by "how many subsequent edges taking it unlocks."
**Q6**: The graph data is stale and following it leads to a dead end—what then?
**A6**: Sessions/relationships change. Before execution, confirm key hops in real time (is that user still logged in right now? is that ACL still there?), treat the graph as planning reference rather than real-time truth, and if you hit a dead end, immediately re-collect that small area.

### Host Classification and Ranking: Which Dimensions Determine Priority
**Q1**: Mapping produced hundreds of machines—how do I rank "who to hit first"?
**A1**: Score across multiple dimensions rather than looking at a single item: ① value (DC/DB/file/backup/certificate > ordinary workstation); ② reachability (reachable with current credentials/network); ③ fragility (legacy system/unpatched/misconfigured); ④ leverage (how much follow-on it unlocks if taken). Hit the highest composite score first.
**Q2**: When value and fragility conflict (high value but hard, low value but soft), how do I choose?
**A2**: Early on, choose "low value but soft and with leverage" as a pivot to expand the foothold; later use accumulated credentials/position to chew through high-value hard targets. Don't slam into the hardest wall first.
**Q3**: How do I quickly judge a machine's "value" (criteria)?
**A3**: Signals: hostname (DB/SQL/FILE/BAK/DC/CA/ADFS/EXCH), open ports (1433/1521/3306 = database, 445 large share = file, 88/389 = DC), OS is Server, whether logged-in users are privileged, which OU/group it belongs to. Combine multiple signals to assign a tier.
**Q4**: After ranking, the first target is a dead end/blocked—what then (pivot)?
**A4**: Don't grind down the list. Pivot by "dimension rotation": if this path (e.g., exploitation) is blocked, switch to credential reuse, social engineering, or misconfiguration against the same batch of targets; or switch targets—the list is a set of parallel candidates, not a serial queue.
**Q5**: Too much information and ranking causes paralysis—what then?
**A5**: Use the "minimum sufficient next hop" principle: you don't need a perfect ranking of all machines, only the single action with the best cost-benefit right now. Ranking serves decisions, not a perfect list.
**Q6**: A high-value target remains out of reach—is the ranking wrong?
**A6**: It's not a ranking error; it's a missing "path." Pivot to building the path: find a jump host that can reach it, find services it trusts, find accounts that have logged in to it. Downgrade the "out-of-reach high-value target" to "requires unlocking a prerequisite first" and don't waste time.

### Identifying ADCS / Certificate Services
**Q1**: I want to find certificate servers (ADCS)—why and how?
**A1**: ADCS often has ESC-series misconfigurations that can yield high-privilege credentials in one step, making it a high-value target. How to find: LDAP query Enrollment Services and CA objects under the Configuration partition (`pKIEnrollmentService`), or DNS/hostnames containing CA/PKI, or certutil-related services.
**Q2**: After finding a CA, how do I determine whether there is an exploitable misconfiguration?
**A2**: Enumerate certificate template permissions and flags: whether low-privilege users can request, whether SAN can be specified (ESC1), whether EDITF_ATTRIBUTESUBJECTALTNAME2 is set (ESC6), whether the Web enrollment endpoint is enabled (ESC8 relay). Use template enumeration tools or read template objects directly via LDAP.
**Q3**: CA enumeration is restricted and templates can't be read—what then (pivot)?
**A3**: Pivot to the relay surface: ESC8 only requires the CA's Web enrollment endpoint to be reachable plus the ability to coerce machine authentication, and does not depend on reading templates. Or pivot to other privilege escalation dimensions (Kerberoast/delegation); ADCS is just one of many paths—if you can't read it, set it aside for now.
**Q4**: How do I place ADCS targets into the overall ranking (criteria)?
**A4**: If a low-barrier ESC misconfiguration exists, ADCS priority can exceed routine lateral movement—because it may be a shortcut from "ordinary user straight to DA." If misconfigured, move it forward; if not, treat it as an ordinary server.
**Q5**: There are multiple CAs in the environment—which one do I look at first?
**A5**: Prioritize Enterprise CAs (issue domain certificates, large impact); subordinate/standalone CAs have less impact. Look at the CA object type and the scope of templates it issues.
**Q6**: The misconfiguration is confirmed, but exploitation requires a machine account/specific privileges—what then?
**A6**: Break it into prerequisite subgoals: first obtain a machine account (e.g., via relay or an already-controlled machine), then come back and use the ESC. Don't abandon this shortcut just because "the current identity doesn't satisfy it"; record it as pending unlock.

### Identifying Mail / Exchange Servers
**Q1**: Why specifically look for Exchange, and how?
**A1**: Exchange historically has high privileges (often in privileged groups, with strong ACLs over AD) and many vulnerabilities (ProxyShell/ProxyLogon class). How to find: LDAP query Exchange-related objects (msExchange classes), SCP, SPN (SMTP/HTTP), or hostnames containing MAIL/EXCH/CAS, ports 25/587/443 (OWA/ECP).
**Q2**: After finding an Exchange server, what should I focus on?
**A2**: Version and patch level (determines whether known RCE chains apply), whether OWA/ECP endpoints are exposed, and the Exchange machine account's permissions in AD. An old, unpatched Exchange is often the entire chain from "internet to DA."
**Q3**: Exchange won't budge (already patched)—what then (pivot)?
**A3**: Pivot to its value "as an identity": even without RCE, the Exchange machine account/service account's historical high privileges over AD (WriteDACL and the like) may still be exploitable; or pivot to the mailbox data plane—with a set of credentials, read mail to find more credentials/intelligence.
**Q4**: How do I position Exchange in the ranking (criteria)?
**A4**: If the version is old and endpoints are reachable, priority is very high (it may directly form a chain). If hardened, downgrade it to a "data and identity" target and no longer the first choice for RCE.
**Q5**: I only see the OWA portal and can't reach the backend—what then?
**A5**: Work the authentication surface from the portal: password spraying (mind lockout policy), find leaked credentials and log in to read mail. The portal is an entrance, not a dead end—switch attack layers (authentication vs vulnerability).
**Q6**: Can't tell whether it's Exchange or ordinary IIS?
**A6**: Look at path characteristics (/owa /ecp /autodiscover /mapi), response headers, certificate CN, and SPN. Cross-check multiple features; don't assume Exchange just because of 443.

### Identifying Patch/Software Distribution Systems (SCCM/WSUS Class)
**Q1**: Why look for distribution systems like SCCM/WSUS?
**A1**: They can push software/commands to a large number of hosts, making them a super lateral-movement pivot that "takes the whole network from one box," and they often have misconfigurations (NAA accounts, PXE, HTTP distribution man-in-the-middle). How to find: LDAP query the System Management container, SCCM SPN, hostnames containing SCCM/CM/WSUS, port characteristics (8530/8531, management point HTTP).
**Q2**: After finding one, how do I assess the exploitation surface?
**A2**: Check: whether the NAA network access account can be extracted (often domain credentials), the privileges of the client push installation account, whether distribution uses unencrypted HTTP (allowing MITM poisoning), and whether a malicious client can be registered. These determine whether you can "use it to push commands."
**Q3**: The distribution system is hardened and can't be taken—what then (pivot)?
**A3**: Pivot to the "data" it manages rather than "control": the SCCM database contains a network-wide asset inventory, installed software, and administrator relationships—even if you can't push commands, reading its database is equivalent to getting a ready-made high-quality map. Pivot to intelligence value.
**Q4**: How do I set its priority (criteria)?
**A4**: If the NAA can be extracted or distribution can be poisoned, priority approaches DC (network-wide impact). Otherwise, treat it as a "mapping intelligence source" with medium priority.
**Q5**: What if the environment has no SCCM?
**A5**: Find equivalents: any centralized management/orchestration system (other patch management, endpoint management, automated operations platforms) has the same "one controls many" property. Abstract it to "who can issue commands to many machines" and search for that; don't fixate on one product.
**Q6**: I want to MITM WSUS but have no man-in-the-middle position—what then?
**A6**: You need ARP/DNS poisoning or to already be on the path between clients and WSUS. If you have no position, shelve that technique and pivot to other surfaces—WSUS attacks have high network-position requirements and are not usable anywhere.

### Identifying Virtualization / Out-of-Band Management Planes
**Q1**: Why are virtualization management planes (vCenter/ESXi/out-of-band IPMI class) a priority?
**A1**: Controlling the hypervisor means controlling all VMs on it (can mount disks, capture memory, open consoles), bypassing all OS-layer protections in one step. Out-of-band management (IPMI/iDRAC/iLO) similarly reaches the hardware directly. How to find: scan characteristic ports (e.g., management Web/API), hostnames containing VC/ESX/vSphere, separate management subnets.
**Q2**: After finding the management plane, how do I get in?
**A2**: First try default/weak credentials and known vulnerabilities (these devices often go unpatched for years), and SSO integration (vCenter often connects to AD, so domain credentials may log you straight in). Criterion: management planes are often on separate subnets with weak monitoring, making them a shortcut to "bypass EDR."
**Q3**: The management subnet is fully isolated and unreachable—what then (pivot)?
**A3**: Pivot to finding an operations host/jump box that can reach both the business network and the management network as a secondary foothold; or pivot inside the VMs—after taking a VM OS, work backward to its host. If you can't reach the management plane, flank from the managed side.
**Q4**: How do I position it in the ranking?
**A4**: Once reachable and weak credentials/vulnerabilities hold, priority is extremely high—because it bypasses domain trust and directly controls assets. But if it is well isolated, don't waste a lot of time hammering it; record it as a high-value target awaiting a path.
**Q5**: After taking the hypervisor, how do I use it for mapping?
**A5**: It comes with a complete "asset inventory"—all VM names, networks, snapshots. It is equivalent to getting the ground truth of the physical topology and can correct prior network mapping.
**Q6**: I only see an unfamiliar Web management interface and am not sure whether it's a virtualization plane?
**A6**: Check fingerprints (title, favicon, API paths, certificate), default ports, and associated hostnames. Don't blind-fire; confirm the product and version before deciding on technique.

### Using DNS as a Mapping Information Source
**Q1**: Besides locating DCs, what else can DNS reveal?
**A1**: Internal DNS is often a "network-wide host roster": try AXFR zone transfer to pull the full table; if that fails, do forward enumeration based on naming patterns and reverse (PTR) enumeration based on known ranges. SRV records also expose service distribution (_ldap/_kerberos/_gc/_kpasswd/various services).
**Q2**: AXFR is refused—what then?
**A2**: Pivot to dictionary/pattern enumeration: internal naming is highly regular (dc01/sql01/web-prod-01), so brute-force A records using patterns; or read DHCP/DNS dynamic update logs (when you have permissions). AXFR is just the easiest route; if refused, go with enumeration.
**Q3**: DNS enumeration comes up empty and nothing can be queried—what then (pivot)?
**A3**: Pivot to other roster sources: LDAP computer objects, WINS (legacy environments), NetBIOS broadcasts, asset management systems. DNS is just one of many "host rosters"—switch rosters.
**Q4**: How do I use DNS results to prioritize (criteria)?
**A4**: Names are value hints: records containing prod/db/dc/ca/bak/vc should be confirmed first. Dense reverse PTR areas are often server zones. Use naming to rank "who should be confirmed first."
**Q5**: Will DNS enumeration trigger alerts?
**A5**: Large numbers of random queries will be caught when DNS monitoring/sinkholes are in place. Slow down, query only pattern hits, and prefer AXFR (one request beats a thousand brute-force queries). Don't hammer internal DNS with a huge dictionary.
**Q6**: Some hostnames resolve to a "suspiciously consistent IP"?
**A6**: It may be a sinkhole or honeypot decoy domain. Flag it with caution and don't rashly connect to the IPs corresponding to those names—that may be the trap trigger point.

### Inferring Services and Lateral Targets from SPNs
**Q1**: With a full SPN list, what can I read from it?
**A1**: SPNs are a "service map": MSSQLSvc locates all databases, HTTP/WSMAN locates Web/management, CIFS/HOST are generic, TERMSRV is RDP, and various application SPNs expose business systems. One LDAP query draws the entire service distribution map and also lists all Kerberoast candidates along the way.
**Q2**: Which SPNs are most worth looking at first?
**A2**: SPNs attached to "user accounts" (rather than machine accounts)—these are Kerberoast targets, especially service accounts that never change passwords, have weak passwords, and high privileges. Rank Kerberoast targets by the privileges of the groups the account belongs to.
**Q3**: Kerberoast gets a ticket but it won't crack—what then (pivot)?
**A3**: Pivot to the SPN's "locating value" rather than "cracking value": even if it won't crack, the SPN has told you which machine hosts the database/application, so pivot to attacking that service directly (weak credentials/vulnerabilities/other credentials). SPNs are a map; cracking is just one use of it.
**Q4**: How do I use SPNs to rank hosts (criteria)?
**A4**: The more SPNs a machine has and the more critical they are (DB+App+management), the higher its value. Machines dense with SPNs are often core servers; confirm them early.
**Q5**: The SPN list is huge and overwhelming—what then?
**A5**: Bucket by service type (DB/Web/management/file) and pick the highest-value few in each bucket to confirm first. Don't read entry by entry; converge by type.
**Q6**: Can't query SPNs (permissions/protocol restrictions)—what then?
**A6**: Pivot to inferring services from port fingerprints: 1433=MSSQL, 1521=Oracle, 5985=WinRM. SPNs and port fingerprints back each other up; if one route doesn't work, use the other to assemble the service map.
### Identify Hosts and Accounts Configured for Delegation
**Q1**: Why specifically look for delegation, and how to find it?
**A1**: Unconstrained/constrained/resource-based constrained delegation are all highways to privilege escalation and impersonation (obtain the ability to impersonate any user all the way to DA). How to find: LDAP query the TRUSTED_FOR_DELEGATION bit of `userAccountControl` (unconstrained), `msDS-AllowedToDelegateTo` (constrained), `msDS-AllowedToActOnBehalfOfOtherIdentity` (RBCD).
**Q2**: I found a machine with unconstrained delegation; how do I use it?
**A2**: It can cache the TGT of any user that authenticates to it. Coerce a high-value account/DC to authenticate to it (PrinterBug and other coercion techniques), then retrieve the high-privilege TGT from its memory. Very high priority.
**Q3**: What if I can't control the delegation account I found for now (pivot)?
**A3**: Record it as a "high-leverage locked" target and pivot to prerequisite paths that can take it over (local admin on its host, its service account password). Delegation is endgame exploitation; first solve "how to control this delegation principal".
**Q4**: What if I want to exploit RBCD but can't modify the target's attributes?
**A4**: RBCD requires write permission on the target computer object (WriteDACL/GenericWrite). If not, pivot to finding "an account with write permission on the target", or switch to an unconstrained/constrained delegation path. The three delegation types are alternatives to each other.
**Q5**: How do I rank delegation (criteria)?
**A5**: Unconstrained delegation machines ≈ near-DC-level priority (especially non-DCs configured with unconstrained delegation, often a misconfiguration goldmine). Constrained/RBCD are tiered according to the privileges of the targets they can impersonate.
**Q6**: What if delegation is completely cleaned up in the environment?
**A6**: That means this path is blocked; pivot to other orthogonal privilege-escalation surfaces (ADCS, Kerberoast, ACL misconfigurations, credential reuse). Delegation is just one item on the privilege-escalation menu; if it's not there, order something else.

### Session/Logged-on User Mapping — Tracking Privileged Account Footprints
**Q1**: I want to know which machine DA is currently logged on to; how do I check?
**A1**: Enumerate logon sessions on remote hosts: perform session queries against target machines (NetSessionEnum/NetWkstaUserEnum, or event log 4624). Once you find a privileged account logged on to a machine you control, that machine is a "grab one hash and ascend" target.
**Q2**: Sessions are point-in-time; what if one check doesn't catch it?
**A2**: Poll across multiple time windows: admin logons follow schedules (work hours, maintenance windows). Repeatedly sample sessions at different times; don't draw conclusions from a single result. Session mapping is continuous, not one-off.
**Q3**: What if session enumeration is restricted (e.g., anonymous SessionEnum is disabled) (pivot)?
**A3**: Pivot to other "who is where" signals: target machine event logs (requires privileges), traces in Kerberos tickets, RDP history, sources of share connections. Or inversely infer indirectly from BloodHound's HasSession edges.
**Q4**: How do I use session information to rank hosts (criteria)?
**A4**: Machines with privileged account sessions > machines with service account sessions > machines with only regular users. Sessions turn "abstract machine value" into "concrete credential opportunities"; reorder who to hit first accordingly.
**Q5**: What if I find a privileged account logged on to a machine I can't reach / that has heavy EDR?
**A5**: Don't force it. Wait for it to log on to a softer machine next time, or take it from a softer angle (its service account, other machines where it is local admin). Tracking footprints doesn't mean tracking this one machine.
**Q6**: What if no high-value sessions can be found across the entire network?
**A6**: Admins may be using jump hosts/PAWs with segmentation and isolation. Pivot to targeting that jump host/management segment itself, or switch to non-session paths (Kerberoast/delegation/ADCS) to reach high privilege.

### Local Admin Relationship Mapping
**Q1**: Why map "who is local admin on which machines"?
**A1**: If an account is local admin on many machines, taking it over means sweeping a whole area; conversely, knowing "which accounts can administer this machine" lets you plan the least-effort entry. How to find: BloodHound's AdminTo edges, or read the target machine's local Administrators group (requires privileges/GPO analysis).
**Q2**: How do I find "super local admin accounts" (criteria)?
**A2**: Find the accounts/groups with the highest AdminTo out-degree—often operations groups, backup accounts, desktop support groups. They are the lateral "master keys"; prioritize taking them over.
**Q3**: What if I can't read remote local Administrators groups (pivot)?
**A3**: Pivot to GPO inference: many local admins are pushed in bulk via GPO/Restricted Groups; reading GPOs in SYSVOL lets you infer "which accounts were added to the Administrators group of which batches of machines" without connecting to each machine.
**Q4**: What if I find LAPS is in use (local admin passwords are random and rotated)?
**A4**: Pivot to "who can read LAPS passwords": LAPS passwords are stored on machine object attributes, and read access is controlled by ACLs. Find accounts/groups with read rights; taking one over lets you retrieve any machine's local admin password on demand. Shift the objective from "crack local passwords" to "seize LAPS read rights".
**Q5**: What if all local admin passwords are unique strong passwords with no reuse?
**A5**: That means the local lateral surface is closed; pivot to domain-level paths (domain credentials, Kerberos, delegation) instead of local PtH. Accept that the local surface is hardened; don't waste time on reuse.
**Q6**: How do I incorporate local admin relationships into host ranking?
**A6**: Mark "machines that my currently controlled accounts can AdminTo" as immediately lateral-movable targets (almost zero cost) and take them first; group unreachable ones by "which account is needed" as locked targets.

### Using GPO for Mapping and Lateral Pivots
**Q1**: Besides configuration, what can GPO give mapping?
**A1**: GPOs in SYSVOL are the "domain-wide configuration truth": who is set as local admin, what scripts/software were deployed, which servers are mapped, and whether credentials are hardcoded (legacy GPP cpassword). Reading SYSVOL (readable by any domain user) is equivalent to reading a domain-wide configuration ledger.
**Q2**: Specifically, what should I look through in GPOs first?
**A2**: ① cpassword in GPP (decryptable plaintext passwords); ② servers and credentials referenced by startup/logon scripts; ③ Restricted Groups (bulk local admin deployment); ④ software installation sources. These are both credential sources and topology clues.
**Q3**: What if no credentials/clues are found in GPOs (pivot)?
**A3**: Pivot to GPO's "control" use: if I have write permission on a GPO (check GPO ACLs), I can modify it to push commands/add admins to all linked machines—GPO turns from an intelligence source into a lateral weapon. If you can't read material out, see whether you can write.
**Q4**: How do I decide which GPO is worth looking at first (criteria)?
**A4**: Look at link scope: GPOs linked to the Domain Controllers OU or large server OUs have the largest impact; review them first. Those linked to a single machine are low priority.
**Q5**: What if I have GPO write permission but fear a domain-wide alert if I modify it?
**A5**: Precise linking: narrow the malicious setting's scope to a single target (via security filtering/WMI filtering), not the entire OU. Control the blast radius and reduce detection probability.
**Q6**: What if SYSVOL reads are audited/alerted?
**A6**: SYSVOL reads are fairly routine and not easy to alert on alone, but mass traversal will trigger. Read key GPOs selectively instead of recursively pulling everything; or switch to reading GPO object attributes directly via LDAP instead of file traversal.

### Trust Relationships — Multi-Domain/Forest Mapping
**Q1**: How do I know whether there are other domains outside the current domain to attack?
**A1**: Enumerate trusts: `nltest /domain_trusts`, LDAP query trustedDomain objects. Look at trust direction (one-way/two-way), type (parent-child/external/forest), and whether it is transitive. The trust graph determines "whether I can go from this domain to that domain".
**Q2**: How does trust direction affect attack direction (criteria)?
**A2**: If I'm in domain A and A trusts B, then principals from B can access A (not the direction I want); conversely, if B trusts A, then from A I may be able to reach B. Read the arrows clearly; don't push in a direction that doesn't work.
**Q3**: From a child domain to the forest root, what's the approach?
**A3**: Within the same forest, child-to-parent domain has known privilege-escalation paths (SID History / trust key forgery for cross-domain tickets). After taking the child domain DC, the forest root is not "another target to breach from scratch" but "extend into it using child domain privileges".
**Q4**: What if trusts exist but cross-domain access is entirely blocked by ACLs/firewalls (pivot)?
**A4**: Pivot to "find cross-domain people and services": which accounts have permissions in both domains, which services make cross-domain calls. Detour through business cross-domain connections instead of hammering the network at the trust boundary.
**Q5**: Can external trusts/forest trusts be attacked like intra-domain?
**A5**: Not universally: intra-forest trusts are transitive and allow SID History privilege escalation; inter-forest/external trusts are limited by SID Filtering, and many intra-domain techniques fail. Determine the trust type first, then choose techniques; don't force intra-domain experience onto cross-forest.
**Q6**: What if the target data is actually in another unreachable forest?
**A6**: If no trust path is usable, pivot to the identity/credential surface: find accounts used in both environments, shared services, synchronized identities (e.g., directory sync/federation). When there is no trust path, people and credentials are often the real bridge.

### LDAP Queries Throttled/Heavily Monitored
**Q1**: My LDAP queries are starting to return restricted results / I'm clearly being watched; what do I do?
**A1**: First reduce intensity: stop full/recursive queries and switch to narrow queries with small scope, precise filters, and only necessary attributes. Many alerts target the "pull a large number of objects at once" pattern; narrow queries can stay under the radar.
**Q2**: Would querying a different DC be better?
**A2**: Yes. Avoid RODCs (read-only and often filtered/monitored); switch to a writable DC; or use GC ports (3268/3269) for cross-domain information. The same information has multiple sources; don't repeatedly hit the one being watched.
**Q3**: What if LDAP is completely blocked (pivot)?
**A3**: Switch protocols to get equivalent information: SMB (net commands, share enumeration), DNS (SRV/host), ADWS (.NET AD Web Services, with signatures different from raw LDAP), WMI/event logs. AD information has multiple redundant acquisition paths; LDAP is just the most convenient one.
**Q4**: Criteria—how do I know whether it's rate-limited or completely blocked?
**A4**: Narrow queries return but large queries time out/error = rate limiting/threshold alerting; just slow down. All queries rejected = account disabled or port blocked, so you must switch identity or protocol. Probe the boundary with query granularity.
**Q5**: What if I suspect queries are feeding me "honeypot objects"?
**A5**: Be wary of objects with perfect attributes, tempting names (admin/backup), but no real usage traces (no logons, no sessions, decoy attributes set). Cross-validate usage traces; don't go after suspicious objects.
**Q6**: What if all alternate protocols are also monitored and the information truly can't be obtained?
**A6**: Pivot to the "local perspective" of compromised hosts: from each owned machine, read what it knows (its domain cache, who it has connected to, its GPO application results). Replace centralized LDAP queries with a distributed local puzzle.

### Noise Reduction and Restart After a Scan Triggers an EDR Alert
**Q1**: A scan wave has alerted EDR; how do I stop the bleeding now?
**A1**: Stop immediately; don't add more actions (adding actions reinforces the alert's credibility). Assess exposure: which action triggered it, which foothold was the source, and whether any files were dropped. Freeze first, then judge whether this foothold is still usable.
**Q2**: How do I judge whether this foothold is burned (criteria)?
**A2**: Observe for response actions (session killed, account disabled, host isolated, reverse connection). No abnormal reaction for a while = the alert may not have escalated to response, and you can continue at low speed; if there is response = switch footholds.
**Q3**: What if I need to continue mapping but don't dare scan again (pivot)?
**A3**: Shift from "active probing" to "passive/leveraging": assemble mapping from AD inventory, DNS, asset systems, and local information on compromised hosts, reducing active probing to near zero. Draw the same map with zero noise.
**Q4**: When some active work is unavoidable, how do I restart with less noise?
**A4**: Change the source (use another foothold as the scan source to isolate risk), slow down drastically, and narrow to "confirming a single port on a single high-value target". Downgrade "scanning" to "touching" so it no longer looks like a scan.
**Q5**: What if the alert may already be linked to the account I'm using?
**A5**: Stop using that identity and switch to another credential set to continue (so stockpile multiple credential sets/footholds early). Identity is consumable; if burned, replace it; don't force it with a flagged identity.
**Q6**: How do I avoid repeating the same mistake next time?
**A6**: Retrospect on the trigger point (rate? signatured tool? dropped files? anomalous protocol?) and add it to the "environment taboo list". Stealth in mapping is a process of gradually calibrating to environmental thresholds; every alert is a free threshold probe.

### Determine Which Hosts Have Heavy EDR (Avoid Hard Targets)
**Q1**: How do I know before acting which machine has strong EDR?
**A1**: Remote fingerprinting: look at services/processes running on the target (when privileged), known EDR driver/named pipe/network callback signatures, and shared artifacts of install directories. Or check GPO/software distribution records for "which batches of machines had EDR pushed". Recon the defense distribution first, then pick soft targets.
**Q2**: How do I infer without privileges to view processes?
**A2**: Side channels: some EDR changes port/protocol behavior, injection signatures, or responds abnormally to probes. Or infer by "asset tier"—servers/high-value machines are usually more fully covered, while edge/legacy machines may be missed. Estimate defense density with asset logic.
**Q3**: What if strong EDR is deployed everywhere and there are no soft targets (pivot)?
**A3**: Pivot to the "no-drop/legitimate tooling" dimension: use built-in binaries (LOLBins), memory-only/protocol-only operations, and legitimate management channels (normal WinRM/WMI usage) to avoid triggering detection based on dropped files and anomalous processes. Shift the objective from "find machines without EDR" to "use techniques that EDR doesn't alert on".
**Q4**: How do I incorporate EDR distribution into ranking (criteria)?
**A4**: At equal value, prioritize machines with weak/no EDR as pivots; defer high-value machines with heavy EDR until you have stealthier techniques or higher privileges (able to stop/blind EDR).
**Q5**: I want to verify whether a technique alerts under this kind of EDR; how do I test with low risk?
**A5**: First pilot on a low-value, disposable machine of the same type, observe the reaction, then decide whether to use it on high-value machines. Use a "one-shot probe host" to calibrate techniques; don't experiment on core targets.
**Q6**: What if a machine's EDR signatures look "too complete, too clean"?
**A6**: It may be a honeypot waiting for you to take the bait. An abnormally perfect defensive setup is itself a trap signal; mark it and avoid it rather than forcing it.
### Identifying and Ranking Legacy/Unpatched Hosts
**Q1**: How do I quickly find the "old relics" (easy-to-exploit legacy systems) in the internal network?
**A1**: The easiest way: filter LDAP computer objects by the operatingSystem field to pull out old-version Windows/end-of-life systems in one shot. Then layer on pwdLastSet/lastLogon to see whether they're still active. No scanning needed—the inventory hands you a "vulnerable asset table" directly.
**Q2**: After filtering out legacy systems, how do I determine the exploitation surface?
**A2**: Legacy systems map to the classic remote vulnerability surface (SMB-class RCE, old service vulns). For a small set of candidates, do precise port/version confirmation (e.g. SMB version, specific service banner) to judge which specific vulns are usable, rather than blindly firing.
**Q3**: The legacy system looks exploitable, but it crashes/BSODs the moment I hit it—what then (pivot)?
**A3**: Legacy exploit reliability is poor. Switch to a more stable path: the same old box may also have weak passwords, legacy misconfigurations, or relayable authentication—attack the same target via the "config/credential surface" instead of stubbornly hammering crash-prone memory-corruption vulns. Or switch targets.
**Q4**: How do I prioritize legacy systems (criteria)?
**A4**: Old + active + high-value (server/with privileged sessions) is top priority; old but zombie (never logs in for years) is low value and may even be a honeypot. Use "activity × value" to re-rank vulnerable assets.
**Q5**: A legacy box is both a vuln entry point and possibly a honeypot—how do I tell?
**A5**: Honeypot traits: abnormally exposed, no real business traces, naming/attributes too "tempting," no normal connections around it. A real business legacy box has real users/connections/data. Check usage traces before acting.
**Q6**: What if the whole network is well-patched with no legacy systems?
**A6**: Shift to the identity and configuration surface: fresh patches don't mean correct config (delegation misconfig, ACL misconfig, weak service passwords, ADCS ESC). Accept that the "vuln surface" is closed and redirect firepower to the "logic/config surface."

### Network Segmentation—Discovering Unreachable Subnets
**Q1**: Recon shows a subnet that clearly exists but I can't reach—what's the first thought?
**A1**: Don't rush to call it a "dead end." Unreachability is usually ACL/segmentation, not physical isolation. First ask: is there any box I already control/can control that's connected to both segments? The breakthrough point for segmentation is almost always a "cross-segment host," not punching straight through the boundary.
**Q2**: How do I find the cross-segment bridge host?
**A2**: Look at controlled boxes' multiple NICs, routes, and cross-segment neighbors in arp; look at AD site subnet membership; look at which services (backup/monitoring/management) inherently need cross-segment access. Business requirements dictate where cross-segment paths must exist.
**Q3**: Found the bridge host but it has heavy EDR/is out of reach—what then (pivot)?
**A3**: Pivot to application-layer cross-segment: you don't necessarily need to control the bridge host—exploit the cross-segment services on it (e.g. it connects to the target segment's database/API) and ride the service's connection to detour; or pivot to another business cross-segment path. There are multiple segmentation breakthroughs—take another one.
**Q4**: Criteria—how do I confirm it's ACL segmentation rather than true isolation?
**A4**: From multiple controlled points, try different ports to the target segment: some ports/some sources get through = ACL selective permit (there's a gap to exploit); all points, all ports fail = possibly true physical/strict isolation, need a different approach.
**Q5**: Confirmed strict isolation with no network path—what then?
**A5**: Pivot to data/identity ferrying: isolated segments' data often flows out through some controlled channel (file exchange, one-way sync, shared accounts). Follow the data flow, or find an identity that exists on both sides. Under physical isolation, people and data are the only bridges.
**Q6**: How do I avoid wasting too much time on an unreachable segment?
**A6**: First assess its value. If it doesn't contain core targets, record its existence, shelve it for now, and return to the main battlefield; only invest in finding a bridge if it's high-value. Don't get lured off course by "can't reach it."

### Identifying Dual-NIC/Multi-NIC Boundary Hosts
**Q1**: Why are multi-NIC hosts a recon priority, and how do I find them?
**A1**: Multi-NIC boxes inherently span segments—they're ready-made pivots and "hidden paths" between segments. How to find: on controlled boxes just run `ipconfig` to see multiple interfaces; remotely, look for records in multiple DNS zones/multiple site subnets, and arp appearing in multiple segments.
**Q2**: After finding a multi-NIC box, how do I assess its value?
**A2**: Look at what the two segments it bridges are (office↔production, internal↔DMZ, business↔management are the most valuable). A multi-NIC box bridging a high-value isolated segment is as high priority as breaching a wall.
**Q3**: Can't take down the multi-NIC box—what then (pivot)?
**A3**: Pivot to "leveraging its forwarding capability" rather than "fully controlling it": if you can drop a port forward/proxy on it, or use its existing forwarding service, you can ride it to the other segment without needing highest privilege. Control downgrades to borrowing a path.
**Q4**: How do I discover "hidden" multi-NICs (e.g. VPN/tunnel interfaces)?
**A4**: Look at non-physical interfaces in the routing table pointing to unfamiliar segments, at cross-segment tunnels in its connections, at the VPN/proxy services it runs. Logical interfaces are just as much cross-segment paths as physical NICs.
**Q5**: Criteria—multi-NIC box vs ordinary router, which should I hit?
**A5**: An ordinary multi-NIC host (Windows/ops box) is far easier to hit than a dedicated firewall/router (has OS attack surface, has credentials, monitoring is often weaker). Prioritize "servers that happen to span segments" over grinding on network devices.
**Q6**: What if I can't find any multi-NIC pivot across the whole network?
**A6**: That means segmentation is done by Layer-3 devices—pivot to "finding the management plane of Layer-3 devices" or "leveraging legitimate cross-segment business services." No host bridge means take the service bridge or device bridge.

### Inferring Reachable Scope from Current Privilege (No Blind Scanning)
**Q1**: Instead of blind-scanning the whole network, how do I use "who am I" to first circle the targets I can immediately reach?
**A1**: Infer from current identity: which machines my account is local admin on (AdminTo), where I can RDP, which objects I have ACL write on, which resources my groups can read. First list and consume all "zero-cost reachable" targets, then talk about expansion.
**Q2**: How do I systematically enumerate the current identity's reachable surface?
**A2**: Three lines: ① identity line (groups, SID History, who I can impersonate); ② credential line (other credentials cached locally, where I can PtH); ③ ACL line (write rights on AD objects/GPOs/shares). The intersection of these three is "everything I can do in the current hop."
**Q3**: Inference shows the current identity can barely reach anything high-value—what then (pivot)?
**A3**: That means what's missing is privilege, not information. Pivot to the privilege-escalation surface (local privesc, Kerberoast, delegation, ADCS) to get a higher identity, rather than continuing to sweep the network hoping for luck. When privilege is insufficient, privesc takes priority over recon.
**Q4**: Criteria—when should I "infer reachability" vs "actively scan"?
**A4**: As long as you have domain credentials, almost always infer first (legitimate, silent, precise). Leave active scanning for the step "candidates from inference need real-time port confirmation." Inference gives direction, scanning does confirmation.
**Q5**: Inference yields a pile of reachable targets—which to hit first?
**A5**: Rank by "unlock leverage": prioritize those that yield new credentials/new position (boxes with privileged sessions, ones where you can read LAPS, ACLs letting you add yourself to privileged groups). Do the snowball-enabling ones first, not dead-end targets.
**Q6**: What if the relationship data (ACL/sessions) needed for inference can't be fully collected?
**A6**: Infer and act with what you can get, fill in as you go. Don't wait for the "complete picture" to move—AD data is never complete; decide based on "current best reachable," not "omniscience."

### Host Deception-Checking: Identifying Honeypots/Decoy Objects
**Q1**: In recon, how do I identify honeypot hosts/decoy accounts to avoid stepping on mines?
**A1**: Look for "perfect but lifeless" traits: exquisite attributes, tempting names (admin/backup/svc-da), seemingly weak passwords, yet no real usage traces—no recent logins, no sessions, no normal network connections, suspiciously uniform creation times. Real assets have messy real traces; honeypots are often too clean.
**Q2**: How do I verify whether a tempting target is bait before acting?
**A2**: Cross-reference multiple sources: does it have real presence in DNS/sessions/events/business connections? Decoy accounts often have special audit attributes set, are placed in isolated OUs, and no service depends on them. Only touch it when multiple dimensions consistently say it's "alive."
**Q3**: Strongly suspect it's a honeypot but unsure—what then (pivot)?
**A3**: Pivot to low-commitment recon: passive/read-only observation only, never commit credentials or trigger-type actions. Mark it isolated, go around it and hit targets with real traces. Better to skip a suspicious target than to light up a canary.
**Q4**: Criteria—how to distinguish a decoy account from a real zombie account?
**A4**: Both have no logins, but decoy accounts are often "designed to be attackable" (weak password, tempting SPN, monitoring added), while real zombie accounts are forgotten (unmanaged, stale attributes, no deliberate exposure). Look at "whether it's deliberately set up as bait."
**Q5**: What if I may have already touched a canary?
**A5**: Treat it as "already exposed": disable the related identity, assess whether to change foothold, slow the overall pace. A canary's value is that triggering = alerting; once touched, assume the alarm has sounded and cut losses.
**Q6**: How do I reduce the chance of stepping on honeypots from the start?
**A6**: Prioritize targets with "real business trace chains" (real user sessions + real connections + real data flows), and naturally rank "isolated, perfect, tempting" objects last. Make authenticity a negative/positive scoring dimension in ranking.

### Credential Reuse Recon: How Many Doors One Key Opens
**Q1**: I have a hash/password—before spraying/reusing, how do I first test "which doors it can open"?
**A1**: Don't mindlessly spray the whole network (triggers lockout and alerts). First infer this identity's legitimate reachable surface (which machines it's local admin on, which groups it belongs to), and narrow reuse targets to machines it "logically should already be able to enter"—precise, not broad.
**Q2**: How do I verify reuse scope at low risk?
**A2**: Pick a few low-monitoring, low-value similar machines for first verification (e.g. workstations in the same OU, same image—local admins are often identical). After verifying success rate and alert response, decide whether to expand. Estimate reuse surface with a small sample.
**Q3**: One successful reuse doesn't mean success everywhere—how do I order the spray (criteria)?
**A3**: Rank by "similarity": same image/same deployment batch/same management policy = highest reuse probability, prioritize; cross-OU, cross-management-domain = low probability. Let reuse follow "management homogeneity"—high hit rate and looks more like normal behavior.
**Q4**: Spraying triggers account lockout policy—what then (pivot)?
**A4**: Stop immediately, pivot to Kerberos pre-auth probing (AS-REP method to judge passwords may not trigger classic lockout counters, depending on config) or to "low-and-slow spray, one try per account"; or just change dimension—abandon password spray, use pass-the-hash/tickets instead of cleartext spraying.
**Q5**: Reuse fails entirely (unique strong password, LAPS)—what then?
**A5**: Accept that the local reuse surface is closed, pivot to domain-layer identity paths (Kerberos exploitation of domain credentials, delegation, ACL). Reuse is an opportunistic technique; when it's closed, switch to paths that don't depend on it.
**Q6**: How do I use reuse recon to feed back into host ranking?
**A6**: Mark machines "reachable by current credential reuse" as immediate lateral targets (near-zero cost) and prioritize them into the execution queue; group those reuse can't reach by "which new key is needed," guiding which credential to steal next.

### Closing Decisions When Recon Overloads
**Q1**: I've done too much recon, information is exploding, and I don't know who to hit next—what do I do?
**A1**: Return to the "next-hop minimal sufficiency" principle: don't aim to perfectly rank the whole network, just answer one question—"what is the single most cost-effective action right now." Pick one concrete action that unlocks new credentials/new position/higher privilege, and let action re-drive recon.
**Q2**: How do I converge from a sea of targets to this one action?
**A2**: Three filters: ① reachable (current identity/network can reach it); ② has leverage (taking it enables snowballing); ③ quiet enough (doesn't trigger known thresholds). Pick one from the intersection. An empty intersection means missing privilege or missing path—then pivot to privesc/finding a bridge.
**Q3**: Repeatedly reconning but never acting—is this "analysis paralysis" (criteria)?
**A3**: Yes. Criteria: you already have enough info to identify "at least one reachable and leveraged target," yet you're still collecting—continuing recon here is risk-avoidance. Recon's purpose is to support decisions; once sufficient for a decision, switch to execution.
**Q4**: Several paths are all half-open and I don't know which to pick—what then (pivot)?
**A4**: Parallel small probes rather than serial grinding: invest one low-cost probe into each of the top two or three, and follow whichever responds first deeper. Don't invest infinitely in a single path—use low-cost probing to let the environment choose the path for you.
**Q5**: A whole round came up empty and the map seems wrong—what then?
**A5**: Don't tear it all down and restart. Determine whether it's "wrong information (stale sessions/relationships)" or "insufficient privilege (can't reach)" or "blocked by defenders (alerts)": wrong info → re-collect key blocks in real time; insufficient privilege → pivot to privesc; blocked → reduce noise and change technique. Treat each symptom, don't restart wholesale.
**Q6**: How do I know the recon phase can wrap up and I can go deep?
**A6**: When you can clearly answer "where's the DC, which are the high-value assets, who can I currently reach, what's the next credential to steal"—when these four questions have answers, recon is enough. Fill in the rest as you go; don't demand omniscience before acting.

### Egress Recon: Which Hosts Can Serve as C2 Footholds
**Q1**: I need a stable outbound channel—how do I test which internal hosts can egress?
**A1**: Probe egress in layers: from controlled boxes try DNS outbound (almost always permitted), HTTP/HTTPS to common cloud/CDN domains, direct IP. Different hosts have different egress policies—server zones are often strictly restricted, office/proxy machines often can egress. First figure out "who can talk," then decide where C2 lands.
**Q2**: Direct connections are all blocked, only a proxy can egress—what then?
**A2**: Find and reuse the internal proxy: read browser/system proxy config (PAC, WPAD, env vars), go through its approved exit. Enterprise internal networks almost always egress via proxy—following the proxy is more realistic than finding a direct gap.
**Q3**: No direct egress at all (fully internal isolation)—what then (pivot)?
**A3**: Pivot to multi-stage relay: let an edge machine that can egress act as the exit, and inner machines funnel traffic via internal protocols (SMB pipes/internal HTTP) to it and then out. Egress capability can be "borrowed"—one machine that can egress means the whole network can.
**Q4**: How do I prioritize egress channels (criteria)?
**A4**: Prefer machines whose egress is legitimate and whose traffic blends into background noise (office/ops machines that routinely access the internet), avoiding servers where "any egress is anomalous." The channel must hide in normal traffic—don't just use any channel you have.
**Q5**: I want to test egress but fear callback exposing C2 infrastructure?
**A5**: First test connectivity with harmless targets (resolve a neutral domain, visit a public site), confirm egress, then hook up the real C2. Don't use the real C2 domain for the first connectivity probe—once blocked, the infrastructure is burned.
**Q6**: The only machine that can egress has heavy EDR—what then?
**A6**: Don't drop C2 on it—use it only as a "dumb relay" forwarding traffic, and put the real implant on a softer inner machine. Separate "exit" from "foothold," letting the heavy-EDR machine do only featureless port forwarding.
### SMB Share Treasure Hunting: Mining Credentials and Topology from Files
**Q1**: Besides attacking machines, what can share folders give for reconnaissance?
**A1**: Shares are a "settling pool of credentials and topology": enumerate readable shares across the network, and they often contain scripts (with plaintext passwords/connection strings), config files, password spreadsheets, deployment docs, and network diagrams. The payoff from a single share treasure hunt often exceeds a whole host scan.
**Q2**: Too many shares — how do I decide which to dig into first (criteria)?
**A2**: Prioritize SYSVOL/NETLOGON (domain-level scripts), IT/ops/backup shares, and shares that are "readable by everyone but carry sensitive names." Rank by "who put it there + what type of content," don't blindly dig one by one.
**Q3**: How do I efficiently locate credentials among massive numbers of files?
**A3**: Search by pattern: password/pwd/credential keywords, connection-string signatures, private key/certificate files, config extensions, automation scripts. Use content signatures rather than manual browsing — let the search converge.
**Q4**: What if large-scale share enumeration triggers alerts (pivot)?
**A4**: Switch to targeted: deep-dive only a few shares on known high-value servers instead of traversing the whole network. Or pivot to low-noise sources like GPO/SYSVOL that "any domain user is supposed to read anyway," replacing broad SMB scanning.
**Q5**: What if shares are all empty/all encrypted/no sensitive content?
**A5**: Accept that this data plane is barren and pivot to other credential sources (LSASS, DPAPI, databases, tickets). Treasure hunting is opportunistic — if there's no ore, switch mines; don't waste time in empty shares.
**Q6**: How do I feed share-hunting results back into host ranking?
**A6**: Directly annotate the server addresses, accounts, and connection strings mined from files onto the corresponding hosts, and promote the servers "referenced most in configs" to high value — machines depended on by many scripts are often the core.

### Identifying Coercible Authentication Targets (paired with relay/delegation)
**Q1**: I have a position with relay or unconstrained delegation and need to "force" some machine to authenticate — how do I find coercible targets?
**A1**: Find machines exposing a coercion surface: hosts running coerce-able interfaces like MS-RPRN (print), MS-EFSR, MS-FSRVP, especially DCs and servers. The goal is to make high-value machine accounts authenticate proactively to a receiver I control.
**Q2**: Whose authentication is most valuable to force (criteria)?
**A2**: Forcing a DC or a high-value machine configured with unconstrained delegation is most valuable — their machine account/TGT landing in my hands means direct privilege escalation. Rank by "the identity value of the coerced party," not by forcing a random machine.
**Q3**: What if the target machine has all coerce interfaces disabled (pivot)?
**A3**: Change the trigger source: beyond the classic print bug, multiple protocols can induce authentication; or pivot to non-coercive paths — direct Kerberoast, ADCS ESC, harvesting tickets from existing sessions. Coercion is just one "lure them in" category; if it's closed, take the active path.
**Q4**: Coercion succeeds but what I get is an uncrackable NetNTLM — what now?
**A4**: Don't think about cracking — pivot to relay: relay the coerced authentication in real time to the target service (LDAP/ADCS Web/SMB) and use the relay to complete the operation. Coercion's value lies in relay, not cracking — use them as a pair.
**Q5**: The relay target requires signing/channel binding and relay fails — what now?
**A5**: Find a receiver that doesn't enforce signing (some services don't enforce by default), or pivot to relay-friendly endpoints like ESC8; if signing is fully enforced, that relay surface is closed — go back to unconstrained delegation or other escalation dimensions.
**Q6**: How do I fold "coercible authentication targets" into overall reconnaissance?
**A6**: Annotate each machine with three attributes: "coercible or not + value of its machine account + whether a usable relay receiver exists." Only a combination with all three is an executable coercion chain; a single item is just a candidate — don't look at them in isolation.
