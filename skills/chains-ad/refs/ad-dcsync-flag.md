# AD Internal Network · DCSync and Wrapping Up the Flag

### You have a domain account in hand — first determine whether it can DCSync directly
**Q1**: I've obtained a domain user's credentials (cleartext/hash/ticket) by some means, and right now I want to go straight to DCSync. What should I confirm first?
**A1**: Don't blindly fire off DCSync. DCSync is essentially impersonating a DC to call DRSUAPI's GetNCChanges, and the prerequisite for success is that the principal holds the `DS-Replication-Get-Changes` + `DS-Replication-Get-Changes-All` extended rights on the domain root object. First use PowerView's `Get-DomainObjectAcl -Identity "DC=..." -ResolveGUIDs` to filter for those two GUIDs and see whether the current principal or its groups are in the ACL. Criterion: if it hits, you can sync directly; if not, you must first escalate privileges or switch principals.
**Q2**: I'm not sure which groups this account actually belongs to — how do I quickly determine where its replication rights come from?
**A2**: Use `whoami /groups` to see the group SIDs in the token, then cross-reference the high-privilege domain groups (Domain Admins/Enterprise Admins/Administrators/DC group, plus custom delegation groups). Watch for group nesting: many environments delegate replication rights to inconspicuous custom groups — use BloodHound's DCSync edge or recursively expand memberof.
**Q3**: What happens if I just run it without sufficient privileges?
**A3**: mimikatz's `lsadump::dcsync` returns `0x00002105 (ERROR_DS_DRA_ACCESS_DENIED)`. On seeing this error, stop immediately — don't retry repeatedly and trip the 4662 alert.
**Q4**: This path (direct sync with the current account) is blocked by a privilege wall — which orthogonal dimension do I pivot to?
**A4**: Pivot to "how to obtain replication rights" rather than continuing to grind on this account. Three independent branches: (1) escalate the account to DA; (2) take over an account that already has replication rights (delegation group members, backup accounts, Azure AD Connect's MSOL account often carries replication rights by default); (3) use an ACL attack to grant yourself rights (WriteDacl/GenericAll on the domain object → self-grant Replication rights).
**Q5**: Using an ACL attack to self-grant rights — what's the criterion?
**A5**: If the current principal has WriteDacl or GenericAll on `DC=domain,DC=com`, you can use `Add-DomainObjectAcl -TargetIdentity "DC=..." -PrincipalIdentity <me> -Rights DCSync` to grant it temporarily, then immediately Remove to restore after syncing, to reduce traces. Criterion: WriteDacl on the domain root object = one step away from DCSync.

### Who exactly does DCSync sync — don't dump everything right away
**Q1**: Replication rights are confirmed — now I'm about to run it. Should I sync the whole domain or a single account?
**A1**: Do targeted sync first, not a full dump. A full `/all` traverses thousands of objects, generates a large volume of DRSUAPI traffic and 4662 events, and very easily trips the SOC. First sync only `krbtgt` (for a golden ticket) and `Administrator` (for landing on the DC) — these two are the core of the wrap-up. Syntax: `lsadump::dcsync /domain:X /user:krbtgt`.
**Q2**: Why do I prioritize krbtgt rather than grabbing DA directly?
**A2**: krbtgt's NTLM hash is the signing key for Golden Tickets — obtaining it = the ability to forge offline TGTs for any user with any duration, equivalent to persistent control over the entire domain, independent of whether any specific DA account changes its password. This is the strategic asset for "wrapping up."
**Q3**: Syncing a single user succeeded, but I also want to grab all users' hashes in bulk for lateral movement — how do I weigh it?
**A3**: Use `/all /csv` to export in one shot but accept a higher alert risk; or pick only high-value target accounts (service accounts, other admins) and sync them one by one. Weighing criterion: in a competition/real engagement, if you're close to the flag, single-point sync is enough — don't go full dump; if you need broad lateral movement, then consider bulk.
**Q4**: During sync it errors that the user can't be found or domain resolution fails — what do I do?
**A4**: DCSync needs to resolve and connect to the DC. Confirm that `/domain` uses the FQDN, DNS points to the DC, and RPC (135 + high ports) is reachable. For cross-domain sync, `/user` may need to be written as `DOMAIN\user`.
**Q5**: If DRSUAPI traffic is blocked at the network layer / ports are unreachable, how do I pivot on this path?
**A5**: Pivot to the orthogonal dimension of "collecting material locally on the DC": after landing on the DC, directly `lsadump::lsa /inject` or `sekurlsa`, grab `NTDS.dit` + SYSTEM for offline parsing, or do a volume shadow copy. DCSync is a remote technique; when the network is blocked, switch to the local route of "you're already on the DC."

### You only have an NTLM hash, no cleartext — how do you get to DCSync
**Q1**: What I have is a high-privilege account's NTLM hash rather than cleartext — can I initiate DCSync?
**A1**: Yes. DCSync goes through Kerberos/RPC authentication and doesn't need cleartext. Use `sekurlsa::pth` to spawn a process carrying that hash, or use impacket's `secretsdump.py -hashes LM:NT domain/user@DC` to DCSync remotely directly. Criterion: with a hash you can PtH to DCSync, no need to crack cleartext.
**Q2**: impacket's secretsdump vs mimikatz's dcsync — which do I choose?
**A2**: Use impacket's secretsdump from a Linux/cross-platform pivot or when you haven't landed on Windows (purely remote, no binary upload needed); use mimikatz when already on Windows and you need to pair with PtH to spawn processes for follow-up operations. Judged by which OS your current foothold is on.
**Q3**: After PtH spawns a process, dcsync still refuses — where might it be wrong?
**A3**: Check: (1) whether the account corresponding to the hash really has replication rights; (2) whether NTLM restrictions / the `Protected Users` group make the hash unusable; (3) time skew causing Kerberos failure. Rule them out one by one.
**Q4**: The target account is in Protected Users or enforces AES, and PtH is walled off — where do I pivot?
**A4**: Pivot to the orthogonal dimension of "using Kerberos keys rather than NTLM": grab that account's AES256 key for `ptt` (overpass-the-hash), or directly grab and inject a TGT ticket. When NTLM is disabled, the Kerberos route often still works.
**Q5**: If even Kerberos can't get through (strong 2FA/smart card), is there still a way out?
**A5**: Pivot to the orthogonal dimension of "using a machine account or delegation." Machine accounts `MACHINENAME$` are often not subject to Protected Users restrictions; if there's corresponding RBCD/delegation, you can use an s4u chain to get a TGS. Or abandon this account and start over with another account that has replication rights.

### After getting krbtgt, how does the golden ticket land on "capturing the flag"
**Q1**: I've DCSync'd krbtgt's hash — what's the next step to use it for capturing the flag?
**A1**: Don't do a golden ticket for the sake of a golden ticket. First ask where the flag is: if the flag is in a file on a specific server/DC, the golden ticket is merely the means to "access any service as any identity." Use `kerberos::golden` to forge an Administrator TGT, inject it, then directly `dir \\target\c$` or PsExec over to read the flag. The golden ticket is a pass, not the destination.
**Q2**: What parameters does forging a golden ticket need, and what happens if one is missing?
**A2**: You need krbtgt's NTLM (or AES), the domain SID, the domain name, and the forged username/RID. For the domain SID, use `whoami /user` to take the current domain SID minus the trailing RID, or `Get-DomainSID`. A missing or wrong SID makes the ticket invalid without erroring — it only fails at access time, hard to troubleshoot, so verify carefully.
**Q3**: The golden ticket is forged and injected, but access to the target is still denied?
**A3**: Troubleshoot: (1) whether the target is in the same domain (cross-domain requires a cross-domain trust ticket or Enterprise Admin's SID History); (2) whether defenses detect anomalous tickets (an overly long validity is a signature — set a reasonable duration like 10 hours rather than the default 10 years); (3) whether injection reached the correct session — after `kerberos::ptt`, confirm with `klist`.
**Q4**: If this machine has EDR specifically detecting golden tickets (anomalous TGT characteristics), and this path is walled off, how do I pivot?
**A4**: Pivot to the orthogonal dimension of "using real credentials rather than forged tickets": since you already have krbtgt and can DCSync, you can also DCSync the real hash of the target machine's local admin or domain admin, and use the real hash for PtH lateral movement without triggering golden ticket detection. Or step back to a Diamond Ticket (modifying a real TGT rather than forging from nothing) to evade signatures.

### The flag may not be on the DC — locate the flag first, then decide whether DCSync is needed
**Q1**: I'm almost at DA, but I stop and think: does capturing the flag really require DCSync?
**A1**: Think in reverse. DCSync is a "domain control"-level technique with high cost and alerts. First confirm the flag's location and the privileges needed to read it: the flag may be in a web directory on an ordinary business machine, on some user's desktop, or in a database. If a local admin or some business account can read it, there's no need to disturb the DC at all. Criterion: when the minimum required privilege < domain admin, don't use the sledgehammer of DCSync.
**Q2**: How do I quickly determine which machine the flag is on?
**A2**: Reason backward from the challenge text/business logic (flags are often on "crown jewel assets": core DB, file server, DC, a specifically marked target machine). Technically, use `Find-InterestingDomainShareFile` to scan shares for flag.txt/*.flag, dig through web roots, and check databases. Scan first, then strike.
**Q3**: I scanned around and found no obvious flag file — does that mean I have to go at the DC?
**A3**: Not necessarily. The flag may be: (1) in a directory that requires higher privileges to enumerate; (2) in the registry/environment variables/scheduled tasks; (3) "proving domain control" itself (the challenge requires submitting the krbtgt hash or a screenshot of DA privileges). If it's the third kind, then DCSync/domain control is the real goal. First read the challenge to judge whether "flag = file" or "flag = proof of control."
**Q4**: If the target machine is on the DC but I can't get into the DC, and this frontal path is blocked, how do I pivot?
**A4**: Pivot to the orthogonal dimension of "using domain privileges to indirectly read files on the DC": with DA/replication rights, you don't need to interactively log into the DC — you can read files remotely via WMI/WinRM/SMB, read the registry remotely with `reg`, or DCSync the DC's local admin hash and then connect to C$ over SMB. Downgrade "log into the DC to get the flag" to "remotely read that file on the DC."

### secretsdump produced a pile of hashes — how do I find the key that captures the flag
**Q1**: I DCSync/secretsdump exported hundreds of domain-wide account hashes — facing a big pile, who do I look at first?
**A1**: Don't brute-force one by one. Prioritize: (1) `Administrator` and the built-in domain admin; (2) `krbtgt`; (3) service accounts with names containing admin/svc/backup/sql/exchange; (4) the target business machine's machine account (`MACHINENAME$`). Sort by "the administrator of the asset closest to the flag" rather than scanning top to bottom.
**Q2**: How do I know which account can log into the machine holding the flag?
**A2**: After importing into BloodHound, query the "shortest path to the target machine," or use `Find-LocalAdminAccess` to confirm which accounts have local admin rights on the target machine. The hash with rights is the key; the rest are irrelevant for now.
**Q3**: I have the hash but the target machine doesn't accept PtH (NTLM disabled or local account filtering)?
**A3**: Remote PtH with a local account may be blocked by `LocalAccountTokenFilterPolicy` or UAC remote restrictions. Switch to a domain account hash, or go Kerberos (overpass-the-hash with the AES key), or use a machine account hash for `s4u`.
**Q4**: None of the hashes have local admin rights on the target machine, and lateral movement is walled off — how do I pivot?
**A4**: Pivot to the orthogonal dimension of "changing the target machine's access control": since you already control the domain, use GPO to add yourself as local admin, use RBCD (resource-based constrained delegation) to configure delegation to the target machine and then s4u for a ticket, or modify the GPO of the OU the target machine belongs to. After controlling the domain, lateral movement shouldn't be blocked by a single machine's ACL — switch to "pushing privileges down from the domain level."

### After landing on the DC without mimikatz, what other ways are there to grab hashes
**Q1**: I'm already in an admin session on the DC, but EDR is watching mimikatz — how do I grab domain hashes?
**A1**: You don't have to use mimikatz. Four common workarounds: (1) `ntdsutil "ac i ntds" "ifm" "create full C:\Temp\a" q q` — one command generates NTDS.dit + SYSTEM + SECURITY; (2) `vssadmin create shadow` for a volume shadow copy, then copy `NTDS.dit` from the shadow device; (3) `reg save HKLM\SYSTEM` + `reg save HKLM\SECURITY` + `reg save HKLM\SAM` for local hashes; (4) a diskshadow script to automate the shadow copy. After landing on the pivot, use impacket `secretsdump.py -ntds NTDS.dit -system SYSTEM LOCAL` for offline parsing.
**Q2**: ntdsutil and vssadmin are both built into Windows — why might EDR still block them?
**A2**: Modern EDR directly matches the `ntdsutil ac i ntds` command-line string. You can use a diskshadow script (write the commands into a file, `diskshadow /s script.txt`) or PowerShell reflection to call `WMI Win32_ShadowCopy.Create` to bypass string matching. Criterion: choose the path whose "command-line signature is least sensitive."
**Q3**: I don't want to drop files on the DC and leave traces — can I grab purely remotely?
**A3**: Yes. impacket `secretsdump.py -just-dc-ntlm DOMAIN/user@DC` is pure remote DCSync; or `wmiexec` + `vssadmin` to trigger a shadow copy and then pull it over SMB (still involves landing files). For absolutely no landing, use DCSync.
**Q4**: NTDS.dit is obtained but parsing fails / hashes don't come out — what do I do?
**A4**: Common pitfall: the SYSTEM hive and NTDS.dit must be a consistent snapshot from the same moment; mixing from wrong time points yields nothing. Re-take a consistent snapshot. Or use `impacket-secretsdump -ntds ... -system ... -history` to see whether it's a key history issue.
**Q5**: If the disk on the DC is read-only / can't write to `C:\Temp` and ntdsutil fails, how do I pivot?
**A5**: Pivot to the two orthogonal paths of "reading live LSASS from memory" or "remote DCSync." The memory route uses LSASS dump tools like `Rubeus`/`SafetyKatz` but must get past EDR; the remote route doesn't land on the DC disk. Or write to another writable directory (such as a share on the DC) to avoid the system drive quota.
### DCSync blocked by EDR — the bypass decision tree
**Q1**: The moment I fire off DCSync, the EDR kills it / terminates the process. What do I do?
**A1**: First distinguish whether it's "command line / process name / signature being killed" or "the DRSUAPI call behavior being blocked." For the former, just swap the implementation (use impacket, use your own DCSync code, use a C# tool); for the latter you need a stealthier invocation method or a different hash-dumping path. Criterion: try another tool — if it gets killed at the same moment → behavior detection; if it runs but results are abnormal → network/permission issue.
**Q2**: What's the concrete priority for swapping tools?
**A2**: (1) impacket's `secretsdump.py -just-dc`, pure Python, not easily hit by static signatures; (2) C# DCSync tools (SharpKatz, DSInternals), whose AMSI/AV signatures are newer after compilation; (3) your own Rust/C binary calling DRSUAPI. Criterion: whichever is "not on the EDR blacklist" — try that first.
**Q3**: What if the DRSUAPI call of every tool is caught by behavior detection (replication initiated from an anomalous IP)?
**A3**: Pivot to the "initiate from a legitimate source" idea: compromise an existing DC or an AzureADConnect server, and initiate replication from its IP so it looks like normal sync. Or skip DCSync and use ntdsutil / volume shadow copy to grab it locally.
**Q4**: Time is tight, no time to bypass — this walled-off path is abandoned for good, where do I pivot?
**A4**: Pivot to "finishing paths that don't go through DCSync": (1) if you already have DA, just land on the DC and grab locally; (2) find the specific location of the flag rather than domain-controller-level credentials; (3) use Kerberoasting/AS-REP to get service accounts — if a service account has privileges on the target machine, that's enough. DCSync is just one path, not the only one.

### DC has no outbound network / can't be reached — how to do DCSync
**Q1**: I run secretsdump from the jump box to connect to the DC, but the connection fails or times out. How do I diagnose?
**A1**: DCSync goes over RPC (TCP 135 + dynamic high ports) + SMB (445). First `nc -zv DC 135 445` to confirm the ports, then check whether you need to go through a jump-box SOCKS proxy. Common issues: (1) network segment isolation — the DC only opens to a certain VLAN inside the intranet; (2) the firewall only allows replication traffic between DCs.
**Q2**: Ports are open but DCSync still fails?
**A2**: Check the proxy: impacket needs `proxychains` or a correctly configured socks, and RPC's many dynamic ports aren't fully forwarded by many proxies. Switch to `ntlmrelayx` + `--socks` to keep a long connection, or run secretsdump directly on a compromised host in the DMZ, without an extra layer.
**Q3**: I can only go through an external jump box, and the DC strictly only opens replication ports to the intranet?
**A3**: Pivot to the "control a machine in the intranet and initiate from it" model. Use Cobalt Strike/sliver to establish a beacon on an intranet machine, and run DCSync from the beacon (the tool is already in the intranet, no need to traverse all RPC ports from outside).
**Q4**: There's no usable jump box in the intranet either — only a DMZ webshell?
**A4**: Pivot to the orthogonal dimension of "tunnel + proxy": use reGeorg/frp/ligolo to build a SOCKS channel, then run secretsdump inside the channel. The key to this chain is letting all of the tool's RPC dynamic ports pass through — ligolo/wg tunnels beat HTTP forwarding.
**Q5**: What if even a tunnel can't be built (strict DMZ egress)?
**A5**: Pivot completely to "no DCSync." In a DMZ webshell scenario DCSync is too costly — instead first move laterally to a machine that can reach the DC over the intranet, then decide. Or give up on owning the domain and just look for the flag in the DMZ business systems where it might be stored.

### Kerberos clock skew causing DCSync failure
**Q1**: DCSync reports `KRB_AP_ERR_SKEW` or "clock skew too great" — what's the cause?
**A1**: Kerberos requires the client and KDC time difference to be < 5 minutes (default). If the jump box's time isn't synced with the DC, it fails. Often happens across time zones / when a Linux jump container hasn't synced NTP. Criterion: on seeing a skew/clock-related error, immediately suspect time.
**Q2**: How do I align the time quickly?
**A2**: On Linux, `sudo ntpdate DC_IP` or `sudo rdate -n DC_IP`; set `-dc-ip` on impacket scripts and ensure local time matches the DC. If no root, wrap the command line with `faketime` to fake the time.
**Q3**: NTP traffic can't get out / the DC doesn't accept NTP queries — what then?
**A3**: Infer from the DC time in the Kerberos failure message: observe that the `KRB_AP_ERR_SKEW` error sometimes carries the DC time. Or first request an AS-REQ and look at the response packet timestamp. Then use `faketime` to fine-tune local time.
**Q4**: Time is aligned but switching tools gives skew again — how to solve it thoroughly?
**A4**: Check whether the container/WSL time is drifting (common issue: the container doesn't sync the host NTP). In the shell, `export FAKETIME=...` to unify; or use `chrony` to keep long-term sync. Criterion: skew on multiple attempts = the clock service itself isn't running properly.
**Q5**: If time truly can't be aligned (strict network), and this path is completely impassable — where to pivot?
**A5**: Pivot to the orthogonal dimension of "use NTLM instead of Kerberos." DCSync can authenticate with NTLM (secretsdump falls back by default), avoiding the clock dependency. Or switch to hash-dumping methods that don't need time sync (remote registry, volume shadow copy).

### Decision for the shortest path from BloodHound graph to DCSync
**Q1**: I've collected BloodHound data and want to find DCSync from my current account — what query should I run?
**A1**: Use the built-in `Shortest Paths to Domain Admins` and `Find Principals with DCSync Rights`. Then a custom Cypher query: `MATCH p=shortestPath((n {name:"current account"})-[*1..]->(m:Domain)) WHERE ANY(r IN relationships(p) WHERE type(r) IN ["DCSync","GetChanges","GetChangesAll","GenericAll","WriteDacl","Owns"]) RETURN p`. This tells you the minimum number of steps to DCSync rights.
**Q2**: The graph shows a ton of paths — how do I pick the optimal one?
**A2**: Prefer paths with "few edges + stable edge types." Stable edges: AddMember to a group, GenericAll on user, ForceChangePassword — these succeed in one operation. Unstable edges: HasSession (needs the user online), CanRDP (needs credentials), ExecuteDCOM (needs network + weak protection). Criterion: edges that "complete via offline operation" > edges that "wait for a condition to occur."
**Q3**: The graph shows a certain group is a key relay, but I don't see how to join that group?
**A3**: Check the edge type. AddMember/GenericAll on group means I can add myself. If the edge is "AddSelf," add directly in one step. If it's a nested delegation group, you may need to control the group owner first.
**Q4**: The BloodHound data is old and on-site permissions may have changed — the data is unreliable, what do I do?
**A4**: Re-collect or do small-scale verification. Use SharpHound `--CollectionMethods DCOnly` to quickly refresh object and ACL data (no need to traverse sessions). Criterion: the graph gives direction, but details still need on-the-spot verification.
**Q5**: The graph has no path at all from the current principal to DCSync — is it a dead end?
**A5**: No — pivot to "attack surface outside the graph." BloodHound doesn't include: CVEs (Zerologon/noPac/PrintNightmare), ADCS ESC (needs dedicated collection), Coerce+Relay chains, password-reuse lateral movement. Use bloodhound-ce or an ADCS collector to supplement data, or directly consider CVE paths. Empty graph = switch dimensions.

### Can a Kerberoasting-obtained SPN service account reach DCSync?
**Q1**: I'm a normal domain user — can I get a high-privilege account via Kerberoasting?
**A1**: Possibly. Any domain user can request the TGS of an in-domain SPN account and crack it offline with hashcat mode 13100. Criterion: find `Get-DomainUser -SPN | ?{$_.MemberOf -match "Admin"}` — if some service account belongs to a high-privilege group and has a weak password, cracking it gets you straight to DA.
**Q2**: What can I do with the cracked password?
**A2**: After getting the plaintext/hash: (1) if it's DA or a replication-rights principal, DCSync directly; (2) if it has local admin on a specific machine, move laterally first and then look for higher credentials; (3) service accounts often have very long-lived passwords that were never changed — high reuse value.
**Q3**: The SPN account's password is strong and won't crack?
**A3**: Don't grind on it. Pivot to: (1) AS-REP roasting to see if any account has pre-auth disabled; (2) look for other attack surface. Criterion: strong-password Kerberoasting is a dead end — spending time switching dimensions is more worthwhile.
**Q4**: The SPN list has no high-privilege accounts at all — only low-privilege service accounts?
**A4**: Pivot to "what a low-privilege service account can do." It may have local admin on a specific server, or have object ACLs (e.g. WriteDacl on some group) that indirectly lead to DA. Use BloodHound or manually check its outbound permissions. Low-privilege account + ACL chain is often an unexpected route.
**Q5**: If the domain has no usable SPN at all (or all are MSA/gMSA), and this path is completely blocked — where to pivot?
**A5**: Pivot to AS-REP, NTLM Relay, CVE routes (Zerologon/noPac), or ADCS ESC. Kerberoasting is just a bet on "weak service-account passwords" — if the bet doesn't pay off, switch tables.

### Escalating from a low-privilege account obtained via AS-REP Roasting to DCSync
**Q1**: I found an account with `DONT_REQ_PREAUTH` — one AS-REQ returns an encrypted TGT. What can I do with it?
**A1**: Take that encrypted data and crack it offline (hashcat mode 18200). Cracking the plaintext gets you that account's credentials. Criterion: finding an account with pre-auth disabled = a crackable hash in hand, without affecting subsequent authentication.
**Q2**: The cracked account usually isn't high-privilege — how do I use it to get closer to DCSync?
**A2**: Three steps: (1) use it to log in and expand the enumeration surface (some ACL/group info can't be read anonymously); (2) use it to run Kerberoasting/BloodHound; (3) look at its position in the ACL graph — it may be a member of some group, with delegation on the chain. Criterion: the value of an AS-REP account = one more enumeration entry point and ACL starting point, not the endpoint.
**Q3**: What if no account has pre-auth disabled?
**A3**: Try `GetNPUsers.py -no-pass -usersfile <name-list>` to blind-probe. In-domain username patterns (first-initial.surname, or employee ID) often let you enumerate an account list. If you can't find any, switch paths.
**Q4**: Found one but can't crack the password — where to pivot?
**A4**: Pivot to "use it for username enumeration" as a byproduct: being able to return a TGT itself proves the account exists, building a confirmed-existing user list for subsequent password spraying. Or switch entirely to CVE routes.

### NTLM Relay to LDAP to grant DCSync rights
**Q1**: I captured the NTLM authentication of some high-privilege account or the DC on the intranet — can I relay it directly to LDAP to do DCSync?
**A1**: Yes, but with conditions. The target LDAP must not enforce signing (DCs enforce LDAP signing by default, but non-signed LDAP on port 389 and some old configs may allow it). Use ntlmrelayx `-t ldaps://DC --escalate-user current account` to turn the relayed high-privilege authentication into "adding DCSync ACL to the current account." Criterion: on success, the current account can DCSync.
**Q2**: What if LDAP has signing?
**A2**: Pivot to LDAPS (636/3269). LDAPS is by default not constrained by SMB Signing/LDAP Signing policy, but requires channel binding to be off. Use `-t ldaps://`. Criterion: LDAPS 636 available = relay may still work, try it first.
**Q3**: How do I get the authentication source? Wait passively or force actively?
**A3**: Active coercion: PetitPotam/PrinterBug/DFSCoerce to force the DC or target host to initiate NTLM authentication to our SMB. Passive: mitm6 hijacks WPAD/IPv6 responses to make machines initiate authentication. Criterion: in practice prefer active coercion (PetitPotam over EFSRPC, often still open).
**Q4**: Relay succeeds but DCSync still fails after the rights are granted?
**A4**: Check what rights escalate actually granted. ntlmrelayx by default grants DCSync rights or adds to the built-in admin group. Use `Get-DomainObjectAcl "DC=..."` to confirm your newly added ACE took effect. You may need to wait for LDAP replication to propagate, or try another DC.
**Q5**: Domain-wide enforced LDAP signing + channel binding — the relay path is completely blocked, where to pivot?
**A5**: Pivot to "relay to ADCS Web Enrollment" (ESC8): relay the coerced machine account's authentication to `/certsrv` to sign a machine-account certificate, then use the certificate with PKINIT to get a TGT and go S4U2Self to get DA. Or pivot to coerce + exploiting other misconfiguration paths.
### PetitPotam/DFSCoerce — Choosing a Coercion Method to Force DC Authentication
**Q1**: I want to coerce a machine into initiating authentication. How do I choose among the various techniques (SpoolSample/PetitPotam/DFSCoerce/ShadowCoerce)?
**A1**: Rank by "which service is on by default + hard to patch": (1) DFSCoerce (MS-DFSNM) — on by default, hard to block; (2) PetitPotam (EFSRPC) — even after patches, other RPC interfaces remain usable; (3) SpoolSample (Print Spooler) — after PrintNightmare, many environments disabled the print spooler; (4) ShadowCoerce (FSRVP) — depends on the File Server VSS service. Criterion: try DFSCoerce first, fall back to PetitPotam, then SpoolSample.

**Q2**: When you coerce, whose machine account are you actually forcing?
**A2**: Whoever you coerce authenticates to you over SMB/NTLM as SYSTEM, and what you get is the "TARGETMACHINE$" hash, or you relay its authentication. Coercing a DC = getting the DC$ machine account to authenticate = relaying to ADCS/LDAP can yield DA.

**Q3**: The coercion fired but I never received the authentication?
**A3**: Troubleshoot: (1) is 445 to my IP reachable through the firewall/network segment; (2) did the UNC path go over WebDAV (requires the WebClient service enabled); (3) some coercion requires the trigger to resolve my hostname — trigger using the IP directly. Criterion: the coercion tool printing "success" doesn't mean the authentication actually arrived — use tcpdump to check for inbound 445.

**Q4**: Coercion is blocked by patches (all interfaces patched). How do I pivot?
**A4**: Pivot to "relay that doesn't need coercion": mitm6's IPv6 hijacking makes machines authenticate on their own (no RPC interface dependency); or abandon relay and pivot to Kerberos delegation / ADCS ESC1 template abuse and other DA paths.

### ADCS ESC1: Weak Template, One Step to DA
**Q1**: I found a CA in the domain — can I reach DCSync via the certificate path?
**A1**: Yes. Enumerate templates with Certify/certipy and look for the `ESC1` traits: template allows "Client Authentication" + "Enrollee can supply SAN" + "low-privileged users can enroll". On a hit, request a certificate with SAN=Administrator using the current account, then PKINIT login = DA.

**Q2**: certipy find/Certify.exe find dumps a pile of templates — how do I quickly identify ESC1?
**A2**: Look at these four together: (1) `Client Authentication` or `Any Purpose` EKU; (2) the `ENROLLEE_SUPPLIES_SUBJECT` flag; (3) Enroll rights include the current user or their group; (4) manager approval not enabled. All four = ESC1.

**Q3**: After getting the certificate, how do I turn it into DCSync?
**A3**: PKINIT auth: `certipy auth -pfx admin.pfx` yields the TGT + NT hash (UnPAC-the-Hash). Then use the hash for DCSync, or use the TGT directly to access DC resources.

**Q4**: The ESC1 template exists but the current account has no enroll rights?
**A4**: Pivot to other ESCs: ESC2 (Any Purpose EKU), ESC3 (enrollment agent), ESC4 (writable template ACL), ESC6 (EDITF_ATTRIBUTESUBJECTALTNAME2), ESC7 (CA manager), ESC8 (HTTP endpoint relay), ESC9/ESC10/ESC11. Criterion: ADCS has a dozen-plus ESCs — if one doesn't work, move to the next; don't get stuck.

**Q5**: What if there's no ADCS in the domain at all?
**A5**: Pivot to non-ADCS paths. ADCS is a "great if you have it" bonus, not a required path. Go back to the standard menu of Kerberoast/AS-REP/ACL/Coerce+Relay/CVE.

### ADCS ESC8: Coerce + Relay to Web Enrollment
**Q1**: LDAP relay is blocked by strong signing — can I relay to ADCS Web Enrollment?
**A1**: Yes. The CA's `/certsrv` uses NTLM auth by default and is chronically unpatched for signing/channel binding. Use `ntlmrelayx -t http://CA/certsrv/certfnsh.asp --template DomainController` to relay the coerced machine authentication and issue a certificate for the target machine account. Criterion: ADCS Web Enrollment HTTP endpoint enabled + coercion can trigger authentication = ESC8 usable.

**Q2**: Which template do I issue?
**A2**: Issue the `DomainController` or `Machine` template (by default all domain machines can enroll) — issue one for DC$. After getting the certificate, PKINIT yields DC$'s TGT + hash; DC$ has replication rights over itself = direct DCSync.

**Q3**: Relay to `/certsrv` fails with a 401?
**A3**: Check: (1) whether certsrv has NTLM disabled; (2) whether HTTPS is required (try the `--adcs` option); (3) whether the coerced target machine account is excluded. Or switch endpoints: `/certsrv/certfnsh.asp` vs `/certsrv/certnew.asp`.

**Q4**: The ADCS Web endpoint isn't enabled (pure DCOM enrollment)?
**A4**: Pivot to ESC11 (if relay over DCOM enrollment is enabled) or to pure ESC1/ESC4 and other paths that don't need web. Or find another issuance entry point (NDES/SCEP).

### Shadow Credentials (msDS-KeyCredentialLink)
**Q1**: I have GenericWrite on some high-privilege object — is there a stealthier path than ForceChangePassword?
**A1**: Yes: Shadow Credentials. Write a Key Trust credential we control (certificate public key) into the target's `msDS-KeyCredentialLink` attribute, then use the private key to PKINIT-login as that account and get the TGT + hash. Tools: pywhisker/Whisker + Rubeus. Compared to changing the password, it doesn't disrupt operations and the target user is completely unaware.

**Q2**: What are the prerequisites for Shadow Credentials?
**A2**: (1) Domain functional level ≥ 2016; (2) a KDC in the domain supporting PKINIT (nearly all modern domains); (3) `GenericAll`/`GenericWrite`/`WriteProperty on msDS-KeyCredentialLink` over the target object. Criterion: all three satisfied → the stealthier first choice over force-changing the password.

**Q3**: PKINIT fails after writing?
**A3**: Check: (1) whether the certificate is correctly associated with the KeyCredentialLink entry; (2) clock sync; (3) whether the target is in Protected Users (which restricts Kerberos).

**Q4**: The target is in Protected Users or the domain functional level isn't met — the shadow path is blocked?
**A4**: Pivot to the old "force-change password + grab TGT + change back" route (RBCD attack also works on computer objects), or the RBCD path. Criterion: shadow credentials blocked = use other ACL abuse techniques; it's not a dead end.

### RBCD (Resource-Based Constrained Delegation) — Taking Over from a Computer Object
**Q1**: I have GenericWrite or `WriteProperty on msDS-AllowedToActOnBehalfOfOtherIdentity` over the target computer object — what can I do?
**A1**: RBCD: add a machine account I control (self-created or already owned) to the target's `msDS-AllowedToActOnBehalfOfOtherIdentity`, then from the controlled machine account perform S4U2Self + S4U2Proxy against the target to get a service ticket impersonating DA. Tools: impacket rbcd.py + getST.py. Equivalent to logging into the target as local admin.

**Q2**: How do I "create a controlled machine account"?
**A2**: By default an ordinary domain user can add 10 machines to the domain (MachineAccountQuota=10). Use impacket `addcomputer.py` to add a new machine and take its password/hash as the S4U initiator. Criterion: MAQ > 0 = one-step machine creation.

**Q3**: What if MAQ has been set to 0?
**A3**: Use any "machine account with a known password/hash" or "ordinary account with a ServicePrincipalName" as the initiator. Or leverage another already-controlled computer object.

**Q4**: With the DA S4U ticket, can I DCSync?
**A4**: That ticket is only for a specific service, usually CIFS/HTTP etc. You can SMB/WinRM-login to the target machine directly to get local, then DCSync from the target machine (if the target is a DC). Or do RBCD directly against the DC to get the DC's DA ticket → full compromise.

**Q5**: If there's neither GenericWrite nor the ability to add machines, and the RBCD path is completely blocked, how do I pivot?
**A5**: Pivot to "modify existing delegation config" or "shadow credentials" or "traditional ACL chains". RBCD is just one ACL abuse technique — if it doesn't work, switch.

### ACL Self-Grant of DCSync Rights — Timing, Artifacts, and Pitfalls
**Q1**: I've granted myself DCSync rights via an ACL attack — what should I watch in the operation order to leave the least trace?
**A1**: The order is "grant → immediately dcsync → immediately Remove to restore". Do nothing extraneous between the three steps. ACL modification writes event 5136; a single "grant + restore" pair isn't necessarily suspicious, but if a lot of other activity is sandwiched in between and the timeline is long, SOC retrospection will easily pick it out. Criterion: the narrower the time window between grant and revoke, the stealthier.

**Q2**: Grant succeeded but DCSync is immediately refused?
**A2**: The ACL may not yet have replicated to the DC initiating DCSync. Wait 30 seconds to a few minutes, or explicitly specify "the same DC I used when granting" as the replication source. Or pick another already-synced DC. Criterion: in multi-DC environments ACL propagation lags — don't doubt the permission itself just because sync just failed.

**Q3**: Modifying the domain root ACL is rejected outright?
**A3**: Troubleshoot: (1) session authentication expired (re-pth/kinit); (2) no write permission on the RODC (switch to the primary DC); (3) within the AdminSDHolder protection cycle, SDPROP just ran causing permissions to be rolled back when the target belongs to a protected group. Criterion: rerun the same command on the primary DC / with a different auth session — this localizes whether the problem is "me" or "this DC".

**Q4**: After granting DCSync, can I read all hashes or only certain accounts?
**A4**: `GetChanges` + `GetChangesAll` together = can sync all attributes including password hashes. If you only added `GetChanges` without `GetChangesAll`, you can sync metadata but the hash fields are filtered — dcsync errors out but looks like insufficient permission. Criterion: both ACEs are indispensable — don't grant only half.

**Q5**: This ACL path is completely blocked (no WriteDACL/GenericAll, or both denied) — how do I pivot?
**A5**: Pivot to the orthogonal dimension of "modify rather than grant": (1) if you have WriteProperty over a target identity object (some high-privilege user/group), modify its attributes (e.g. add yourself to the DA group via member, or modify msDS-KeyCredentialLink for shadow credentials); (2) if you have GenericAll over some OU, modify the GPO under the OU to push permissions back; (3) abandon the ACL chain entirely and go delegation/certificate/CVE. Criterion: the domain root ACL isn't the only entry point — identity objects/groups/OUs/GPOs are all parallel authorization surfaces.

### The Hidden Privileges of the Backup Operators Group
**Q1**: The current account is in the Backup Operators group — how far from DA?
**A1**: Very close. Backup Operators has `SeBackupPrivilege` + `SeRestorePrivilege` on the DC, which bypasses ACLs to read any file including `NTDS.dit` + SYSTEM. Once on the DC, use `robocopy /B` or wbadmin to make a backup and pull NTDS.dit offline to crack hashes. Criterion: Backup Operators = a de facto DCSync equivalent, just via the "offline NTDS" path.

**Q2**: But Backup Operators can't log into the DC remotely — how do I land?
**A2**: Several options: (1) `wbadmin start backup` can remotely trigger a backup task that drops files to a share; (2) remotely create a task via Task Scheduler that runs as Backup Operators; (3) `reg save` invoked remotely (requires SeBackupPrivilege + the Remote Registry service). Criterion: pick the interface on the target machine that "accepts remote operations from this group".

**Q3**: Remote Registry and Task Scheduler are both disabled on the DC?
**A3**: Pivot to "using Backup Operators to back up other critical assets". Backup Operators may also have rights on file servers, able to read other sensitive files (including GPP password files, credentials inside backup packages). Criterion: Backup Operators rights = read any file shielded by ACLs — using it to read the flag may be faster than owning the domain.

**Q4**: If backup privileges are strictly audited and monitored, how do I pivot?
**A4**: Pivot to "using backup privileges to grab other credentials, then log in normally". Back up C:\Windows\System32\config\SAM + SYSTEM to get local accounts, back up LSA secrets, back up credential files saved by scheduled tasks. Or read autologon credentials stored in the registry.
### How to stealthily log into the target machine and grab the flag after getting DA
**Q1**: I've got DA, and there's a flag on the target machine. How should I read it? WMI/WinRM/SMB/RDP — which one?
**A1**: Ranked by alert level: (1) WMI (wmiexec/`Invoke-WmiMethod`) — common behavior, logs 4688 + network logs; (2) WinRM (evil-winrm/PSSession) — the most "official" remote management; if the environment already uses WinRM, it blends into daily activity; (3) SMB reading files over remote C$ (no exec, read-only) — the quietest; (4) PsExec — drops a driver + service, the loudest; (5) RDP interactive — heavy mouse/keyboard traces. Criterion: for read-only flag files, prefer SMB `\\target\C$\...`; no exec means no alert chain triggered.
**Q2**: The ACL on the flag file's directory denies me (even as DA)?
**A2**: DA by default has bypass rights over most NTFS ACLs, but may be explicitly blocked by a "deny ACE". Add `SeTakeOwnershipPrivilege` to take ownership, or use `SeBackupPrivilege` to bypass the ACL (icacls+PS, or takeown before `Set-Acl`). Criterion: hitting a deny as DA isn't the end — after privilege escalation you can read it.
**Q3**: The target machine has EFS encryption or BitLocker — will the file I read be ciphertext?
**A3**: If EFS-encrypted, log into the target as that user/DA (rather than pure remote SMB) to let EFS decrypt. If BitLocker, generally the machine transparently decrypts at runtime so reading is unaffected, unless it's an offline scenario.
**Q4**: If the target machine's remote connection for DA is blocked by a network ACL (e.g. a certain VLAN), how do I pivot on this path?
**A4**: Pivot to the orthogonal dimension of "pushing a task via GPO that connects back from the target machine". DA can modify GPO, push a scheduled task/startup script to the target that reverse-connects to us — no inbound connection from me to the target needed. Or deploy via WMI event subscription on the target machine.
**Q5**: The target machine isn't in the domain (standalone machine)?
**A5**: DA privileges are void; switch to local credentials. If you've captured its local admin hash or password from a domain account (shared password/LAPS leak/RDP credential capture), just PtH. Otherwise find its other attack surface (web/service/physical).

### How to quickly find the flag after landing on the target machine
**Q1**: I've logged in/remoted onto the target machine, the flag path is unknown — where do I look first?
**A1**: Scan by business type: (1) `C:\Users\<all users>\Desktop|Documents|Downloads` — common in CTF/HW; (2) `C:\` root + `C:\Flag*`; (3) web roots `C:\inetpub\wwwroot`, `C:\phpstudy`, etc.; (4) database folders; (5) browser bookmarks/mail cache in `%USERPROFILE%\AppData`. Command: `dir C:\ /s /b | findstr /i "flag"`.
**Q2**: Full-disk flag search is too slow — any smarter filtering?
**A2**: `dir /a-d /o-d /t:w /s C:\Users\*.txt` sorted by last write time; or find recently opened files with `Get-ChildItem -Recurse | Sort-Object LastAccessTime`. Assume the flag was created recently by the deployer — timestamps are the best filter.
**Q3**: The flag might not be a file but an environment variable/registry?
**A3**: Try `set` to view environment variables, `reg query HKLM /f flag /s /d` to search the whole registry, `schtasks /query /fo LIST /v | findstr /i flag` to check scheduled tasks, `Get-ItemProperty HKLM:\SOFTWARE\...` to scan software configs.
**Q4**: Searched everywhere and found nothing — is the location wrong?
**A4**: Pivot to "reading the question/business logic". The flag might be: (1) on a service on another machine, with the current machine just a jump host; (2) a "composite credential" that must be assembled from registry + browser credentials; (3) inside a Docker container/WSL subsystem (look for `docker.exe`, `wsl`). Criterion: full-disk scan with no result = wrong location, go back and re-read the question.

### Digging for credentials/flags in domain file shares and SYSVOL
**Q1**: I don't want to hit DA right away — I'll first scan domain shares for potentially valuable stuff. What should I scan?
**A1**: Three main targets: (1) the encrypted cpassword possibly in Group Policy Preferences XML in the SYSVOL share (readable by all domain users); (2) `Find-InterestingDomainShareFile` (PowerView) across all domain shares, keywords flag/password/pass/secret/backup/*.kdbx; (3) common admin leftovers: `\\server\share\backup\*`.
**Q2**: How to decrypt GPP cpassword?
**A2**: `Get-GPPPassword` (PowerView) or `gpp-decrypt` (Kali). The AES key is Microsoft-public, so cpassword = plaintext. Criterion: pre-2014 old domains often retain cpassword; new domains are patched but historical backups may still have it.
**Q3**: Too many shares to scan them all?
**A3**: Use `ShareFinder` to list all shares, then `Invoke-ShareFinder` + filter "non-default + readable" to narrow down. Skip default C$/ADMIN$/IPC$, focus on oddly-named shares (e.g. "Backup", "IT", "Public").
**Q4**: Share read permissions are over-tightened and a normal user can read nothing — how to pivot?
**A4**: Pivot to "escalate directly via SPN/ADCS/CVE paths" and skip share scanning. Empty shares = the SysAdmin tightened up, but other attack surface (e.g. ADCS config) may have been forgotten.

### LAPS password reading paths
**Q1**: LAPS is enabled in the domain — how do I read the target machine's local admin password?
**A1**: The LAPS password is stored in the computer object's `ms-Mcs-AdmPwd` attribute, with read permission usually granted to the IT group. Check the ACL: `Get-DomainObjectAcl -SearchBase "OU=..." -ResolveGUIDs | ?{$_.ObjectAceType -like "*ms-Mcs-AdmPwd*"}`. Criterion: after finding the principal with read permission, take it over = get the whole domain's local admin passwords.
**Q2**: The current account has no ms-Mcs-AdmPwd read permission?
**A2**: Three pivots: (1) find an account with read permission and take it over via ACL; (2) use a machine account of some machine (it has read permission on its own AdmPwd) — if I control that machine; (3) Windows LAPS (new version) stores to a different attribute `msLAPS-Password`, check separately.
**Q3**: After getting the local admin password, how to use it for DCSync?
**A3**: The local admin itself can't DCSync. But after logging into the target with it, you can grab domain credentials from LSASS, DPAPI, etc. Criterion: the LAPS password is a lateral-movement tool, not a direct DCSync key — it's one link in the chain.
**Q4**: The LAPS password field is empty?
**A4**: That machine may not have LAPS enabled/password not rotated/machine left the domain. Pivot to reading local credentials (SAM) on non-LAPS machines, or find other information sources.

### DPAPI master key decryption of browser/RDP credentials for flag clues
**Q1**: I've got a session on a user machine — what useful stuff might be in DPAPI?
**A1**: DPAPI protects: (1) browser-saved passwords/cookies (Chrome/Edge); (2) encrypted passwords in RDP connection files (`*.rdg`, `Credential Manager`); (3) Wi-Fi passwords; (4) VPN passwords; (5) some apps' custom credentials. The target account may have used credentials somewhere to log into the asset hiding the flag.
**Q2**: How to decrypt DPAPI?
**A2**: In the current user session, `sekurlsa::dpapi` + `dpapi::masterkey` auto-decrypts using the current user context. Offline: grab the masterkey files under `%APPDATA%\Microsoft\Protect\<SID>\` + the user password/hash, then mimikatz `dpapi::masterkey /in:... /sid:... /password:...` to decrypt offline.
**Q3**: Don't know the user password?
**A3**: Use the domain backup key (the domain automatically backs up all users' DPAPI master keys to the DC). DA can use `lsadump::backupkeys` to export the domain DPAPI backup RSA private key, decrypting all users' all master keys with one key. Criterion: control the domain = control the whole domain's DPAPI.
**Q4**: If the target user never logged into this machine (pure service-account machine), is there nothing in DPAPI?
**A4**: Pivot to "user machines" rather than "servers" to find DPAPI. Developers'/admins' daily machines are the DPAPI treasure trove. Or pivot to business systems like databases/mailboxes.

### Unconstrained delegation host takeover
**Q1**: BloodHound shows some ordinary server has unconstrained delegation enabled (TrustedForDelegation) — what can I do?
**A1**: On an unconstrained delegation machine: when any user authenticates to it, it gets that user's forwardable TGT and stores it in memory. If you can make DA/DC$ authenticate over, you capture DA's TGT for DCSync/lateral movement. Criterion: unconstrained delegation machine + ability to coerce DC authentication (coerce) = golden chain.
**Q2**: How to make the DC authenticate over?
**A2**: From the already-controlled delegation machine, run SpoolSample/PetitPotam pointing at DC$, making the DC send authentication to our SMB. This authentication returns to the delegation machine as Kerberos, so the delegation machine's memory now holds DC$'s TGT. Export with mimikatz `sekurlsa::tickets /export`.
**Q3**: After getting DC$'s TGT?
**A3**: DC$ has replication rights over itself → use the DC$ TGT to dcsync directly. Or renew it into a TGT for follow-up operations.
**Q4**: No admin on the unconstrained delegation machine, can't get in?
**A4**: Pivot to "first move laterally to that delegation machine" as a sub-goal. Or switch to RBCD/constrained delegation paths. Criterion: unconstrained delegation is a treasure but requires SYSTEM/admin on the machine — don't give up just because you can't get it immediately.
**Q5**: No unconstrained delegation machine in the domain — how to pivot?
**A5**: Pivot to constrained delegation S4U chains, RBCD, ADCS ESC, etc. Unconstrained delegation is a legacy feature recommended for disabling since 2016+; modern domains may not have it.

### Constrained delegation S4U chain to DA
**Q1**: Some service account is configured with `msDS-AllowedToDelegateTo` (constrained delegation), and I control it — how to use it?
**A1**: S4U2Self+S4U2Proxy: as that service account, request a TGS forging "any user" as the client to access the specified backend service (delegation target). Use impacket getST.py or Rubeus s4u. If the delegation target includes CIFS/DC, you can read DC files as "any user".
**Q2**: The delegation target only includes some machine's CIFS — can it be extended to other services?
**A2**: Yes. If the constrained delegation config doesn't check "Kerberos only", protocol transition is allowed (S4U2Self doesn't need the target user's password), and the delegation service restriction is "target machine + service type", but many environments wrote the whole machine without a specific service → all SPNs of the whole machine are targetable.
**Q3**: The constrained delegation target isn't the DC — can't get stuff on the DC?
**A3**: Pivot to "move laterally to the delegation target machine, then look for second-order delegation or credentials from that machine". The delegation chain is hopped segment by segment, and each segment may yield new DA-related credentials.
**Q4**: The target account is `Sensitive` or in Protected Users, and delegation is ineffective against it?
**A4**: That protection makes S4U2Self fail against privileged accounts like `Administrator`. Change the target to a non-sensitive high-privilege account (e.g. some custom DA user without the sensitive flag), or pivot to shadow credentials/RBCD and other paths.

### Zerologon (CVE-2020-1472) judgment and exploitation
**Q1**: I see the DC OS version is old and want to try Zerologon — how to judge first?
**A1**: Probe with `zerologon_tester.py` or an Nmap script. Principle: exploiting Netlogon AES-CFB8's IV of 0 lets an average of 256 attempts blank the DC machine account password. Criterion: DCs patched in August 2020 are immune; old patch-level DCs may be vulnerable.
**Q2**: What happens on successful exploitation — do I get DCSync directly?
**A2**: Blank the DC$ password in AD, then use the empty password to initiate DCSync as DC$ (DC$ has replication rights over itself). One step to krbtgt.
**Q3**: After the attack you must restore the DC$ password, otherwise what happens?
**A3**: DC replication with other DCs fails, domain services become unstable, and SOC will definitely investigate. Restore: use the original DC$ hash from DCSync to write it back via `Reset-ComputerMachinePassword` or directly over RPC. Criterion: Zerologon exploitation + restoration are a paired action; not restoring will blow up the domain.
**Q4**: Zerologon is patched — what to do?
**A4**: Pivot to noPac/PetitPotam+ADCS/ADCS ESC and other one-shot-kill CVEs. Or take the standard ACL/delegation path. Criterion: the CVE path is a lottery — if patched, switch; don't grind.

### noPac (sAMAccountName spoofing CVE-2021-42287/42278)
**Q1**: The patch level looks like a DC from before autumn 2021 — can I try noPac?
**A1**: Yes. Prerequisite: any domain user + MAQ>0 allowing machine adds. Principle: add a machine account, change its sAMAccountName to the DC name (without $), use it to request a TGT, then change it back to itself, and S4U2Self gets a TGT for DA as the DC. Criterion: pre-patch before 2021-11, one shot to DA.
**Q2**: MAQ=0 or can't add machines — what to do?
**A2**: Use any existing machine account/computer object with a known password, as long as you can change its sAMAccountName. Or find an SPN account and change its name (requires corresponding write permission).
**Q3**: The TGS_REQ gets rejected after the attack?
**A3**: The patch is applied or KDC signature protection is enabled. Pivot to other CVEs or the standard path.
**Q4**: After successfully getting the DA ticket, how to turn it into DCSync?
**A4**: Directly dcsync krbtgt as DA for long-term persistence. Or grab other high-privilege accounts' hashes.
### Traces and Cleanup After Capturing the Flag
**Q1**: After getting the flag, is it all over?
**A1**: In competition/assessment scenarios you may still need to: (1) preserve proof (screenshots/file hashes); (2) clean up key traces so they don't affect subsequent testing (e.g. temporarily granted DCSync ACLs, added admin group memberships, golden ticket files); (3) record the attack path for the report. Criterion: getting the flag = technical objective achieved, but the process still has a wrap-up phase.
**Q2**: How thoroughly should cleanup be done?
**A2**: At minimum restore: (1) domain object ACLs you added (use Remove-DomainObjectAcl); (2) groups you joined (Remove-DomainGroupMember); (3) machine accounts/certificates you created (Remove-ADObject or revoke the certificate); (4) mimikatz/tool landing files with `del`. Do not wipe all logs (that actually triggers stronger alerts).
**Q3**: If the competition scores "stealth", should golden tickets and skeleton keys be kept?
**A3**: Persistence backdoors like golden tickets and DSRM passwords are valuable to keep until the assessment ends (to handle DA password rotation), but clean up the landing files generated during creation (krbtgt.kirbi etc.). Criterion: backdoors may stay, traces must be cleaned.
**Q4**: If time is tight and cleanup can't be finished, how to prioritize?
**A4**: Prioritize cleaning "high-scoring traces": (1) non-default ACEs (easy to spot in manual audit); (2) non-default group memberships; (3) large files written to disk; (4) mimikatz processes. Logs like 4624/4662/5136 don't need cleaning — clearing them instead triggers comparison alerts.

### Cross-Forest/Cross-Domain Trust Flag Capture
**Q1**: I control the child domain DA, but the flag is in the parent domain or another forest — what now?
**A1**: Determine the trust type: (1) child-parent domain: automatic bidirectional transitive, directly use the child domain DA's trust key via `sekurlsa::trust` to forge a cross-domain golden ticket (as Enterprise Admins with SID History) into the parent domain; (2) inter-forest trust: SID history is filtered by default, hard to cross, need to find a vulnerability. Criterion: same-forest child domain = one-step hop, cross-forest = complex.
**Q2**: Key parameters for forging a cross-domain golden ticket?
**A2**: You need the trust key between child and parent domains (`sekurlsa::trust` exports the `Inter-Realm Key`), and `kerberos::golden` with `/sids:S-1-5-21-...-519` (the parent domain Enterprise Admins SID). Criterion: SID history is the key to propagating privileges across domains.
**Q3**: With cross-forest trust and SID filtering on, SID history won't work — how to pivot?
**A3**: Pivot to "finding flaws in the trust itself": cross-forest golden tickets (CVE-2020-0665 class), TrustAccount$ credential abuse, or abusing permissions a parent-forest user already has delegated over child-forest machines to attack in reverse. Or take a detour by "controlling assets jointly managed by both sides of the trust".
**Q4**: Completely different domain with no trust — how to pivot?
**A4**: Pivot to a pure network-layer attack surface. Different domain = different credential system, you can only get in via services/CVEs/credential reuse, nothing to do with AD. Criterion: no trust = not an AD problem, it's an external/lateral problem.

### DCSync Completed but the Captured Hash Doesn't Work (Wrong Key)
**Q1**: I DCSync'd `krbtgt`, but the machine says the golden ticket is invalid — what could be the cause?
**A1**: Common causes: (1) krbtgt was recently rotated and what you got is actually a historical hash ("krbtgt password history") — you need the first entry in the NTLM history; (2) the domain enforces AES and NTLM golden tickets are rejected — forge the ticket with the AES256 key instead; (3) domain name or SID written wrong. Criterion: golden ticket issuance doesn't error but access is denied after injection → hash correspondence is wrong.
**Q2**: How to confirm the krbtgt hash you have is the currently valid one?
**A2**: Check the "pwdLastSet" in secretsdump output, or compare two syncs at different times to see if they match. If they differ, a rotation happened in between. Or run `Get-ADUser krbtgt -Properties PasswordLastSet` on the DC to see when the password changed.
**Q3**: I got an AES key, not NTLM — how to forge the ticket?
**A3**: mimikatz golden tickets support AES: `kerberos::golden /aes256:<key>` instead of `/rc4:<ntlm>`. Modern domains that disable RC4 require AES.
**Q4**: If the target environment fully disables RC4 and you can't get AES (tool didn't dump it), how to pivot?
**A4**: Re-sync specifying inclusion of Kerberos keys (`secretsdump -just-dc-user krbtgt` includes all keys by default). Or abandon the golden ticket and go the "use the DA's real hash for PtT/PtH" route.

### Persistence for the Next DCSync After Going the Full Distance
**Q1**: I got the flag, but the environment will still be used — I want to leave an entry point for repeated DCSync. What's the least effort way?
**A1**: Three tiers of persistence: (1) golden ticket (krbtgt hash in hand, any identity for any duration, the most "high-dimensional", but many detection methods); (2) create your own domain account + add DCSync ACL (easy to spot in audit); (3) AdminSDHolder ACL modification (refreshes to all protected objects every hour, broad impact, extremely stealthy but extremely high-risk). Criterion: golden ticket for labs, AdminSDHolder for real engagements.
**Q2**: What's a reasonable golden ticket validity period?
**A2**: The default 10 years is a detection signature. Change it to 10 hours or match the domain's maximum ticket policy (usually 8-10 hours). Criterion: blend into normal ticket traffic.
**Q3**: If krbtgt is actively rotated (twice), the golden ticket becomes invalid — how to remediate?
**A3**: If you still have the original DCSync capability (some account still has replication rights), re-sync once to get the new hash. If replication rights are lost, go back to the old path of "re-escalating from the current foothold to DA". Criterion: golden ticket persistence isn't permanent, back up your path.
**Q4**: The blue team responds strongly and will clear any persistence — should you give up entirely?
**A4**: Pivot to "information-type persistence" rather than "privilege-type": grab a full-domain NTDS hash + GPP passwords + DPAPI and back them up locally; even if kicked out, you can re-enter outside future password rotation cycles using these credentials. Criterion: credentials are the hardest persistence to revoke.
