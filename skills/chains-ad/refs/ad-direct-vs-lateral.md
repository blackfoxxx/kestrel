# AD Internal Network · Direct Assault on the DC vs. Lateral Credential Harvesting — Turning Decisions

### Just Landed on a Machine — Identity First or Network First?
**Q1**: I got into a Windows box through some kind of foothold and have a shell — what should I do first?
**A1**: The first action is always `whoami /all` + `net config workstation` + `nltest /dsgetdc:`. Criteria: is this machine a domain member? Am I a local user or a domain user? Which domain am I in, and who is the DC? These three answers directly determine every subsequent path fork — if it's not a domain member, don't rush into attacking AD; if it is a domain member but I only have a local shell, I need to escalate locally to SYSTEM first before I can touch lsass/sam.
**Q2**: What if `whoami /all` shows I'm a low-privilege domain user?
**A2**: Then that's the golden starting point. A low-privilege domain user can already read-only enumerate the entire domain over LDAP (users/groups/GPOs/delegation/ACLs) — that's the threshold for BloodHound. At this moment don't rush to escalate on the local box; first capture the domain picture, and a single LDAP query may reveal a clear lateral path.
**Q3**: What if I'm a local user and the machine isn't in the domain at all?
**A3**: Immediately pivot to "does this machine have any traces of the domain" — check `cmdkey /list`, DPAPI vaults, SMB/RDP credentials saved in browsers, `.rdp` files, `runas /savecred` records, and hand-written in-domain names in hosts. Standalone machines are often maintenance jump boxes, with a door into the domain lying in Credential Manager.
**Q4**: What if the domain picture and local credentials are both empty, and the machine is completely isolated?
**A4**: Pivot to an orthogonal dimension — this machine's network position is itself an asset. Use arp/route/netstat to find other network segments it can reach; it may be a dual-NIC jump box between the DMZ and the internal network. At this point the value isn't "it can give me the domain," but "it can let me reach the thing that can give me the domain."

### The First Calm Judgment Before Assaulting the DC
**Q1**: I have an in-domain foothold now — should I immediately hit the DC with zerologon/PrintNightmare?
**A1**: Calm down first. Criteria: DC patch status unknown, whether the blue team has full traffic visibility, and how big the operational window is. zerologon zeroes out the DC machine account password, and without recovery it will outright wreck the entire domain — the business side will definitely alert within an hour. Unless the goal is "prove we got Domain Admin," the first assessment should lean toward "can we silently elevate by harvesting credentials."
**Q2**: Then when is assaulting the DC reasonable?
**A2**: When three conditions hold simultaneously: (1) fingerprinting shows the DC is clearly unpatched (SMB version, old traits in SPNs, `nmap --script smb2-security-mode` returning an old version); (2) time is tight and it must be done fast; (3) there's a recovery plan (machine password can be restored after zerologon). Missing any one of these means you should pivot to the credential-harvesting route.
**Q3**: If I choose the slow credential-harvesting push from the start, then find the internal network is strictly permissioned and credentials are hard to get — is it too late to go back and hit the DC?
**A3**: Usually not too late, but you must assess "has my reconnaissance already generated alerts on the DC." If I only did read-only LDAP and never triggered 4625/4771, switching back to a brute-force-style route costs little. Conversely, if I opened with zerologon and crashed it, going low-and-slow on the credential route afterward is basically impossible — irreversible actions go last.
**Q4**: What if the DC is completely unassailable and credentials can't be harvested either?
**A4**: Pivot to the orthogonal dimension of "trust relationships." Look for external/forest trusts, child domains, Azure AD Connect sync. Often the main domain is unassailable, but a child domain or a peer partner forest is the weak link — coming in from the side and then using trust to strike back at the main domain is far more comfortable than gnawing on the DC.

### Whether You Have Domain User Credentials Determines the Entire Playbook
**Q1**: Should I go with "credential-less phase" or "credentialed phase" enumeration? These are two completely different sets of actions.
**A1**: The criterion is very crisp: can I read domain objects via anonymous `ldapsearch` or with the account in hand? Can read = credentialed phase; can't read = credential-less phase. Don't mix them — mixing means using credentialed-phase actions to trigger credential-less-phase alerts.
**Q2**: What should I do in the credential-less phase?
**A2**: Three things: (1) unauthenticated SMB enumeration of possible usernames (RID cycling, NULL session — occasionally works on old domains); (2) use a common-name dictionary to run AS-REP roasting (gets hashes of accounts without pre-auth, no password needed); (3) Kerberos user enumeration (different error codes distinguish whether an account exists). The goal of all three is to turn "none" into "some."
**Q3**: What's the top priority in the credentialed phase?
**A3**: Only one thing — full BloodHound collection. Users/groups/ACLs/GPOs/delegation/sessions, all of it. Because once you have credentials the decision space explodes instantly, and not having the full picture means you're shooting blind. Once BloodHound is out, the shortest path to Domain Admins often tells you directly which route to take.
**Q4**: What if I have credentials but the account is restricted and can't even read LDAP fully?
**A4**: Pivot to the "credential escalation" dimension. What can this account do? Try SMB share enumeration (often LDAP is restricted but SMB is readable), try WinRM/RDP login to any machine (even one machine is enough to open the game), try connecting with MSSQL service accounts (some accounts can only connect to the database, not query AD). A credential's "permission surface" is multi-dimensional — LDAP being dead doesn't mean everything is dead.

### Is AS-REP Roasting Worth Running First?
**Q1**: I have a username list (or even just guesses) — should I immediately run AS-REP?
**A1**: Two criteria: (1) do I have username candidates (even name formats guessed from OSINT); (2) is my network path to the KDC open. If both hold, run it, because AS-REP roasting needs no valid password at all, and failure just adds a few 4768 entries to the KDC log — extremely low risk.
**Q2**: What if the hashes that come out won't crack?
**A2**: Don't get stuck. AS-REP uses RC4 hashes; weak-password users crack in seconds to hours, strong passwords are basically impossible. If it won't crack, these accounts just don't have weak passwords — pivot to the next dimension instead of enlarging the dictionary.
**Q3**: What's the next dimension?
**A3**: Two orthogonal directions: (a) password spraying — spray all accounts with a password built from season + year + company name, targeting "accounts with lax password policy enforcement" rather than "accounts with pre-auth disabled"; (b) Kerberoasting — if I already have any valid domain account, I can request TGS for all SPN accounts, and service account passwords are usually far weaker than human accounts.
**Q4**: What if I can't guess a single username?
**A4**: Pivot to the prerequisite dimension of "username collection." Use kerbrute against a common-name dictionary (Kerberos pre-auth error codes distinguish whether an account exists), or enumerate mailbox prefixes via timing differences in the OWA/Exchange front end, or scrape employee English-name formats from the company website/GitHub/job postings. Usernames aren't the goal — they're ammunition.

### Should Kerberoasting Be Run Right Away?
**Q1**: I'm already a low-privilege domain user and BloodHound shows dozens of SPN accounts — should I immediately batch Kerberoast?
**A1**: Yes, but be selective. Principles: prioritize requesting TGS for "SPN accounts belonging to high-privilege group members" (BloodHound marks them directly), prioritize RC4-encrypted TGS (encryption type 0x17 in 4769, easy to crack), and avoid accounts that "recently changed passwords" (pwdLastSet too recent means wasted effort since it won't crack).
**Q2**: What if all SPNs are AES-encrypted (0x11/0x12)?
**A2**: AES TGS can still be cracked, but one to two orders of magnitude slower than RC4. Criterion: whether it's worth running depends on the target account's value. If the SPN belongs to a Domain Admin, run it no matter how slow; if it's just an ordinary service account, switch dimensions directly.
**Q3**: What if I've been at it for ages and nothing cracks?
**A3**: Accept reality, stop enlarging the dictionary. Pivot in two directions: (a) find the specific machines where the service accounts run and grab plaintext/DPAPI there (services often run interactively as LogonType 5, with plaintext in memory); (b) look at these service accounts' ACL permissions in BloodHound — sometimes the password won't crack, but the account has GenericWrite/WriteDACL on some object, and abusing the permission directly is faster than cracking the password.
**Q4**: What if the blue team has enabled AES Only + FAST (Kerberos Armoring)?
**A4**: Kerberoasting is basically dead — pivot to completely orthogonal dimensions: credential harvesting (mimikatz/DPAPI), delegation abuse, ADCS certificate paths, GPO permission abuse. Don't burn time on a path that's been fully countered.

### DC Version Fingerprint Shows It's Ancient — Just Kick the Door In?
**Q1**: nmap shows the DC has SMB1 enabled and runs 2008 R2 — can I just hit it with MS17-010?
**A1**: Stop. Answer three questions first: (1) is this machine really a DC, or is it just a file server with DC in its name? (2) If EternalBlue crashes the DC, do I have a recovery plan? (3) Does the blue team have EDR — old systems don't mean no EDR. Only proceed once all pass; an old system + modern EDR is actually a common blue-team "honeypot" play.
**Q2**: Confirmed it's a DC and there's no EDR — should I hit it?
**A2**: EternalBlue on a DC has an extremely high chance of BSOD. If you hit it, use a modern variant (memory injection rather than the old DoublePulsar approach), or take a step back — since SMB1 is even enabled, first check for zerologon (CVE-2020-1472) or PrintNightmare (CVE-2021-34527); these two don't crash the machine, are stealthier, and more thorough.
**Q3**: Tried them all, all failed or none apply — what then?
**A3**: Pivot to "hitting the DC's surroundings" rather than the DC itself. Other services running on or near the DC (WSUS, CA, Exchange, SCCM) are often on the DC or its neighbor machines, and taking down any one of them often equals taking down the domain. ADCS especially deserves a look — one misconfigured certificate template equals a universal pass.
**Q4**: The DC's surroundings are hard too — what else?
**A4**: Pivot to the orthogonal dimension of "people." Which machines do domain admins log into? Wait for them on those machines instead of gnawing at the DC's front door. BloodHound's session data and 4624 events in the event log can both be used to infer where domain admins land; taking down a domain admin's daily ops jump box equals taking down the domain admin.

### Whether ADCS Exists Determines Whether to Take the Certificate Route
**Q1**: How do I quickly determine whether this domain has ADCS and whether there are ESC vulnerabilities?
**A1**: Three things: (1) LDAP query for `objectClass=pKIEnrollmentService` or `certificationAuthority` — if objects exist, there's a CA; (2) use certipy/Certify's `find` in one shot to directly list all templates + ESC type markers; (3) check for Web Enrollment (/certsrv on HTTP ports 80/443) — if present, ESC8 relay is directly playable.
**Q2**: I find ESC1 (SAN controllable) but my current account lacks permission to request the template — what then?
**A2**: Determine "what am I missing" — is it the template ACL not letting me enroll? Or am I not in the group allowed to request? Two corresponding paths: (a) find a group in BloodHound that I can abuse to reach "can enroll that template," chaining privilege escalation to the ability to request; (b) switch to another ESC type — ESC1–ESC13 have different scenarios, and with a CA present you'll very likely hit at least one.
**Q3**: What if none of the ESCs hold?
**A3**: Don't give up on ADCS — pivot to "the CA server itself." The CA is usually also a Windows server, and its CA private key file sits on disk; if you can get local admin on the CA server, you can export the CA private key and sign arbitrary certificates yourself (the ultimate play beyond ESC). So the path becomes "hit the CA server" rather than "hit the template configuration."
**Q4**: What if there's no ADCS at all?
**A4**: Cross the certificate route off the toolbox and stop thinking about it. Pivot to one of the three traditional AD privilege-escalation surfaces: Kerberos delegation, ACL abuse, GPO abuse. ADCS is an optional path — "nice if present, move on if not" — no need to force it.

### Got Local Admin but Not Domain Admin — DCSync or Lateral?
**Q1**: I've taken local SYSTEM on a machine, but there's no domain admin account in the current logon tickets — where do I go?
**A1**: Classify first. Local SYSTEM can do three things: (a) dump the local lsass to get other people's credentials on this machine; (b) dump local SAM/LSA/DPAPI to get local passwords and saved domain credentials; (c) use the machine account for some in-domain operations (e.g., decrypt its own GPP, request Kerberos tickets). Do whichever yields results fastest first.
**Q2**: lsass only has a low-privilege domain user's TGT, no domain admin traces?
**A2**: Determine whether this machine has evidence of "high-privilege account access" — the user list for LogonType 2/10 in event log 4624, user directories under C:\Users\, RunAs users in scheduled tasks. If a domain admin once logged in but is now offline, turn the machine into a "trap" and wait for them to return (wait for ops to log back in after a reboot).
**Q3**: No high-privilege user traces at all — should I keep going lateral?
**A3**: Criterion: how many hops is the shortest path from this machine to Domain Admins in BloodHound? One hop direct = go lateral; three or more hops is poor value, so switch dimensions.
**Q4**: Switch to which dimension?
**A4**: Pivot to what "this machine's machine account" can do. The machine account (MACHINENAME$) has an identity in AD — it can query LDAP, be configured for delegation, and be abused for RBCD. For example, the classic Resource-Based Constrained Delegation chain is "I control machine A, configure RBCD for myself onto target machine B, then access B as any user." This path is completely orthogonal to "lateral logon."
### Group Policy Preferences leftovers found in SYSVOL
**Q1**: I found Groups.xml and Services.xml under the Policies directory in SYSVOL, with a cpassword field inside. Is this worth digging into?
**A1**: Yes, but quickly determine whether it's a leftover decoy. cpassword is encrypted by Microsoft with a fixed AES key, so any tool can decrypt it instantly. The criterion: does the decrypted password look like "something ops would actually use" (readable, has company characteristics, contains real business/time-period words), or is it a boilerplate password from the top ten of a generic wordlist? The latter is 80% likely a blue team plant.
**Q2**: What I decrypted is a domain account password. What should I do with it?
**A2**: First test whether the account is still valid — bind once with `ldapsearch`; if it can read, it's still alive. Then immediately check BloodHound: what groups this account is in, which machines it can log on to, whether it has ACL privileges. Accounts leaked via GPP are usually old ops accounts, and their privileges often exceed expectations.
**Q3**: GPP is all cpassword, but I can't decrypt anything human-readable, or the account is already disabled. What then?
**A3**: Pivot to other clues in SYSVOL. SYSVOL is readable by all authenticated domain users, not just GPP. Look for logon scripts (.bat/.ps1/.vbs), which often hardcode plaintext passwords, UNC paths, and intranet server names. Look for MDT/SCCM-related config files, which may contain initialization passwords like unattend.xml.
**Q4**: What if SYSVOL has no usable information at all?
**A4**: Pivot to the "NETLOGON share + other default shares". Or more thoroughly, pivot to "field leakage" in LDAP — the description, info, and comment fields of user objects are often used by ops to record password hints or even plaintext; a single `Get-ADUser -Filter * -Properties description` often strikes gold.

### EDR blocks mimikatz from dumping lsass
**Q1**: I'm already local SYSTEM and want to dump lsass, but mimikatz gets killed the moment it runs. What should I do?
**A1**: Separate the two actions of "dumping" and "parsing". EDR intercepts "the process reading lsass memory + mimikatz signatures", so split the two steps: first use as normal a method as possible (comsvcs.dll MiniDump, Task Manager dump, silent process exit, etc.) to dump lsass memory to a file, exfiltrate the file, and parse it locally with pypykatz. EDR is often more tolerant of "file landing" than of "memory injection".
**Q2**: What if even dumping lsass memory is blocked (e.g. PPL, RunAsPPL enabled)?
**A2**: PPL blocks "reading protected process memory from user mode". Bypasses: (a) load a signed driver (e.g. RTCore64, mimidrv) to clear the PPL flag from the kernel; (b) use shtinkering-style techniques to first get lsass into a silent dump and then retrieve it; (c) avoid lsass entirely and instead grab the SAM/SECURITY registry hives (HKLM\SAM, HKLM\SECURITY), which contain local account hashes and LSA secrets.
**Q3**: What if SAM and LSA secrets are also watched by modern EDR?
**A3**: Pivot to the completely orthogonal DPAPI channel. DPAPI is Windows' credential safe; browser-saved passwords, RDP-saved passwords, and Wi-Fi passwords are all inside. With the current user's masterkey you can decrypt your own vault; SYSTEM can decrypt all users'. EDR is nearly blind to normal DPAPI-related API calls.
**Q4**: What if DPAPI is also empty and lsass can't be obtained either?
**A4**: Admit "this machine is squeezed dry" and pivot to another machine or another dimension. Don't keep banging on it. Options: (a) move laterally to machines with thin EDR coverage (test machines, old servers, ones with clearly old lastLogon in BloodHound); (b) pivot to coercion (PetitPotam/PrinterBug), making another machine actively authenticate to me and pulling credentials off someone else.

### Kerberos delegation enumeration: which delegation to look at first
**Q1**: BloodHound gives me three kinds of delegation objects: unconstrained/constrained/RBCD. In what priority should I look at them?
**A1**: Rank by power and reachability together: unconstrained (TrustedForDelegation) > RBCD (msDS-AllowedToActOnBehalfOfOtherIdentity writable) > constrained (msDS-AllowedToDelegateTo). With unconstrained, once a target logs on, I get their TGT; with RBCD, as long as I can write the target machine's `msDS-AllowedToActOnBehalfOfOtherIdentity`, I can pull off the full S4U chain; constrained is the most limited, requiring protocol transition or user interaction.
**Q2**: I found a machine with unconstrained delegation but nobody logs on to it. What then?
**A2**: Use coercion to force someone to log on to it — PetitPotam makes target machine A force an SMB authentication to a machine I control, and combined with unconstrained delegation I harvest the TGT. Criterion: whether the target machine has the WebClient service (WebClient allows HTTP authentication to be relayed to LDAP, a nicer combo), and whether the Print Spooler service is running.
**Q3**: I want to hit RBCD but my current account has no GenericWrite/GenericAll on the target machine object?
**A3**: Pivot to "can I first get an account that has write permission on the target machine". Query BloodHound in reverse for outbound object control edges; usually a few hops gets you there. Or another play: if I control a domain machine X, X's machine account by default has write permission on its own attributes (under some configurations), so I can configure RBCD on myself for local privilege escalation.
**Q4**: What if there's no usable delegation configuration at all?
**A4**: Pivot to the ACL abuse dimension. Delegation is essentially a combination of a bunch of special ACLs in AD; no delegation doesn't mean no writable ACLs. Use BloodHound to query edges like GenericAll/GenericWrite/WriteDacl/AddMember; ordinary users often have unexpected write permissions on high-privilege groups or users, and these are completely orthogonal to delegation.

### A server shows traces of domain admin logon
**Q1**: On some server I see in event 4624 that a domain admin account logged on recently. Should I immediately move laterally to this machine or keep enumerating?
**A1**: Immediately shift all attention to this machine; don't let it go cold. Criterion: what's the LogonType? 2/10 means interactive/RDP, so memory almost certainly has plaintext/TGT; 3 is network logon, possibly only hash residue; 5 is service logon, machine account or service account, not the person. The first two are highest priority.
**Q2**: How do I get into this machine?
**A2**: Follow BloodHound to find the shortest path to this machine. If there's an account that can log on directly (WinRM/RDP/SMB admin), log on immediately; if not, first see what services run on this machine (MSSQL/IIS/others); escalating to local SYSTEM via the service side may be faster.
**Q3**: I'm in but there are no domain admin credentials in lsass, only logon events?
**A3**: The domain admin may have logged out and cleared memory. Criterion: RDP disconnect with LogonType 10 has two kinds — "log off" clears cleanly, "disconnect only" leaves memory intact. If the domain admin exited via "disconnect only", their TGT is still in lsass. If everything is cleared, set a trap and wait for their next logon — modify some daily service on this machine to trigger a logon, or deliberately cause a small fault on the machine so ops logs on to troubleshoot.
**Q4**: What if the domain admin will never log on to this machine again (e.g. it was one-off troubleshooting)?
**A4**: Pivot to "using this machine as a jump box" rather than "getting the domain admin from this machine". This machine must sit at some special position in the intranet (can reach the DC, can reach key business systems); treat it as a lateral hub, not the endpoint. Go back to BloodHound and see where it can reach from this machine.

### MSSQL service account: Kerberoast or xp_cmdshell
**Q1**: I found a bunch of MSSQL SPN accounts in BloodHound. Should I go for password cracking or the database entry point?
**A1**: Run both lines in parallel, but priority depends on what you have on hand. If you have a domain account, request TGS and leave it cracking in the background, while going to connect to MSSQL in the foreground — because MSSQL by default allows all domain users to connect; logging in doesn't mean you can query all databases, but it lets me see the instance exists.
**Q2**: I connected to MSSQL but don't have sysadmin, so xp_cmdshell is unavailable?
**A2**: Go through MSSQL linked servers — an instance often has trust configured to other instances, and chaining down may land in a sysadmin context. Use PowerUpSQL's `Get-SQLServerLinkCrawl` to do it in one shot. Criterion: who is `SRV_LOGIN` at each hop down the chain; it may end up on sa.
**Q3**: I got xp_cmdshell. As what identity should I execute?
**A3**: As the MSSQL service account identity. This identity may be LocalService/NetworkService/a domain account. Criterion: `SELECT SYSTEM_USER, SUSER_NAME()` plus `xp_cmdshell 'whoami /all'` tells you at a glance. If it's a domain account, congratulations — dumping lsass directly gives you the full credentials of a domain account.
**Q4**: What if the MSSQL service is NetworkService and there are no other credentials on the machine?
**A4**: Pivot to the orthogonal path of "machine account identity". NetworkService appears on the network as the machine account identity, so it can do everything a machine account can — request TGS for any SPN, be configured for RBCD, authenticate to other SMB, etc. Don't treat NetworkService as a "low-privilege dead end"; it's actually the avatar of the machine account.

### Domain trust discovery: cross the trust or solidify the current domain first
**Q1**: I used `nltest /domain_trusts` or BloodHound and found several domain trusts. Should I cross over or first get domain admin in the current domain?
**A1**: Solidify the current domain first. Reason: cross-trust attacks often require high-privilege credentials from the current domain (e.g. krbtgt to do golden across trust, SIDHistory injection needed), and without current-domain domain admin you can't cross. But you can do "trust reconnaissance" in parallel, mapping out the foreign domain's DCs, accounts, and namespaces to prepare for later.
**Q2**: The current domain just won't fall, but the foreign domain looks weak. Should I operate in reverse?
**A2**: Yes. Criterion: what's the trust direction between the foreign domain and the current domain. If bidirectional or the foreign domain trusts the current domain, current-domain accounts can query foreign-domain info, and vice versa. If the foreign domain has weaknesses (e.g. unpatched), start from the foreign domain, and after getting foreign-domain domain admin, use the trust to stab back into the current domain.
**Q3**: SID Filtering is on and cross-trust golden ticket doesn't work. What then?
**A3**: Modern Windows forest trusts enable SID Filtering by default, so the old SIDHistory play is dead. Pivot to TGT delegation across trust (if the forest trust has tgtDelegation enabled) or newer paths like PAM Trust (shadow admin). Or simplest: get a separate set of credentials in the foreign domain too, not relying on trust escalation but attacking the two domains independently.
**Q4**: What if the trust is actually a decoy for access isolation?
**A4**: Pivot to "connection methods outside the trust" — between two domains there are often also VPNs, leased lines, shared intermediate business systems (e.g. a shared Exchange/file server). These non-AD lateral surfaces are often far more fragile than the trust itself. Don't treat domain trust as the only inter-domain bridge.

### Whether LAPS is deployed affects lateral strategy
**Q1**: How do I tell whether LAPS is deployed in the domain, and how does it affect me?
**A1**: Check the `ms-Mcs-AdmPwd` attribute (classic LAPS) or `msLAPS-Password` attribute (Windows LAPS) in LDAP. If objects have it, LAPS is deployed. Impact: local admin passwords differ machine to machine, so the traditional lateral path of spreading pth/plaintext from one machine to another is broken.
**Q2**: With LAPS, what should I do?
**A2**: The key is "who can read ms-Mcs-AdmPwd". This attribute is ACL-protected; by default only domain admins, the Helpdesk group, and admins of the OU the machine belongs to can read it. Find the BloodHound edge `ReadLAPSPassword`; once you get an account that can read, you can read plaintext local admin passwords machine by machine, which is actually more precise than traditional pth.
**Q3**: Nobody can read it, and I have no permission to escalate to an account that can. What then?
**A3**: LAPS protects "local admin passwords", not "credentials left behind by domain accounts logging on locally". Pivot: lateral movement not via pth, but via "grabbing domain account cache on the machine after getting in". Event log 4624 tells me who has been on this machine, and MSCache stores their domain account hashes.
**Q4**: What if the machine's EDR is too strict to grab MSCache?
**A4**: Pivot to completely non-pth lateral movement — use Kerberos. With a domain account password or hash, request the CIFS TGS of any machine and connect directly as a Kerberos identity, without NTLM and without needing the local admin password. LAPS only blocks NTLM contagion, not Kerberos.
### No SMB 445 but WinRM 5985 is open — how to switch lateral tools
**Q1**: The target machine has 445 closed but 5985 open, so psexec/smbexec won't work. What now?
**A1**: Switch straight to Evil-WinRM or native `Enter-PSSession`. Decision criterion: do I have an account that can authenticate over WinRM? By default WinRM only allows accounts in the Remote Management Users group and the Administrators group to connect; ordinary domain users can't connect by default, so don't waste time on accounts without privileges.
**Q2**: The account can connect, but EDR blocks command execution on the WinRM side?
**A2**: The WinRM authentication phase doesn't trigger EDR — it's the execution phase that does. Switch to using WinRM to transport "data" rather than "commands": for example, copy files over WinRM, or modify the registry over WinRM to trigger a different path. Or use something like an AMSI bypass to get around detection at the PowerShell layer.
**Q3**: What if WinRM isn't open either?
**A3**: Try in order: RDP (3389, slow but bypasses most command-line detection), WMI (135 + dynamic high ports, via wmiexec), DCOM (MMC20.Application, ShellWindows — obscure but usable), SCM remote service creation (requires 445 not fully blocked, or RPC over HTTP).
**Q4**: What if all remote execution channels are blocked by the firewall?
**A4**: Pivot to "make the target machine come to me on its own." Drop a malicious LNK/Word/HTA/URL file into a share it can read and wait for the admin/user to open it; or abuse GPO — if I have GPO write permission, I can push a "run at startup" task to the target machine and wait for it to reboot. A reverse connection completely bypasses the inbound firewall.

### Feasibility check before NTLM relay
**Q1**: I'm planning to do NTLM relay — what should I check first?
**A1**: Three switches: (1) Whether the target service enforces signing. If SMB signing is enforced, relaying to SMB is dead; if LDAP signing is enforced, relaying to LDAP is dead; if LDAPS has channel binding (EPA), relaying to LDAPS is also dead. (2) Whether the machine I control is reachable from the target machine (reverse SMB/HTTP authentication). (3) Whether I have a coercion method to trigger authentication.
**Q2**: What command quickly probes signing status?
**A2**: `crackmapexec smb <target> --gen-relay-list` directly filters out all machines with signing not required — it's the fastest map. Combined with BloodHound, this map lets you see at a glance "which machine is most valuable for me to relay to."
**Q3**: Signing is all on, so relaying to SMB/LDAP both fail. What now?
**A3**: Pivot to relaying to ADCS Web Enrollment (ESC8). ADCS's /certsrv runs over HTTP and by default does no channel binding; relay a machine account's authentication to it and request a certificate, and you get full proxy credentials for that machine. This is currently the most active relay path.
**Q4**: What if ADCS is absent or also hardened?
**A4**: Pivot to the completely different path of "crack the hash." After capturing NetNTLMv2, don't relay — crack offline directly. If the password is weak, it falls in minutes. Or pivot to new Kerberos relay tricks within SMB relay (e.g. attacking the CIFS SPN of a LOCAL machine) — these are new research directions for bypassing signing.

### After capturing a NetNTLMv2 hash: crack vs relay
**Q1**: responder/mitm6 captured a pile of NetNTLMv2 — should I throw them into hashcat or relay on the spot?
**A1**: There's a principle: relay if you can, crack only if you can't. Reason: relay directly yields execution on the target system without needing to crack the password; a successful crack only yields the plaintext, and you still need an extra step to use it. Decision criterion: the target environment's signing status (see the previous item).
**Q2**: Decided to crack — which hash first?
**A2**: Crack the high-value accounts first (domain admins, members of high-privilege groups); don't bother cracking machine account hashes (a machine account's NetNTLMv2 hash is a long random password, uncrackable). Decision criterion: the username field in the hash reveals the account name.
**Q3**: Cracked all night with no result, or the environment fully disables NTLM and uses only Kerberos. What now?
**A3**: Pivot to analogous attacks against Kerberos — AS-REP roasting, Kerberoasting, Kerberos relay. They're completely parallel paths to NTLM relay: same idea, different underlying protocol. If you can't capture NTLM, capture Kerberos.
**Q4**: The environment has no spoofable name resolution at all (mitm6/LLMNR/NBNS all off). What now?
**A4**: Pivot to "active triggering" — use coercion (PetitPotam/PrinterBug/DFSCoerce) to make the target machine authenticate to me proactively, no longer relying on passive sniffing. Coercion is active hash capture; it doesn't require the blue team to make a mistake.

### GPO write permission: abuse directly or keep in reserve
**Q1**: BloodHound shows my controlled account has GenericWrite/WriteDacl on some GPO — should I abuse it immediately?
**A1**: Determine the GPO's "scope" — which OU it's linked to, how many machines/users it affects. A GPO linked to the Domain Controllers OU, modified once, executes code on all DCs — that's the most powerful abuse. A GPO linked to some business OU has a small blast radius and can be kept in reserve.
**Q2**: How exactly do I abuse a GPO?
**A2**: Three typical plays: (a) add an Immediate Scheduled Task pushed to the target machine to execute at once; (b) modify Restricted Groups to add myself to the local Administrators group; (c) deploy a Startup Script. Use SharpGPOAbuse or pyGPOAbuse to do it in one shot. Decision criterion: how often the target machine refreshes GPO (default 90 minutes + random 30 minutes).
**Q3**: The blue team rolls back the GPO immediately after I modify it. What now?
**A3**: That means there's GPO change monitoring. Pivot to a stealthier path: don't modify an existing GPO — instead create a new, innocuous-looking GPO and link it to an inconspicuous OU; or only temporarily modify a GPO during the window to trigger one execution and then immediately revert it, making the audit log look like a mistake.
**Q4**: What if GPO abuse is fully watched by the detection system?
**A4**: Pivot to domain control mechanisms other than GPO. Logically equivalent to GPO are: logon scripts (.bat/.ps1 in SYSVOL), SCCM deployment, WSUS malicious patch push. These "push mechanisms" are orthogonal to GPO, and the monitoring blind spots are often right there.

### A domain admin logs on interactively to a compromised machine
**Q1**: I've compromised a machine and find a domain admin account currently logged on — should I impersonate the token or wait for them to log off?
**A1**: Impersonate immediately, don't wait. Decision criterion: when the current user session disappears is completely uncontrollable — it could log off the next second. Use `incognito` or SharpImpersonation to borrow their token while they're still there, or pull their TGT/plaintext straight out of lsass and do DCSync on the spot.
**Q2**: What's the most efficient thing to do with their borrowed token?
**A2**: Solve it in one action: DCSync the krbtgt hash immediately. With krbtgt you can sign arbitrary golden tickets, and you no longer need to depend on this domain admin account afterward — even if they change their password it doesn't matter. Don't be greedy and do extra things; one action, in and out fast.
**Q3**: I want to DCSync but the RPC channel from the current network to the DC is blocked. What now?
**A3**: Pivot to "cashing out in place" — if DCSync doesn't work, fall back to using the impersonated identity for arbitrary SMB/WMI operations: add myself to the Domain Admins group on the spot, or configure a new GPO backdoor for myself, or add some account I control to Enterprise Admins. Don't count on the network problem being fixed any time soon.
**Q4**: The domain admin logs off on the spot. What now?
**A4**: Pivot to the opportunity to "lure them back" — make this machine look like it's malfunctioning so they or another admin logs on again. Or pivot to other information captured during the impersonation but not yet used up (cached NTLM, DPAPI masterkeys, browser cookies) — these are the residual riches left behind when they logged on.

### How to filter when BloodHound data explodes
**Q1**: BloodHound collected ten thousand objects and the shortest path graph is unreadable. What now?
**A1**: Don't look at the graph — use Cypher queries. There are only three core questions: (a) `MATCH p=shortestPath((n:User {owned:true})-[*1..]->(m:Group {name:"DOMAIN ADMINS@X"})) RETURN p` to find my path to domain admin; (b) `MATCH (n)-[r:GenericAll|GenericWrite|WriteDacl]->(m) WHERE m.highvalue RETURN n,r,m` to find writable ACLs on high-value targets; (c) find delegations, find accounts that can read LAPS. These three query types cover 90% of decisions.
**Q2**: No account has an owned mark (I'm just starting), so shortest path is unusable. What now?
**A2**: Mark the starting point. Manually mark the accounts I currently own as owned (right-click in BloodHound), then query shortest paths. Or query in reverse: start from Domain Admins and find "the one hop most easily abused by an external account," reverse-locating who I should take first.
**Q3**: All paths involve "requiring interactive logon to some machine," but I can't get into the target machine. What now?
**A3**: Pivot to the HasSession edges in BloodHound — check which other machines this target account still has a session on. The same account is often logged on to multiple machines at once; there's always one I can get into.
**Q4**: BloodHound collection itself errors out (timeout, insufficient privileges, disconnection). What now?
**A4**: Collect in batches, or pivot to lightweight alternatives. ldapdomaindump, adalanche, and SharpHound's different collection methods vary in weight (DCOnly queries only the DC, not disturbing other machines). Or fall back to manual LDAP queries, querying only the few objects I need. Don't let "the tool won't run" become "no intelligence."

### No BloodHound privileges — how to probe manually
**Q1**: BloodHound collectors are all blocked, and my account can't anonymously LDAP-query a large number of objects. What now?
**A1**: Use minimal-exposure manual queries. A few core LDAP filters: `(&(objectCategory=user)(adminCount=1))` to find privileged users (adminCount is a trace of AdminSDHolder), `(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=524288))` to find unconstrained delegation machines, `(&(objectCategory=user)(servicePrincipalName=*))` to find SPN accounts. Query only one category at a time, don't pull the whole batch.
**Q2**: What if even these queries exceed my privileges?
**A2**: Pivot to DNS side enumeration. In-domain DNS is often anonymously queryable; `nslookup -type=srv _ldap._tcp.dc._msdcs.<domain>` directly gives all DCs. Using DNS to reverse-lookup machine names in a subnet is often more permissive than LDAP.
**Q3**: DNS is locked down too. What now?
**A3**: Pivot to SMB-layer enumeration — `net view /domain`, `net group /domain "Domain Admins"` — these net commands go over SAMR/LSARPC, whose permission model differs from LDAP; sometimes net gives what LDAP won't. Plus `net user <name> /domain` to look up user info one by one.
**Q4**: All official enumeration channels are locked. What now?
**A4**: Pivot to "reading intelligence from shares and files." Policy files in SYSVOL, leftover Excel/txt on shares describing the internal network structure, SCCM/WSUS log files. When protocol queries won't move, static files often spell out everything.

### Plaintext captured but pth doesn't work: AES Only environment
**Q1**: I captured a domain account's plaintext password and want to pth, but NTLM is fully disabled by domain policy. What now?
**A1**: First clarify the criterion: is it "the KDC doesn't accept RC4" or "the whole domain disables NTLM"? The former only affects Kerberos ticket encryption, and pth over NTLM still works; the latter (high NtlmMinClientSec/NtlmMinServerSec, NTLM auditing = block) fully disables NTLM, requiring Kerberos.
**Q2**: So how do I turn the plaintext into a usable Kerberos ticket?
**A2**: Use the plaintext to directly request a TGT with `getTGT.py` (impacket). impacket supports specifying the encryption algorithm; if the KDC only accepts AES, request with an AES key (which can be derived from the plaintext via PBKDF2, or just capture the AES hash and do pass-the-key).
**Q3**: I only have the NTLM hash, no plaintext, in an AES Only environment. What now?
**A3**: Pivot to pass-the-key instead of pth. Pass-the-key uses an AES256/AES128 key to request a TGT — semantically similar to pth but the underlying protocol is Kerberos. If you lack the AES key, find a way to get it (capture it first on a machine where plaintext/AES key is obtainable). Or the most direct pivot: if it's crackable, crack the plaintext offline and then follow the A2 path.
**Q4**: No usable Kerberos channel at all. What now?
**A4**: Pivot to paths that don't need lateral credentials — ACL abuse, GPO abuse, delegation abuse — these operations only need a single authentication (just querying LDAP + writing attributes) to complete, and don't depend on pth/pass-the-key. Or pivot to ADCS certificate identity: certificates form their own PKINIT authentication, unrelated to NTLM/traditional pth.
### Cross-Forest Playbook for External Forest Trusts
**Q1**: I've got the current domain's Domain Admin and want to cross the forest trust to hit the parent/sibling forest. How do I do it?
**A1**: First check the trust type and direction. If Trust type = Forest and the direction is bidirectional, there's a cross-forest path; single-domain trust plays differently. Classic play: if the forest trust doesn't have SID Filtering enabled (legacy environments), use SIDHistory injection to make a child-domain user masquerade as the parent forest's Enterprise Admin; if SID Filtering is on (modern default), this path is dead.
**Q2**: What if SID Filtering is enabled?
**A2**: Pivot to TGT delegation across trust — under certain configurations the forest trust allows TGT forwarding, and combined with unconstrained delegation you can grab a cross-forest user's TGT. Or a more practical pivot: look for accounts shared by both forests (e.g. the same ops team has accounts in both forests, and password spraying often lands a hit).
**Q3**: What if there's no cross-forest technical path at all?
**A3**: Pivot to "business-side sharing" — between two forests there are often shared application systems like Exchange, SharePoint, file servers, Jenkins, etc. These apps store credentials/config for both sides; taking one down crosses the forest without relying on the AD trust itself.
**Q4**: What if the target forest doesn't need crossing at all and my judgment was wrong?
**A4**: Calmly reassess the target definition. Is the red team goal "get Domain Admin" or "get specific business data"? If the latter, the business data may be right here in this forest, and crossing the forest is a waste of time. Go back to the target definition — deciding "whether to cross" is itself a decision point.

### Got Domain Admin but krbtgt Not Yet in Hand
**Q1**: I'm Domain Admin now — should I immediately hit krbtgt for a Golden Ticket?
**A1**: Yes. Reason: Domain Admin accounts get their passwords changed/disabled, and the krbtgt hash is the persistent ultimate fallback. DCSync for krbtgt is one operation, a few seconds, extremely low risk. Principle: the first thing after getting Domain Admin is krbtgt DCSync + save the hash for backup.
**Q2**: Besides krbtgt, what other account hashes should I grab?
**A2**: Grab these categories: (a) all-domain user hashes (crackable offline); (b) key service account hashes; (c) DC machine account (for machine identity persistence); (d) trust account hashes (for cross-trust persistence). One DCSync takes the whole set — leave no gaps.
**Q3**: Once I have krbtgt, should I immediately fire a Golden Ticket?
**A3**: Don't fire it immediately. Golden Tickets are detectable in environments with modern log analysis (a TGS in 4769 with TicketLifetime exceeding the policy cap is anomalous). Principle: krbtgt is the "emergency fallback" — use other accounts for day-to-day lateral movement, and only use the Golden Ticket when all other accounts are dead.
**Q4**: After I hit krbtgt, what if the blue team responds against me?
**A4**: The blue team's response is "change the krbtgt password twice" (twice because it retains the old password for historical ticket compatibility). My counter: keep fallbacks in other dimensions too — delegation backdoors, GPO backdoors, Skeleton Key, SIDHistory injection, ADCS certificates. Persistence can't rely on a single egg in a single basket.

### Can't Crack the DC but Shared Folders Are Wide Open
**Q1**: The DC is unbreakable and the Kerberos layer is hardened, but I find lots of internal shares are Everyone-writable. How do I use that?
**A1**: This is low-cost, high-leverage. Criterion: which shares are regularly accessed by users/services? That determines whether the malicious files I drop get "consumed." Look at the last-modified times and access frequency of files on the shares, and pick the active ones.
**Q2**: What malicious files specifically should I drop?
**A2**: Pick delivery surfaces: (a) LNK files pointing to UNC paths, which trigger SMB authentication and work with relay to capture hashes; (b) malicious Office/PDF, requiring the user to open them; (c) SCF files that historically trigger authentication (fixed on new systems but occasionally land in old domains); (d) replace legitimate scripts already on the share (e.g. a department's daily .bat) — next run is mine.
**Q3**: Everyone-writable but nobody clicks or runs anything — what then?
**A3**: Pivot to "authentication-triggering" bait rather than "code-executing" bait. UNC-path files (LNK/URL/desktop.ini/library-ms) trigger authentication as soon as the file is listed — no click needed. Put them in the root of active shares; entering the directory is enough to get hit.
**Q4**: No sensitive operations happen on the share and the blue team doesn't click either — what then?
**A4**: Pivot to "active triggering" — find a user account I control (even low-priv), simulate an access under their account, and make them the victim themselves. Or pivot to the share contents themselves — even if nobody clicks, files on the share may include config files, logs, backups; reading them directly yields intel without execution.

### DC in an Isolated Segment, No Direct Connectivity
**Q1**: I scan the internal network and find the DC in an isolated subnet I can't reach from my segment. What do I do?
**A1**: First clarify: is it network-layer isolation (no route/firewall block) or protocol-layer isolation (ports blocked)? Two paths accordingly. Network layer: find a dual-homed jump host (e.g. an ops terminal that reaches both segments); protocol layer: see which ports on the DC segment are open to my segment (RPC/LDAP/HTTPS etc.).
**Q2**: I find a dual-homed machine but have no access to it — what then?
**A2**: Pivot to making that machine the next lateral target — it's the "must-take" key node. Even if it has no Domain Admin traces, its network position alone justifies all effort. BloodHound + dual-homed target = a clear direction of attack.
**Q3**: What if there's no dual-homed machine at all?
**A3**: Pivot to application-layer cross-segment. The DC segment may have web apps, Exchange, SharePoint etc. that are allowed to be accessed from my segment — use these apps to punch through. Or pivot to leveraging authenticated protocols themselves for cross-segment — e.g. services in the DC segment make LDAP/HTTP queries to my segment; use that outbound channel to hit back.
**Q4**: What if isolation is total and there's no cross-segment path at all?
**A4**: Accept that "the DC segment can't be hit directly" and pivot to "hitting the DC segment admins." Admin ops terminals are the weak point — they RDP/SSH from the office segment into the DC segment. Taking an ops terminal = getting tokens/RDP connections/RDP-saved credentials into the DC segment. A jump host is always easier than punching through the wall directly.

### Have a Service Account Password but Can't Log In
**Q1**: I cracked a service account password, but RDP/WinRM all reject it. What should I do?
**A1**: Service accounts are often restricted from "interactive logon" (Deny logon locally / Deny logon through RDP), but that doesn't mean the account is useless. Criterion: what permissions does this account have in LDAP, what SPNs does it have, what services can it connect to.
**Q2**: What can I actually do?
**A2**: At least four things: (a) use it to run LDAP queries — it may have more permissions than my original account; (b) request TGS for arbitrary SPNs (Kerberoast collection); (c) if it has delegation configured, use its delegated identity to obtain other accounts' TGTs; (d) if it has ACLs on certain objects, abuse the ACL directly without logging into any machine.
**Q3**: None of that works and it's purely a low-priv service account — what then?
**A3**: Pivot to "which machine does this account run on." A service account always has a process behind it, and that process's machine has its credentials in memory. Reverse-find that machine — the other credentials on it (other services, other logged-in users) are the real treasure. The account itself is a signpost; the machine is the mine.
**Q4**: What if I can't find the corresponding machine at all?
**A4**: Pivot to password-reuse detection. Service account passwords are often reused with other accounts (ops cut corners), so spray this plaintext against all other accounts (personal accounts, other service accounts). Password reuse is the best lever in weak environments.

### Print Spooler / WebClient Coercion — Which to Pick
**Q1**: I want to coerce a target machine to authenticate — PetitPotam, PrinterBug, DFSCoerce: which do I try first?
**A1**: The criterion is "what services are running on the target machine." Print Spooler running → PrinterBug; EFSRPC endpoint open → PetitPotam; DFS present → DFSCoerce. Enumerate endpoints with rpcdump/impacket in one shot.
**Q2**: All of them can trigger — which machine should I coerce to?
**A2**: It's not "who to coerce into authenticating" but "which relay point I control to make it authenticate to." The criterion is what my relay's downstream can do (see the relay decision chain). Make the target DC authenticate to my relay to ADCS Web — ESC8 grabs the DC certificate directly, one step to the goal.
**Q3**: What if the target machine has all these coercion endpoints disabled?
**A3**: Pivot to HTTP coercion via the WebClient service. WebClient enables WebDAV; if the target has it enabled (common on machines with Office installed), you can force HTTP authentication, and relaying to LDAP is even better than SMB relay (HTTP has no signing concept).
**Q4**: What if all coercion is blocked?
**A4**: Pivot to passive poisoning — place trap files (LNK/URL triggering authentication) on shares, or use mitm6 for IPv6 DNS spoofing to race-answer WPAD requests. These don't need coercion to trigger; they exploit the inherent flaw that IPv6 is enabled by default on internal networks.

### What to Clean and What to Leave When Retreating
**Q1**: Target achieved — what should I clean and what should I leave?
**A1**: Two layers: clean attack traces, leave persistence. Attack traces = temporarily uploaded tools, modified configs (unexpected ones); persistence = planted fallbacks (at least three: krbtgt in hand, a Domain Admin account I've stealthily added to a privileged group, a GPO/Startup Script backdoor, an ADCS certificate identity). Criterion: can I quietly come back during the blue team's post-mortem.
**Q2**: What specifically to clean?
**A2**: Clean tool files, clean obviously anomalous entries in event logs (my processes in 4624/4672/4688), clean Kerberos ticket caches (klist purge to avoid leaving TGTs), clean temporarily created accounts (unless used for persistence). Don't over-clean — mass event log clearing is itself anomalous and exposes you.
**Q3**: The blue team is online and starting incident response — what then?
**A3**: Immediately switch from "expanding gains" to "preserving persistence + exfiltrating." Criterion: the blue team's response speed determines how long I can operate. Stop all noisy actions (port scanning, brute-forcing, mass logins), keep only the most covert channel (e.g. ADCS certificate identity — no NTLM, no pth, almost no log traces), and observe how the blue team cleans up.
**Q4**: The blue team has started changing krbtgt, disabling accounts, blocking IPs — what then?
**A4**: Accepting "this round is over" is one of the most important decisions. Pivot to post-mortem: which persistence was removed, which is still alive, whether the next attack can reuse the same path. Don't get bogged down. The red team's real victory isn't "staying forever" but "each goal achieved, minimal post-mortem cost, able to come back next time."

### Reverse-Engineering Key Assets from In-Domain DNS
**Q1**: After entering the domain, besides LDAP, what other channel lets me quietly map out high-value machines?
**A1**: DNS. The DC usually doubles as DNS, and domain users can by default query SRV records and lots of A records. Criterion: `_ldap._tcp.dc._msdcs.<domain>` lists all DCs directly; `_kerberos._tcp.<domain>` gives KDCs; `_gc._tcp.<domain>` gives Global Catalogs; and various sql/exchange/autodiscover SRV records tell me directly where key business lives.
**Q2**: How do I find key machines not in SRV (e.g. SCCM, Jenkins, jump hosts)?
**A2**: Pivot to DNS wordlist enumeration — combine common ops naming (mgmt/jump/bastion/sccm/wsus/jenkins/backup/ca01/dc01) with company prefixes to query A records. DNS queries themselves leave almost no suspicious logs (indistinguishable from normal app queries) — the quietest enumeration method.
**Q3**: What if DNS scavenging is enabled or ordinary users are restricted from querying?
**A3**: Pivot to reverse lookups. Zone transfers are often disabled but reverse zones are often open; `dnsrecon -r <subnet>` reverse-resolves the whole range to get all active machine names, and reverse queries look more like everyday traffic.
**Q4**: What if DNS is locked down across the board?
**A4**: Pivot to passive sniffing of mDNS/LLMNR/NBNS. These protocols are on by default on internal networks, and response traffic naturally reveals machine names and user session info. They're also poisoning attack surfaces — if passive sniffing fails, you can actively poison. Two birds, one stone.

### Judging the DHCP/mitm6 IPv6 Attack Surface
**Q1**: Should I launch mitm6 on the internal network? How noisy is this action?
**A1**: Criterion: is IPv6 enabled on the target network? Modern Windows prefers IPv6 by default, and 90% of internal domain environments respond to IPv6 requests even if "IPv6 isn't configured." Risk: mitm6 is active spoofing — once an IDS catches the flood of DHCPv6 responses it alerts immediately. The window is short; the payoff must match.
**Q2**: When is it worth launching?
**A2**: Two preconditions: (1) I have a matching relay target (e.g. LDAP or ADCS ESC8); (2) I'm on a segment that can receive IPv6 requests from in-domain machines. mitm6 alone is useless — it must pair with ntlmrelayx to relay the captured machine authentications to AD/ADCS.
**Q3**: What if the blue team disables client IPv6 or deploys IPv6 RA Guard?
**A3**: Pivot to the IPv4-side equivalent — LLMNR/NBNS poisoning (responder). Same principle: race-answer name resolution requests to capture NTLM authentication. IPv4 poisoning's capture rate is usually a bit lower than IPv6's, but it's more universal.
**Q4**: What if all name-resolution-layer attacks are detected/disabled?
**A4**: Pivot to "authentication capture without poisoning" — coercion (see the PetitPotam entry above), share traps, misconfigured SPN services. Name-resolution spoofing is opportunistic; coercion is deterministic — the latter is more reliable.
### Judging "Do I really need to get Domain Admin?"

**Q1**: I've been at it for ages and still haven't reached Domain Admin — should I keep grinding or re-evaluate the objective?
**A1**: Stop and ask: what is the red team's actual goal? Domain Admin is just a "means," not the "end." If the goal is to get data from some finance system, some source code repo, some customer database, then the local admin / application admin of those systems is often more direct than Domain Admin.
**Q2**: How do I judge whether "local privileges" are enough?
**A2**: List the access paths to the target data/system: (a) What identity is needed to read it? (b) How many people hold that identity? (c) How far am I from those people? BloodHound can reverse-query the shortest path from a target object — you don't have to set Domain Admins as the endpoint.
**Q3**: What if the goal is literally "prove you got Domain Admin" (e.g. a competition/exercise)?
**A3**: Then you must take the Domain Admin path, but you still need to assess "which is shortest and least noisy." The shortest path in BloodHound often yields surprisingly short chains — reaching it within three hops is far more realistic than grinding away at the DC's patch surface.
**Q4**: What if the objective itself is vague (the client didn't spell it out)?
**A4**: Shift to measurable milestones: day-one goal is "any single high-privilege account or one high-value machine," not chasing Domain Admin. Once you have interim results, align with the client and turn the vague goal into a concrete one. Don't bet all your chips on "must have Domain Admin" when the objective is unclear.

### Stuck Too Long: Deciding Whether to Restart

**Q1**: I've been grinding on one path beyond a reasonable time (say a few hours / a day) — how do I decide?
**A1**: Set a hard time threshold; once exceeded, force a path switch. The criterion isn't "I'm almost there," but "have I made substantive progress in the past N hours" — did I gain another credential, get onto another machine, enumerate another batch of objects. All "zero progress" is the signal that you must switch paths.
**Q2**: Switch to which path? How do I make sure it's not just random flailing?
**A2**: Make a checklist of "unexplored dimensions," tick off each major category: credential harvesting (memory/DPAPI/browser/shared files), Kerberos attack surface (AS-REP/Kerberoast/delegation), ADCS, ACL abuse, GPO abuse, coercion+relay, trusts, password spraying, social engineering/physical layer. Pick a category you haven't tried at all today and cut into it.
**Q3**: What if I've touched every major category and still no progress?
**A3**: Shift to "redo reconnaissance." Maybe the problem isn't the playbook but the intel — is the BloodHound data stale? Has the network expanded with new segments? Are there newly deployed machines I haven't scanned? Re-collecting a round of intel often surfaces targets previously overlooked.
**Q4**: What if I've redone recon and still no breakthrough?
**A4**: This is the moment to "give yourself a hard stop." One of the most important red team skills is "admitting this path is a dead end." Either ask a teammate for help and a fresh perspective, or record the state, leave a fallback for exfil, and come back next time with new tools/new research. Time burned on grinding is the most expensive cost.
