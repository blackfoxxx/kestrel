# AD Internal Network · Applicability and Risks of Zerologon/Unauthenticated Vulnerabilities

### You've Touched a Domain Controller — Should You Fire Zerologon Immediately?
**Q1**: Fingerprinting confirms target X is a DC (ports 88/389/445/135 open), and you hold no domain credentials. Should you just pull out Zerologon?
**A1**: Don't rush to fire. Zerologon (CVE-2020-1472) is a nuke-grade vulnerability, but the cost is blanking the DC machine account password in AD — mishandled, it can knock the DC out of the domain, break replication, and cause production incidents. Ask three things first: Is the target likely patched after 2020-08? Is this the only DC (single point = highest irreversible risk)? Is there a lighter unauthenticated path (LLMNR poisoning, AS-REP roasting) to grab low-priv credentials first? Criterion: if you can get a foothold via low-risk means, don't touch the DC machine account password.
**Q2**: What's the core trade-off for judging "worth it or not"?
**A2**: The gain is going from zero credentials straight to Domain Admin; the cost is high disruption risk + strong alert signature (massive Netlogon failed authentications). Scenarios with clear authorization and tolerance for disruption can fire it; production/high-stealth scenarios should prefer relay-class unauthenticated chains (which don't change any account passwords).
**Q3**: If this judgment stalls and there's not enough info to decide?
**A3**: Pivot to the orthogonal dimension of passive information gathering — first do anonymous enumeration (null session, LDAP anonymous bind, RID cycling) to map out the number of DCs in the domain, rough patch level, and whether ADCS exists, then come back to decide. Trade information for the risk decision.

### Pre-Assessment of Zerologon Applicability
**Q1**: How do I judge whether Zerologon is exploitable without triggering the exploit?
**A1**: Use a detection script that only probes without changing the password (e.g. Zerologon's tester mode): it only runs the ClientChallenge loop in the authentication phase, counting whether an all-zero challenge passes, without sending the final blanking request. Criterion: detection passes = likely unpatched; fails = fixed or hardened.
**Q2**: Does "likely exploitable" from detection guarantee success?
**A2**: Not necessarily. EDR or DC hardening (enforcing Netlogon secure channel signing/sealing, enforcement mode) can make the actual exploit fail. Detection passing only means the auth bypass holds; the blanking action may still be blocked.
**Q3**: Does detection itself leave traces?
**A3**: Yes. Even probing accumulates failed authentication logs (Event 4742/5805, Netlogon errors). If the target has a SOC, the more probe loops, the more dangerous — minimize the number of attempts.
**Q4**: What if probing is walled (already patched)?
**A4**: Abandon Zerologon immediately and pivot to orthogonal paths that don't rely on Netlogon: coercion + NTLM relay (PetitPotam/PrinterBug → ADCS ESC8 or LDAP), or noPac (CVE-2021-42278/42287). These vulnerabilities have different patch lines from Zerologon, and often one of them is unpatched.

### "Rollback Plan" Before Committing to Zerologon
**Q1**: I'm about to actually fire it — what should I think through most before execution?
**A1**: The recovery plan. The exploit blanks the DC$ machine account password in AD, but the old password still exists in local SAM/LSA — this causes AD-local inconsistency, and the DC can't replicate normally with other DCs, which is very high risk. You must restore the machine account password to its original value immediately after gaining access.
**Q2**: I don't even know the original password — how do I restore it?
**A2**: Right after blanking, DCSync-export the DC$ machine account's historical hash, or grab the locally cached original machine account plaintext/hash from the registry/secretsdump, and use a restore script (via NetrServerPasswordSet2) to write the AD password back to a consistent value. Criterion: after restore, the DC authenticates externally normally and replication recovers.
**Q3**: How tight is the restore window?
**A3**: The sooner the better. In the blanked state, every normal machine account use may trigger password rotation or replication conflict — the longer you drag it out, the higher the chance of DC de-domaining and data inconsistency. Ideally "blank — DCSync — restore immediately" in one flow, scripted.
**Q4**: What if restore fails (script errors/DC already abnormal)?
**A4**: This is the worst case — pivot to the emergency damage-control dimension: keep the credentials already captured (krbtgt, DA hash), stop further operations on that DC, assess whether manual intervention is needed for recovery; meanwhile use the obtained credentials to establish persistence from another healthy DC, no longer relying on this broken DC.

### How to Cash Out Permissions After Zerologon Succeeds
**Q1**: Blanking succeeded and I can authenticate as the DC machine account — next step?
**A1**: Use the blank-password DC$ machine account to do DCSync (secretsdump specifying that machine account), exporting krbtgt and all domain user hashes, especially Domain Admin. Criterion: getting the krbtgt hash = golden ticket capability over the entire domain.
**Q2**: Why can a machine account do DCSync?
**A2**: The DC's own machine account has directory replication rights (DS-Replication-Get-Changes) by default, which is exactly what DCSync needs. So blanking DC$ is equivalent to obtaining replication rights.
**Q3**: After grabbing hashes, what first — restore the password right away?
**A3**: First pocket the krbtgt and at least one DA's credentials, then immediately restore the DC$ password. The order can't be reversed — after restore you lose the blank-password channel, so credential theft must complete before restore.
**Q4**: What if DCSync is denied (permission anomaly)?
**A4**: Pivot to another cash-out: use the DC$ blank credentials to log into the DC host via SMB/WMI and dump SAM/LSASS (secretsdump local mode), or build a silver ticket against DC services. Avoid banging your head against a single DCSync channel.

### Trade-offs of Firing Zerologon: Single DC vs Multiple DCs
**Q1**: There are multiple DCs in the environment — which one should I hit?
**A1**: Prefer a member DC that is not the FSMO master and not the sole replication hub, to reduce the impact of crashing a critical role. Criterion: even if briefly abnormal after firing, the domain overall still has a healthy DC as a fallback.
**Q2**: What if there's only a single DC?
**A2**: Single DC is highest risk — if restore fails, the whole domain is paralyzed with no healthy replica as fallback. At this point reassess whether to abandon Zerologon and switch to the non-destructive relay/noPac route. Better to take a detour than gamble on a single point.
**Q3**: With multiple DCs, does blanking one affect the others?
**A3**: Yes, inconsistency propagates via replication. So the restore action is equally urgent, and you must confirm the restored password replicates consistently domain-wide, not just locally on one DC.
**Q4**: If this whole path (afraid to fire due to production impact) is rejected, where to turn?
**A4**: Pivot to the zero-destruction unauthenticated privilege escalation dimension: ADCS certificate chains (ESC1/ESC8), noPac, shadow credentials — these get DA without changing any existing account passwords, with a much smaller rollback surface.

### First Pivot After Zerologon Is Walled by Patches
**Q1**: Confirmed the DC is patched for Zerologon — is the unauthenticated path to the domain dead?
**A1**: Not dead. Zerologon is just one of the unauthenticated in-domain privilege escalation paths. Immediately inventory other unauthenticated/low-auth chains: coercion + relay (PetitPotam, PrinterBug, DFSCoerce), noPac, Certifried (CVE-2022-26923), AS-REP roasting. Criterion: these vulnerabilities' patch lines are independent of each other, and omissions are common.
**Q2**: Which to try first?
**A2**: Look at environment characteristics — if ADCS (certificate services) exists, prefer ESC8/ESC1; if in-domain SMB signing isn't enforced, prefer relay to LDAP/SMB; if machine account quota > 0, prefer noPac. Let environment fingerprinting decide the order, don't go in blind.
**Q3**: What common prerequisites do they all need?
**A3**: Network reachability + ability to trigger at least one authentication. Most relay chains also need a target that can be coerced into initiating authentication (a DC or high-priv machine), and a receiving end that doesn't enforce signing.
**Q4**: What if these are all walled too (all patched, signing fully enforced)?
**A4**: Pivot from the vulnerability dimension to the credential dimension: low-and-slow password spraying (respecting domain password policy to avoid lockout), Kerberoast/AS-REP roast offline cracking, LLMNR/NBNS poisoning to capture net-NTLM. Switch from "poking holes" to "stealing credentials."

### PetitPotam Coercion + ADCS ESC8 Relay
**Q1**: Zerologon doesn't work, but you find ADCS exists in the domain with the Web enrollment endpoint (certsrv) open — how to plan?
**A1**: The classic ESC8 chain: use PetitPotam (MS-EFSRPC) to coerce the DC into initiating NTLM authentication to a host you control, relay that DC$ authentication to the ADCS HTTP enrollment endpoint, request a certificate with the DC's identity, then use the certificate for PKINIT authentication to exchange for a TGT/hash. Criterion: getting the DC$ certificate = getting the DC identity.
**Q2**: Why relay to the HTTP endpoint instead of LDAP?
**A2**: ADCS Web enrollment over HTTP by default doesn't validate channel binding (EPA) and often doesn't enforce signing — a natural relay weakness; on the LDAP side, modern DCs mostly enforce signing/binding, so relay often fails.
**Q3**: What if coercion can't be triggered?
**A3**: Switch triggers: rotate through PetitPotam's multiple EFSRPC methods, PrinterBug (MS-RPRN), DFSCoerce (MS-DFSNM), ShadowCoerce. If one coerce is patched, switch to another protocol's coerce — they hit different RPC surfaces.
**Q4**: Got the DC certificate but PKINIT ticket exchange fails?
**A4**: Possibly KB5014754 (certificate mapping hardening) is applied. Pivot to using the certificate over Schannel to go through LDAP (PassTheCert) and directly modify AD attributes (e.g. add RBCD or DCSync rights for yourself), bypassing the PKINIT ticket exchange step.
**Q5**: ADCS has no Web endpoint at all?
**A5**: Switch to template-configuration-based certificate privilege escalation like ESC1/ESC2/ESC3 (requires a low-priv domain account), or switch to the non-certificate route of noPac/relay-to-LDAP. ESC8 is just one branch of the ADCS family.

### NTLM Relay Prerequisites: Criteria for Signing and Binding
**Q1**: I want to do NTLM relay — how do I quickly judge feasibility?
**A1**: First probe whether the target end enforces SMB signing (RunFinger/nmap smb2-security-mode). SMB relay to SMB requires the target not to enforce signing; relay to LDAP requires the DC not to enforce LDAP signing/channel binding. Criterion: receiving end doesn't enforce validation = relay has a chance.
**Q2**: Is LDAP signing enforced by default on DCs?
**A2**: Modern hardened DCs tend toward enforcing LDAPS channel binding, causing relay-to-LDAP(S) to fail. In that case, relay to HTTP (ADCS ESC8) or SMB (unsigned member machines) is more reliable.
**Q3**: Does it matter whether I relay a machine account or a user account?
**A3**: Yes. Machine account relay to LDAP is commonly used to configure RBCD (it has write rights on its own object); user account relay is more for lateral movement or reading. Choose the relay landing point based on the coerced identity.
**Q4**: If signing is enforced everywhere, is relay a dead end?
**A4**: Pivot to unauthenticated privilege escalation that doesn't rely on relay: noPac (pure Kerberos, no NTLM), Zerologon (if unpatched), or certificate-template-class ESC. Relay depends on weak NTLM validation; when signing is fully enforced, switch to Kerberos-surface vulnerabilities.

### noPac (CVE-2021-42278/42287) Decision
**Q1**: You have an ordinary domain account and want to reach DA quickly — is noPac an option?
**A1**: Check two prerequisites: in-domain machine account quota ms-DS-MachineAccountQuota > 0 (default 10, allowing ordinary users to create machine accounts), and the DC hasn't fixed both 42278 and 42287. If satisfied, you can create a machine account, change its sAMAccountName to impersonate the DC, and request a service ticket to get a DC-identity S4U2self ticket. Criterion: being able to issue a ticket with the DC's identity = success.
**Q2**: What if the machine account quota is 0?
**A2**: The account-creation step of noPac won't work. Pivot to an existing controllable machine account (if you've already taken a host, use its machine account), or switch to a route that doesn't need account creation (relay, Kerberoast). Quota is a hard threshold.
**Q3**: How stealthy is noPac?
**A3**: Stealthier than Zerologon — it doesn't destroy existing accounts, but it creates a new machine account and renames it, leaving 4741/4781 events. Delete the created machine account after use to reduce traces.
**Q4**: Rename conflict / ticket request failure?
**A4**: A common pitfall is mishandling the conflict between the new machine account name and the real DC name. Verify the impersonated name has no $, and ensure you request the ticket after renaming. If it still fails, switch to Certifried (26923) — also machine account identity forgery, but via the certificate surface.
### Certifried (CVE-2022-26923) and shadow credentials
**Q1**: I have a low-privilege account + ADCS, noPac is patched — are there other machine account forgery routes?
**A1**: Certifried: abuse the machine account's write permission on its own dNSHostName, change it to match the DC, then request a certificate based on the machine template to obtain the DC identity. Or go shadow credentials: write msDS-KeyCredentialLink on the target object and use your own key for PKINIT authentication. Criterion: being able to exchange for a TGT as the target identity.
**Q2**: What permissions does shadow credentials require?
**A2**: Write permission on the target object's msDS-KeyCredentialLink (GenericWrite/GenericAll). Often combined with relay or ACL abuse to first obtain write access. And the domain must support PKINIT (have ADCS/DC certificates).
**Q3**: The target domain functional level is below 2016 — can't use shadow creds?
**A3**: msDS-KeyCredentialLink relies on Key Trust, which lower functional levels may not support. Pivot to traditional RBCD (write msDS-AllowedToActOnBehalfOfOtherIdentity) + S4U delegation takeover, which doesn't rely on certificates.
**Q4**: This whole family (26923/shadow creds/RBCD) all need a prerequisite write permission — what if I can't get write access?
**A4**: Pivot to the dimension of obtaining that write permission itself: relay a high-privilege machine account to LDAP to grant it, ACL path analysis (BloodHound to find who can write to the target), or first move laterally to a host that can write. Unauthenticated vulnerabilities are often the means to "get the first write permission," not the endpoint.

### Zero-credential foothold: how to start with unauthenticated enumeration
**Q1**: Just entered the internal network, no credentials at all, don't even know which vulnerability to hit — what first?
**A1**: Unauthenticated enumeration to pave the way: SMB null session, LDAP anonymous bind enumeration, RID cycling to guess usernames, enumerate domain trusts/DC list/password policy. Criterion: first build a target map (which are DCs, whether ADCS exists, account naming patterns, lockout threshold), then decide which vulnerability key to use.
**Q2**: Null sessions all disabled?
**A2**: Pivot to broadcast-layer poisoning: LLMNR/NBT-NS/mDNS poisoning (Responder) to capture net-NTLMv2, or IPv6 DHCP man-in-the-middle (mitm6) to hijack WPAD. Don't rely on services open on the peer — rely on spontaneous traffic within the network.
**Q3**: Got a username list — next step?
**A3**: You can play without passwords: AS-REP roasting to find accounts that don't require pre-authentication (directly get crackable hashes), password spraying to try weak passwords (strictly control rate to avoid lockout).
**Q4**: Enumeration yields nothing and the network is very clean — what then?
**A4**: Pivot to the physical/traffic orthogonal dimension: capture cleartext protocols in the network, find printers/IoT weak-password devices as jump hosts, dig through anonymously readable shares for credentials in configs. Unauthenticated doesn't have to be a vulnerability — it can also be a configuration oversight.

### The fork after capturing net-NTLM via LLMNR/NBNS poisoning
**Q1**: Responder captured a net-NTLMv2 hash — relay or crack next?
**A1**: The decision depends on the hash's principal and target. If it's a normal user hash with a tendency toward weak passwords → offline cracking; if you can relay in real time to an unsigned target → relay is faster and needs no cracking. Criterion: relay requires the target to be online simultaneously and the receiver to have weak verification, otherwise go with cracking.
**Q2**: The captured hash is a machine account hash (ending in $) — can it be cracked?
**A2**: Basically don't count on it — machine account passwords are long random strings, uncrackable. The correct use of a machine account hash is relay (to LDAP to configure RBCD, to ADCS to request certificates).
**Q3**: Can net-NTLMv2 be used directly for pass-the-hash?
**A3**: No. net-NTLMv2 is a challenge-response, not an NTLM hash, so it can't be used for PtH — only relay or cracking. Don't confuse the two hash types and waste time.
**Q4**: Relay targets all enforce signing, and the hash won't crack either?
**A4**: Pivot to expanding the poisoning surface: mitm6 to hijack DHCPv6/WPAD to force more authentication through you, or lure high-privilege accounts to access your UNC path (document/email watering hole). Switch to an entry point that can capture a "higher-value hash."

### Relay landing point selection: LDAP / SMB / HTTP-ADCS
**Q1**: I have a forced authentication to relay — how do I choose the optimal landing point?
**A1**: Rank by payoff: relay to ADCS-HTTP to get a certificate (highest payoff, weakest verification) > relay to LDAP to configure RBCD/add DCSync rights (requires LDAP without enforced signing) > relay to SMB for lateral execution (requires target unsigned). Criterion: choose the landing point with "weakest verification and highest payoff."
**Q2**: The coerced account is the DC$ machine account — is LDAP or ADCS better?
**A2**: DC$ has high privileges; relay to ADCS to directly get the DC certificate = own the domain; relay to LDAP can configure RBCD for any object. If ADCS is reachable, prefer ADCS — the chain is shorter.
**Q3**: Landing on SMB, can I directly grab LSASS?
**A3**: Yes, but the target must be unsigned and the relayed identity must be a local admin on the target — a machine account usually isn't a local admin on other machines, so relay-to-SMB execution is often limited; it's better suited to relaying a user admin's credentials.
**Q4**: All high-value landing points unreachable/blocked?
**A4**: Pivot to degraded landing points + combinations: relay to LDAP read-only can still dump domain-wide info to pave the way for the next step, or relay to MSSQL/other integrated-auth services. If you can't get "one step to domain," first get "information and foothold."

### RBCD (Resource-Based Constrained Delegation) takeover decision
**Q1**: I got write access to a host object via relay or write permission and want to take it over — use RBCD?
**A1**: Yes. Write the SID of a machine account I control into the target host object's msDS-AllowedToActOnBehalfOfOtherIdentity, then use that machine account to do S4U2self+S4U2proxy to forge a ticket for any user (e.g. administrator) to the target service. Criterion: being able to issue a ticket granting admin access to the target's CIFS/HOST = takeover.
**Q2**: I need a "machine account under my control" — where does it come from?
**A2**: If the machine account quota > 0, create one yourself; otherwise use the machine account hash of an already-compromised host. This is a mandatory prerequisite for RBCD.
**Q3**: Quota is 0 and no existing machine account?
**A3**: Pivot to the shadow credentials route (write msDS-KeyCredentialLink to directly PKINIT as the target identity); it doesn't need an extra machine account, only write access to the target. It's another leg of the same "have write access → takeover."
**Q4**: RBCD configured but S4U ticket exchange fails?
**A4**: Common pitfalls: the target account is marked sensitive/not delegatable (Protected Users, "account is sensitive") causing S4U2self to not return a forwardable ticket. Pivot to choosing another unprotected target service, or switch to the certificate/PtH route to bypass delegation restrictions.

### Determining "is this really a DC" to avoid hitting the wrong target
**Q1**: I want to hit a DC-specific vulnerability — how do I confirm target X is really a DC and not an ordinary member machine?
**A1**: Cross-check multiple signals: 88 (Kerberos) + 389/636 (LDAP) + 445 + SRV records (_ldap._tcp.dc._msdcs) + netbios domain role all open simultaneously. Criterion: looking only at 445 causes misjudgment; only when Kerberos+LDAP+DNS SRV are all present is it a DC.
**Q2**: What happens if I hit a member machine by mistake?
**A2**: Zerologon zeroing an ordinary member machine account has no DCSync value (member machines have no replication rights), leaves traces for nothing, and may crash that machine. noPac/DCSync types must target a DC.
**Q3**: The DC is hidden behind NAT/multiple subnets and hard to identify?
**A3**: Read the DC list from the configuration partition in LDAP/DNS (nTDSDSA objects), read SYSVOL references, and get the authoritative DC list rather than guessing by ports.
**Q4**: Completely unable to confirm which machine is the DC?
**A4**: Pivot to passive: wait for in-domain hosts to expose themselves — capture Kerberos traffic and see which IP the TGT requests go to; that's the DC. Use traffic instead of active probing.

### Choosing between the Kerberos surface vs the NTLM surface
**Q1**: The target domain has NTLM largely disabled/restricted — how do I still attack unauthenticated?
**A1**: Switch to the Kerberos surface: noPac, Certifried, Kerberoast, AS-REP roast, delegation abuse are all Kerberos-based and unaffected by NTLM being disabled. Criterion: when the environment disables NTLM, relay/PtH types are all dead, but Kerberos types remain.
**Q2**: Conversely, what if Kerberos is heavily hardened (AES-only, widespread Protected Users)?
**A2**: Go back to the NTLM relay surface (if NTLM is still on) or the certificate surface. The hardening of the two major authentication protocols is often not synchronized — one surface is always weaker.
**Q3**: How do I quickly judge which surface is weaker?
**A3**: Look at policy traces: lots of Protected Users/AES-only = strong Kerberos hardening; SMB/LDAP signing not enforced = weak NTLM surface. Use reconnaissance conclusions to choose the attack surface — don't butt heads against both.
**Q4**: Both surfaces are hard?
**A4**: Pivot to the configuration/human dimension: misconfigured ACLs (BloodHound to find the shortest path), GPO abuse, weak service account passwords, scattered cleartext credentials. Heavily hardened domains often fall to configuration oversights rather than protocol vulnerabilities.

### WebDAV triggering HTTP relay scenarios
**Q1**: I want to relay to ADCS-HTTP, but the coerced authentication is SMB (445) — can it be turned into HTTP?
**A1**: If the target machine has the WebClient (WebDAV) service enabled, you can induce it to initiate HTTP authentication instead of SMB, thereby relaying to an HTTP endpoint. Criterion: the target has WebDAV on (probe with PROPFIND or look for signs beyond 445).
**Q2**: How do I get the target to start WebClient?
**A2**: WebClient often starts on demand; you can use searchConnector/library files, or have the target access a WebDAV UNC path to trigger loading, then coerce.
**Q3**: The target doesn't have WebClient installed/disabled at all?
**A3**: Pivot to a coerce that natively goes over HTTP, or accept that you can only relay SMB → give up ADCS-HTTP and relay to LDAP instead. Don't waste effort on a channel you can't trigger.
**Q4**: WebDAV relay also fails and everything is stuck?
**A4**: Go back to the orthogonal dimension of coerce protocol selection: switch the coerced host (find one with WebClient on), or switch to a higher-privilege coerce target to boost relay payoff.

### Zerologon's alert characteristics and EDR countermeasures
**Q1**: The target has SOC/EDR and I still want to hit Zerologon — where's the risk?
**A1**: The loudest alert is a large number of Netlogon authentication failures in a short time (on average about 256 attempts to hit all-zeros success), triggering a 4776/5805 storm and anomaly detection. Criterion: a high authentication failure rate is a clear IOC.
**Q2**: Can the number of attempts be reduced?
**A2**: The number of attempts is determined by probability and hard to compress. What you can do is choose a low-monitoring time window and control concurrency. But Zerologon is inherently poor at stealth; if the SOC is mature, this route has low cost-effectiveness.
**Q3**: What other traces are there in the zeroing + restore process?
**A3**: Machine account password change events (4742), DCSync directory replication events (4662 with replication GUID). These are high-fidelity detection points that a mature blue team will watch.
**Q4**: After judging "too noisy to hit," where to pivot?
**A4**: Pivot to stealthy Kerberos-surface routes: noPac/certificates/delegation abuse generate logs closer to normal business, with a low signal-to-noise ratio. When stealth is the priority, trade Zerologon for low-alert vulnerabilities.

### After hitting the DC: choosing a persistence method
**Q1**: Already obtained domain-controller-level privileges from an unauthenticated vulnerability — how do I establish persistence?
**A1**: Layer it: short-term use DA credentials/DC$ for direct operations; mid-term grab krbtgt for a golden ticket (offline issuance of arbitrary tickets); long-term consider DCShadow, ADCS backdoor certificates (steal the CA private key to sign long-lived certificates for any user). Criterion: the golden ticket relies on krbtgt not rotating; the CA backdoor is more persistent.
**Q2**: Golden ticket vs CA private key backdoor — which is stealthier?
**A2**: The CA private key backdoor is stealthier and more rotation-resistant — even if krbtgt is changed twice, the stolen CA private key can still sign legitimate certificates for authentication. The golden ticket becomes invalid after krbtgt is rotated twice.
**Q3**: Should I touch krbtgt itself?
**A3**: Grabbing the hash for a golden ticket is fine, but don't reset krbtgt (it disrupts domain-wide Kerberos, causes a huge commotion, and is a defender's cleanup action — the attacker shouldn't trigger it).
**Q4**: Persistence gets cleaned (krbtgt rotated, certificates revoked) — what then?
**A4**: Pivot to multi-point redundancy: footholds pre-planted on non-DC assets, backup low-profile service accounts, ACL backdoors (give an inconspicuous account DCSync rights). When a single persistence is pulled, rely on redundancy to get back in.
### Emergency Response for DC Service Outage Caused by Unauthenticated Vulnerabilities
**Q1**: During Zerologon/coerce, the DC shows anomalies (replication errors, authentication flapping). How do I judge severity?
**A1**: First check reversibility: machine account password mismatch (recoverable) vs. service crash/BSOD (irreversible). Criterion: able to rebuild password consistency = controllable; LSASS/service crash = incident already caused.
**Q2**: Found it's a replication break caused by password mismatch?
**A2**: Immediately perform restoration (write the DC$ password in AD back to match local), replication usually self-heals. This is exactly why you must prepare a restore script before execution.
**Q3**: What if it's already an irreversible crash?
**A3**: Stop all further damage, assess the blast radius, retain obtained credentials, continue the objective via other healthy DCs — don't try to "hit it again to fix it," which only expands the incident.
**Q4**: Does the authorization scope allow me to continue?
**A4**: Shift to the compliance judgment dimension: if unplanned downtime is caused, notify the client contact/pause promptly per red team rules of engagement — this itself is part of professional red team decision-making, not a purely technical pivot.

### Special Judgment for RODC (Read-Only Domain Controller) Scenarios
**Q1**: The DC I found is an RODC (read-only domain controller). Do unauthenticated vulnerabilities still apply?
**A1**: Very different. An RODC doesn't hold all passwords (only caches allowed accounts), and replication is one-way, so DCSync can't get full domain secrets. Criterion: once confirmed it's an RODC, don't expect to one-shot it like a writable DC.
**Q2**: How do I identify an RODC?
**A2**: Check whether its machine account is in the Enterprise/Domain Controllers special group, read msDS-Reveal-related attributes, and whether krbtgt is the RODC-specific krbtgt_<id>.
**Q3**: What can I get from taking down an RODC?
**A3**: You can get cached account credentials (see the password replication policy allow list), often including users/machines of the local site — usable as a lateral pivot, but not equal to the whole domain.
**Q4**: RODC value is limited, where do I pivot?
**A4**: Pivot to writable DCs: use RODC-cached credentials for lateral movement, or find the RODC's admin delegation chain leading to a writable DC. The RODC is a relay to the real DC, not the endpoint.

### Machine Account Quota: The Hidden Gate for noPac/RBCD
**Q1**: I plan to use noPac or RBCD. How do I first confirm the key prerequisites?
**A1**: Check ms-DS-MachineAccountQuota (read the domain root attribute via LDAP). Default is 10 but often changed to 0 by security baselines. Criterion: >0 and a normal account available = can self-create machine accounts; =0 = this leg is broken, need to find an existing machine account.
**Q2**: Quota >0 but my account creation is rejected?
**A2**: There may be additional ACL restrictions or the per-user limit is reached. Create under a different domain account identity, or check whether the OU level forbids it.
**Q3**: Quota =0 but I must have a machine account identity?
**A3**: Pivot to obtaining existing machine account credentials: relay a machine account, compromise a host and export its machine account hash, or coerce then relay. Bypass the "create new" restriction.
**Q4**: Can't get any machine account identity at all?
**A4**: Pivot to pure user-identity routes: certificate ESC1 (user template allows specifying SAN), Kerberoast, ACL abuse. Abandon all chains that depend on machine accounts.

### Unauthenticated but Network Unreachable: Pivoting Around Segmentation
**Q1**: The vulnerability fully applies (unpatched), but my 445/135/389 to the DC is blocked by firewall/segmentation. What do I do?
**A1**: The prerequisite of unauthenticated vulnerabilities is network reachability. First confirm which layer blocks it — ACL, VLAN isolation, or host firewall. Criterion: find an intermediate host that "can reach the DC" as a pivot.
**Q2**: How do I find a pivot that can directly reach the DC?
**A2**: From compromised hosts, look at their routes/neighbors and scan which subnets can reach the DC's key ports. Business servers and management jump hosts usually have a path to the DC.
**Q3**: Once I have the pivot, how do I attack?
**A3**: Set up port forwarding/SOCKS proxy on the pivot, and route the unauthenticated vulnerability tool's traffic through the proxy to the DC. Essentially moving "me" to a position where I can attack.
**Q4**: No host at all can reach the DC (strict segmentation)?
**A4**: Pivot to credential theft rather than directly hitting the DC: harvest credentials in the business zone, phish admins, dig service account passwords out of scripts, obtain credentials that can "legitimately log in" to the DC, and use credentials to cross segmentation (if authentication traffic is allowed), rather than using the vulnerability to punch through the wall.

### Overall Priority Ranking of Unauthenticated Privilege Escalation (Gain/Risk/Stealth)
**Q1**: I may have multiple unauthenticated routes available at once. How do I prioritize?
**A1**: Score on three dimensions: certainty of success, damage risk, alert intensity. General order: certificate chains (ESC8/ESC1, zero damage, stealthy) > noPac/shadow creds (zero damage, moderate traces) > relay-to-LDAP/SMB > Zerologon (high damage, high alert, consider last). Criterion: for equal gain, choose the least damaging and quietest.
**Q2**: Does it change for competitions/exercises with tight time and downtime allowed?
**A2**: Yes. When downtime is allowed and speed is sought, "one-shot kill" types like Zerologon/EternalBlue move up — trading risk for speed. Priority adjusts dynamically with the objective (stealth vs. speed).
**Q3**: How do I rank when I'm unsure which will work?
**A3**: Do low-cost probing first (certificate template enumeration, quota query, signing probe, Zerologon tester), and use the probe results to put the "likely to work" ones first — don't go by subjective preference.
**Q4**: All the top-ranked ones failed?
**A4**: Try downgrading one by one in the pre-arranged order; each failure updates your understanding of the environment (why it failed → where the hardening is). If all unauthenticated vulnerabilities are finally sealed off, pivot to the three orthogonal surfaces: credentials/configuration/humans. Maintain the discipline of "when the vulnerability surface is exhausted, switch surfaces."

### Trade-offs of MS17-010 on a DC
**Q1**: An old DC is suspected unpatched for MS17-010. Isn't EternalBlue to get SYSTEM more convenient?
**A1**: It can skip the complex AD-layer chain, but EternalBlue has BSOD risk on a DC and is a memory-corruption type with poor stability. Criterion: only use it when downtime is authorized, the target is an old DC, and other routes are all hard; otherwise prefer lossless AD logic vulnerabilities.
**Q2**: After successfully getting SYSTEM, is the effect the same as Zerologon?
**A2**: Getting SYSTEM on a DC is equivalent to local rights to export NTDS.dit/DCSync, with a similar effect of controlling the domain, but obtained more "brutally" and more likely to crash services.
**Q3**: Halfway through, the target BSODs?
**A3**: A memory-corruption exploit crash usually can't be soft-recovered; record it and cut losses. This is also why modern red teams prioritize logic vulnerabilities over memory vulnerabilities against critical assets.
**Q4**: The patch is actually applied and EternalBlue doesn't work?
**A4**: Pivot to the AD logic surface (Zerologon/noPac/certificates); they don't depend on SMB memory vulnerabilities, have an independent patch line, and carry no BSOD risk. If the old vulnerability doesn't work, return to the mainstream unauthenticated chains.

### Timing Traps from net-NTLM to Foothold
**Q1**: Relay needs "real-time online authentication," but the authentication I captured is one-shot. How do I ensure the link is ready at the moment of relay?
**A1**: Set up the relay server and designate the landing point first, then trigger coerce/poisoning so authentication is "forwarded upon arrival." Criterion: aim the gun before drawing the flow; reverse the order and the authentication is wasted.
**Q2**: Coerce can only trigger once, and that relay attempt failed?
**A2**: Most coerce can be re-triggered (resend the RPC call); on failure, fix the landing point and re-hit. But control frequency to avoid alerts.
**Q3**: Relay succeeds but the landing-point operation (adding RBCD/requesting cert) times out?
**A3**: Shorten the post-relay action chain: pre-stage the LDAP modification/certificate request to execute, and complete it in one shot as soon as the relay is established — don't make on-the-fly decisions inside the session and waste time.
**Q4**: Repeated relays all fail at the last step?
**A4**: Pivot to changing the landing point or identity (the aforementioned relay landing-point decision), or switch entirely to a non-relay Kerberos route. When the same chain fails repeatedly, jump out rather than obsessing over timing.

### Minimalist Backdoor via DCSync Rights
**Q1**: Already own the domain; want to leave a low-profile backdoor without a Golden Ticket. How?
**A1**: Grant an inconspicuous normal account the two ACEs DS-Replication-Get-Changes/-All individually (no group membership change, no DA added). Criterion: that account can then DCSync all domain hashes at any time, yet sits in no high-privilege group — extremely stealthy.
**Q2**: How is this stealthier than adding to the DA group?
**A2**: Blue teams often audit privileged group membership changes but rarely audit object-level ACLs. An isolated replication ACE is hard to discover in routine checks.
**Q3**: Will it be found by ACL auditing?
**A3**: A mature blue team using BloodHound/ACL sweeps will find it. Optionally use more obscure equivalent rights (e.g. GenericAll on specific objects) to spread traces — don't use only one fixed pattern.
**Q4**: The backdoor ACE got cleaned up?
**A4**: Pivot to multi-mechanism redundancy: also leave a CA backdoor certificate and a non-DC foothold. When a single ACL backdoor is pulled, return via orthogonal persistence mechanisms.

### Pivoting to Credential Spraying After All Unauthenticated Vulnerabilities Fail
**Q1**: All unauthenticated/low-auth vulnerabilities are walled off; I can only return to the credential layer. How do I start most reliably?
**A1**: First read the domain password policy (lockout threshold, observation window), then design the spray: try one or two high-frequency weak passwords against all users once each, strictly below the lockout threshold. Criterion: better slow than locking accounts (lockout = exposure + losing the target).
**Q2**: Which passwords to spray?
**A2**: Combine seasonal/company-name/default-password patterns + password patterns cracked from AS-REP/Kerberoast. Use environment-relevant words rather than generic large dictionaries.
**Q3**: After spraying into a low-privilege account, how do I amplify?
**A3**: With any domain account, many of the earlier unauthenticated vulnerabilities that "need a low-privilege prerequisite" become usable again (ESC1, Kerberoast, noPac). One weak password can reopen the entire vulnerability chain.
**Q4**: Spraying also fully fails (strict policy, no weak passwords)?
**A4**: Pivot to the final orthogonal surfaces of humans and configuration: phish for an initial session, dig plaintext credentials out of shares/code repos/backups, find misconfigured services. When protocols and passwords are both hard, the breakthrough is often in people and operational negligence.

### AS-REP Roasting: Unauthenticated Capture of Crackable Hashes
**Q1**: I have a username list but no passwords, and want to get offline-crackable hashes without sending authentication. How?
**A1**: AS-REP roasting: request AS-REPs for these users from the KDC; for any account with "Kerberos pre-authentication not required" (DONT_REQ_PREAUTH) set, the KDC directly returns a ticket block encrypted with its password, crackable offline. Criterion: can be initiated without any password, needing only usernames and network reachability to port 88.
**Q2**: How do I know which accounts have pre-auth disabled?
**A2**: If you already have a low-privilege account, query the userAccountControl bit via LDAP; with no credentials at all, blind-try AS-REP with the username list — those that return an encrypted block are targets. Criterion: ticket returned = roastable.
**Q3**: Roasted a hash but can't crack it?
**A3**: Means the password is strong. Don't obsess over compute; prioritize cracking suspected weak passwords (service accounts, old accounts), or use environment wordlists for targeted cracking. If it won't crack, treat it as intel (the account exists) and continue other routes.
**Q4**: Not a single roastable account?
**A4**: Pivot to Kerberoast (requires any domain account, targets SPN service accounts) or LLMNR poisoning. AS-REP roast is the "unauthenticated" version, Kerberoast is the "low-auth" version; if the former has no luck, first find a way to get the first credential then go the latter.

### mitm6: IPv6/WPAD Hijacking to Force Authentication
**Q1**: Broadcast poisoning catches nothing and the network is fairly clean. Is there a more active unauthenticated hijack?
**A1**: mitm6: most Windows prioritize IPv6 by default and auto-send DHCPv6 requests, yet often there's no IPv6 network. Impersonate a DHCPv6 server to set yourself as the victim's DNS, then combine with WPAD hijacking to force its HTTP/SMB authentication to me, capturing net-NTLM or relaying directly. Criterion: intranet has IPv6 enabled (default mostly yes) and no legitimate DHCPv6 = hijackable.
**Q2**: After hijacking authentication, where is relaying most valuable?
**A2**: Relay to LDAP to configure RBCD on the victim machine object, or relay high-privilege user authentication. mitm6 often lures admin authentication on workstations — high value.
**Q3**: Will the blast radius be too large (whole-network DNS hijacked)?
**A3**: Yes, mitm6 is noisy and may affect normal resolution — a "loud" technique. When authorization/stealth requirements are high, limit targets or use briefly; don't leave it running long.
**Q4**: The target disabled IPv6 or WPAD?
**A4**: Fall back to Layer-2 broadcast poisoning (LLMNR/NBNS/mDNS), or inductive coerce (document watering hole, UNC paths). If the IPv6 surface is sealed, retreat to the traditional name-resolution poisoning surface.

### ADCS ESC1: Privilege Escalation via User-Controllable SAN Template
**Q1**: I have a low-privilege domain account + ADCS, but no coerce/ESC8 conditions. Is there still hope on the certificate surface?
**A1**: Enumerate certificate templates for ESC1: the template allows the requester to specify a custom SAN (ENROLLEE_SUPPLIES_SUBJECT), grants low-privilege users enrollment rights, and the EKU includes client authentication. If it hits, use the low-privilege account to request a certificate with the SAN filled as Domain Admin, then PKINIT-authenticate as DA. Criterion: finding "an enrollable template that allows arbitrary SAN" = direct privilege escalation.
**Q2**: How do I efficiently find vulnerable templates?
**A2**: Use certificate enumeration tools (Certify/certipy find) to list all templates' enrollment rights, SAN flags, and EKUs, automatically flagging ESC1~ESC8. Don't flip through manually.
**Q3**: The template exists but my account has no enrollment right?
**A3**: Switch to an identity with enrollment rights (other accounts obtained via spraying/roasting), or check whether ESC2/ESC3 (other misconfigurations) are usable. There are often multiple misconfigured templates on the same CA.
**Q4**: All templates are rigorously configured with no ESCx?
**A4**: Pivot outside the certificate surface: noPac, relay, delegation abuse. When ADCS configuration is clean, the escalation opening is on the Kerberos or ACL surface — don't waste time repeatedly enumerating the certificate surface.
### After Getting DC: Choosing How to Export Domain Secrets
**Q1**: Already have SYSTEM on the DC or DCSync rights — which method to use to dump all domain hashes?
**A1**: Pick one of three: remote DCSync (secretsdump over the replication protocol, no files land on disk, cleanest) > shadow copy NTDS.dit + SYSTEM hive parsed offline (requires operating on the DC, moderate noise) > ntdsutil/vssadmin snapshot (leaves system events). Criterion: if you can DCSync remotely, don't land files on the DC.
**Q2**: Why prefer DCSync?
**A2**: No need to log on to the DC, no files written to disk, no shadow copy/snapshot-type events triggered — only directory replication logs (4662) are generated. Minimal footprint and can be launched from any reachable host.
**Q3**: DCSync getting flagged by EDR/traffic detection?
**A3**: Switch to "grab once and leave": sync only high-value targets (krbtgt + a few DAs) instead of the entire database, reducing the volume of replication events; or do it during a maintenance window. Don't pull the whole domain at once and trigger large-scale replication alerts.
**Q4**: Replication protocol is restricted and DCSync won't work?
**A4**: Switch to local extraction: dump LSASS on the DC (to capture active session credentials) or directly shadow copy NTDS.dit. If the remote replication surface is blocked, fall back to the host's local memory/file surface.

### The coerce trigger family: patch one, switch to another
**Q1**: My relay chain depends on forced authentication, but the commonly used coerce has been patched — do I have to abandon the whole chain?
**A1**: No. Forced authentication is a vulnerability family hitting different RPC interfaces: PrinterBug (MS-RPRN/spooler), PetitPotam (MS-EFSRPC), DFSCoerce (MS-DFSNM), ShadowCoerce (MS-FSRVP), and other RPC coerce methods. Criterion: a patch usually closes only one interface; a coerce on another interface will most likely still trigger.
**Q2**: How do I quickly find the one that still works?
**A2**: Use a comprehensive coerce tool (something like coercer) to probe each RPC method one by one for which one makes the target call back. Try them in bulk; use whichever hits.
**Q3**: Target has spooler disabled (a common hardening) so PrinterBug doesn't work?
**A3**: Switch straight to the EFSRPC/DFSNM surface — they don't depend on the print service. Disabled spooler is the most common hardening; don't waste time on it, just move to the next protocol by default.
**Q4**: All coerce interfaces are patched/disabled?
**A4**: Switch to "induced" authentication (rather than forced): UNC path watering holes, malicious documents triggering outbound SMB, luring users/services to access my share. When all forced coerce is sealed off, use social engineering/watering holes to make authentication come to you "voluntarily".

### Applicability boundaries of unauthenticated vulnerabilities under cross-domain/forest trust
**Q1**: I've taken a child domain and want to hit the parent domain/other domains via unauthenticated vulnerabilities — do the same vulnerabilities still work?
**A1**: You must distinguish the "vulnerability's scope". Zerologon/noPac act on a single domain's DC — you must attack the target domain's own DC; getting child domain DA does not automatically equal parent domain DA. Criterion: first confirm which domain the target DC belongs to; the vulnerability only takes effect against that domain.
**Q2**: With child domain DA in hand, is the easiest path to the parent domain a vulnerability or trust abuse?
**A2**: Prefer trust abuse over re-running vulnerabilities: from child to parent you can use SID History injection (cross-domain golden/diamond tickets to hit Enterprise Admin), or abuse the intra-forest trust's krbtgt. The trust relationship itself is a by-design lateral surface, cleaner than repeatedly exploiting vulnerabilities.
**Q3**: The trust is one-way or external, and SID filtering is enabled?
**A3**: SID filtering blocks SID History injection. In that case, fall back to directly hitting the target domain's DC with an unauthenticated vulnerability (if its DC is reachable and unpatched), downgrading the cross-domain problem to "redo the single-domain playbook against another domain".
**Q4**: The target domain's DC is unreachable on the network and the trust is filtered?
**A4**: Switch to credential reuse and lateral movement: find service accounts/administrators shared by both domains, and dig through the child domain for credentials that can log on to parent domain resources. When both the trust surface and the vulnerability surface are blocked, break through via "people and credentials reused across domains".
