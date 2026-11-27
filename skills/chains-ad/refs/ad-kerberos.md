# AD Internal Network · Kerberos Attacks: Kerberoast/AS-REP/Delegation

### Land a domain shell first, then decide whether to go Kerberoast or do something else
**Q1**: I have credentials/session for a regular domain user and want to quickly turn the attack surface into "offline crackable hashes". What's the first step?
**A1**: Confirm three things first — (1) whether the clock skew from the DC is ≤5 minutes, (2) whether the credentials in hand can successfully kinit/request a TGT, (3) whether LDAP can read the servicePrincipalName attribute. Only after all three pass should you talk about Kerberoast; otherwise fix the prerequisites first.
**Q2**: Why not just fire off Rubeus/GetUserSPNs and blast away?
**A2**: Because Kerberoast triggers 4769 events, and blindly scanning all SPNs hands the SOC a "complete attacker profile". Filter offline first: exclude machine accounts (passwords are 120-char random), exclude krbtgt, prioritize service accounts (sAMAccountType=805306368 with non-empty SPN).
**Q3**: What if LDAP queries are rate-limited or return very few fields?
**A3**: Pivot to the "anonymous SPN enumeration" fallback path — use a known TGT to directly guess sname and request a TGS (some old domains return KDC_ERR_S_PRINCIPAL_UNKNOWN for unknown SPNs, usable as an existence oracle), or use DNS SRV/SCP records to reverse-infer services.
**Q4**: What if this whole path is walled off (domain has FAST/Kerberos Armoring enabled, or all service accounts use AES256 with strong passwords)?
**A4**: Decisively [orthogonal pivot] — abandon Roast and switch to: (a) AS-REP Roasting to find DONT_REQ_PREAUTH accounts, (b) delegation chain exploitation (unconstrained/constrained/RBCD), (c) ADCS certificate template abuse (ESC1/ESC8), (d) password spraying against OWA/SMB. Offline cracking isn't the only way to monetize.
**Q5**: How do I know the current credentials are "good enough" to enumerate?
**A5**: The criterion is whether `ldapsearch` can reach objects in my own OU with objectClass=user count >0, and can read at least one object with a non-empty servicePrincipalName attribute. If you can't read it, you're locked down by ACLs and need to laterally grab another token first.

### Kerberoast yields a pile of TGS — which to crack first
**Q1**: I have 30+ $krb5tgs$ hashes and limited offline compute. Which to run first?
**A1**: Sorting strategy: (1) encryption type etype=23 (RC4-HMAC) first — cracking speed is dozens of times faster than AES; (2) usernames with business prefixes like svc/sql/backup/iis/web/mssql first — business account password complexity is generally lower than admin accounts; (3) those with pwdLastSet earlier than 3 years ago first — old passwords are more likely weak.
**Q2**: Target domain enforces AES only, so everything I get is etype=17/18, and offline speed drops two orders of magnitude. What now?
**A2**: Shrink the dictionary rather than brute-force through it. Use OSINT + target domain + company abbreviation to generate a small, precise rule-based dictionary (companyname+year+!@#, dept abbreviation+123), don't run the full rockyou. Meanwhile open another line in parallel — don't hang everything on compute.
**Q3**: Ran everything and not a single one cracked — is this path dead?
**A3**: Not necessarily. Check three things: (a) whether the hash format was incorrectly truncated by the tool (Rubeus/impacket output format version differences), (b) whether you missed SPNs indirectly exposed on msDS-AllowedToDelegateTo, (c) whether there are gMSA accounts (if msDS-ManagedPassword is readable, cracking is entirely bypassed).
**Q4**: Confirmed all tried and still zero results — next direction?
**A4**: [Pivot] Pick one of AS-REP + delegation + ADCS. Especially if during enumeration you saw msDS-AllowedToActOnBehalfOfOtherIdentity or the TRUSTED_FOR_DELEGATION flag, jump straight to the delegation route — ROI is far higher than continuing to crack hashes.
**Q5**: Cracked one — it's a "low-privilege service account password". How to escalate?
**A5**: Don't stop at the account itself. Use it to request resources it can access, check which machines' local admin groups it's in, check whether it has GenericWrite/WriteDACL on high-value objects, and whether it's an intermediate hop in some constrained delegation chain. The password itself is a key, not the destination.

### AS-REP Roasting: how to start without an account list
**Q1**: I have no domain account credentials at all, only know the domain name and a DC IP, and want to AS-REP Roast. Where do I get usernames?
**A1**: Three paths in parallel: (1) harvest employee lists from OSINT/company website/LinkedIn, generate candidates in three patterns: firstname.lastname / f.lastname / flastname; (2) SMB null session/RID cycling enumeration (if SMB allows null session); (3) Kerberos username enumeration — send AS-REQ to the KDC; existing returns KDC_ERR_PREAUTH_REQUIRED, non-existing returns KDC_ERR_C_PRINCIPAL_UNKNOWN, usable as an oracle.
**Q2**: Will enumerating 5000 usernames via Kerberos trigger alerts?
**A2**: Yes. Rate must be ≤ 1~2 per second, and spread across source IPs; better to refine the candidate list with OSINT to ≤ 200 first, then hit. Default Rubeus full-speed enumeration will light up the SIEM instantly.
**Q3**: Enumerated a batch of existing usernames, but every AS-REQ returns preauth required — nobody is DONT_REQ_PREAUTH. What now?
**A3**: Expected — usually only single-digit accounts have preauth disabled (common in legacy service accounts). If there are none at all, judge the AS-REP route dead and [pivot] to password spraying: use 2~3 semantic weak-password templates (org name/abbreviation+year+symbol, season+year, "welcome/initial"-type words+digits) to spray everyone, don't crack a single point (would lock accounts). Generate specific values on the fly per target context, don't hardcode.
**Q4**: Got a $krb5asrep$ hash, offline cracking keeps failing — does that mean the password is just strong?
**A4**: Not necessarily. Check (a) whether the encryption type is AES (some tools default to requesting RC4; you can explicitly specify etype=23 to make the KDC return an RC4 version, provided policy allows), (b) whether the username case and realm uppercase match those in the hash (some crackers are sensitive to this).
**Q5**: This path is completely dead — next orthogonal direction?
**A5**: [Pivot] Under credential-less conditions, what remains on the Kerberos side: (1) printer spooler bug + unconstrained delegation machine capturing TGT, (2) NTLM relay (PetitPotam / Coerce → LDAP/ADCS/SMB), (3) CVE-level (Zerologon/PrintNightmare/samAccountName), (4) try anonymous LDAP. Don't stubbornly grind on AS-REP.

### Unconstrained delegation: how to monetize once identified
**Q1**: LDAP enumeration finds a server whose userAccountControl contains TRUSTED_FOR_DELEGATION (unconstrained delegation). Next step?
**A1**: The goal isn't "exploit this machine" but "coerce a high-privilege account to authenticate to it, so its TGT lands in its LSASS". Prerequisite: I need local admin on this machine (to dump memory) or be able to run as SYSTEM. So the first step is solving "getting onto this machine".
**Q2**: Already admin on this machine — how to coerce the DC or DA to authenticate over?
**A2**: The classic is the Spooler bug (SpoolSample/PrinterBug) to make the target machine account call back; PetitPotam/DFSCoerce/ShadowCoerce can also force machine authentication. After triggering, wait for the TGT in local memory.
**Q3**: Triggered but no TGT in memory, only TGS. What now?
**A3**: This means the coerced object went via S4U or is already constrained by delegation, or the local Kerberos SSPI didn't cache a TGT (only forwardable ones get cached). Check (a) whether the trigger target actually resolves to this machine, (b) whether the target SPN points to this machine, (c) whether the target account is marked "sensitive, cannot be delegated" (Protected Users group or NOT_DELEGATED flag).
**Q4**: Target DA is in Protected Users or has the NOT_DELEGATED flag, so no forwardable TGT obtainable. What now?
**A4**: [Pivot] Change target — it doesn't have to be DA. Find accounts with DCSync rights but not in Protected Users (Exchange, backup service, legacy ops accounts); or [orthogonal pivot] to RBCD/ADCS ESC routes.
**Q5**: How do I distinguish an "unconstrained delegation machine" from one that "looks like it but is actually an RODC"?
**A5**: RODCs also have similar flags but can't issue useful TGTs. Criteria: (a) whether primaryGroupID is 521 (RODC), (b) whether msDS-RevealOnDemandGroup / msDS-NeverRevealGroup is non-empty — if so it's an RODC, don't waste time.

### Constrained delegation S4U: after getting a low-privilege service account
**Q1**: I have a service account's password/hash, and its msDS-AllowedToDelegateTo points to CIFS/DC01.domain. What can I do?
**A1**: This is the [constrained delegation + Protocol Transition] monetization window. Use S4U2Self to request a ticket to itself as any username (e.g. Administrator), then S4U2Proxy to exchange for a TGS to CIFS/DC01. Prerequisite is that the account has the TRUSTED_TO_AUTH_FOR_DELEGATION (T2A4D) flag; otherwise S4U2Self can't get a forwardable ticket.
**Q2**: Without the T2A4D flag, S4U2Self gets a non-forwardable ticket and S4U2Proxy reports KRB_AP_ERR_BADMATCH. What now?
**A2**: Use CVE-2020-17049 (Bronze Bit) — manually flip the forwardable bit in the S4U2Proxy request; an unpatched KDC will accept it. If the domain is unpatched it works; if patched, take another route.
**Q3**: Patch applied, and the target user is in Protected Users, so S4U2Self is directly rejected. What now?
**A3**: [Pivot] to RBCD or find a delegation chain. Delegation can cascade: if A can delegate to B's CIFS, and a service account running on B can delegate to the DC, chain them together. Use BloodHound's CanRDP/AllowedToDelegate edges to find chains.
**Q4**: The SPN in msDS-AllowedToDelegateTo is http/xxx rather than cifs/xxx — can I turn it into file access?
**A4**: Strictly speaking the SPN type isn't validated (the client follows the requested SPN), but the KDC on patched versions validates sname matching. You can try sname substitution (Rubeus /altservice), swapping http for cifs/host/ldap; older KDCs allow it.
**Q5**: This chain is completely impassable — next direction?
**A5**: [Pivot] Reverse-infer from the SPN — since this service account has delegation rights, it's also very likely the owner of high-value assets; directly find which objects it has GenericWrite/WriteDACL on, and you may be able to directly modify someone else's msDS-AllowedToActOnBehalfOfOtherIdentity to do RBCD.

### Resource-based constrained delegation RBCD: when is it the optimal solution
**Q1**: I have an account that can do GenericWrite/GenericAll/WriteProperty on some target machine object. Why prioritize RBCD?
**A1**: Because RBCD is configured on the "victim side" and can be changed without DA rights. Write msDS-AllowedToActOnBehalfOfOtherIdentity so that a "SPN-bearing account" I control can access the target as any user.
**Q2**: I don't have an "SPN-bearing account" — how to create one?
**A2**: The default domain policy allows regular users to create 10 machine accounts (ms-DS-MachineAccountQuota=10). Use impacket's addcomputer.py to create a machine account; machine accounts come with an SPN and are directly usable. If quota is set to 0, find an existing service account whose password I can change to stand in.
**Q3**: MachineAccountQuota is already 0, and I have no controllable SPN account. What now?
**A3**: Check whether the account I control has an SPN on itself (you can add an SPN to yourself, requires ValidatedWrite/servicePrincipalName permission); if not, [pivot] to shadow credentials (msDS-KeyCredentialLink) + PKINIT, obtaining the target hash without relying on RBCD.
**Q4**: After writing msDS-AllowedToActOnBehalfOfOtherIdentity, S4U reports KRB_AP_ERR_MODIFIED. What now?
**A4**: Common causes: (a) the target machine cached the old delegation config — wait for the KDC ticket cache to expire or wait 15 minutes, (b) I used the wrong KDC (should point to the target domain's DC), (c) clock skew. Rule them out one by one; don't assume the route is wrong.
**Q5**: The target is a DC — can I do RBCD against a DC?
**A5**: Technically yes (if I have write rights on the DC object), but usually the DC's ACL is strictly guarded. If you really do, S4U directly to the DC's cifs/ldap, then DCSync and done. This is a "one-shot kill" level opportunity — don't waste it.
**Q6**: What if none work?
**A6**: [Orthogonal pivot] shadow credentials (abusing msDS-KeyCredentialLink) only needs GenericWrite on the target object, and directly swaps out the NT hash — cleaner and quieter than RBCD.
### Kerberos clock skew rejected by KRB_AP_ERR_SKEW
**Q1**: When requesting a TGT I keep getting "clock skew too great" — my attack box is 8 minutes off from the DC. What do I do?
**A1**: Kerberos tolerates ±5 minutes by default. Sync to DC time with `rdate`/`ntpdate`/`net time \\dc`. Don't use public NTP — it may not match the target domain's time (the domain may deliberately skew or use internal NTP).
**Q2**: I don't have permission to change the local clock (container/sandbox). What do I do?
**A2**: Use a tool like faketime to fake time at the process level, or modify the tool to use the DC's timestamp at the protocol layer (impacket supports -k but still relies on system time). The easiest is to sync the attack box's time to the DC.
**Q3**: After syncing to the DC it still reports skew — is this defense detection?
**A3**: Check (a) timezone — Kerberos uses UTC but the tool may apply a local offset; (b) whether you're hitting the wrong KDC (e.g. a cross-domain DC); (c) whether the DC itself is a VM with drifted time (rare but real).
**Q4**: What if I can't fix the clock?
**A4**: 【Pivot】Go the NTLM route — NTLM is insensitive to clock; or find a relay host already in the domain with correct time and run the Kerberos interaction there.

### How to actually use a TGT/TGS once you have it
**Q1**: I have a .ccache or .kirbi ticket and want to run impacket with it on a Linux attack box. How?
**A1**: `export KRB5CCNAME=/path/to/ticket.ccache`, then add `-k -no-pass` to all impacket scripts, specify the target DC with `-dc-ip`, and add FQDN resolution for the target machine and DC in /etc/hosts (Kerberos strictly follows SPN; direct IP connections will fail).
**Q2**: What tool converts kirbi to ccache?
**A2**: impacket's ticketConverter.py, or Rubeus with /ptt to inject directly into the current session. Note kirbi is little-endian ASN.1 — don't hand-edit it.
**Q3**: I injected the ticket but `klist` shows empty. What do I do?
**A3**: Check (a) whether KRB5CCNAME points to the right place (some systems default to /tmp/krb5cc_UID), (b) whether the permission bits are 600, (c) whether the ccache format is FILE: (some systems default to KEYRING:).
**Q4**: Target SMB reports KDC_ERR_S_PRINCIPAL_UNKNOWN, but the ticket is fine?
**A4**: SPN mismatch. The sname used when requesting the ticket must match the SPN used when accessing (cifs/hostname.fqdn, not cifs/IP). Switch to FQDN with casing matching the SPN registration.
**Q5**: Everything is protocol-layer errors — is the environment just not supported?
**A5**: 【Pivot】Give up on Kerberos landing and use PtH/NTLM. Kerberos purity is self-inflicted; if the scenario allows NTLM, use NTLM — don't force it just for purity.

### Silver Ticket: one-step-to-heaven once you have a service account hash
**Q1**: I cracked an MSSQL service account's NT hash — what can I do with it directly?
**A1**: Forge a Silver Ticket to access the service corresponding to that SPN directly, bypassing the KDC, generating no 4768/4769 events (only 4624 on the target machine). Suited to "low-profile, single-point, deep data mining" scenarios.
**Q2**: Silver Ticket access to CIFS errors out — is the hash wrong?
**A2**: Check (a) whether this account actually registered a cifs/ SPN (rather than mssql/) — Silver Tickets are forged per-SPN, so a wrong SPN won't work; (b) whether the domain SID is correct; (c) whether the service account has AES enabled — if so, use the aes256 key rather than the NT hash.
**Q3**: The target has PAC signature validation enabled (KB5008380/CVE-2022-37967) — can Silver Tickets still be used?
**A3**: After the patch, PAC full signatures and extended KDC signatures require the krbtgt key, so a Silver Ticket forged from just a service account hash will be rejected. 【Pivot】Use a real TGS (obtained via overpass-the-hash through the normal KDC) or switch to a Golden Ticket.
**Q4**: Then what else is this hash good for?
**A4**: At minimum, overpass-the-hash to request a real TGS and move laterally to machines where this account is local admin; it may also be the key to unlocking a pile of GPP passwords or legacy app connection strings. Don't treat the hash as just Silver Ticket material.

### When to forge a Golden Ticket and when not to
**Q1**: I have the krbtgt hash — forge a Golden Ticket and roam the whole domain now?
**A1**: Calm down first. Golden Tickets are extremely conspicuous (default 10-year validity, PAC groups all stuffed, TGT using uncommon etypes), and modern EDR/SIEM have dedicated rules. Before forging: (a) confirm the target domain doesn't enforce the PAC validation patch, (b) set a reasonable validity (hours to days), (c) match encryption type and username to real KDC output.
**Q2**: Forged one but it doesn't work — reports KRB_AP_ERR_MODIFIED. What do I do?
**A2**: 90% it's a wrong domain SID, wrong krbtgt version (kvno), or the krbtgt password has already been rotated once (hash invalidated). Verify the SID using the domain portion of `whoami /user`, and read the kvno from the DC with mimikatz.
**Q3**: Kicked out within 5 minutes of forging the Golden Ticket. What do I do?
**A3**: That indicates real-time monitoring (possibly discriminating based on TGS requests in 4769 whose source is a forged TGT). 【Pivot】Use Silver more and Golden less, or go DCSync + Skeleton Key, or simply use the krbtgt hash to quietly forge a stealthier Diamond/Sapphire Ticket (forging only necessary fields, copying the PAC from a real TGT).
**Q4**: When is a Golden Ticket the optimal choice?
**A4**: One-shot tasks (the "capture the flag" phase of a competition/exercise), cross-domain roaming requiring impersonation of arbitrary users, or a window where krbtgt is obtained but the other side will reboot the domain tomorrow. Regular red team engagements favor the Silver + DCSync combo for stealthier persistence.

### DCSync permission criteria
**Q1**: BloodHound says an account has GetChanges + GetChangesAll — should I DCSync immediately?
**A1**: Yes, but weigh cost vs. benefit first. DCSync generates 4662 events on the DC (with the DS-Replication-Get-Changes GUID), and defender rules are standard. To DCSync you need a channel to pull data from the DC to the attack box — confirm the channel can pass the firewall first.
**Q2**: The channel is blocked (DC egress filtered). What do I do?
**A2**: Land impacket-secretsdump on an in-domain machine, pull the DIT to a relay host, then retrieve it. Or sync only a single user (secretsdump supports -just-dc-user krbtgt) to reduce data volume and signature.
**Q3**: DCSync reports DRSUAPI RPC access denied, but the permission is clearly there. What do I do?
**A3**: Check (a) whether GetChangesInFilteredSet is also needed (required to read certain attributes when the domain has the confidentiality bit enabled), (b) whether it's a RODC (RODCs can't provide it), (c) whether you're hitting the wrong DC (should be the target domain's rw DC).
**Q4**: Confirmed no permission — can I obtain it "indirectly"?
**A4**: 【Pivot】(a) Find an account with WriteDACL on the Domain object and grant yourself DCSync permission (noisy), (b) grab NTDS.dit + SYSTEM directly from the DC host (requires machine admin), (c) go via shadow copy / ntdsutil.

### Delegation + ADCS combo: when to switch
**Q1**: I'm working a delegation chain but found the domain has ADCS with an Enterprise CA — should I switch?
**A1**: Strongly recommend evaluating it. Some ADCS ESC1/ESC4/ESC8 can go "any user to DA" in one step, whereas a delegation chain takes two or three hops. Criteria: (a) certutil or Certipy enumerates an enrollable template, (b) it has customizable UPN / ClientAuth EKU / low enrollment permission — pick an ESC and hit it.
**Q2**: No ADCS, or all templates are hard — is continuing with delegation right?
**A2**: Yes. Don't force a switch just for novelty; delegation chains are the most stable privilege escalation in domains lacking ADCS.
**Q3**: Both paths are viable — which to choose?
**A3**: Stealth: ADCS certificate requests are rarer in routine alerts, but 4886/4887 will be caught by mature defenses; delegation chains generate frequent 4769 requests but drown in normal traffic. It depends on the target domain's logging maturity.
**Q4**: Halfway through ADCS I find the CA server is offline. What do I do?
**A4**: 【Pivot】Immediately switch back to delegation or shadow credentials (doesn't depend on the CA, only needs DC PKINIT). Don't waste time waiting for a service to be fixed.

### Printer Spooler coercion disabled
**Q1**: I want to use SpoolSample to make the DC call back to an unconstrained delegation machine, but the spooler service is off. What do I do?
**A1**: 【Orthogonal pivot】Other coerce techniques: PetitPotam (EFSRPC), DFSCoerce (NetrDfsAddStdRoot), ShadowCoerce (FSRVP), CheeseOunce (WebClient). Each depends on different services and patch versions — enumerate the DC's open named pipes / services and pick.
**Q2**: Tried all coerce techniques with no response — is it blocked by WebClient-class patches?
**A2**: Check (a) the DC's patch level (KB number), (b) whether SMB signing is enforced (if so, relay won't work either), (c) whether EDR is actively blocking EFSRPC. If all blocked, 【Pivot】to routes not depending on coerce: AS-REP, password spraying, ADCS.
**Q3**: Coerce succeeded but no hash/ticket captured?
**A3**: Check whether the listener (ntlmrelayx / Responder / krbrelayx) is configured correctly, whether the listening port is blocked by the firewall, and SMB signing requirements. No capture means the chain isn't closed — not that coerce failed.

### samAccountName Spoofing (CVE-2021-42287/42278) applicability criteria
**Q1**: I have a regular domain user, and the DC isn't patched past November 2021 — can I go to DA in one step?
**A1**: Promising. Prerequisites: (a) MachineAccountQuota > 0 allowing me to create a machine account, (b) I can modify my own account's sAMAccountName attribute. noPac attack flow: create a fake machine account → rename it to the DC (drop the $) → when requesting a TGT with a PAC the KDC sets the PAC sid to the real DC → S4U2Self obtains a DA ticket.
**Q2**: The patch is applied (post-2021-11) — still usable?
**A2**: Essentially closed off. Don't waste time; 【Pivot】to other CVEs (Zerologon may also be unpatched — try it first) or ADCS/delegation.
**Q3**: MachineAccountQuota=0 — what do I do?
**A3**: Find an existing account whose sAMAccountName I can modify (requires WriteProperty), or a kerberoasted service account, and apply the same trick. The core isn't "create a machine account" — it's "control an account the KDC will treat as a machine."
**Q4**: Created the machine account but renaming errors out?
**A4**: Check (a) naming conflict (DC hostname already exists) — use a non-conflicting transitional name, (b) whether the sAMAccountName attribute is restricted from modification by GPO, (c) whether ACL denies the write.

### Password spraying combined with Kerberos: SMB first or Kerberos first
**Q1**: I want to password spray but worry SMB will trigger the account lockout policy — can I go via Kerberos?
**A1**: Yes, and it's recommended. Use Kerberos AS-REQ for spraying (kerbrute passwordspray) — one or two fewer protocol layers, generating 4771 instead of 4625, but badPwdCount still accumulates.
**Q2**: What about lockout risk?
**A2**: Still present — badPwdCount reaching the threshold locks the account too. Strategy: each round tries <= (lockout threshold - 2), and wait out the observation window between rounds (default 30 minutes). Slowness is a necessary cost.
**Q3**: The domain has no explicit lockout policy (threshold 0). What do I do?
**A3**: Take off. But still control concurrency — a 4771 flood will still alert. A reasonable rate is <=10 per minute, spread across sources.
**Q4**: Sprayed a round and all preauth failed — not a single hit?
**A4**: Check (a) whether the username format needs UPN (user@REALM) rather than sAMAccountName, (b) whether you sprayed machine accounts too (all fail), (c) realm casing. Zero hits overall is usually a format issue, not wrong passwords.
### Paths to Obtain the gMSA Password
**Q1**: I enumerated a gMSA account (msDS-ManagedServiceAccount) via LDAP — how is it different from a regular service account?
**A1**: The password is auto-rotated by the KDC every 30 days, with extremely high complexity (240 bytes), so Kerberoasting is basically hopeless for offline cracking. However, the msDS-ManagedPassword attribute can be read by specific groups (PrincipalsAllowedToRetrieveManagedPassword), giving you the plaintext blob directly.
**Q2**: I'm not in PrincipalsAllowedToRetrieveManagedPassword — what do I do?
**A2**: Find an account that is, or find an account with WriteProperty rights on the gMSA object and add yourself to it. The gMSAdumper tool can read the blob and convert it to an NT hash.
**Q3**: I read the blob but gMSAdumper errors out — what now?
**A3**: Check (a) whether LDAP over SSL is reachable (msDS-ManagedPassword is a confidential attribute, so LDAPS is mandatory), (b) clock skew, (c) whether you're reading the currentPassword segment (the blob structure has current/previous/query interval).
**Q4**: What if I can't read it at all?
**A4**: [Pivot] gMSA usually runs a service on some machine — once you get SYSTEM on that machine, the machine itself can read the blob. The way around the ACL is "go to the machine that actually uses this gMSA."

### Kerberos Attacks Under Cross-Domain/Cross-Forest Trusts
**Q1**: I've taken sub.corp.local, and the target is corp.local (parent domain) — how does the Kerberos path go?
**A1**: The classic path is forging a Golden Ticket with SID History. Prerequisite: get the child domain's krbtgt hash, and when forging the TGT add the parent domain's Enterprise Admins SID (S-1-5-21-...-519) via --sids. Before the patch, the KDC doesn't validate SID Filtering.
**Q2**: What if the parent domain has SID Filtering (quarantine) enabled?
**A2**: [Pivot] (a) Use child-domain DA to find the trust account (TDO, trust key) in the parent domain, get a trust ticket, then forge an inter-realm TGT, (b) use unconstrained delegation to coerce a parent-domain DA to connect back, (c) go through ADCS if the parent domain's CA trusts child-domain users.
**Q3**: What about forest trusts (not domain trusts)?
**A3**: Parent-child domain trusts within a forest are bidirectional and transitive by default, so SID History works; inter-forest trusts have SID Filtering on by default, making it much harder. For inter-forest you go through unconstrained delegation + coercion, or abuse a misconfigured TGT delegation trust attribute.
**Q4**: If none of it works, is lateral movement to the target forest still worth it?
**A4**: Yes, but maybe not via Kerberos. Check whether the two forests share any Web/SSO/Federation (ADFS/Azure AD Connect) — those are lateral channels outside of Kerberos.

### Kerberos Requests Through a Proxy: SOCKS or impacket -k
**Q1**: I'm in C2 and can only reach the internal network via SOCKS — will impacket -k work?
**A1**: Yes, but with many pitfalls. Kerberos depends strictly on DNS and time. SOCKS must support TCP (some proxychains versions have limited UDP support, and Kerberos AS-REQ over UDP 88 will fail), so use proxychains-ng and force TCP 88 (most KDCs support TCP fallback).
**Q2**: TCP 88 works but DNS doesn't — what then?
**A2**: Manually add the FQDN to /etc/hosts, and specify the KDC address in an environment variable or krb5.conf to bypass DNS SRV lookup.
**Q3**: The proxy bandwidth is small and DCSync of the whole domain is slow — what do I do?
**A3**: Only dump key accounts (krbtgt, DA group members) using secretsdump's -just-dc-user. Don't dump the whole domain in one go.
**Q4**: The proxy is unstable and drops after a while, so Kerberos interactions keep failing?
**A4**: [Pivot] Move the Kerberos step to an internal relay host and have C2 only send commands. Hashes/tickets obtained from remote execution land on the relay host's disk, then get exfiltrated as single files to reduce round trips.

### Kerberoast Output Hash Format Not Recognized
**Q1**: The $krb5tgs$23$ format output by Rubeus isn't recognized by hashcat — what do I do?
**A1**: It's a version issue. Check the hashcat version (-m 13100) and the first-line format of the hash; some Rubeus versions differ in field order or checksum position. You can re-grab with impacket's GetUserSPNs.py and compare.
**Q2**: The format is right but hashcat says no hashes loaded?
**A2**: Common cause: the file encoding is UTF-16 (Rubeus output to the Windows console may include a BOM). Convert to UTF-8 without BOM using dos2unix / iconv.
**Q3**: Everything is right but cracking yields nothing?
**A3**: Switch to john — it handles some etype=18 hashes better; or confirm the realm and user case in the hash match reality.
**Q4**: Switched everything and still can't crack it?
**A4**: That means the account's password is genuinely complex or it's already using gMSA — time to wrap up and switch targets; don't burn all your time on compute.

### Extracting TGTs on Machines Without mimikatz
**Q1**: The target has EDR and mimikatz dies instantly — how do I extract the in-memory TGT?
**A1**: [Pivot] Skip mimikatz: (a) Rubeus's monitor / triage / dump pulls from LSA, but EDR will block it too, (b) use comsvcs.dll MiniDump or procdump lsass.exe to get a dmp and parse it locally, (c) use syscall-direct tools like nanodump/dumpert, (d) grab registry hives from disk (SAM/SECURITY) — no TGT there, but account hashes are.
**Q2**: LSASS is PPL-protected and can't be dumped — what now?
**A2**: (a) Load the mimidrv driver to bypass (needs admin, noisy), (b) find a signed driver LOL (bring your own vulnerable driver, BYOVD), (c) just give up on dumping and go through shadow credentials or delegation to get tickets at the protocol layer.
**Q3**: None of that works?
**A3**: [Orthogonal] Start from passwords rather than tickets. Keylogging, browser credentials, DPAPI, plaintext passwords in SCCM client config files — none of these go through LSASS.

### What You Can Do With Only a Machine Account Hash
**Q1**: I have the NT hash of MACHINE$ (not a regular user) — what can I do?
**A1**: Machine accounts can also request their own TGT. You can: (a) impersonate the machine identity to access resources it has rights to, (b) if this machine is a DC, DCSync directly, (c) if this machine is configured with RBCD/delegation chains, keep exploiting.
**Q2**: The machine account password is a random 120 characters — how do I use the hash?
**A2**: The hash is enough; you don't need the plaintext. Overpass-the-hash uses the hash to request a TGT, or just pass-the-hash over SMB (a machine account on its own machine is SYSTEM-equivalent).
**Q3**: The machine hash expires after a while — what do I do?
**A3**: Machine accounts rotate passwords every 30 days by default. To keep it fresh: (a) use it immediately after extraction, (b) or disable rotation (change GPO or the registry DisablePasswordChange — noisy), (c) better yet, once you have the hash, immediately establish persistence (create a shadow credential, add RBCD) so you don't depend on the hash itself.
**Q4**: The machine account hash can't move laterally to other machines — what now?
**A4**: Expected — machine accounts only have rights to themselves by default. Their value is as "the intermediate bridge for S4U/RBCD," not for direct lateral movement.

### When to Use shadow credentials (msDS-KeyCredentialLink)
**Q1**: I have GenericWrite on an account — should I use targetedKerberoast with the hash or shadow credentials?
**A1**: shadow credentials is stronger: directly add a public key you control to the target account, then use PKINIT to exchange for the NT hash and TGT — no waiting for the target to log in, no cracking. Prerequisite: the domain has ADCS installed or the DC is 2016+ with PKINIT support.
**Q2**: What if the domain has no ADCS?
**A2**: As long as the DC supports PKINIT it's fine — ADCS isn't strictly required (the DC has a self-signed cert for KDC authentication). Use pywhisker/certipy to add msDS-KeyCredentialLink, then gettgtpkinit.py to exchange for a TGT + PAC_REQUESTOR and get the NT hash.
**Q3**: The PKINIT request errors with KDC_ERR_CLIENT_NOT_TRUSTED?
**A3**: Check (a) whether the keyCredential structure you added is correct (DeviceID/KeyMaterial), (b) DC time, (c) whether the DC has PKINIT disabled (very rare). Or just try a different writable target.
**Q4**: The target account's msDS-KeyCredentialLink already has values — will overwriting break normal logins?
**A4**: It's a multi-valued attribute, so appending won't overwrite. But clean up after the operation — red teams value rollback.

### Inferring Service Account Password Policy
**Q1**: I've been at it a while and all service account passwords are complex — is the policy strong?
**A1**: Check the domain password policy (net accounts /domain or read pwdProperties via LDAP). Also check whether a fine-grained password policy (PSO) relaxes things specifically for the service account OU. Sometimes the domain overall is strong, but a legacy service account OU has a 4-digit numeric policy.
**Q2**: I don't have permission to read the PSO — how do I infer it?
**A2**: Infer from the patterns you crack — if everything cracked is 8 characters, the minimum is likely 8; if all have upper/lowercase and digits, complexity is enabled; if none have special characters, symbol requirements may not be enabled. Accumulating samples helps.
**Q3**: What if I can't crack anything at all?
**A3**: [Pivot] Look at who can change these accounts' passwords — if I control an account with ForceChangePassword rights over the service account, just change it instead of cracking. BloodHound has a dedicated edge for this.

### Is Kerberos over HTTPS (Kerberos KDC Proxy) Usable?
**Q1**: Only 443 is exposed externally — can I do Kerberos from the public internet via KDC Proxy?
**A1**: Yes, if the target domain has KKDCP (Kerberos Key Distribution Center Proxy Protocol, MS-KKDCP) enabled. The criterion: whether a /KdcProxy endpoint is open (HTTPS POST).
**Q2**: The endpoint is open but requests are rejected?
**A2**: KKDCP strictly requires realm matching and certificate validation. Sometimes the target only serves its own VPN clients, with an IP whitelist.
**Q3**: KKDCP is unavailable but I still want to do Kerberos from the internet?
**A3**: [Pivot] Go the ADFS/Azure AD hybrid identity route, or just set up a VPN/tunnel into the internal network first and then attack. Don't force it.

### Cleanup After Kerberos Attacks
**Q1**: I injected a ticket with ptt — how do I clean up after I'm done?
**A1**: `klist purge` (Windows) or `kdestroy` / rm the ccache file (Linux). Don't leave it on disk; memory-injected tickets are gone on reboot.
**Q2**: 4768/4769/4771 logs have already been generated on the DC — can I clear them?
**A2**: Usually not — clearing DC event logs requires DA rights and is extremely noisy; clearing logs is itself a very strong alert signal. The red team strategy is to "hide the rhythm in normal traffic," not to clear logs.
**Q3**: I've used my forged Golden Ticket — does krbtgt need to be reset to "erase traces"?
**A3**: That's not my job. Red teams don't do the defender's work. But be aware: for a single krbtgt compromise, the defender needs to reset krbtgt twice in a row (kvno+2) to truly clear it. If I've done persistence, that window still exists.
### Kerberos Attacks Wiped Out by EDR Inline Hooks
**Q1**: Rubeus dies instantly in front of EDR, can't even request a ticket. What now?
**A1**: Move to the protocol layer: run impacket from a Linux attack box over SOCKS into the internal network, don't run any Rubeus/mimikatz on Windows. All Kerberos interaction happens from the other end of the proxy.
**Q2**: SOCKS is blocked, and it has to be done on Windows. What now?
**A2**: (a) Modify strings at the source level of Rubeus and recompile, (b) use execute-assembly through C2 for in-memory loading, (c) switch to SharpKatz/other less-common implementations, (d) write your own small tool that does only the one step you need (e.g. only S4U).
**Q3**: What if all of the above get killed?
**A3**: 【Orthogonal pivot】Don't do Kerberos. Switch to LDAP attacks (GenericWrite ACL abuse only needs LDAP, doesn't touch the KDC), or ADCS over HTTPS, or SMB relay. Kerberos is not the only dimension.

### Delegation Chain Planning: How to Read BloodHound Edges
**Q1**: In the BloodHound graph, how do AllowedToDelegate/AllowedToAct/AddAllowedToAct/ForceChangePassword/HasSPN combine optimally?
**A1**: The goal is the shortest path from "me" to "target". Path scoring: each edge has a "cost" (how many operations it takes). ForceChangePassword = 1 step (change password, but affects business), AllowedToDelegate = 1 step (direct S4U), AddAllowedToAct = 2 steps (modify RBCD + S4U). Pick the one with low cost and low business impact.
**Q2**: The BloodHound data is old (3 days ago), is it still accurate?
**A2**: ACLs change frequently, group membership changes even more frequently. Re-enumerate key hops (using SharpHound -c Session,DACL) to confirm. Don't trust the old graph and just attack.
**Q3**: BloodHound finds no path — is it really absent or is the data incomplete?
**A3**: Most likely incomplete data. SharpHound doesn't collect certain edges by default (ACL depth, GPO chains). Re-collect with -c All, or manually query nTSecurityDescriptor over LDAP to fill in the gaps.

### Kerberos etype Downgrade: Forcing RC4
**Q1**: The target account supports AES, but I want to force the KDC to return RC4-encrypted data. Can it be done?
**A1**: The client specifies the etype order in AS-REQ/TGS-REQ, and the KDC picks the first one that both the client supports and the account supports. So declare only etype=23 in the request; if the account's msDS-SupportedEncryptionTypes allows RC4, the KDC will return an RC4-encrypted hash.
**Q2**: What if the account is forced to AES only (msDS-SupportedEncryptionTypes has only aes)?
**A2**: You can't do an RC4 downgrade, you can only crack AES, or 【pivot】to other accounts.
**Q3**: What if the domain policy "Configure not to use Kerberos RC4" is enabled?
**A3**: The KDC will reject RC4 requests. The indicator is KDC_ERR_ETYPE_NOSUPP. Such domains generally have higher defense maturity — consider switching the whole route.

### RODC Attack Blowback Risk
**Q1**: I identified an RODC, can I just dump it to get all users' hashes in the domain?
**A1**: No. An RODC only caches accounts in msDS-RevealedList (usually a small number of users at that site), it doesn't cache DA. Dumping an RODC only gets you some accounts.
**Q2**: Then what use is an RODC?
**A2**: (a) The RODC has a KRBTGT_XXXXX account (with a number); this hash can forge a "partial domain" Golden Ticket — the signed TGT is only accepted by the RODC, not by rw DCs — unless combined with a known vulnerability to bypass validation, (b) from the RODC, look at msDS-Reveal-OnDemand-Group to infer which sensitive accounts are exposed.
**Q3**: Is hitting an RODC light or heavy?
**A3**: Light. RODCs are usually in branch offices, monitored less strictly than HQ. But its hash leak can't directly roam the whole domain — don't expect too much.

### Delegation Chain Meets Kerberos Armoring (FAST)
**Q1**: The domain has Kerberos Armoring / Compound Identity enabled — are delegation attacks all dead?
**A1**: Not dead but much harder. FAST wraps the AS-REQ in an armor TGT, so the pre-auth part no longer has offline crackable material — AS-REP Roasting is dead outright. But Kerberoast (TGS-REP) may still work, and S4U still works.
**Q2**: What's the indicator?
**A2**: In GPO, "KDC support for claims, compound authentication and Kerberos armoring" set to "Always provide claims" or "Fail unarmored authentication requests". Use klist or packet capture to see whether the AS-REQ carries an armor field.
**Q3**: FAST is present but I still want to do AS-REP-type operations. What now?
**A3**: 【Pivot】to password spraying (4771 is still generated but there's no crackable blob) or to a path that fully bypasses Kerberos (NTLM relay to LDAP/HTTP/ADCS).

### An Account That "Seemingly Has an SPN" Fails TGS Request
**Q1**: LDAP shows an account has an SPN, but requesting its TGS returns KDC_ERR_S_PRINCIPAL_UNKNOWN. What now?
**A1**: Possibly (a) the SPN is registered on this account but the servicePrincipalName attribute data is dirty (duplicate/abnormal casing), (b) the account is disabled but the SPN wasn't cleared, so the KDC rejects it, (c) the hostname in the SPN doesn't resolve in DNS.
**Q2**: Still fails after all checks?
**A2**: Switch to requesting via UPN (use sAMAccountName@REALM as sname instead of the SPN), or use Rubeus's targetedKerberoast to temporarily add an SPN to the account and then request (requires write permission).
**Q3**: Want to add an SPN to yourself but get rejected?
**A3**: Check ValidatedWrite/SPN-related write permissions, or see whether there's an SPN duplicate check. Sometimes the domain enforces "SPN globally unique", so adding one arbitrarily fails.

### High-Value Target in the Protected Users Group
**Q1**: I found that all DA group members are in the Protected Users group — can they still be attacked?
**A1**: Protected Users members have multiple restrictions: cannot be delegated, cannot use RC4, TGT lasts only 4 hours, cannot authenticate via NTLM, DPAPI cannot be decrypted offline. The delegation route is basically sealed off.
**Q2**: So what do I do?
**A2**: 【Pivot】(a) Find accounts not in Protected Users but with DCSync rights, (b) go via machine accounts + RBCD (machine accounts are usually not in Protected Users), (c) go via ADCS ESC (certificate auth is unaffected by Protected Users), (d) land directly on the DC and grab lsass.
**Q3**: Confirm the indicator first?
**A3**: Yes, query LDAP for memberOf=CN=Protected Users, don't guess. Sometimes the Protected Users group exists but isn't used (empty group).

### A Pile of Hashes but No Idea Which Machine They Work On
**Q1**: Cracked 10 account hashes, no idea which one can local admin to which machine. What now?
**A1**: Use crackmapexec / netexec in bulk: hash + a hostname list, concurrently probe SMB. Whatever returns Pwn3d! is local admin. Don't use plaintext passwords, just pass-the-hash.
**Q2**: All return STATUS_ACCESS_DENIED — does that mean the hashes are useless?
**A2**: Not necessarily. Check (a) whether it's a domain account but blocked by UAC remote restrictions (need --local-auth off or go via named pipe), (b) whether SMB signing is enforced (doesn't affect pth but affects relay), (c) whether the target joined a different domain/workgroup.
**Q3**: None are local admin — are the hashes still useful?
**A3**: Yes. Use them to request TGTs (overpass-the-hash), then go via Kerberos to request TGSs for various services — these accounts may have access to some application service, SQL, SharePoint — monetize on the business side.

### Time Budget: When to Abandon the Kerberos Route
**Q1**: Already spent 6 hours on Kerberoast/AS-REP/delegation with nothing to show — should I continue or pivot?
**A1**: Indicators: (a) is every step hitting "defense in effect" signals (FAST/AES only/Protected Users) — if so, overall defense is mature, pivot; (b) is it just "bad luck, no weak passwords cracked" — if so, maybe another 2 hours is worth it, but set a hard cap.
**Q2**: Where to pivot to save the most time?
**A2**: Priority: ADCS ESC enumeration (results in 15 min) > BloodHound ACL paths (results in 30 min) > NTLM relay + coerce (1 hour) > Web surface to Windows Auth apps. Don't get stuck on a single dimension.
**Q3**: What's the signal that it's "truly dead"?
**A3**: Domain fully tiered, has PAWs, Protected Users for everyone, AES only, FAST enforced, ADCS with no ESC, no coercible services, EDR inline hooks protecting all of lsass — if 4 or more of these appear, consider changing the target rather than the technique.
