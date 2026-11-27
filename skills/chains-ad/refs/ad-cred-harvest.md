# AD Internal Network · Credential Harvesting: mimikatz/SAM/Tickets

### Once You Have Local SYSTEM, What to Harvest First
**Q1**: You already have SYSTEM. LSASS may contain domain user/service account cleartext and NTLM, but what should I do first so I don't waste this access?
**A1**: Do "sample before you act": snapshot `whoami /all`, `klist`, the current process list, AV/EDR names (`Get-MpComputerStatus`, tasklist `/svc`), and whether LSA Protection is enabled (RunAsPPL registry key). Because once EDR fires, the LSASS landing gets blocked, the process gets killed, and you don't even have an observation window. First understand the defensive posture, then decide whether to dump directly or take a detour.
**Q2**: I see a mainstream EDR resident. Directly minidumping LSASS will most likely get killed — what do I do?
**A2**: Pivot to the "don't touch LSASS directly" path: first look for other rich veins — SAM+SYSTEM registry hives (reg save), DPAPI master keys + user credentials/Chrome/RDP saved creds, `cmdkey /list`, accounts in scheduled tasks, IIS applicationHost.config, SQL Server connection strings, leftover cpassword in SYSVOL. These go through normal Win32 APIs, so the EDR alert surface is much smaller.
**Q3**: What's the criterion — when is it worth risking touching LSASS?
**A3**: Only when "you're one domain user/domain admin credential away from the DC", other rich veins have been exhausted, and you can confirm the EDR has no memory scanning or PPL is off. Otherwise every LSASS read is an alert.
**Q4**: Then how do I handle the dumped artifacts?
**A4**: Don't run mimikatz on the target — drag the minidump back to the attack box and parse offline with `sekurlsa::minidump`. On the target, only the "read file" action remains.
**Q5**: After getting the hash, what do I do first?
**A5**: Classify first: local account hash (only for this host + possible lateral reuse), domain account hash (lateral + in-domain queries), machine account hash (one of the conditions for S4U/RBCD/DCSync). Different types lead to different next steps — don't just try everything at once.
**Q6**: What if LSASS has nothing, only SYSTEM's own token?
**A6**: That means no one has interactively logged on to this machine — pivot to "inducing traffic": wait for scheduled tasks/services/admin logons, or use coercion (PetitPotam/PrinterBug) to trick other accounts into authenticating. If you can't harvest credentials, manufacture credential flow.

### mimikatz Instantly Killed by AV — How to Bypass
**Q1**: `mimikatz.exe` gets killed the moment it lands, not even time to connect back. How do I first determine which layer it's stuck at?
**A1**: Test three layers separately: ① static signature — swap in a loader/compiled build without the mimikatz string and see if it still gets killed; ② behavior — the `sekurlsa::logonpasswords` API call sequence itself is hooked; ③ memory — whether AMSI/ETW is blocking. Use minimal samples (e.g. just `version`) to probe each and see which step blows up first.
**Q2**: If it's only static detection, what's the lowest-cost bypass?
**A2**: Priority: ① use BOF/inline .NET versions (SharpKatz, nanodump) to avoid PE landing; ② tweak source strings + recompile; ③ packer/shellcode loader; ④ LOLBin side-loading. Pick one — don't stack buffs, stacking more actually increases IoCs.
**Q3**: If AMSI/ETW is blocking, how to handle it?
**A3**: Criterion: PowerShell Invoke-Mimikatz errors on load but the exe version runs → AMSI; C# version dies on Reflection.Load → CLR AMSI. Treat each accordingly: AMSI patch (memory-patch AmsiScanBuffer to return), ETW patch (NtTraceEvent). Note these patches are also key EDR monitoring points — weigh whether it's worth it.
**Q4**: If everything is blocked and LSASS can't be read, should I abandon this path?
**A4**: Abandon "parse on the spot", pivot to "take it back and go offline": use signed tools (procdump, comsvcs.dll MiniDump, Task Manager right-click, silent process exit debugger, etc.) to get a minidump or the whole lsass memory, then run pypykatz/mimikatz offline on the attack box. EDR usually alerts at a lower level on procdump than on mimikatz.
**Q5**: procdump is also blacklisted by EDR — any other tricks?
**A5**: Pivot to the orthogonal dimension of "not dumping the LSASS process" — bypass LSASS entirely: go SAM/SECURITY hives, DPAPI offline, Kerberoast/AS-REP roast, ADCS certificate abuse for PKINIT. Credentials don't have to come from memory.
**Q6**: What if this machine has LSA Protection (RunAsPPL) enabled?
**A6**: Userland dumps are all dead. Either modify the registry and reboot (noisy, may trigger alerts and user notice), or use a signed vulnerable driver (BYOVD) to read from the kernel — but this path has huge IoCs, only use it as the last step when the target is DA or a high-value account.
**Q7**: If time is short and EDR is strong, what's the quick stop-loss strategy?
**A7**: Stop burning time on this machine, pivot to paths that get credentials "without touching the endpoint": SYSVOL/GPP, old cpassword in printers/CSV, SCCM network access accounts, backup service accounts, etc.

### SAM/SYSTEM Hive Rescue for Local Credentials
**Q1**: I have SYSTEM but can't read LSASS, want to go the SAM route — how do I grab hives with minimal noise?
**A1**: `reg save HKLM\SAM ...` + `HKLM\SYSTEM ...` + `HKLM\SECURITY ...` — you need all three: SAM holds local account NTLMs, SYSTEM holds the boot key (to decrypt SAM), SECURITY holds LSA secrets (service account cleartext/DPAPI keys/machine account hashes, etc.). Don't just dump SAM.
**Q2**: After getting them back, how do I decrypt locally?
**A2**: impacket's `secretsdump.py -sam -system -security LOCAL` (offline mode), or pypykatz `registry`. Output: local account NTLMs, cached domain logons (DCC2, offline cracking), LSA secrets (possibly service cleartext passwords).
**Q3**: I have DCC2 hashes — worth cracking?
**A3**: Criterion: hash type (mscash2 is slow), password complexity prior (domain policy, target enterprise's common password style), time cost. DCC2 is an order of magnitude slower — only worth queueing a crack when this account is very likely an active user/admin; otherwise use the service account cleartext from LSA secrets first.
**Q4**: SECURITY hive has no LSA secrets or they're all empty?
**A4**: That means this machine never had service accounts configured / never enabled DPAPI-protected services. Pivot to: scheduled tasks (schtasks /query /xml may contain `Run As` credential references), Windows Credential Manager (cmdkey /list + vaultcmd), Chrome/Edge/Firefox password stores (need the user's DPAPI key), PuTTY/WinSCP registry.
**Q5**: I only have local account hashes — can they be used laterally?
**A5**: Key criterion: whether the local Administrator NTLM is reused across multiple machines (image deployment / LAPS not enabled). Use CrackMapExec/nxc `--local-auth` with this hash to scan a /24 — high reuse rate means a lateral goldmine; if LAPS is enabled, single-host only, pivot to domain accounts.
**Q6**: What if reg save triggers an EDR alert?
**A6**: Pivot to volume shadow copies (vssadmin create shadow → copy SAM/SYSTEM files from the shadow), or directly esentutl to copy locked files. diskshadow script mode also works. These three methods have different IoC profiles — try them in rotation.

### DPAPI Full Stack: Master Keys, Credentials, Chrome
**Q1**: I want to decrypt a user's saved Chrome passwords/RDP saved credentials, and I know the user SID — next step?
**A1**: DPAPI decryption chain: user password (or NTLM) → user master key (in `%APPDATA%\Microsoft\Protect\<SID>\`) → blob. So first see if you can get that user's login password/NTLM; if not, go the domain backup key route.
**Q2**: Can't get the user password/NTLM, can only go the domain backup key route — what are the prerequisites?
**A2**: Requires domain admin-equivalent privileges (usually DA) to export from the DC with `lsadump::backupkeys`. Criterion: if you're already DA, is it still worth the effort to decrypt this user's DPAPI? — Yes, because it may give you a new credential surface (Azure/cloud/third-party SaaS saved passwords), expanding the loot.
**Q3**: After getting the master key, how do I use it?
**A3**: `dpapi::masterkey` decrypts the cleartext master key → `dpapi::chrome` / `dpapi::cred` / `dpapi::rdg` handle different blobs respectively. Note Chrome since v80 also layers an AES key (the encrypted_key in local state, also DPAPI-protected).
**Q4**: Target is an offline machine/former employee's desktop, only a disk image?
**A4**: DPAPI is fully offline-capable: you can't get the password from NTUSER.DAT, but you can get the domain machine account secret from the SYSTEM/SECURITY hive, then go the domain backup key route (need to touch the DC or have it cached); or just crack the user password and decrypt the master key.
**Q5**: What if the user logs in with a smart card / has no local password?
**A5**: DPAPI user master keys use an NTLM-derived key. With PKINIT smart cards, an NTLM hash may still be cached (for SSO). Pivot to `sekurlsa::pku2u` or look at that user's msDS-KeyCredentialLink (Shadow Credentials attack path).
**Q6**: If the whole DPAPI path is dead but I still want to expand credentials?
**A6**: Pivot to browser cookies (no password needed, use the session token directly), SSH known_hosts + private keys, KeePass/1Password databases (need master password, but can keylog or find cached), enterprise IM client local caches (may carry OAuth tokens).

### Kerberoast: Which Accounts Are Worth Hitting
**Q1**: I'm a regular domain user, want to Kerberoast — what do I look for first?
**A1**: Look for user accounts with SPNs (not machine accounts — machine account hashes are 128-bit random, uncrackable): `GetUserSPNs.py` or LDAP filter `(&(samAccountType=805306368)(servicePrincipalName=*))`. Prioritize admincount=1 and names containing svc/sql/backup.
**Q2**: No SPNs at all — what then?
**A2**: Pivot to "targeted Kerberoast": if I have GenericWrite/GenericAll on a target user object, I can temporarily write an SPN to it, roast it, then delete it. This is one link in a privilege escalation chain, not unconditional.
**Q3**: I roasted a ticket, encryption type is AES256 — can it be cracked?
**A3**: Criterion: AES is an order of magnitude slower than RC4, and it needs a weak enterprise password policy to have a chance. If the target account enforces AES (msDS-SupportedEncryptionTypes), first see if you can "downgrade roast": in some scenarios the client can request RC4 (etype 23); or just abandon the roast path.
**Q4**: All accounts are AES with complex passwords, a week of cracking with no result?
**A4**: Abandon the "run wordlists" orthogonal dimension, pivot to "credential acquisition without cracking": AS-REP roasting (find DONT_REQ_PREAUTH accounts), ADCS ESC1-8 (the certificate is the identity), Unconstrained Delegation coerce, RBCD.
**Q5**: I cracked a cleartext password and find it's only a low-priv service account — disappointed?
**A5**: Don't rush — do three things first: ① use this password to spray other accounts (password reuse/patterns), ② check whether this service account has local admin or ACLs over other objects, ③ see if you can abuse it for S4U (if it has an SPN) or access resources it protects (SQL/shares). Low-priv credentials can still pry things open.
**Q6**: Criterion: when should I stop Kerberoast and pivot?
**A6**: Stop when any of three signals appears: ① the target domain is all-AES with a strong password policy (14+ complex); ② already 24h+ with no progress; ③ fewer than 10 SPN accounts in the domain and all have been cracked. Pivot to AS-REP, certificates, DCSync prerequisite collection.
### AS-REP Roasting Criteria
**Q1**: To AS-REP roast, can it be done without valid credentials?
**A1**: No need — as long as you can reach port 88 and know a username list. Use `GetNPUsers.py -no-pass`. So username enumeration is a prerequisite — first do RID cycling (null session), SMB anonymous, LDAP anonymous, Kerberoast recon via GetUserSPNs as a byproduct, and leaked usernames from external sources.
**Q2**: After a full sweep, all accounts have pre-auth enabled and no hashes can be obtained?
**A2**: Modern AD enables pre-auth by default; only legacy/backward-compat apps disable it. Criteria: this path is "low-cost scavenging" — if you can't get anything, just give up and don't invest more time. Pivot to Kerberoast or password spraying.
**Q3**: Got a pile of AS-REP hashes — which to crack first?
**A3**: Ranking strategy: ① names that look like people > names that look like services (service passwords are usually random); ② prioritize admincount=1; ③ older account creation time (old accounts may have weaker passwords); ④ recently changed passwords (indicates the account is active).
**Q4**: One AS-REP cracked, but the user looks like a regular employee — worth digging deeper?
**A4**: Yes. Step one: is this user a local admin (via group policy / standard deployment), is he the "primary user" of some workstation (pre-LAPS era often had personal machine admin rights); step two: run his outbound path to DA in BloodHound and count the hops.
**Q5**: Hash type is etype 17/18 (AES), cracking speed is extremely slow — what to do?
**A5**: Same criteria as the general rule "high-strength encryption + strong password = basically give up online cracking" (see the Kerberoast section criteria). The extra orthogonal action here: build a "user profile" for accounts with AS-REP hashes (creation time / naming habits / OU), and spend cracking compute only on the few accounts most likely to have weak passwords — don't run the whole table.
**Q6**: AS-REP also fails — what other "credential-less" openers are there?
**A6**: Pivot: LLMNR/NBNS/mDNS poisoning → Responder to capture NetNTLMv2; IPv6 mitm6 + ntlmrelay against LDAPS/ADCS; web-side leaks (Outlook Web Access username validation, Autodiscover). None of these need initial credentials.

### Credential-less NetNTLMv2 Capture: Responder Timing
**Q1**: Want to capture NetNTLMv2 on the same subnet — what to check first?
**A1**: Three criteria questions: ① same broadcast domain? (different VLAN = forget it); ② is SMB signing enforced? (enforced signing kills relay, but hash capture still works); ③ night vs day (more hashes during user active hours). First passively sniff for 10 minutes, check LLMNR/NBNS request volume, then decide whether to enable poisoning.
**Q2**: Request volume is low, poisoning catches no fish?
**A2**: Actively "drive traffic": WPAD-related requests (browser proxy auto-discovery), SMB empty share paths (UNC embedded in Word, UNC images stuffed in email), SSRF in web apps hitting your own SMB. Generate traffic, then fish.
**Q3**: Captured hashes, can't crack them — what else are they good for?
**A3**: Pivot to relay: ntlmrelayx against LDAP (modify ACLs, add machines), against ADCS Web Enrollment (get certificates), against SMB (requires signing not enforced). Hash capture is just the entry point — relay is the kill move.
**Q4**: Whole network has SMB signing enforced + EPA + LDAP signing — relay is dead too?
**A4**: Pivot to "downgrade signing" or change protocol dimension: MS-DFSCOERCE / PetitPotam / PrinterBug to force machine account callback (machine account callback to LDAP has no signing restriction); or go HTTP → LDAPS cross-protocol (signing negotiation differences).
**Q5**: Criteria: when should you stop poisoning?
**A5**: Blue team may well have Responder-detection installed (fake-name poison requests). If you see requests for your own forged hostname coming back, stop immediately — that's a honeypot signal.
**Q6**: Completely unable to capture/poison/relay — what other credential-less internal paths are there?
**A6**: Pivot to unauthenticated CVEs: zerologon (check patch timeline), PrintNightmare, Exchange ProxyLogon/Shell, SMBGhost, EternalBlue (may exist on old networks). If credential harvesting doesn't work, go the vulnerability dimension.

### Silver Ticket vs Golden Ticket: How to Choose by Scenario
**Q1**: Got a domain user hash, want to use ticket-based attacks — silver or golden?
**A1**: Silver = forge ST with a service account hash, only valid for that service, no domain admin needed; golden = forge TGT with krbtgt hash, works domain-wide, but requires DCSync/domain admin as prerequisite. Criteria: if you just want to access some SQL/CIFS, silver is enough; if you want a long-term backdoor, golden.
**Q2**: Silver ticket's stealth and limitations?
**A2**: High stealth (goes through TGS without touching KDC), but dies the moment the service account changes its password; and domains with PAC validation enabled (2019+) will have the KDC re-verify — you need the user in the PAC to actually exist or use something like S-1-5-21-...-500.
**Q3**: Got krbtgt hash for a golden ticket — strike immediately?
**A3**: Don't strike immediately. A golden ticket is a "nuke-grade" IoC; once used, detection risk spikes. First think: is this a one-shot use, or a backdoor? For a backdoor, save the hash well, exit the scenario, leave no activity; to use it, disguise with normal business hours, normal hosts, normal account names.
**Q4**: Can't get krbtgt hash, want a similar effect?
**A4**: Pivot to "diamond ticket" / "sapphire ticket" — no krbtgt hash needed; modify the PAC in a legitimate TGT returned by the KDC to forge privileges, with a smaller detection surface than golden. Prerequisite: ability to intercept or impersonate KDC communication + a valid account.
**Q5**: Have the service account hash but PAC validation blocks the silver ticket — what to do?
**A5**: Pivot to S4U2self + S4U2proxy (if the account can be constrained-delegated) to forge access to that service as any user; or just access with the service account's own privileges (may be enough).
**Q6**: Ticket-based attacks all detected/failing — back to basics?
**A6**: Change dimension to ACL abuse: GenericAll/WriteDACL/AddMember on high-privilege groups, Shadow Credentials (write msDS-KeyCredentialLink), RBCD (msDS-AllowedToActOnBehalfOfOtherIdentity). Take the domain without tickets too.

### DCSync Prerequisite Permission Criteria
**Q1**: Want to DCSync for krbtgt — is the current account qualified?
**A1**: Need the two extended rights DS-Replication-Get-Changes and DS-Replication-Get-Changes-All. By default held by: Domain Admins, Enterprise Admins, Administrators, Domain Controllers, and partially by Read-Only Domain Controllers. Use BloodHound or `dsacls` to check whether the current identity has these two rights inherited or explicit.
**Q2**: No DCSync rights — can you escalate to get them?
**A2**: Find intermediate hops: ① accounts with WriteDACL on the domain root object (can grant themselves rights); ② accounts with AddMember on some group (add to high-privilege group); ③ some forgotten service account historically authorized. BloodHound's shortest path to DA is for finding this.
**Q3**: After getting krbtgt hash, immediately DCSync more accounts?
**A3**: Don't repeat actions on the DC. Dump all accounts of interest in one connection: krbtgt, Administrator, DA group members, target business accounts, machine accounts (high-value servers). Batch once, reduce 4662 log count.
**Q4**: DCSync monitored by SACL / 4662 alerts — what to do?
**A4**: Pivot to "offline grab" — if you can reach the DC disk (vSphere snapshot, backup files, shadow copy), directly dump `ntds.dit` + SYSTEM hive, offline secretsdump. No network traffic.
**Q5**: All DCs have EDR + LSA Protection + encrypted backups?
**A5**: Pivot to taking domain rights without dumping the DC: ADCS ESC series to directly forge certificates as DA, Golden SAML (if the domain is federated to ADFS and you get the token signing key), Azure AD Connect Sync account (if hybrid). Credential harvesting has out-of-domain paths.
**Q6**: Got krbtgt but discover it's a read-only DC (RODC)?
**A6**: An RODC's krbtgt is independent and can only issue TGTs for users the RODC has cached. Criteria: if the RODC caching policy allows some high-value account, forge that user; otherwise this hash has limited value — pivot to finding a writable DC.

### Three Paths for Offline ntds.dit Extraction
**Q1**: Already on the DC, want ntds.dit — which is quietest?
**A1**: Pick one of three: ① `ntdsutil "ac i ntds" "ifm" "create full C:\temp"` (creates IFM backup, official tool, low IoC); ② volume shadow copy via vssadmin/diskshadow; ③ directly esentutl copy the loaded ntds.dit. Both need the SYSTEM hive together to decrypt. Criteria: ntdsutil is cleanest but event IDs are obvious; shadow is medium; esentutl direct copy sometimes fails.
**Q2**: ntdsutil triggers 4104/event logs — what to do?
**A2**: Switch to diskshadow script mode: `create` → `add volume` → `expose` → `copy`, with `-tempfolder` to hide the path. Or use WMI remote shadow, no shell landing on the DC.
**Q3**: Got ntds.dit + SYSTEM back — how to decrypt?
**A3**: `secretsdump.py -ntds ntds.dit -system SYSTEM LOCAL`, outputs all domain account NTLM + Kerberos keys. Massive — don't crack them all; filter by admincount, group, naming.
**Q4**: No admin rights on the DC, only access to some backup system?
**A4**: Pivot to "grab from backups": Veeam/Commvault/NetBackup backup storage almost certainly has a recent DC system state backup; getting the backup = getting ntds.dit. This is the classic path that bypasses direct DC connection.
**Q5**: Can't get backups, can't get onto the DC either?
**A5**: Pivot to "take the domain without ntds.dit" paths: ADCS certificates to hit the whole domain (ESC1/6/8 especially deadly), Coerce+relay to LDAP to modify ACLs, find tier-0 services (SCCM, Exchange, Azure AD Connect) to indirectly get DA.
**Q6**: Long-term exploitation posture after getting ntds.dit?
**A6**: Record krbtgt hash to generate golden tickets (backup backdoor, use sparingly), record all high-privilege hashes for future replay, and mind the krbtgt password rotation cycle — once the target rotates twice (needs two because of compatibility), the golden ticket is invalid.

### Value Mining of Machine Account Hashes
**Q1**: Found the local `<HOSTNAME>$` hash in LSASS — what can it do?
**A1**: Machine account hashes inherently can't be cracked (128 bytes random), but you can: ① make a silver ticket for that machine (forge access to services on itself), ② S4U/RBCD-related attacks, ③ PKINIT UnPAC-the-hash reverse lookup, ④ directly pass-the-hash to authenticate to services on the local machine. Don't lose it.
**Q2**: Can a machine account be added to another machine's RBCD?
**A2**: Key point: every domain user/machine can create 10 machine accounts by default (ms-DS-MachineAccountQuota); even without DA, ordinary domain credentials let you create a new machine account → configure RBCD to the target machine → S4U as any user to the target machine. Classic privilege escalation chain.
**Q3**: MachineAccountQuota=0 (locked down) — what to do?
**A3**: Pivot to the "hijack an existing machine account" dimension: if you have GenericWrite/GenericAll on some machine object (e.g. some maintenance group), write msDS-AllowedToActOnBehalfOfOtherIdentity or msDS-KeyCredentialLink for the same effect, no new account needed.
**Q4**: Can machine account hashes be used for lateral movement?
**A4**: Yes but limited: pass-the-hash with `<HOST>$` to authenticate to other machines, usually with Authenticated Users privileges, unless that machine account is itself in another machine's local admin group (rare but exists, especially SCCM/cluster scenarios).
**Q5**: Got the DC's machine account hash?
**A5**: Equivalent to DCSync rights — because the DC machine account has replication rights. So dumping LSASS or SAM on the DC to get its own machine account hash lets you DCSync, without the "domain admin" identity label.
**Q6**: Machine account hash suddenly fails to authenticate?
**A6**: Machine accounts auto-rotate passwords (default 30 days); hashes have a shelf life. Criteria: if pwdLastSet is close to 30 days, use it immediately, don't hoard. Or use tricks like Delegate2Thyself to get a new hash.
### GPP cpassword: Value Criteria of an Old Vein
**Q1**: Is it worth digging through SYSVOL for GPP cpassword?
**A1**: Yes. Zero privileges needed (only domain user read access to SYSVOL), 5-minute cost: `findstr /S /I cpassword \\<domain>\sysvol\<domain>\policies\*.xml`. If it hits, the AES key is public, decrypt directly.
**Q2**: No hit?
**A2**: The old vein is usually cleaned up after the 2014 patch, but there are still some legacy locations: hardcoded passwords in logon scripts (.bat/.vbs), Drives.xml/ScheduledTasks.xml in Group Policy Preferences besides cpassword, GPP's Registry.xml, deployment scripts in SYSVOL, leftover deployment packages in DFS shares.
**Q3**: SYSVOL done, still want to find passwords with low privileges?
**A3**: Turn to LDAP `description`/`info` fields: in old AD, admins love to write passwords here as notes. `Get-ADUser -Filter * -Properties description | ? { $_.description -match 'pass|pwd|密码' }`.
**Q4**: No LDAP description either?
**A4**: Turn to "shared file level": directories readable by anonymous/domain users on network shares, search for password fields in config/xml/ini/txt, or historical configs in `\\<fs>\backup\`. SMB search tools: snaffler / manspider.
**Q5**: When should you stop looking for "passwords in files"?
**A5**: Criterion: you've already grepped SYSVOL accessible to domain users + at least 3 large shares + C$/Admin$ on key servers (if you have access), still no result → turn to credential sources (browser/terminal/services).
**Q6**: Found a cleartext password but the account left long ago?
**A6**: Don't discard it: ①test password reuse (do active accounts use a similar pattern); ②check whether this account is just disabled with an expired password (possibly NoPassExp attribute); ③record the company's password construction habits (company name + year + special char) and feed them to a password generator.
### Browser Credential Harvesting
**Q1**: A user machine has Chrome, want to grab saved passwords, what's the prerequisite?
**A1**: Must run as that user (or have their DPAPI master key), because Chrome v80+'s encrypted_key is encrypted with DPAPI. SYSTEM won't work either, you need to impersonate the user token or go through the domain backup key.
**Q2**: User isn't logged in, only the disk is available?
**A2**: Go the offline DPAPI chain: need master key + user password/NTLM or domain backup key. So first solve "how to get this user's credentials", and you come full circle.
**Q3**: Grabbed the password, but find it's a synced Google account password?
**A3**: High value — Google accounts are usually linked to work email, enterprise SSO (SAML), cloud resources. Check whether you can move laterally to GCP/Gmail/Drive within the enterprise Google Workspace. Credential harvesting's purpose isn't just the internal network.
**Q4**: What about Chrome cookies?
**A4**: Even more valuable — cookies give passwordless login directly, bypassing MFA. Target cookies: enterprise SSO (Okta/Auth0/AzureAD), cloud consoles (AWS/Azure/GCP), code repos (GitHub/GitLab), internal admin panels. Also needs DPAPI to decrypt encrypted_value.
**Q5**: Edge/Firefox?
**A5**: Edge is the same as Chrome (DPAPI + AES-GCM). Firefox uses key4.db + logins.json, master password may be unset (no master password by default), decrypt directly with tools like firefox_decrypt.
**Q6**: No browser has saved credentials?
**A6**: Turn to "other credential storage sources": .git-credentials in WSL, ~/.aws/credentials, ~/.ssh/, various IM/dev tools under %APPDATA%, traverse registry HKCU\Software for password fields, search Outlook cached mail for "password/account" keywords.

### Token Impersonation Paths
**Q1**: Have SYSTEM, want to borrow a domain admin's token, he just logged into this machine, how?
**A1**: Enumerate token owners of current processes: `token::list` (mimikatz), `incognito` (Meterpreter), `SharpToken`. Find a process with SeImpersonatePrivilege belonging to the target user, `token::impersonate` or `steal_token <pid>`.
**Q2**: He logged in but has logged off, is the token still there?
**A2**: Not at the process token layer anymore, but possibly in the LSASS cache (logon session) — switch to mimikatz `sekurlsa::logonpasswords` or `sekurlsa::tickets` to get his residual TGT/hash, not the token.
**Q3**: Got the token, but it only works locally, want remote?
**A3**: A token is a local process attribute, can't be carried away. To use remotely: ①extract the TGT from the logon session associated with the token (`sekurlsa::tickets /export`), then pass-the-ticket; ②or mine NTLM/cleartext from LSASS, pass-the-hash/cleartext auth to other machines.
**Q4**: I don't have SeImpersonatePrivilege, what now?
**A4**: Turn to "escalate to impersonate": the Potato family (Rogue/Juicy/Print/Rotten) essentially reflects a network service's NTLM auth back to yourself, prerequisite is having SeImpersonate (service accounts often do) or certain COM/DCOM trigger conditions. Without impersonate you need SYSTEM first.
**Q5**: After using the token you forget to revert, what are the consequences?
**A5**: Subsequent operations are audited as that user, may "take the blame" or trigger behavioral anomaly alerts (that user initiating actions from a machine they should never log into). Immediately `rev2self` after use.
**Q6**: No high-privilege user has ever logged into the target machine, no fish to catch for tokens?
**A6**: Turn to "manufacture a login": lure an admin to log in (fake ticket/system failure), hijack RDP session (query session + tscon, needs SYSTEM, can take over a disconnected session to get that user's full token set), hijack a service to make a high-privilege account run my process.

### RDP Session Hijacking
**Q1**: See a disconnected admin RDP session in `query user`, want to hijack it, how?
**A1**: Under SYSTEM privileges `tscon <sessionid> /dest:<mysession>` — take over directly, no need for that user's password. This is a Windows feature not a vulnerability, but extremely lethal. Criterion: must be SYSTEM (not administrator), so escalate to SYSTEM first.
**Q2**: Will it be noticed?
**A2**: Yes — the original session user will notice anomalies if they reconnect, and there are 4779/4778 (session reconnected) in the logs. Before using it, `logoff` my own session first, then hijack, preferably after hours.
**Q3**: Only active sessions, none disconnected?
**A3**: Turn to "wait for disconnect" — you can monitor `query session`, or force a disconnect (RDP disconnect has a dedicated API, or forcibly cut that user's network). You can also hijack an active session, but it will immediately kick the original user → immediately discovered.
**Q4**: Target machine doesn't allow multiple sessions / tscon disabled by group policy?
**A4**: Turn to schemes not needing tscon: use the fact that the user is logged in, directly impersonate their token (the chain above), mimikatz mine their credentials from LSASS, process injection into that user's explorer.exe to take their identity.
**Q5**: After hijacking I'm on his desktop, what if he logs back in?
**A5**: Prepare in advance: after injecting into explorer, immediately exit the hijacked session, keep the identity impersonation or credentials in the background; or immediately start a stealthy persistence (scheduled task/service) to ensure you can come back after exiting.
**Q6**: No RDP user at all?
**A6**: Switch to pipe hijack (named pipe impersonation), smb impersonation, or just go the phishing route to make a high-privilege user actively log into the target machine (social engineering/fake ops request).

### Coerce Forced Callback: The PetitPotam Family
**Q1**: Have ordinary domain credentials, want a machine/DC to actively authenticate to me, how to choose a coerce method?
**A1**: Family: PetitPotam (MS-EFSR), PrinterBug (MS-RPRN), DFSCoerce (MS-DFSNM), ShadowCoerce (MS-FSRVP). Criterion: targets have different patch states, try in sequence, switch to the next on failure. DFSCoerce has a smaller patch surface, prioritize it.
**Q2**: Coerce succeeds, receive NTLM auth, what to do with it?
**A2**: Three directions: ①relay to LDAP/LDAPS (modify ACLs, add DCSync for yourself); ②relay to ADCS Web Enrollment (get machine cert, then UnPAC hash); ③relay to SMB (if signing isn't enforced). ADCS relay (ESC8) is the main event.
**Q3**: Target is a DC, but the DC is patched + signing enforced?
**A3**: A patch plugs one hole, others may still be open (incomplete patch system). Test each API one by one. Signing enforcement blocks SMB relay but not LDAPS relay (needs EPA to block). ADCS Web doesn't enable EPA by default, it's the classic sink for ESC8.
**Q4**: No ADCS environment?
**A4**: Turn to LDAP/LDAPS relay + add msDS-AllowedToActOnBehalfOfOtherIdentity to the target machine (RBCD attack chain), then S4U to get the target machine's admin ticket.
**Q5**: All coerce APIs blocked, MS-EFSRPC/MS-RPRN both return access denied?
**A5**: Turn to "WebDAV coerce" (if the WebClient service is running, you can make the machine do HTTP auth, and HTTP relay to LDAPS isn't restricted by signing); or give up coerce and turn to credential theft paths.
**Q6**: Criterion: when to give up relay and switch?
**A6**: Already tried 3+ coerce APIs × 3+ relay targets all failed → means the target environment's defenses are complete, turn to the vulnerability dimension (ADCS ESC1/ESC7/CVE), or social engineering/physical.

### Kerberos Delegation Abuse Decision Tree
**Q1**: BloodHound shows an account has unconstrained delegation, how to use it?
**A1**: Lure a domain admin to authenticate to that machine, then LSASS will have the DA's TGT. Coerce the DC to authenticate over (PrinterBug to DC), then from our controlled unconstrained machine sekurlsa::tickets to get the DC$ TGT → DCSync.
**Q2**: Only constrained delegation (with protocol transition)?
**A2**: S4U2self + S4U2proxy combo: first sign yourself a "any user" ticket to that account itself, then use it to S4U2proxy to the delegated allowed target service. Criterion: the allowed service list is in msDS-AllowedToDelegateTo.
**Q3**: Target account is a Protected Users group member, S4U fails?
**A3**: Protected Users forbids delegation, forbids NTLM, forbids DES/RC4. S4U targeting such accounts is dead. Turn to: attack objects that can be delegated to that user (reverse lookup), or skip delegation and go elsewhere (ADCS).
**Q4**: RBCD scenario, what's the prerequisite?
**A4**: Need: ①GenericAll/GenericWrite on the target machine or WriteProperty on msDS-AllowedToActOnBehalfOfOtherIdentity; ②an SPN account you can create (make your own machine account or an already-controlled account). If prerequisites are missing, fill them (find the ACL path).
**Q5**: All delegation disabled / isolated by Authentication Silo?
**A5**: Authentication Policy Silo restricts tier-0 accounts to only log in from tier-0 machines, delegation is also restricted. Turn to ADCS (certificate identity doesn't go through Kerberos delegation restrictions), or get a tier-0 host first.
**Q6**: The ticket obtained via delegation is only valid for one service, want to expand?
**A6**: Getting a CIFS/HOST ticket via delegation is equivalent to full access to that machine → from that machine grab LSASS/credentials again → continue lateral movement. A ticket is an entry point, not the destination.
### Shadow Credentials (msDS-KeyCredentialLink)
**Q1**: You have GenericWrite on a target account — what can you do besides changing the password?
**A1**: Changing the password breaks account functionality (users will notice). Pivot to Shadow Credentials: write my public key into msDS-KeyCredentialLink → use PKINIT with the private key to obtain that account's TGT + NT hash (UnPAC). Zero disruption, extremely stealthy.
**Q2**: What are the prerequisites?
**A2**: A KDC in the domain that supports PKINIT (basically all of them) + AD Schema >= 2016 (WHfBTools scenario). Tools: pyWhisker / Whisker / ShadowSpray.
**Q3**: Want to clean up traces after the hit?
**A3**: Remove my KeyCredential from msDS-KeyCredentialLink and restore the attribute. Because by default an account may have one or several entries (TPM/biometrics), don't delete the pre-existing ones by mistake.
**Q4**: Writes to the target account's msDS-KeyCredentialLink attribute are denied?
**A4**: The schema may not support it, or KRBTGT-related protection is in play. Pivot to classic RBCD, targeted Kerberoast (change password / add SPN), or just change the password (destructive but effective).
**Q5**: Can all domain users write msDS-KeyCredentialLink on themselves?
**A5**: Yes — the ShadowSpray scenario: if you find that "authenticated users" or "self" has write permission on that attribute (some misconfig), any domain user can backdoor themselves. Spray in bulk to check whether the environment is weakly configured.
**Q6**: After the hit, once UnPAC gives you the NT hash?
**A6**: That's standard hash follow-up → PtH, or roll another round: if it's a high-privilege account, take it to DCSync; if it's a service account, access its service; if it's a regular user, BloodHound outbound path.

### Password spraying rhythm and decision criteria
**Q1**: You have a username list and want to spray — what do you check first?
**A1**: Three things: ① domain lockout policy (query lockout threshold/duration/observation window via `net accounts` or rpcclient/samr); ② accounts that are currently locked out (avoid poking them further); ③ domain business hours (spray during work hours, so failed logins blend into normal noise).
**Q2**: How do you choose passwords?
**A2**: Three tiers: ① company/brand-related (org abbreviation + year/number suffix, abbreviation + special character), ② season/quarter-related (season/quarter + current year + symbol), ③ industry-wide weak password patterns (common word + digits/symbols, from common public wordlists). Rotate one per round, with a cycle longer than the observation window. Generate concrete values from target OSINT results; don't preset them.
**Q3**: A full round with no hits — keep going?
**A3**: Criteria: if the password policy is lockout=5, observation=30min, then at most 4–5 rounds × number of users per day. Three rounds with no result → the password list strategy is wrong (company culture deviates from common sense), or the username list is polluted → stop and re-collect intelligence.
**Q4**: One account gets locked on every attempt, others are fine?
**A4**: Honeypot account signal (honey user) — this account is a deliberate blue-team decoy that alerts on any authentication. Remove it from the list immediately and reflect on whether you've been traced.
**Q5**: You spray a credential and it's a low-privilege user — keep spraying or go deeper?
**A5**: Go deeper first: use this credential for full LDAP enumeration, BloodHound collection, shares probing, Kerberoast/AS-REP roast (now that you have a credential). Spraying is the entry point, not the destination.
**Q6**: Strong password policy + strict lockout + honeypots, spraying gets you nowhere?
**A6**: Pivot to "unauthenticated attacks": coerce, responsible-party protocol spoofing, unauthenticated CVEs, ADCS ESC8 (HTTP relay). Or use the little known information to launch targeted phishing and trade for real credentials.

### The treasures of LSA secrets
**Q1**: What exactly can you dig out of LSA secrets in the SECURITY hive?
**A1**: Service account cleartext (if a service is configured to run-as a domain account), DPAPI SYSTEM key, DefaultPassword (written here on autologon), machine account cached passwords (NL$KM and other prefixes). impacket secretsdump classifies the output automatically.
**Q2**: You see entries starting with `_SC_servicename` — worth it?
**A2**: Extremely worth it — this is the cleartext password of the "service run-as identity". Anything named svc/backup/sql deserves attention; it may be a domain service account, and such accounts often have local admin on multiple machines.
**Q3**: `NL$KM` only shows up as binary?
**A3**: That's the encryption key for domain cached credentials, used together with `$MACHINE.ACC`. secretsdump automatically organizes the output of cached DCC2 hashes for offline cracking.
**Q4**: Not a single LSA secret?
**A4**: That means the machine has no service configured to "run as a domain identity" — it's a pure client machine. Pivot to credentials at the user profile layer (browser/Credential Manager/RDP saved), or config files in the filesystem on that machine.
**Q5**: You get a service account cleartext — lateral movement right away?
**A5**: Enumerate first: the account's memberOf, servicePrincipalName, AdminCount in the domain. See whether it's a key privilege holder; then test the local admin reuse surface (spray to key servers).
**Q6**: The service account is disabled — is the cleartext still useful?
**A6**: Yes — test whether it's "disabled but usable" (some legacy configs), test whether the historical password is reused by other accounts, and feed it to a wordlist generator as a password pattern sample.

### Low-hanging fruit in Windows Credential Manager
**Q1**: In a regular user session, want to quickly check for saved credentials?
**A1**: `cmdkey /list` lists Windows Vault + Credential Manager entries, `vaultcmd /list` shows web/generic types. Any target that is an internal server name/email domain is worth attention.
**Q2**: You see an entry but can't get the cleartext — what now?
**A2**: Switch to mimikatz `vault::cred /patch` + `dpapi::cred`, which needs that user's DPAPI master key (decryptable directly inside their logon session; offline requires the DPAPI chain first).
**Q3**: There are RDP saved credentials (TERMSRV/...)?
**A3**: Directly mimikatz `dpapi::rdg`, or in that user's session just use mstsc with the saved credential to log in — no decryption needed → lateral movement straight to the target machine (that target is usually a server they commonly use, likely high-privilege).
**Q4**: cmdkey list is completely empty?
**A4**: Pivot to browser/other application password stores: VS Code (Git credentials), SSMS (SQL server connections), Outlook (mapi profile), enterprise VPN clients (usually stored in %APPDATA%).
**Q5**: There are entries but they're all web credentials, not network credentials — usable?
**A5**: Useful — these are usually accounts for internal SharePoint, Confluence, Jira, GitLab; once obtained, move laterally to internal code/doc platforms, where you may find more credentials or sensitive data (hardcoded keys in source code).
**Q6**: Want to harvest the Vault of all logged-on users in bulk?
**A6**: Requires SYSTEM + impersonating each logon session's token one by one to decrypt the Vault (user-bound). Or wait overnight to see how many different users log on and harvest in bulk.

### SCCM/MECM network access account
**Q1**: You find the target has an SCCM (MECM) client (`ccmexec.exe`) — what does that mean?
**A1**: A huge treasure trove. SCCM has several high-value credentials: Network Access Account (NAA), Task Sequence credentials, Client Push Installation Account, Site System Installation Account. NAA is especially common and can be extracted from WMI.
**Q2**: How do you grab the NAA?
**A2**: Read the encrypted NAA blob from the CCM WMI classes and decrypt it with the local machine's DPAPI. Tools: SharpSCCM, cmloot. Must run on a machine with the SCCM client installed; DPAPI depends on local SYSTEM.
**Q3**: After getting the NAA?
**A3**: The NAA is usually a domain account configured so clients can pull deployment packages from DPs (distribution points); its privileges are limited but — it's likely present on many machines, so it's a broad lateral surface; and if misconfigured, it may be local admin/domain admin.
**Q4**: Is there more to play with on the SCCM server itself?
**A4**: Yes. The SCCM Site Server database (MSSQL) holds the encrypted client push account and sensitive data in policies. Access it via SQL auth or domain privileges, with SCCMHunter/misconfig-manager.
**Q5**: The target environment has no SCCM — anything similar to dig?
**A5**: MDT (CustomSettings.ini/Bootstrap.ini in the deployment share contain credentials), Intune, Ansible Tower / AWX, Chef/Puppet, Jenkins credential manager, Vault (if misconfigured), GPP. Enterprise ops infrastructure is always a credential concentration point.
**Q6**: The SCCM client is there, but WMI/DPAPI can't grab the NAA?
**A6**: The NAA may not be configured (modern SCCM recommends Enhanced HTTP + client certificates instead of NAA). Pivot to grabbing the SCCM client certificate itself, or relay the SCCM web endpoint.

### AdminSDHolder and sIDHistory
**Q1**: Want a long-term domain backdoor — what besides golden tickets?
**A1**: Several options: ① add an ACE to AdminSDHolder (SDProp pushes it back down to all protected groups every 60min, hard to remove); ② stuff a domain admin SID into sIDHistory (requires DA once, afterwards that account is permanently elevated); ③ change the KRBTGT password (limits golden ticket scope) while planting a backup account.
**Q2**: How exactly do you do sIDHistory?
**A2**: With DA, write the sIDHistory attribute on some low-privilege account containing the DA group SID (requires DSInternals/mimikatz `misc::addsid`). Afterwards, even if the account isn't in the DA group, its Kerberos ticket carries the DA SID.
**Q3**: Will it be detected?
**A3**: Modern EDR/AD audit has sIDHistory modification events (4738). Criteria: if you want an extremely stealthy long-term backdoor, the risk is high; for short-term use, don't leave it. Or exploit SIDHistory in legitimate trust-domain scenarios so it blends in with normal.
**Q4**: Can sIDHistory be used for privilege escalation (not persistence)?
**A4**: Writing your own or someone else's sIDHistory requires DA → if you're already DA there's no need to use it for escalation. sIDHistory is usually for persistence.
**Q5**: The target domain has SID Filtering enabled (between trusted domains)?
**A5**: Cross-domain sIDHistory attacks (classic golden ticket + external trust) are blocked by SID filter quarantine. Pivot to forest trust attack (if it's the same forest but different domain, SID filter is weak).
**Q6**: Will a security assessment dig up the long-term backdoor?
**A6**: Very likely — modern AD health-check tools (PingCastle/BloodHound Enterprise) scan for AdminSDHolder ACL anomalies and sIDHistory anomalies. Criteria: if you leave a backdoor, you must be able to bear the risk of being cleaned up, or make it look enough like a "legitimate legacy configuration".

### The many uses of Volume Shadow Copy (VSS)
**Q1**: Want to grab a locked SAM/ntds.dit but a direct copy fails — how do you use VSS?
**A1**: `vssadmin create shadow /for=C:` to create → note the shadow copy path (GLOBALROOT\Device\HarddiskVolumeShadowCopy1) → copy the files from this read-only snapshot. Bypasses the exclusive lock.
**Q2**: vssadmin requires admin — does SYSTEM work?
**A2**: SYSTEM can create shadows, but it generates 8193/8194 event log entries. Criteria: if the target already has other shadows (left over from backup jobs), prefer reusing existing shadows to avoid creating new events.
**Q3**: Want stealth — what alternatives are there?
**A3**: `diskshadow` script mode (an interactive tool but automatable), wbadmin (can dump ntds to a backup file in some scenarios), or PowerShell WMI Win32_ShadowCopy.Create. Pick the least noisy.
**Q4**: Want to clean up shadows after the hit?
**A4**: `vssadmin delete shadows /shadow=<id>`. Note: deleting shadows is also a common ransomware action and may trigger EDR ransomware protection rules. Criteria: if deleting shadows triggers an alert, you might as well leave them and pass as normal system snapshots.
**Q5**: The VSS service is disabled?
**A5**: Pivot to reading raw disk sectors (requires a driver or special tools: libguestfs/RawCopy), or add the machine to the existing backup system and look at the backup output.
**Q6**: Will file timestamps in the shadow expose me?
**A6**: A shadow snapshot has its own independent point in time; accessing files in the shadow doesn't change main-volume timestamps; but the time the shadow itself was created is visible. Criteria: creating it near a business snapshot window can confuse things.
### Printer Credential Vault
**Q1**: Multiple printers found on the network (631/9100/515 from network scan), worth looking at?
**A1**: Extremely worth it — multifunction printers (MFPs) often have LDAP integration (scan-to-email/folder) and store domain account plaintext passwords. Admin interfaces are usually admin/admin or default.
**Q2**: How exactly to grab them?
**A2**: Log into the web admin interface → look for "Scan to Email" / "LDAP settings" / "Address Book", usually there's a password field (some display it in plaintext directly, some show asterisks but it's visible in the form, some require a firmware-specific vulnerability to dump the config file).
**Q3**: What permissions do the accounts stored on printers have?
**A3**: Usually a "scan-to-share" account with limited permissions, but — often a domain account that isn't rotated often, and configured across multiple printers (broad password reuse surface). Excellent as an initial entry point.
**Q4**: The printer admin interface requires auth and I can't get in?
**A4**: Three paths: ① big dictionary of default credentials (public factory default accounts/passwords from each vendor); ② vendor vulnerabilities (SNMP OID config reads, unauthenticated interface dumps); ③ physical access (stickers on the back of printers often have default accounts).
**Q5**: Printer SNMP community=public is also a treasure?
**A5**: Yes — many printers expose LDAP config and passwords directly over SNMP. `snmpwalk -c public <ip>` to sweep all OIDs.
**Q6**: All printers are on a separate management VLAN, can't get in?
**A6**: Pivot to other IoT-class devices: VoIP phones (often configured with LDAP), video conferencing (Polycom/Cisco), access control systems, UPS management cards, iLO/iDRAC/IPMI (the first few may all have domain-integrated credentials).

### Credential Surface in Azure/Entra Hybrid Environments
**Q1**: The target domain has Azure AD Connect (hybrid identity), where's the extra credential surface?
**A1**: The Azure AD Connect server itself is a tier-0 target — the MSOL_ account running on it has DCSync rights in AD; and the server has an ADSync database (LocalDB) containing the keys to decrypt hybrid passwords.
**Q2**: How exactly to harvest it?
**A2**: On the AAD Connect server (requires SYSTEM), use AADInternals or manually dump the keyset from LocalDB, and with DPAPI decrypt the MSOL_ account plaintext + Azure Service Account (Sync_) credentials.
**Q3**: What's the use of MSOL_?
**A3**: DCSync rights in the domain — equivalent to getting DA. And many environments forget to include the AAD Connect server in tier-0 protection, which is a big hole.
**Q4**: What about Sync_@<tenant>.onmicrosoft.com?
**A4**: Cloud permissions — usually has the Directory Synchronization Accounts role, can change user passwords and add admins. It's the classic springboard from on-prem to cloud.
**Q5**: The target uses pass-through auth or federated, not password hash sync?
**A5**: Pivot to the PTA agent server (there's a credential harvesting attack that can intercept authentication); or the token signing certificate on the ADFS server (Golden SAML).
**Q6**: Want to attack the cloud directly from on-prem user hashes?
**A6**: In PHS scenarios on-prem hashes can't log into the cloud directly (hash of hash), but after getting the hash, crack it offline → log into the cloud with the plaintext. Or use the AZUREADSSOACC$ machine account hash from Seamless SSO for a silver ticket → cloud SSO.

### MSSQL Linked Servers and xp_cmdshell for Credentials
**Q1**: Found MSSQL on the internal network and can connect with some domain account, how to dig into the credential surface?
**A1**: Three steps: ① `SELECT SYSTEM_USER, IS_SRVROLEMEMBER('sysadmin')` to check permissions; ② `EXEC sp_linkedservers` to see if there's a linked server to other SQL (common misconfig: linked uses sa or a high-priv account, can hop over); ③ if sysadmin, `xp_cmdshell` for direct command execution to grab LSASS.
**Q2**: Not sysadmin, only public, what else can be dug?
**A2**: Pivot: ① UNC path callback — `xp_dirtree \\<my>\a` forces the MSSQL service account to make a NetNTLMv2 callback, capture the hash; ② TRUSTWORTHY + db_owner to escalate to sysadmin (classic misconfig); ③ impersonate other logins (`EXECUTE AS LOGIN='sa'` if authorized).
**Q3**: What account does MSSQL run as?
**A3**: By default it may be NT Service\MSSQLSERVER (SYSTEM-equivalent on host) or a domain account (e.g. svc_sql). If a domain account + reused across multiple SQLs = lateral movement to multiple hosts; if SYSTEM and the server has unconstrained delegation = a chosen springboard.
**Q4**: What identity does a linked server use to connect to another SQL?
**A4**: Look at the self-mapping in sysservers: if it's "current context" it uses the current user; if a fixed login is configured (commonly sa/remote admin), it's equivalent to getting remote permissions. Try `SELECT * FROM OPENQUERY(<linked>, 'SELECT SYSTEM_USER, IS_SRVROLEMEMBER(''sysadmin'')')`.
**Q5**: xp_cmdshell is disabled, are there still command execution paths?
**A5**: `sp_configure` to enable it (requires sysadmin), CLR stored procedures loading .NET assemblies, Ole Automation Procedures, agent jobs (SQL Agent job with cmdexec type). Multiple paths.
**Q6**: MSSQL is completely unbreakable, what now?
**A6**: Pivot to other database service surfaces: Oracle (default dbsnmp/system weak passwords), MySQL (root no password / low-priv file read), PostgreSQL (trust auth misconfig), each with credential/command execution paths; or pivot to application config files (connection strings in web.config).

### Credential Holes on Mail Servers
**Q1**: The target environment has Exchange, where's the credential harvesting surface?
**A1**: Multiple layers: ① the Exchange server itself was often overlooked in the pre-tier-0 era, its LSASS has lots of interactive logons; ② Exchange service account EWS/Autodiscover auth can be relayed; ③ the mailbox content itself (search for keywords like password/account); ④ the OAB may contain old password files.
**Q2**: Got access to some user's mailbox, how to quickly dig for credentials?
**A2**: Search rules: `password / pwd / 密码 / 口令 / vpn / 账号 / credentials / .kdbx / .rdp`, plus account books in zip/rar/xlsx attachments. IT ops/HR mailboxes are especially fat.
**Q3**: Only normal user rights via EWS/OWA/Graph, can it be expanded?
**A3**: Check the ApplicationImpersonation RBAC role (if the target account has it, one account hits the whole company's mailboxes), check mailbox delegate permissions (some assistant delegates to the CEO), Autodiscover leaks the user list for spraying.
**Q4**: Exchange has historical CVEs to exploit (ProxyLogon/ProxyShell/ProxyNotShell)?
**A4**: Criteria: first check whether external assets are reachable + Exchange version build number + patch time. If not exploitable, pivot to Exchange service account relay: push HTTP auth to LDAPS.
**Q5**: No Exchange but other mail systems (Zimbra/Mailu/Tencent Exmail/Feishu Mail)?
**A5**: Pivot to the corresponding holes and credential points: Zimbra has many historical CVEs; cloud mail goes via API tokens (the internal admin console may be able to issue impersonation tokens). The universal principle of credential harvesting is "everyone's credentials have appeared in a mailbox at least once".
**Q6**: Can't access the mailbox, can I phish via SMTP relay?
**A6**: Pivot to "sending internal phishing mail": internal SMTP often allows unauthenticated sending, send a password reset email disguised as IT, with the link pointing to your own fake OWA/SSO, capturing plaintext. Credential harvesting has a social engineering side path.
### Kerberos AS-REQ Username Enumeration + Encryption Downgrade
**Q1**: Want to enumerate valid usernames (for later spray/AS-REP roast), what's fastest?
**A1**: Kerberos AS-REQ username enumeration: send AS-REQs without pre-auth, the KDC returns different error codes for existing/non-existing/pre-auth-required users (KDC_ERR_C_PRINCIPAL_UNKNOWN vs KDC_ERR_PREAUTH_REQUIRED). Tool: kerbrute. Fast and doesn't cause lockout.
**Q2**: Where do usernames come from?
**A2**: OSINT company email format (LinkedIn/website), internal LDAP anonymous or known-credential enumeration, SMB null session RID cycling, usernames appearing in GPO-related files, email signatures.
**Q3**: After enumerating usernames, besides spraying what else can be done?
**A3**: ① AS-REP roast those without pre-auth; ② timeroast (Windows-specific, old KDCs allow unauth requests for certain principals' tickets to probe existence); ③ precise targeted phishing (with real employee IDs).
**Q4**: After enumeration, found all accounts have msDS-SupportedEncryptionTypes allowing only AES, cracking cost is high, how to handle?
**A4**: Criteria: when the encryption policy is uniformly tightened (2019+ / security baseline), it means this is a deliberately hardened environment → abandon the "AS-REQ side optimization" orthogonal dimension, and move the username intel to "non-cracking paths" (certificate attacks, delegation abuse, ACL escalation, precise phishing). Downgrade has been discussed elsewhere, not repeating.
**Q5**: Got the username list, want to immediately do a "low-cost trial-and-error combination"?
**A5**: Combination matrix: enumerated usernames × (no pre-auth → AS-REP roast) × (very low-round spray → catch admin mailbox-prefix weak passwords) × (kerbrute password auth to determine liveness without lockout boundary). Each step must align with the lockout policy, don't let the enumeration results lock out accounts in reverse.
**Q6**: Want to capture Kerberos traffic on the wire for offline analysis?
**A6**: MITM (ARP spoof/DHCPv6 mitm6) to intercept port 88 traffic; or dig through already-captured AS-REPs in a pcap for encrypted timestamps to crack (but requires that account to be misconfigured without pre-auth or have a weak password). This path has low ROI, usually abandoned.

### Coping in the FIDO2/Passkey/WHfB Era
**Q1**: Target users log in with Windows Hello for Business (PIN + TPM), no NTLM in LSASS, what now?
**A1**: WHfB is certificate + TPM, the user's NTLM isn't in memory (unless SSO needs it), but the TGT is — pivot to sekurlsa::tickets to grab the TGT for pass-the-ticket. Or the certificate in the user's msDS-KeyCredentialLink is their own public key, can't directly reverse the key (it's in the TPM).
**Q2**: Want to get that user's NT hash (for PtH to services that don't support Kerberos)?
**A2**: UnPAC-the-hash: use the WHfB certificate to do PKINIT and get a TGT, the PAC_CREDENTIAL_INFO in the TGT's PAC contains the NTLM. Prerequisite: you must have that certificate (usually you don't, unless you control the CA). Or use the relevant kekeo module.
**Q3**: The user logs in with a pure FIDO2 hardware key, not even a TPM, any opportunity?
**A3**: Pivot to "downstream after the user logs in": the TGT is there, the session cookie is there, the DPAPI master key is already unlocked in memory → from the memory/process angle, you can still harvest the user's operational identity capability, just can't "get the password itself".
**Q4**: The app only accepts Kerberos + PKINIT, not NTLM?
**A4**: Modern trend (Disable NTLM is starting to roll out). Criteria: accept this reality, focus on Kerberos techniques (PtT, S4U, certificate abuse). NTLM-related techniques (relay/PtH) have declining prospects.
**Q5**: In a passkey/SSO environment, what low-hanging fruit remains?
**A5**: Pivot to session tokens / refresh tokens (browser cookies, Windows PRT/Primary Refresh Token), Azure AD Broker Plugin cookies (grabbing the PRT on Windows lets you log into all SSO apps in the cloud without a password).
**Q6**: How to grab the PRT?
**A6**: `dsregcmd /status` to check whether joined to AzureAD; use ROADtools/AADInternals/dirkjanm's pipe-related tricks, under SYSTEM privileges extract the PRT + session key from LSASS, encrypt and take it away to log into the cloud. This is the core of "cloud credential harvesting".
### Backup Systems: The Forgotten Credential Goldmine
**Q1**: The target environment has one of Veeam/CommVault/NetBackup/Rubrik — is it worth prioritizing?
**A1**: Absolutely — backup systems inherently need "access to all assets" permissions, typically hold DA or domain backup account hashes; and they're often excluded from EDR (to avoid impacting backup performance). It's a double goldmine for lateral movement and credential harvesting.
**Q2**: How exactly do you harvest from Veeam?
**A2**: The Veeam Backup server has SQL/PostgreSQL backend storing credentials, with encryption keys in the registry (Veeam has historical CVEs allowing unauthenticated credential reads). Additionally, Veeam uses a backup account, often DA or local admin.
**Q3**: After getting the backup account hash, besides using it as a domain credential, what else can you do?
**A3**: Use the backup account to request a "restore" of the latest backup of any machine → restore to a mountable location on the backup server → offline-extract SAM/ntds.dit/LSASS dumps from the restored image. Zero touch on the target machine.
**Q4**: The backup is stored on tape/offline media, can't restore directly?
**A4**: Pivot to recent online incremental backups/snapshots — most environments retain the last 7-30 days of online snapshots (RPO requirements).
**Q5**: The backup system is on an isolated management network, can't get in?
**A5**: Pivot to the "backup agent": backed-up machines have an agent installed, usually with mutual authentication to the backup server, and the agent service account often has lateral capability. Or attack the "backup configuration repository" (possibly a file share).
**Q6**: No access to the backup system at all?
**A6**: Pivot to similar "broad lateral surface" roles: monitoring systems (Zabbix/Nagios/PRTG often configured with admin agents), deployment systems (Ansible/SCCM), AV/EDR management consoles (SentinelOne/CrowdStrike admin accounts can push arbitrary payloads).

### GMSA/sMSA and KDS root key
**Q1**: The domain has GMSA (Group Managed Service Account), how to use it?
**A1**: GMSA passwords are auto-rotated by the KDC every 30 days, stored in the msDS-ManagedPassword blob, readable only by principals allowed by msDS-GroupMSAMembership. Criterion: if the account I control is in the allow list, I can read the GMSA password online.
**Q2**: How exactly to read it?
**A2**: `Get-ADServiceAccount -Identity <gmsa> -Properties msDS-ManagedPassword` or GMSApasswordReader / gMSADumper. Returns binary, decode to get current + previous NTLM.
**Q3**: Not in the allow-read list, can I escalate?
**A3**: Find an account with WriteProperty on msDS-GroupMSAMembership on the GMSA object (add yourself), or with WriteDACL on the ACE for that attribute.
**Q4**: Even nastier: after getting the KDS root key?
**A4**: The KDS root key is stored on the DC, readable by DA. With it you can offline-compute any GMSA password at any point in time (no need to maintain read access). Tool: GoldenGMSA.
**Q5**: What services run under GMSA?
**A5**: Usually critical cluster/load-balancing services: IIS app pools, SQL Server, SharePoint, Exchange DAG. Getting the GMSA hash equals the highest identity for that service.
**Q6**: No GMSA, only sMSA (standalone MSA)?
**A6**: sMSA passwords are stored in local LSA secrets, encrypted the same way as regular MSA → local SYSTEM can dump them. Pivot to the earlier "LSA secrets" chain.

### Cloud Credentials: The Cloud Console Metadata Analogy
**Q1**: If the internal machine is an "IaaS VM" (e.g. self-hosted vSphere but wired to Terraform, or running on a private cloud), is there a credential entry point similar to cloud metadata?
**A1**: Yes — check `~/.vmware/`, cloud-init logs, startup scripts for possible bootstrap credentials (bootstrap key, agent token). Private clouds also use config drive/nocloud to mount configuration.
**Q2**: The target machine is an Azure/AWS/GCP VM (even in a "hybrid" AD scenario)?
**A2**: Hit the cloud metadata: AWS IMDSv1 (v2 requires token) `169.254.169.254`, Azure IMDS `169.254.169.254/metadata/`, GCP `metadata.google.internal`. Returns temporary STS credentials, and with SSRF/command execution can also be hit remotely.
**Q3**: After getting cloud credentials, how to chain them with AD credentials?
**A3**: Check whether AD has "cloud admin accounts" — accounts SSO'd to the cloud; or conversely, the cloud's SSM/SecretsManager may store AD service account passwords (used for domain join etc.).
**Q4**: Can the managed identity on a cloud VM read KeyVault?
**A4**: If the target VM's managed identity has KeyVault permissions, `az keyvault secret list` in one go — may contain domain admin/service accounts in plaintext.
**Q5**: Fully isolated, internal machine can't reach the metadata endpoint?
**A5**: Pivot to CLI configs on the machine: `~/.aws/credentials`, `~/.azure/`, `~/.config/gcloud/` often hold long-lived access keys/refresh tokens.
**Q6**: Want to pivot from on-prem to the cloud credential surface, what's the starting point?
**A6**: The earlier Azure AD Connect chain + Golden SAML + PRT capture. Harvesting credentials into the cloud expands the attack surface from "internal network" to "tenant".

### Recording and Retreat: Discipline After Credential Harvesting
**Q1**: Harvested dozens of hashes + some plaintext in one operation, how to organize?
**A1**: Structure it: account name / type (user/machine/service) / hash type (NTLM/DCC2/AES) / source (which machine) / known privileges of that account / timestamp. Avoid chaotic reuse, and avoid missing high-value accounts.
**Q2**: When should you stop lateral movement and retreat first?
**A2**: Criteria: ① objective achieved (got the specified asset/DA); ② detection risk spikes (EDR alerts may already have fired); ③ credential surface is saturated (diminishing returns from further digging). Any of the three → record + retreat + persist.
**Q3**: What to do before retreating?
**A3**: Cleanup: delete dump files, clear event logs (note that clearing logs itself triggers alerts), revert registry changes, remove implants other than persistence. Don't be greedy.
**Q4**: What account to use for persistence?
**A4**: Don't use the highest-privilege account for persistence — use an inconspicuous service account or second-highest account for periodic beaconing back, keep DA as the nuke "used once at the critical moment". Layer it.
**Q5**: If credentials get rotated, how to quickly restore access?
**A5**: At least two independent entry points: ① credentials (may expire); ② Shadow Credentials / KeyCredentialLink (public-key based, unaffected by password rotation, one-time config valid long-term); ③ scheduled task/service persistence (doesn't depend on credentials).
**Q6**: Criterion: when to admit "this credential harvest failed"?
**A6**: Tried LSASS + SAM + LSA secrets + DPAPI + browser + service accounts + filesystem search + coerce/relay + spray across all dimensions → no progress → switch "credential harvesting" to "vulnerability path" (unauthenticated CVE, web app), or social engineering path (phishing, watering hole). Don't grind on a single dimension.
