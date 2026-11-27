# Privilege Escalation Foothold · Windows Privilege Escalation Decision Tree

### Just landed a low-priv shell — what's the first thing to do
**Q1**: I just got a shell with an unknown identity. What's the worst thing to do? Immediately dumping winPEAS. So what first?
**A1**: Spend 60 seconds orienting yourself first: `whoami`, `whoami /priv`, `whoami /groups`, `hostname`, `systeminfo`. Answer three questions: who am I, what shape is the machine in, and am I in a domain. Run automation without these three and you'll drown in irrelevant output while needlessly raising the risk of your landed files getting caught by EDR.
**Q2**: I'm a regular user at Medium integrity. What's the next criterion?
**A2**: Medium means even if you're in the local Administrators group you don't have a high-integrity token — this decides whether you go "escalate to SYSTEM" or "just need UAC bypass". Check `whoami /groups` for whether you're already in Administrators: in the group but Medium → UAC bypass; not in the group → genuine local privilege escalation.
**Q3**: What should I scan for first in `whoami /priv`?
**A3**: Scan for SeImpersonate, SeAssignPrimaryToken, SeBackup, SeRestore, SeDebug, SeTakeOwnership, SeLoadDriver. If even one is Enabled, the path is basically locked in — ten times faster than aimlessly digging through services.
**Q4**: If it's a service account (IIS APPPOOL/mssql etc.), how does priority change?
**A4**: Service accounts almost always carry SeImpersonate — head straight for the Potato family. This is the highest ROI path, don't take the long way around.
**Q5**: Recon is stuck on this path — commands restricted, output swallowed, shell unstable. Where do I pivot?
**A5**: Pivot to the orthogonal dimension of "stable foothold": first upgrade the shell to a stable callback or drop a beacon, or switch to a more complete execution channel. The prerequisite for privilege escalation is being able to execute commands reliably — the moment the shell drops, everything's wasted.
**Q6**: How do I retain recon info to avoid redundant work?
**A6**: Save a copy each of systeminfo/whoami /all/services/software/network to your own notes (not on the target disk). Privilege escalation is an iterative process — you'll often come back to compare, and re-running commands is both slow and increases exposure.

### I have SeImpersonate — how do I turn it into SYSTEM
**Q1**: SeImpersonate Enabled — which Potato should I pick?
**A1**: Check version and patches first. Old systems/COM available → JuicyPotato; new systems with RPC/COM blocked → PrintSpoofer (Spooler pipe), RoguePotato (remote OXID), GodPotato (more universal). The criterion is "which prerequisite holds on this box", not "which is newest".
**Q2**: PrintSpoofer reports it can't find the spoolss pipe — what now?
**A2**: Spooler is stopped. Don't bang your head — switch to RoguePotato/GodPotato, which don't depend on Spooler. SeImpersonate escalation is essentially "trick a SYSTEM process into connecting to my named pipe" — there are many implementations with different prerequisites, and trying each is cheap.
**Q3**: How do I verify real success rather than being fooled by the tool?
**A3**: Don't trust the tool's printed success. Make the payload do something verifiable: spawn a new high-priv process that calls back, or create a file in a directory only SYSTEM can write to. Seeing the SYSTEM token is what counts as real.
**Q4**: All Potatoes blocked by EDR (named pipe behavior detected) — what now?
**A4**: Pivot orthogonally: ① write your own token-stealing code to change the tool's signature; ② pivot to "the service account's own privileges" — it may have privileges over some database/share/domain object, and lateral movement or directly reading credentials is stealthier.
**Q5**: RoguePotato needs an external 135 relay, but the machine's outbound is restricted — what now?
**A5**: Do local port redirection to point OXID resolution back to loopback, or switch to fully-local GodPotato. When outbound is a hard constraint, prefer the "fully local" variant.

### I'm in the local Administrators group but only Medium integrity (need to get past UAC)
**Q1**: whoami /groups shows I'm in Administrators but I don't have high integrity — how do I get high privilege?
**A1**: This isn't "escalation", it's "getting past UAC". Pick an auto-elevate whitelisted program for UAC bypass (fodhelper, computerdefaults, sdclt, hijacking the relevant registry keys or DLLs). The criterion is the current UAC level: at the default level most of these bypasses work; at the highest level ("always notify") most fail.
**Q2**: How do I know which bypass still works on this Windows version?
**A2**: Match by build number. UAC bypass is highly version-dependent — old techniques get patched on new builds. Get `ver`/build first, then pick techniques within the corresponding window; don't ram old techniques into a new system.
**Q3**: I tried two fodhelper-class ones and no high-priv process popped — what now?
**A3**: UAC may be set to max or that auto-elevate entry removed. Pivot orthogonally: since you're already admin, use admin credentials to take a "non-interactive high-priv" path — create a service/scheduled task as SYSTEM, or PsExec to the local admin$, bypassing the UAC interaction model.
**Q4**: I have a cleartext admin password but I'm only Medium — cleanest way to get SYSTEM?
**A4**: Use that password to create/take over a service or scheduled task running as SYSTEM — steadier and stealthier than memory injection. When you have legitimate credentials, prefer "using legitimate mechanisms" over exploits.
**Q5**: All UAC bypasses fail and this box just won't give high privilege — where do I pivot?
**A5**: Change targets. Since you're already local admin, the lateral value (grabbing local hashes, reading LSASS, being a jump box) is already enough; downgrade "get SYSTEM on this box" and pivot to in-domain lateral movement — there's often another machine that's easier to get domain privileges on.

### Service-class escalation: unquoted service paths
**Q1**: I want to find unquoted service paths — how do I quickly locate exploitable ones?
**A1**: List service paths and look for the triple condition: "contains spaces AND is unquoted AND I can write to some intermediate directory level". All three are required to be exploitable. Spaces without write permission is a false positive — don't waste time.
**Q2**: Found a candidate — how do I confirm I can write to the hijack point?
**A2**: Test write permission on the directory before each space in the path (create a temp file and delete it). Can write → drop a same-named .exe to hijack; can't write → this one's void, look at the next.
**Q3**: The service is manual/disabled start — dropping a payload won't trigger it. What now?
**A3**: See if I can restart the service (sc start permission) or wait for a system reboot. If I can't trigger it actively, park it as "takes effect after reboot" persistence + escalation, while in parallel looking for a path I can trigger actively — don't just wait.
**Q4**: All these services are properly quoted — no way in. Where do I pivot?
**A4**: Pivot to the other two orthogonal faces of services: ① whether the service binary/directory ACL is writable (just swap the exe); ② whether the service's registry key ImagePath/permissions can be modified. Unquoted is just one kind of service misconfiguration.
**Q5**: How do I avoid breaking production business when modifying services (leaving traces/alerts)?
**A5**: Prefer non-critical services that can quickly self-recover; in the hijacked exe, first launch my payload then call the original real binary, keeping service functionality normal and reducing ops alerts.

### Service binary/registry writable (weak ACL)
**Q1**: Automation says a service binary is modifiable by me — how do I verify?
**A1**: Check effective permissions on that exe and its directory (icacls / accesschk approach). Confirm my user/group has Write or FullControl. The "writable" the tool reports must be personally re-verified — ACL inheritance often has pitfalls.
**Q2**: Once confirmed writable, what's the steadiest way to modify?
**A2**: Don't just delete the original file (may be locked/verified). Prefer "replace in place with a wrapper": first perform my high-priv action, then launch the backed-up original binary, keeping the service normal. Then trigger a restart or wait for reboot.
**Q3**: I have write permission on the service's registry key but not the file — can I escalate?
**A3**: Yes. Change ImagePath to point to my payload, or change FailureCommand (executed when the service fails), or add Parameters. The registry side and the file side are two independent attack surfaces — if one doesn't work, try the other.
**Q4**: The service runs at my level or lower — modifying it has no escalation value. What now?
**A4**: First confirm the service's running account. Only services running under SYSTEM/high-priv accounts have escalation value. Skip ones running under low privilege and go find LocalSystem services.
**Q5**: No weak-ACL services anywhere on the box — where do I pivot?
**A5**: Pivot to the broad category of "writable auto-execution points": scheduled tasks, startup items, Run keys, DLL search paths. Services are just one vehicle for automatic high-priv execution.

### SeBackup / SeRestore privilege in hand
**Q1**: whoami /priv has SeBackupPrivilege — how do I use it to escalate?
**A1**: SeBackup lets me read any file bypassing the DACL. Classic use: export the SAM, SYSTEM, SECURITY registry hives (or those in a volume shadow copy), and extract local account hashes offline. This doesn't directly give SYSTEM, but gives me the local admin hash for PtH.
**Q2**: I've copied out SAM/SYSTEM — next step?
**A2**: Offline, use a secretsdump-class tool to extract hashes, then do pass-the-hash against this machine/other machines with the same image. Criterion: local admin hashes are often reused across the same batch of machines — value far exceeds a single box.
**Q3**: The file is in use and can't be copied out — what now?
**A3**: Go through a volume shadow copy (VSS) to read locked files, or read using SeBackup-semantics backup APIs. Don't use plain copy to ram into a locked hive.
**Q4**: I only have SeRestore, not SeBackup — is the approach the same?
**A4**: No. SeRestore is "write any file/registry" — you can overwrite high-priv service binaries, modify registry keys, or even replace image-hijack-related keys to achieve execution. The escalation surface of write permission is more direct than read.
**Q5**: Got the hive but hashes won't crack and PtH is disabled — where do I pivot?
**A5**: Pivot to the DPAPI/domain credential surface: the SECURITY hive also contains LSA secrets, cached domain credentials, service account passwords. Extracting these often has more lateral value than cracking local hashes.

### SeDebugPrivilege in hand
**Q1**: I have SeDebugPrivilege — can I escalate directly?
**A1**: Yes. SeDebug lets me open any process (including SYSTEM processes). Most direct: inject into a SYSTEM process, or duplicate its token to spawn a high-priv process, or directly dump lsass. The criterion is "which action looks lightest to EDR".
**Q2**: Directly dumping lsass is too conspicuous — any other uses?
**A2**: Yes. Use SeDebug to find a SYSTEM process, DuplicateToken then CreateProcessWithToken to spawn my process, without touching lsass — gentler behavior. Token theft is stealthier than memory dump.
**Q3**: Injection blocked by EDR (remote thread/memory write hooked) — what now?
**A3**: Pivot orthogonally: switch to the token-duplication route (no writing to target memory), or use other privileges I already have besides SeDebug. Don't repeatedly ram the heavily-monitored injection primitives.
**Q4**: I confirm I have SeDebug but my code's OpenProcess is still denied — why?
**A4**: The privilege may be in Disabled state — you need to Enable it in the token first. Many tools call without explicitly enabling the privilege. AdjustTokenPrivileges to enable it before operating.

### When to use kernel/system exploit escalation (exploit class)
**Q1**: Config-class all tried and no luck — should I go for a kernel exploit?
**A1**: Kernel exploits are a "high reward, high risk" option. Criteria: ① can precisely match OS build and patchlevel; ② the exploit is stable and unlikely to BSOD; ③ business can tolerate potential crashes. If not all three, use cautiously — a BSOD destroys the foothold and alerts ops.
**Q2**: How do I turn systeminfo's patch info into a usable exploit list?
**A2**: Compare the installed KB list against known escalation CVEs (Watson/WES-NG approach), narrowing to the few "missing the corresponding patch". Don't blind-fire a pile of generic exploits.
**Q3**: How do I locate things like MS17-010?
**A3**: That's on the remote SMB surface, usually for lateral movement rather than local escalation; local escalation looks more at CVE-class kernel LPEs (e.g. win32k/ALPC/CLFS escalation of various years). First distinguish "local LPE" from "remote RCE" when selecting.
**Q4**: The exploit ran, no escalation and no crash — how do I judge?
**A4**: Most likely the patch was actually applied, or the build doesn't match. Don't re-run (increases crash probability). Go back and verify the exact build/patch; if it doesn't match, switch exploits or abandon this line entirely.
**Q5**: The kernel route is a dead end overall (all patched) — where do I pivot?
**A5**: Pivot to the "third-party software local vulnerability" surface: installed AV/drivers/databases/backup software often have local escalation vulnerabilities (BYOVD vulnerable drivers especially). System patches all present ≠ third-party patches all present.
### Credential Scavenging: Cleartext in Filesystems and Configs
**Q1**: Config-based privilege escalation is a dead end. I want to hunt for credentials — where do I look first?
**A1**: Start with "deployment/ops leftovers": unattend.xml, sysprep.inf, the Autologon registry key, various web/app configs (connection strings), hardcoded passwords in scripts, PowerShell history. These have the highest hit rate.
**Q2**: How do I pick keywords?
**A2**: Grep the whole disk / key directories for password, pwd, pass, cpassword, connectionstring, secret, AccessKey, etc. The criterion is "which password maps to a higher-privileged account or a domain account".
**Q3**: I found a pile of passwords — which do I try first?
**A3**: Sort by privilege value: domain admin/service accounts > local admin > others. First verify whether it can escalate on this host (runas/service); if not, pivot to lateral movement. Don't blindly try them in the order you found them.
**Q4**: How do I handle cpassword in GPP?
**A4**: Groups.xml and similar in SYSVOL contain cpassword, decryptable directly with the public fixed AES key. This is a classic in-domain leftover and worth hunting specifically. What it decrypts to is often a local admin password — high lateral value.
**Q5**: I've searched everywhere and found no cleartext passwords — where do I pivot?
**A5**: Pivot to the encrypted-credential surface: DPAPI blobs, credentials saved by browsers/mail clients/database clients, Windows Credential Manager. No cleartext doesn't mean no credentials — it just means you need to decrypt.

### How to Decrypt DPAPI-Protected Credentials
**Q1**: I found some DPAPI-encrypted blobs — how do I decrypt them?
**A1**: DPAPI user master keys are protected by the user's logon password. If I'm already running in that user's context, I can call CryptUnprotectData directly; if I have that user's password or its hash, I can decrypt the masterkey offline and then the blob.
**Q2**: I'm not in that user's context and have no password — can I still decrypt?
**A2**: If I'm already local SYSTEM/domain admin, I can use the DPAPI backup key (domain-level) to decrypt any user's blob. So DPAPI is often a tool for "further harvesting other users' credentials after gaining high privilege", not a starting point.
**Q3**: What's worth paying attention to in what gets decrypted?
**A3**: Saved RDP credentials, account passwords stored by scheduled tasks, browser cookies/passwords, Wi-Fi, VPN credentials. The criterion is again "which one leads to higher privilege or more hosts".
**Q4**: DPAPI decryption is completely stuck — where do I pivot?
**A4**: Pivot to the LSASS memory surface — many credentials are cleartext/reusable tickets in memory, no need to decrypt DPAPI. DPAPI and LSASS are two independent credential sources.

### Trade-offs in Dumping Credentials from LSASS
**Q1**: I've reached local admin/SYSTEM and want to dump lsass — just mimikatz sekurlsa?
**A1**: Assess EDR first. lsass access is the number-one monitoring point. Criteria: does the target have EDR, does lsass have PPL protection, can I tolerate one high-risk action. With EDR, don't run classic tools bare.
**Q2**: lsass has PPL (RunAsPPL) enabled and I can't read it — what now?
**A2**: Either use BYOVD to load a signed driver and strip PPL, or bypass it — pivot to credential sources that don't touch lsass (DPAPI, cached hashes, ticket files, registry secrets). Don't force PPL head-on; it's a big action.
**Q3**: I want to dump but stay low-profile — how do I reduce the signature?
**A3**: Don't use known tool names/memory signatures: use built-in mechanisms (like comsvcs MiniDump) to drop a dump file, then pull it back for offline parsing. Separate "reading memory" from "parsing" to reduce suspicious behavior on the target.
**Q4**: The dump only has hashes, no cleartext — what now?
**A4**: Newer systems don't cache cleartext by default (WDigest off). With hashes, go PtH/PtT, or grab Kerberos tickets (PtT). Don't obsess over cleartext — hashes/tickets work just as well for lateral movement.
**Q5**: lsass is completely untouchable (PPL + EDR double protection) — where do I pivot?
**A5**: Pivot to "domain-side attacks that don't touch lsass": Kerberoast, AS-REP roast, ADCS certificate abuse, DCSync (if already high-priv). These get credentials from tickets/certificates, bypassing local memory.

### Privilege Escalation via Writable Scheduled Tasks
**Q1**: I want to find hijackable scheduled tasks — what's the criterion?
**A1**: Find "runs as a high-privileged account + the script/program the task calls is writable by me, or the task definition file is writable by me". List tasks, look at Run As and the file paths the Action points to, then test write permissions one by one.
**Q2**: I found a SYSTEM task but the trigger is "every day at 3 AM" — do I have to wait all night to exploit it?
**A2**: See if I can trigger it manually (schtasks /run permission) or change the trigger. If not, treat it as a "fires on schedule" escalation + persistence, and in parallel look for an immediately-triggerable path — don't stall the whole front on waiting.
**Q3**: The directory the task points to is writable by me, but the file itself has strict permissions — can I still exploit it?
**A3**: Look at DLL search/relative paths: if the task loads a DLL from a writable directory or calls a program via a relative path, I can drop a same-named file to hijack. A writable directory is often more useful than a writable file.
**Q4**: The scheduled task angle is completely sealed off — where do I pivot?
**A4**: Pivot to other automatic high-privilege execution points: services, Run/RunOnce registry keys, the Startup folder, WMI event subscriptions. Scheduled tasks are just one implementation of "scheduled high-privilege execution".

### Hijackable Startup Items / Run Keys / AutoElevate Programs
**Q1**: I want to escalate via a boot-time autostart program — what do I look at first?
**A1**: Enumerate HKLM and each user's Run/RunOnce, the Startup folder, and autostart programs launched with high privilege. Criterion: the autostart item runs as a higher-privileged account, and its exe/DLL/directory is writable by me.
**Q2**: I can write to HKLM Run but the item runs as the current user — is that useful?
**A2**: That's just persistence, not escalation. To escalate, find items that autostart as admin/SYSTEM or another user. Distinguish the two goals — "persistence" and "escalation" — don't mix them up.
**Q3**: I found a program that runs when an admin logs in, and it's in a writable directory — what now?
**A3**: Drop a hijacking binary/DLL and wait for the admin's next login to trigger it. This is "wait for high-privileged user interaction" escalation; the payoff depends on whether a high-privileged user will log into that machine. If nobody logs in, the value is limited.
**Q4**: No high-privileged user will log into this machine, so this angle is void — where do I pivot?
**A4**: Pivot to "interaction-independent" automatic execution: SYSTEM services/scheduled tasks run even with nobody logged in. Techniques requiring user interaction are a dead end on unattended servers.

### DLL Hijacking / DLL Search Order
**Q1**: I've got my eye on a high-privileged program and want to DLL-hijack it — how do I judge feasibility?
**A1**: Find a DLL the program loads that's missing from the system directory, or that gets found first from a writable directory (search order/side-loading). Use process monitoring to spot NAME NOT FOUND records when it loads, to pinpoint the droppable DLL name and path.
**Q2**: The target DLL already exists in System32 — can I still hijack?
**A2**: If the program uses a relative path, or its working directory is early in the search order and writable, my DLL may still get hit first. The criterion is "is my writable directory ahead of the real DLL in the program's actual search order".
**Q3**: I dropped the DLL but the program crashed without running my code — what now?
**A3**: My proxy DLL must forward the original DLL's exports (proxy/forward), otherwise the program crashes on a missing function. Hijacking must "run mine without breaking the original functionality".
**Q4**: The program has DLL signature verification/anti-tampering and the hijack fails — where do I pivot?
**A4**: Pivot to another high-privileged program, or to a non-DLL surface (services/tasks/credentials). DLL hijacking depends on a specific program's load behavior; switching targets is more cost-effective than grinding against the protection.

### PATH Environment Variable Hijacking
**Q1**: I found a writable directory in the system PATH that's ordered early — can I escalate?
**A1**: Yes, if some high-privileged service/task/program calls a command without a full path (e.g. just `cmd`, or a tool name), it'll hit the same-named exe in my writable directory first via PATH. First confirm "a high-privileged process will call a command by short name".
**Q2**: How do I find high-privileged calls that would be triggered this way?
**A2**: Look at programs called by short name in services/scheduled tasks/logon scripts, or helper tools some programs probe at startup. Without a trigger, a writable PATH directory is just a potential surface, not a real move.
**Q3**: This doesn't hold up — where do I pivot?
**A3**: Pivot to specific DLL search hijacking or the service/task surface. PATH hijacking depends on the relatively rare premise of "short-name invocation"; if it doesn't hold, don't linger.

### AlwaysInstallElevated Policy
**Q1**: I want to check AlwaysInstallElevated — what do I check?
**A1**: Check whether AlwaysInstallElevated is 1 under both HKLM and HKCU for Installer. Both must be 1 for it to take effect — then any .msi installs as SYSTEM.
**Q2**: Confirmed both are 1 — how do I exploit it?
**A2**: Generate an .msi that runs my payload, install it silently with msiexec, and you get SYSTEM. This is an extremely clean one — a policy misconfiguration is an instant win.
**Q3**: Only HKCU is 1, HKLM is 0 — can I use it?
**A3**: No, both must be 1. Missing one voids it — don't waste time building an msi, pivot to other surfaces.

### Local Vulnerabilities in Installed Third-Party Software / BYOVD
**Q1**: The system is fully patched — is there still an escalation surface?
**A1**: Yes. Enumerate installed third-party software and their service/driver versions: AV, backup, virtualization, database, remote management tools often carry local privilege escalation vulns. Fully patched OS ≠ fully patched third-party.
**Q2**: How do I turn installed software into a usable vuln?
**A2**: List installed program versions and compare against known local privilege escalation CVEs. Focus on "third-party services running as SYSTEM" and "loaded third-party kernel drivers".
**Q3**: I want to use BYOVD — what's the criterion?
**A3**: I need to be able to install/load a known vulnerable signed driver (requires admin first) — so BYOVD is more for "admin→kernel/bypass EDR", not starting from low privilege. Understand its place in the chain.
**Q4**: No third-party vulns either — where do I pivot?
**A4**: Back to credential scavenging and lateral movement: if you can't escalate on this host, switch machines. There's always a host in the internal network with looser config or older patches — don't grind one machine to the end.

### Domain Machines: Local Escalation or Straight for Domain Privilege
**Q1**: This is a domain member machine and I've got local SYSTEM — next do I go for domain privilege or keep working the local host?
**A1**: Local SYSTEM has already squeezed the host's value dry — shift focus to the domain. Use the machine account under SYSTEM identity for domain recon (BloodHound data), and grab tickets/hashes of domain users who logged into this host. Local SYSTEM is a springboard to the domain, not the endpoint.
**Q2**: I don't have local SYSTEM yet, but there might be a faster path in the domain — how do I weigh it?
**A2**: Assess in parallel: if the domain side has Kerberoast/AS-REP/ADCS ESC/credential-less zerologon/PetitPotam+ADCS chains, it may reach domain admin faster than local escalation. The criterion is "which path's prerequisites I've already met".
**Q3**: Local escalation is completely stuck, but I have a normal domain account — where do I pivot?
**A3**: Fully pivot to domain-side attacks that don't need local high privilege: Kerberoast to get service account hashes for offline cracking, AS-REP roast to find accounts without pre-auth, check ACL misconfigurations (BloodHound to find controllable paths). A low-priv domain account is itself a key.
**Q4**: I've got domain admin — do I still need to come back and get local SYSTEM on this host?
**A4**: Usually not. With domain admin you can PsExec/WMI any domain member to get SYSTEM. Don't do useless work in reverse; spend the domain admin privilege on target hosts/DCs, that's the point.

### Kerberoast from a Foothold
**Q1**: I only have a normal domain account and want to Kerberoast — are the prerequisites enough?
**A1**: Yes. Any authenticated domain user can request TGS for SPN accounts. First enumerate user accounts with SPNs (service accounts), request their tickets, crack offline. A low-priv account can launch it.
**Q2**: I roasted a pile of tickets — which do I crack first?
**A2**: Prioritize those whose SPN belongs to a high-privileged/domain admin group, or whose password is likely weak (old service accounts). The criterion is "biggest privilege jump after cracking". Don't spread effort evenly.
**Q3**: All tickets use strong passwords (AES) and offline cracking won't budge — what now?
**A3**: Pivot to AS-REP roast (find accounts with pre-auth disabled), or to the ACL/certificate surface. Kerberoast is only efficient when "weak-password service accounts exist"; strong-password environments need a different dimension.
**Q4**: There are no roastable SPN accounts in the domain — where do I pivot?
**A4**: Pivot to ADCS certificate abuse (ESC series) or delegation misconfigurations (constrained/unconstrained/RBCD). These don't rely on weak passwords — they rely on misconfigurations.

### Judging ADCS Certificate Template Abuse (ESC Series)
**Q1**: There's a CA in the domain and I want to see if there's an ESC escalation surface — what do I look at first?
**A1**: Enumerate certificate templates (Certify/certipy approach), find templates that are "low-priv enrollable + allow specifying an arbitrary SAN/can be used for authentication" (ESC1 class), or CA misconfigurations (ESC6/ESC8 etc.). The criterion is "can my low-priv identity enroll a certificate that impersonates a high-privileged account".
**Q2**: I found a suspicious template — how do I confirm it's exploitable?
**A2**: Check whether it lets the enrollee supply the subject, whether the EKU includes client authentication, and whether my group is in the enroll permission. All three together make ESC1 usable. If one is missing, look at other ESC numbers.
**Q3**: After enrolling a certificate, how do I turn it into privilege?
**A3**: Use the certificate for PKINIT authentication to get the target account's TGT, or grab its NT hash. A certificate is a credential for "authenticating as the target" — getting it equals getting that account.
**Q4**: The CA is all correctly configured with no ESC surface — where do I pivot?
**A4**: Pivot to delegation abuse, DACL attack paths (BloodHound), or coerced authentication + relay (PetitPotam→ADCS ESC8 needs web enrollment). ADCS is just one of many domain escalation surfaces.
### PrintNightmare / Spooler Class
**Q1**: I want to use Spooler-related vulnerabilities for local privilege escalation — what's the criterion?
**A1**: First confirm the Print Spooler service is running and the corresponding patch isn't applied. PrintNightmare-class bugs can locally load a malicious driver DLL to execute as SYSTEM. If the service is stopped or all patches are applied, it's a dead end.
**Q2**: I triggered local PrintNightmare privilege escalation but nothing happened — what now?
**A2**: Most likely the patch is applied or the Point-and-Print policy is tightened. Don't re-trigger repeatedly (easy to leave a pile of event logs). Verify the patch; if that fails, pivot to another driver/service surface.
**Q3**: This path is blocked — where do I pivot?
**A3**: Pivot to other surfaces where "a service loads my controllable content as SYSTEM," or pivot to credential-based lateral movement. A single CVE being patched doesn't mean the whole box is clean, but don't burn all your time on one CVE either.

### Credential Reuse: Come Back for Local PrivEsc After Lateral Movement
**Q1**: I can't escalate locally, but I grabbed a batch of passwords/hashes elsewhere — how do I use them to escalate on this box?
**A1**: Validate them one by one on the local machine: some local/domain account password might be a local admin here. Use it via runas/PtH to reach high privilege on this box. PrivEsc doesn't have to rely on a vulnerability — credential reuse often lands in one shot.
**Q2**: How do I quickly tell whether a given hash is local admin?
**A2**: Run a PtH authentication test against the local machine (e.g. access admin$ / SMB auth). Success means local admin — go straight to PsExec for SYSTEM. Don't runas by hand one at a time.
**Q3**: None of the hashes I hold are accepted locally — where do I pivot?
**A3**: Pivot to "harvest credentials of other users on this box" or domain-side attacks. If the box doesn't accept foreign hashes, dig out the credentials it does recognize from its own memory/DPAPI.

### Only a Hash, No Cleartext: PtH or Crack
**Q1**: I captured an NTLM hash but no cleartext — should I PtH or take it to cracking?
**A1**: PtH first — an NTLM hash can be used directly for NTLM-authenticated lateral movement/privilege escalation, no cleartext needed. Only crack if the target only accepts Kerberos or I need cleartext to reuse on non-Windows systems.
**Q2**: The target environment has NTLM disabled and PtH doesn't work — what now?
**A2**: Pivot to Kerberos: use the hash for overpass-the-hash to get a TGT (pass-the-key), then PtT. A hash isn't just for PtH — it can also be exchanged for Kerberos tickets.
**Q3**: Both paths are limited (NTLM disabled + strict Kerberos policy) — where do I pivot?
**A3**: Pivot to cracking out the cleartext and then going through a legitimate login channel, or switch credential sources. When auth protocols are tightened, falling back to "logging in with cleartext like a normal user" is the most reliable.

### Restricted Execution Environment: AppLocker / WDAC / Constrained Language Mode
**Q1**: My PowerShell is in Constrained Language Mode and my PrivEsc script won't run — what now?
**A1**: First confirm the source of the restriction (CLM triggered by AppLocker/WDAC). Bypass ideas: go through non-PowerShell execution (trusted LOLBins, compiled exe, other script engines), or find a known CLM bypass. Don't force it inside the locked-down PS.
**Q2**: exe is also blocked by the AppLocker whitelist — what now?
**A2**: Go through writable paths Microsoft allows by default (certain system directory whitelist exceptions), or use a trusted LOLBin to load my logic. The criterion is "which execution path falls in the cracks of the whitelist policy."
**Q3**: Execution restrictions are so tight that no payload can land — where do I pivot?
**A3**: Pivot to routes that "don't require landing a new executable": use only built-in system tools (living-off-the-land) to complete reconnaissance and credential harvesting, or pick the PrivEsc point in "misconfiguration" (modify a service/task, execute via the system's own mechanism) rather than dropping a binary.

### PrivEsc Under Non-Interactive Command Execution Only (No Stable Shell)
**Q1**: I can only execute single commands through a Web/command injection point, no interactive shell — how do I escalate?
**A1**: First find a way to upgrade execution: each command being independent and stateless makes PrivEsc very hard. Prioritize landing a stable callback (reverse shell) to get interaction and context. Without a stable channel, PrivEsc is nearly impossible.
**Q2**: Outbound is blocked and I can't pop a reverse shell — what now?
**A2**: Pivot to bind connections, or go through already-open ports/protocol tunnels (DNS, HTTP tunnels, reuse of already-open service ports). When the execution channel is blocked, first solve "how to communicate stably," then talk about PrivEsc.
**Q3**: The channel just won't come up and I can only blind-fire single commands — where do I pivot?
**A3**: Turn PrivEsc into a "one-shot completable" action: use a single command to write an msi/service/task that makes the system execute my payload at high privilege, converting "interactive PrivEsc" into "drop and it auto-executes at high privilege."

### What to Do When EDR/AV Blocks PrivEsc Actions
**Q1**: My PrivEsc exploit/tool gets killed the moment it lands — how do I tell whether it's static or behavioral detection?
**A1**: Distinguish first: killed on landing = static signature; blocked only at some execution step = behavioral detection. For static problems, modify the sample (recompile/remove signatures/fileless execution); for behavioral problems, switch the technique path rather than the evasion. Getting the direction wrong wastes effort.
**Q2**: After static evasion it's still blocked at runtime by behavior — what now?
**A2**: That means what's blocked is the "action pattern" (e.g. injecting into lsass, named pipe patterns). Switch to a path that achieves the same goal with different behavior: token duplication instead of injection, misconfiguration exploitation instead of memory operations.
**Q3**: Will repeatedly trying evasion tip them off?
**A3**: Yes. Every kill generates an alert. Don't keep hammering EDR on one important machine. Criterion: if two or three attempts fail, stop, pivot to the "least attack-like" configuration-class PrivEsc, or switch machines.
**Q4**: This box's EDR is too tough and all my PrivEsc actions are exposed — where do I pivot?
**A4**: Pivot to routes that don't require high-risk actions on this box: domain-side attacks (Kerberoast/ADCS launched from elsewhere), or lateral straight to a host with weak EDR and come back. Bypass the machine that's a hard head-on fight.

### Service Account Privileges Over External Resources (Lateral Movement as PrivEsc)
**Q1**: I'm a database/application service account and can't escalate locally — does it have any other value?
**A1**: Yes. Service accounts often have privileges over databases, file shares, and other servers. Rather than grinding on local SYSTEM, use its existing permissions to move laterally: connect to the database to execute commands, access shares/hosts it has rights to. The account identity itself is privilege.
**Q2**: For example, I'm the mssql service account — how do I use it?
**A2**: That account is often high-privileged in the database; execute OS commands through the DB (if the relevant features are enabled), or use its domain identity to roast/delegate. The criterion is "whether its privileges elsewhere are worth more than local SYSTEM."
**Q3**: The service account's external privileges are also limited — where do I pivot?
**A3**: Go back to harvesting other credentials it caches in local memory, or pivot to ordinary domain-side attacks. Once an account is squeezed dry, switch attack surfaces — don't spin in place on a single identity.

### WSUS / SCCM / Internal Distribution System Misconfiguration
**Q1**: I suspect I can escalate via the patch/software distribution system — what do I look at first?
**A1**: Check whether the box is configured with an internal WSUS over HTTP (not HTTPS), or has an SCCM client. WSUS over HTTP can be MITM'd to push a malicious "update" that executes as SYSTEM; SCCM has multiple abuses (NAA credentials, policy push).
**Q2**: WSUS is HTTP but I'm not in a MITM position — what now?
**A2**: You need to be able to tamper with the traffic from this box to WSUS (local hosts/proxy rewrite, or a network position). If you can't MITM, this path doesn't hold — pivot to the SCCM client side or another surface.
**Q3**: These enterprise distribution surfaces are absent or all hardened — where do I pivot?
**A3**: Pivot to standard local PrivEsc and credential surfaces. Distribution system abuse is an "environment-specific high-yield" surface; if it doesn't exist, don't force it — return to the main line.

### WMI Event Subscription / Other Auto-Execution Persistence Points Reused for PrivEsc
**Q1**: The usual auto-execution points (services/tasks/Run) are all locked down — what other high-privilege trigger surfaces are there?
**A1**: WMI permanent event subscriptions, logon scripts (pushed via GPO), Image File Execution Options (IFEO) hijacking, accessibility features (sticky keys class, requires high privilege to write first). Find any one where "execution is at high privilege and the definition/target is writable by me."
**Q2**: How should I think about whether I can write to a GPO-pushed logon script directory?
**A2**: If I can write the logon script in SYSVOL or a file it references, I can affect all users/machines applying that GPO — PrivEsc and lateral movement in one. But this usually requires some existing domain privilege; the criterion is "whether my current privileges are enough to modify that point."
**Q3**: These obscure points are all unwritable too — where do I pivot?
**A3**: That means the local configuration surface is basically squeezed dry. Pivot to credentials/domain side, or switch machines. After exhausting all auto-execution points with no result, the marginal return of continuing to hunt similar points is very low.

### How to Stabilize a Foothold After Escalating to SYSTEM
**Q1**: I've got SYSTEM — what do I do first so I don't lose it?
**A1**: Solidify the foothold first: ensure a callback/persistence independent of the current vulnerability (a high-privilege service or task), then harvest all local credentials (hashes/tickets/DPAPI). Don't rush to show off with lateral movement — first secure "I can get back in" and "I hold the keys."
**Q2**: Which persistence is most stable and low-profile?
**A2**: Prefer "looks normal" mechanisms: a plainly-named service/scheduled task, or reuse an existing legitimate autostart entry. Avoid high-signature backdoors. The criterion is "inconspicuous during routine ops checks."
**Q3**: Should I clear logs right away?
**A3**: Be careful. Large-scale log clearing is itself a strong alert signal. Prefer precisely handling key entries or relying on behavioral camouflage rather than wiping everything. Clearing too cleanly is more suspicious than leaving some noise.
**Q4**: I've got SYSTEM but this is an isolated box (not domain-joined, no lateral value) — where do I pivot?
**A4**: Reassess the target's value: if it's just an edge machine, shift focus to the network segments/credentials it can reach. SYSTEM itself isn't the goal — what it connects to is.

### All-Out PrivEsc Failure: Return to Information Gathering and Rescan
**Q1**: I've tried configuration, kernel, credentials, and domain side — all stuck. Should I give up on this box?
**A1**: Don't give up yet — first suspect "I missed something in the scan." PrivEsc failure is nine times out of ten incomplete information: cross-validate with another automated tool, manually re-check services/tasks/credentials, look for software directories in non-default paths. Blind spots are more common than "truly no holes."
**Q2**: For a rescan, which common blind spots should I specifically cover?
**A2**: Configs deep in user profiles, unconventional drive letters/directories, scheduled task XML definitions, obscure autostart keys in the registry, stopped-but-startable services, PowerShell/command history, process command lines in memory (including cleartext password arguments).
**Q3**: Would switching identity perspectives reveal new surfaces?
**A3**: Yes. Some writable points/credentials are only visible to specific users. If I can switch to the context of another already-controlled account and rescan, it often exposes attack surfaces previously invisible. The privilege surface changes with identity.
**Q4**: If a rescan truly yields nothing, how do I pivot rationally?
**A4**: Pivot to lateral movement — don't invest infinitely in a single box. Criterion: has this box's information value (credentials, connectivity) been sufficiently extracted for this objective? If so, treat it as a jump box and go hit a neighbor with looser configuration. Red teaming is about finding the weakest link, not conquering the hardest machine.
**Q5**: What if this box is the critical target that must be taken (e.g. the target data is on this machine) and I still can't escalate?
**A5**: Then change the tactical objective: you don't necessarily need SYSTEM to get the data. Can I read the target files/database directly with current privileges? If so, bypass PrivEsc and grab the prize directly. PrivEsc is a means, not the end — keep your eyes on the real loot.

### SeTakeOwnership / SeRestore Combo to Seize High-Privilege Files
**Q1**: I have SeTakeOwnershipPrivilege — can it alone escalate?
**A1**: Not alone — it only lets me "take ownership of any object." The PrivEsc chain is: first TakeOwnership of a high-privilege service's exe/key file, become owner, then grant myself a DACL change (owner can change permissions), then write my payload. It only closes the loop when paired with "change ACL + write file."
**Q2**: I want to take over a SYSTEM service's binary — how do I pick the target most reliably?
**A2**: Pick a non-core, restartable service binary that launches as SYSTEM; after taking over, replace it with a wrapper (run mine first, then call the original logic), and trigger a restart to take effect. Don't take over critical system files — breaking them destabilizes the whole box and alerts ops.
**Q3**: I took over and changed permissions, but the file is locked by a process and I can't write to it — what now?
**A3**: Change the file of a service that isn't currently running/can be stopped, or change the registry side (ImagePath pointing to a writable location) to avoid the lock. Locking is a common pitfall of file replacement — switch to an "unloaded target" to bypass it.
**Q4**: I only have SeTakeOwnership without the accompanying write/ACL-change capability, so this chain is broken — where do I pivot?
**A4**: Pivot to other clear single-point privileges (SeImpersonate/SeBackup/SeRestore/SeDebug) or configuration-class surfaces. Privilege-based PrivEsc is about "whether this privilege's full exploitation chain is closed"; if the chain isn't closed, don't burn time — switch to a privilege that can form a chain independently.

### Session Hijacking: Steal Tokens/Sessions of Already-Logged-In High-Privilege Users
**Q1**: I'm already local SYSTEM and other users are logged in on the machine — can I move laterally to that identity?
**A1**: Yes. SYSTEM can enumerate current logon sessions (query user / process tokens), steal the tokens of other logged-in users (possibly domain admins/ops) to spawn processes, or hijack their RDP/interactive sessions. The criterion is: is there a higher-value identity than what I currently hold logged in right now?
**Q2**: There's an admin's disconnected RDP session — how do I exploit it?
**A2**: As SYSTEM, take over/connect that disconnected session to my session (tscon-class mechanism) to enter its desktop context without a password. This is the classic jump-box move of "trading SYSTEM for a domain high-privilege user identity."
**Q3**: I want to steal its token but that user's process is protected/EDR is watching — what now?
**A3**: Trade for credentials instead of tokens: since that user is logged in, their credentials/tickets are very likely in lsass or DPAPI — grab hashes/tickets for lateral movement, avoiding direct operation on their process. Token theft and credential theft are two paths; if one is watched, switch to the other.
**Q4**: No other high-privilege user is logged in on the machine at all, so this is void — where do I pivot?
**A4**: Pivot to "wait for or induce a high-privilege user to log in" (plant a collection point triggered on logon), or pivot directly to active domain-side attacks. Session hijacking depends on "a high-privilege user being present"; if no one's there, don't count on it — return to the active route.
### Privilege Escalation Approach Differences for Standalone Workgroup Hosts
**Q1**: This is a standalone workgroup machine, not domain-joined. Does the privilege escalation mindset need to change?
**A1**: Yes, it does. Without a domain, there are no domain-side shortcuts like Kerberoast/ADCS/DCSync, so the focus shifts entirely to the local machine: misconfigurations (services/tasks/AlwaysInstallElevated), single points of privilege, kernel/third-party vulnerabilities, and local credentials. The attack surface narrows but also becomes more concentrated.
**Q2**: How should the credential value of a workgroup machine be assessed?
**A2**: Check whether the local account password is reused on other workgroup machines—standalone machines are often deployed in bulk with the same local administrator password (especially when there is no LAPS). Capture the local admin hash and use PtH to sweep the same subnet; this often gives you access to multiple machines at once.
**Q3**: Local privilege escalation is stuck, and there is no domain to leverage. What do we rely on for lateral movement?
**A3**: Local credential reuse + network service vulnerabilities. Pivoting: grab local credentials from the local SAM/LSASS to PtH into neighboring machines, or find exploitable services exposed on the same subnet (SMB/RDP/databases) and directly breach another machine. Without a domain, "credential reuse + service vulnerabilities" is the mainstay of lateral movement.
**Q4**: The target is just this one isolated machine, passwords are not reused, and the services have no holes. Is there absolutely no way left?
**A4**: Go back to the most basic criteria: rescan information blind spots (see the "total failure" chain), and reassess whether privilege escalation is really needed—if the loot can already be taken with current privileges, just grab the data and wrap up. After exhausting the local surface of an isolated machine, the marginal value of privilege escalation must be recalibrated against the mission objective.
