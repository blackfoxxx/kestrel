# Privilege Escalation Foothold · First Round of Internal Recon After Landing a Foothold

### Once You Get a Shell, Don't Rush to Escalate: Determine What Identity and What Environment This Is
**Q1**: I just popped a shell and my fingers itch to run sudo -l or fire off an escalation script. What should the first step actually be?
**A1**: First do a "three-question self-check." One, who am I (id/whoami, uid, gid, group memberships); two, what is this (container/VM/physical machine/WSL — indicators: /.dockerenv, docker/kubepods in /proc/1/cgroup, whether the hostname is a random hash); three, is the shell stable (semi-interactive? will it drop? is there a timeout kill?). Getting the order wrong wastes opportunities — running interactive escalation inside a webshell that gets reaped in 5 seconds is guaranteed to fizzle out halfway.
**Q2**: How do I quickly tell whether this is a container or a real machine?
**A2**: Combine indicators: /.dockerenv or /run/.containerenv at root; docker/lxc/kubepods in /proc/1/cgroup; PID 1 is an application rather than systemd/init; only eth0+lo with 172.17/10.x addressing; lots of overlay mounts. Two or more hits basically confirms a container.
**Q3**: If it is a container, how does the recon focus differ from a real machine?
**A3**: The focus shifts to the "escape surface" rather than "local privilege escalation": are host directories mounted (/host, /mnt), is it privileged (can you mount, are caps complete), is docker.sock visible, does a K8s serviceaccount token exist. Local escalation inside a container is mostly pointless unless you need to grab a specific cap.
**Q4**: The environment is a minimal container with no id, no mount, no tools at all — this path is walled off, what now?
**A4**: Shift to the "bring resources in" dimension: solve weapon delivery first, use a self-contained static busybox/nsenter to restore observation capability. Not being able to observe doesn't mean there's no surface — it means the tools are insufficient; add tools before judging.
**Q5**: The shell is unstable and every collection attempt drops, how do I stop the bleeding?
**A5**: Prioritize upgrading the unstable shell into a stable channel: full TTY (python pty/script/socat) or drop a more reliable C2 beacon. Treat "channel stability" as the prerequisite infrastructure of the first round, rather than toughing it out while collecting and dropping.

### Characterize the Privilege Dimension First: Normal User / Service Account / Already root or SYSTEM
**Q1**: id comes back as a normal low-privilege user — where should the effort go?
**A1**: The goal is "local vertical escalation to root/SYSTEM," so collect around escalation vectors: sudo -l, SUID/SGID, writable configs of high-privilege processes, kernel version's exposure to known local escalation, scheduled tasks running as root that the current user can write. At the low-privilege stage, don't spread into lateral movement too early — establish a foothold first.
**Q2**: If I land already as root/SYSTEM, do I skip escalation?
**A2**: Yes — go straight into "cashing out and lateral movement": harvest credentials (Linux: shadow/ssh key/history/plaintext in configs; Windows: lsass/SAM/DPAPI/browsers), establish persistence, start moving laterally. Fussing over escalation while holding the highest privilege wastes the window.
**Q3**: The identity is a service account (www-data, mysql, an app-specific one) — any special approach?
**A3**: Service accounts often have excessive permissions over a certain class of resources: a DB account may read the whole database/write files/escalate via UDF; a web account can read DB passwords and API keys in configs; a backup account can read the entire disk. The criterion is "who this account serves" — follow its duties to find the excessive permissions granted to it.
**Q4**: A Windows service account is found to have SeImpersonate/SeAssignPrimaryToken privileges — what now?
**A4**: A clear signal — pivot to the Potato family (token-theft local escalation) and go straight to SYSTEM. That's why whoami /priv is mandatory in the Windows first round; the privilege list determines the route more than the username does.
**Q5**: The account is neither root nor has an obvious escalation surface, sudo -l wants a password, no usable SUID — looks like a dead end, where to turn?
**A5**: Shift to "lateral movement to a better identity": rather than grinding vertically on this box, use the current identity to scout other hosts/services it can reach, and trade credentials for a machine with a bigger escalation surface to land on. When escalation stalls, lateral movement is often the cure.

### Map the Terrain: Network Position, NICs, Routes, Whether This Box Is a Dual-Homed Pivot
**Q1**: Once established, how do I quickly figure out "where in the network I am"?
**A1**: Collect ip a/ipconfig /all, the routing table, ARP cache, DNS config. The core criterion is NIC count and subnets: a single NIC is an ordinary node; multiple NICs on different subnets means a cross-network boundary pivot — extremely valuable, protect and exploit it.
**Q2**: A second NIC points to an unreachable internal segment — next step?
**A2**: Immediately plan to make this box a pivot (socks/port forwarding/VPN over C2) so later tools can traverse the hidden segment. In the first round, "discovering a new segment" outranks further digging on the local box — it determines the depth of the whole campaign.
**Q3**: What else can the ARP table and routing table tell me?
**A3**: ARP neighbors expose active hosts on the same segment (quieter than scanning the whole subnet); route entries expose segments this box knows how to reach (even if currently unreachable) — a lateral candidate list; DNS server addresses are often the DC or core DNS, a high-value locating clue.
**Q4**: To scan for live internal hosts, can I just run a big nmap sweep across the whole segment?
**A4**: Careful. Broad high-speed scanning is the loudest and very easily trips IDS/NDR and exposes the foothold. Start with low-noise means: ARP neighbors, existing connections in netstat, hosts, known_hosts, IPs that appeared in command history. When active scanning is truly needed, keep it narrow, slow, and only probe key ports.
**Q5**: Active scanning trips alerts, blue team responds, and the connection will soon be lost — how to adapt?
**A5**: Shift to "reduce noise + change intel source": stop active scanning, switch to purely passive intel (local logs, configs, caches, tokens), and use harvested credentials for "authenticated lateral movement" (connect directly with tickets, like normal access) instead of discovering targets via port scans. When the noisy path is walled off, take the credential path.

### Characterize Kernel / Patches: Can I Use an Off-the-Shelf Local Escalation?
**Q1**: Linux low-privilege user wanting to know if kernel escalation has a chance — where do I judge from?
**A1**: First grab uname -a, /etc/os-release, architecture; then compare against the affected ranges of known local escalations (Dirty COW family, pkexec/polkit family, overlayfs, nftables, kernel UAF, etc.). The criterion is "version falls in the vulnerability window + relevant component present." Don't blindly run exploits — match versions first to reduce the risk of crashing the kernel.
**Q2**: How do I know whether patches are applied / mitigations are on?
**A2**: On Linux, check kernel hardening, whether pkexec/polkit was removed, whether relevant sysctls (e.g. unprivileged_userns_clone) are disabled; on Windows, use the systeminfo patch list against known KBs to diff. With mitigations on, off-the-shelf exploits mostly fail — switch vectors.
**Q3**: Found a suspected usable kernel exploit — should I compile and run it directly on the target?
**A3**: Try not to compile on the spot. The target may lack a compiler, a kernel crash reboots and loses the foothold, and it leaves more traces. Prefer compiling a static binary locally on the same version and delivering it; if you must do it live, first assess whether the target is a production-critical machine (a crash is very loud). Kernel exploits are a last resort, not the first choice.
**Q4**: The kernel is too new / fully patched / all mitigations on, kernel escalation is completely dead — where to turn?
**A4**: Shift to the orthogonal dimension of "misconfiguration escalation": when the kernel path is sealed, 90% of real-world escalation actually comes from the config surface — sudo rules, GTFOBins usage of SUID binaries, writable service/cron, weak file permissions, password reuse. Drop the exploit and go after "what the humans misconfigured."
**Q5**: The config surface is also clean, a well-hardened machine — what else?
**A5**: Turn again to "credential reuse + lateral movement": a well-hardened single host is usually not taken by local escalation but punched through laterally with passwords/keys/tickets leaked elsewhere. Treat this box as an intel source and pivot, rather than insisting on escalating on it.

### SUID/SGID/Capabilities Surface Enumeration and Exploitability Judgment
**Q1**: I want to systematically find the Linux local escalation surface — how should SUID be collected and judged?
**A1**: find / -perm -4000 -type f 2>/dev/null lists SUID, -2000 lists SGID. From the list, first strip standard system items (passwd, sudo, etc.) and focus on non-standard/custom/versioned binaries. The criterion: can the program's SUID usage in GTFOBins read/write files or spawn a shell.
**Q2**: The list is all standard system binaries with nothing custom — is it hopeless?
**A2**: Not necessarily. Standard items may also be exploitable due to old versions (e.g. certain pkexec/fusermount/others). Compare versions one by one; also don't forget capabilities: getcap -r / 2>/dev/null to find programs with cap_setuid, cap_dac_override, etc. — these are easily overlooked.
**Q3**: Found a custom SUID program but don't know what it does internally — how to analyze?
**A3**: Use strings/ltrace/strace to see what it calls: does it invoke external commands via relative paths (PATH hijacking), does it concatenate via system()/popen, does it read some config the current user can write. The criterion is "it trusts some input I can control."
**Q4**: The PATH hijacking idea — under what conditions does it hold?
**A4**: The SUID calls an external command via a relative (not absolute) path and doesn't reset PATH. If so, drop a same-named malicious program in a writable directory and prepend it to PATH. If it uses absolute paths or clears PATH, it doesn't hold — don't waste time.
**Q5**: SUID/cap are all unusable, this local surface is walled off — where to turn?
**A5**: Shift to the "processes and scheduled tasks surface": ps aux to see whether any root process periodically runs a writable script, whether any root-run service reads a writable config. Beyond the static SUID surface, the dynamic execution surface is another major class of escalation source.

### Digging Deep into sudo -l: More Than Just Whether It's Passwordless
**Q1**: sudo -l runs (passwordless or I know the password) — how should I read the output?
**A1**: Go entry by entry through the allowed commands: is it NOPASSWD, does it have wildcards, does it allow running as root some program escapable via GTFOBins (vi/less/awk/find/tar/systemctl, etc.). The criterion is "can this sudo rule be leveraged into arbitrary command execution."
**Q2**: It allows me to sudo a seemingly harmless custom script — what now?
**A2**: Read the script: does it call external commands (PATH/argument injection), does it process files I control, does it have root write to a directory I can read. Harmless scripts are often leveraged through their internal implementation. If you can't read the script, observe its behavior (strace).
**Q3**: Is the sudo version itself exploitable?
**A3**: Record sudo --version and compare against known sudo vulnerability windows (e.g. certain sudoedit/argument-parsing classes). Even if sudo -l grants nothing, some vulnerabilities can bypass it. If the version matches, try the corresponding vector.
**Q4**: How to read env_keep entries related to LD_PRELOAD/LD_LIBRARY_PATH in the rules?
**A4**: A big signal: if sudo preserves LD_PRELOAD and allows running some program, a malicious .so can escalate. Check the Defaults env_keep list and whether secure_path is loose. This is a classic misconfiguration-type escalation point.
**Q5**: sudo -l wants a password I don't have, or explicitly says not allowed — this path is dead, where to turn?
**A5**: Shift to "get this user's password" or "bypass sudo": dig through history/configs/browsers/keys for the user's password (often reused), or abandon sudo entirely and go the SUID/cron/kernel route. sudo is only one leg of escalation, not the only one.

### Scheduled Tasks / cron / Services: Escalation via the Dynamic Execution Surface
**Q1**: I want to find things that run periodically with high privilege and that I can interfere with — where to look?
**A1**: Linux: /etc/crontab, /etc/cron.*, per-user crontabs, systemd timers; Windows: schtasks /query /fo LIST /v, tasks running as SYSTEM/administrator. The criterion is "high-privilege periodic execution + the execution target or its path is writable by me."
**Q2**: Found a root cron calling a script I can't write, but the script's directory is writable — is there a play?
**A2**: Yes — if the script calls commands via relative paths, or cron's PATH contains a writable directory, or the script is tarred with a wildcard / loads a writable include. Don't just look at the script's own permissions; look at the permissions of every link in its dependency chain.
**Q3**: No obvious cron, but I suspect hidden scheduled tasks — how to find them?
**A3**: Use process monitoring: pspy-like tools can see periodic new processes without root, exposing invisible cron/timers and their full command lines. This finds tasks you can't dig out of config files.
**Q4**: On Windows, what do I look at to find hijackable services?
**A4**: Whether the service binary path is writable (replaceable), whether it's an unquoted service path (with spaces and a writable path segment), whether the service registry ImagePath/DACL is weak, and whether it runs as SYSTEM. These are high-frequency Windows local escalation points.
**Q5**: All scheduled task/service permissions are tight, the dynamic surface is walled off — where to turn?
**A5**: Shift to the "credential surface": when the dynamic execution surface is sealed, go back to harvesting credentials cached on this box (memory, configs, tickets) and use someone else's high-privilege identity instead of local escalation. The execution surface and the credential surface are two orthogonal escalation paths.
### Linux Credential Harvesting: Plaintext and Reuse in Configs, History, and Keys
**Q1**: You've got a normal/service account and want to grab credentials fast—where do you look first?
**A1**: Priority order: ~/.bash_history and the various history files, ~/.ssh (private keys/known_hosts/config), application configs (DB connection strings, .env, web configs, CI configs), hardcoded passwords in source under /var/www, and backup files (.bak/.old/.swp). The criterion is "where is someone most likely to have hardcoded a password."
**Q2**: You see in history that someone logged in somewhere with a plaintext password—how do you use it?
**A2**: Note it down for "password spraying/reuse": intranet password reuse rates are extremely high, and one DB password often equals some user's SSH password equals a domain account password. Treat every harvested password as a key for lateral movement and privilege escalation, and try it against multiple targets.
**Q3**: You find an SSH private key—how do you maximize its value?
**A3**: Check known_hosts and config to learn which hosts this key opens (if known_hosts is unhashed it directly gives hostnames/IPs—that's a lateral movement map); if the private key has no passphrase, use it directly; if it does, try offline brute-forcing the passphrase. A private key + known_hosts often yields a whole chain of lateral movement.
**Q4**: The config files are all well-formed with no plaintext passwords, credential harvesting comes up empty—where do you turn?
**A4**: Turn to "memory and runtime state": just because it's not in the config doesn't mean it's not in memory—database/application process memory, environment variables (/proc/PID/environ), and process command lines (the -p password in ps) often leak runtime credentials. When static digging fails, dig dynamic.
**Q5**: You want to expand the credential surface further—are there system-level places?
**A5**: Look for centralized authentication leaks: /etc/shadow (offline crack if you have read access), Kerberos keytabs, cloud credentials (~/.aws, ~/.config/gcloud), container/orchestration secret mounts, and keys in git repo history. Credential harvesting must cover all four layers: "personal, application, system, cloud."

### Windows Credential Capture: lsass / SAM / DPAPI / Browsers
**Q1**: You've got admin/SYSTEM on Windows—where do you grab credentials from, and in what order?
**A1**: First lsass (in-memory plaintext/hashes/tickets, mimikatz/comsvcs dump/nanodump), then SAM+SYSTEM registry (local account hashes), then DPAPI (saved credentials, browser passwords), then LSA secrets (service account passwords). The criterion is "sweep layer by layer from live in-memory credentials down to on-disk credentials."
**Q2**: Directly touching lsass gets blocked by EDR—what then?
**A2**: Switch the extraction method: avoid classic mimikatz signatures, use the built-in comsvcs.dll MiniDump, or a PPL bypass, or just dump memory and drag it back locally for offline parsing—reducing the signature surface of running sensitive operations on the target. lsass being blocked is the "technique" being blocked, not the "target" being gone.
**Q3**: lsass is completely untouchable (PPL+EDR+RunAsPPL)—where do you turn to capture?
**A3**: Turn to offline/on-disk credentials: SAM/SYSTEM/SECURITY registry hives (reg save then parse offline), DPAPI masterkeys + browser credential stores, credentials stored in scheduled tasks/services, GPP cpassword, and plaintext in various config files. lsass is just one of many credential sources.
**Q4**: What you captured is an NTLM hash, not plaintext—what can you do with it?
**A4**: Pass-the-Hash directly for lateral movement, or offline crack to recover plaintext (plaintext can be sprayed across more protocols). Don't discard it just because it's not plaintext—a hash is equivalent to a password in NTLM authentication.
**Q5**: You captured a Kerberos TGT/TGS ticket—how do you use it?
**A5**: Pass-the-Ticket: import the ticket to access services directly as that user, bypassing the password. A TGT can request tickets for any service, so it's more valuable than a single TGS. Tickets expire, so use them as soon as you capture them.

### Determining Domain Membership: Standalone Combat vs Domain Penetration, Two Completely Different Playbooks
**Q1**: You've taken a Windows box—how do you determine at once whether it's in a domain?
**A1**: Check the Domain field in systeminfo, whoami /fqdn, nltest /dsgetdc, the USERDNSDOMAIN environment variable, and whether the domain SRV records resolve. The criterion: domain = enter the AD penetration playbook; workgroup = treat as standalone + local credential lateral movement. This fork determines the entire subsequent tactics.
**Q2**: Confirmed it's in a domain—what domain info should you collect in the first round?
**A2**: Domain name/DC address, the current user's groups in the domain, the list of domain users/computers/groups, SPNs, trust relationships, GPOs. Tool-wise, start with low-noise native commands (net, nltest, setspn, PowerShell AD module), then consider the BloodHound collector.
**Q3**: You're in the domain but currently a local account (not a domain account)—can you still do domain reconnaissance?
**A3**: Yes, as long as the DC is network-reachable and you have any valid domain credential. If you only have a local account, first find a way to get a domain account (harvest cached domain credentials, tickets from domain users who logged in). Without a domain identity, domain enumeration is limited—first solve "do I have a domain ticket."
**Q4**: Determined to be a workgroup/non-domain machine—how does your approach change?
**A4**: Switch to standalone + local credential reuse: without the big AD net, lateral movement relies on local admin hash reuse, SMB/RDP password spraying, and share enumeration. Don't go looking for DCs and Kerberos—those don't exist in a workgroup.
**Q5**: The moment you start domain enumeration it triggers alerts (blue team watching for anomalous LDAP queries), and you're walled off—how do you pivot?
**A5**: Switch to "low-noise + targeted" domain reconnaissance: abandon full BloodHound pulls, use precise single-point queries (only query the one user/ACL I need), or mask with existing normal admin traffic, or simply do authenticated lateral movement based on already-captured tickets without large-scale enumeration. When full enumeration is walled off, go targeted intelligence.

### Mapping the In-Domain Attack Surface: Finding the Shortest Privilege-Escalation Path from a BloodHound Perspective
**Q1**: You have the domain enumeration data—how do you find "the shortest path to Domain Admin" among a pile of objects?
**A1**: Use BloodHound-style graph analysis: starting from your current identity, find ACL/group-membership/session paths to high-value targets (Domain Admins, DCs). The criterion is "which edge can I actually control" (e.g., I have GenericWrite on some object, some high-privilege user has a session on a machine I can take).
**Q2**: The BloodHound collector is too noisy or blocked by EDR, and you can't get the full graph—what then?
**A2**: Switch to manual targeted enumeration as a substitute: you don't need the full graph, just answers to a few key questions—who are the DAs, which machines have DA sessions, which objects do I have write access to, which SPNs are Kerberoastable. Answer them one by one with native LDAP queries and piece together a local path.
**Q3**: The graph shows you're still far from Domain Admin with no direct edge—how do you advance?
**A3**: Find "intermediate stepping-stone identities": along the graph, find a medium-privilege account/machine you can take in one step, then after taking it, recompute paths from it as the new starting point. Domain penetration is multi-hop—don't expect to reach DA in one step; recompute the shortest path each time you gain an identity.
**Q4**: You find a path that depends on "some high-privilege user having an active session on some machine"—how do you exploit it?
**A4**: Take that machine and capture that user's tickets/credentials from its memory (Pass-the-Ticket/Hash), thereby stealing that high-privilege identity. A session is a credential; a machine with sessions is a high-value waypoint.
**Q5**: All paths are stuck on some hardened machine you can't take, and in-domain advancement is walled off—where do you turn?
**A5**: Turn to structural vectors like "certificates/delegation/trusts": switch to an orthogonal attack surface—ADCS certificate template misconfigurations (the ESC series), Kerberos constrained/unconstrained delegation, cross-domain attacks via domain trust relationships. When the ACL path dead-ends, AD's certificate and delegation systems are often another road to the top.

### Upgrading a Semi-Interactive Shell to a Fully Functional Interactive TTY
**Q1**: You've got a reverse shell but can't use Ctrl-C, can't sudo, and tab doesn't complete—how do you upgrade it?
**A1**: Standard upgrade chain: python3 -c 'import pty;pty.spawn("/bin/bash")' to spawn a pty, then Ctrl-Z back to local, stty raw -echo, then fg, back on the target export TERM=xterm and set stty rows/cols. The criterion is that after upgrading you can run sudo, use interactive programs, and Ctrl-C doesn't drop the connection.
**Q2**: The target has no python—how do you upgrade the TTY?
**A2**: Use equivalent tools: script -qc /bin/bash /dev/null, socat with pty on both ends, or expect/perl/other scripting languages to spawn a pty. The criterion is "can you get a real pty"—the tool isn't unique.
**Q3**: Why must you upgrade the TTY—where do you get stuck if you don't?
**A3**: Without upgrading: sudo reports no tty, interactive privilege escalation (entering passwords/confirmations) fails, Ctrl-C kills the entire reverse connection, and many interactive programs (vi/ftp/ssh) are unusable. Many first-round privilege-escalation actions depend on interactivity—not upgrading is cutting off your own hands and feet.
**Q4**: During the upgrade you accidentally drop the connection, and it keeps dropping—how do you stabilize?
**A4**: Switch to "land a persistent stable channel first, then upgrade": rather than struggling on a fragile reverse shell, first use this fragile shell to land a proper C2 beacon or autossh reverse connection, then do the TTY upgrade and all subsequent operations within the stable channel.
**Q5**: The environment is extremely restrictive (restricted shell rbash, no common binaries) and the upgrade is walled off—where do you turn?
**A5**: Turn to the dedicated dimension of "escaping a restricted shell": find rbash escape points (programs with shell escapes, PATH not locked down, ability to change environment variables), or switch to a completely different foothold (e.g., get an unrestricted execution context via a service/scheduled task).

### Weapon Delivery in No-Egress / Offline Environments
**Q1**: The target can't reach your side (no egress) and you can't get the tools you need in—what do you do?
**A1**: First precisely determine the egress surface (see next item); once you confirm there's truly no egress, switch to "use what's on hand + deliver via existing channels": upload via existing C2/tunnels, use tools already present on the target (certutil, curl, wget, bitsadmin, python, powershell download), or distribute via SMB/intranet-reachable relay machines.
**Q2**: The target doesn't even have a compiler or script interpreter—how do you bring capability in?
**A2**: Use statically compiled binaries: compile the tool statically for the target architecture locally (mind the arch match), land it via existing channels, with no dependency on the target environment. The criterion is "my tool depends on no runtime on the target."
**A3**: It gets deleted by AV the instant it lands on disk, and the tool doesn't survive three seconds—what then?
**A3**: Switch to "fileless/in-memory delivery": don't touch disk, load directly into memory (reflective load, fileless, stuff the payload into an already-trusted process). Or do AV evasion/signature removal first, then land it. Being killed on disk is a problem with the "landing on disk" action—switch to in-memory execution to bypass it.
**Q4**: There's a machine in the intranet that has egress but the target machine doesn't—how do you use it?
**A4**: Make the egress-capable machine a distribution relay: tools go to the relay first, then get distributed to the isolated target via intranet channels (SMB shares, HTTP, intranet socks). In the first round, "who can egress" is key terrain intelligence—mark it out specifically.
**Q5**: No channel can be established at all (extreme isolation, pure one-way command echo), and delivery is completely walled off—where do you turn?
**A5**: Switch to "pure living-off-the-land": give up delivering any external tools and use only the target's built-in binaries to accomplish information gathering and privilege escalation (system commands, built-in script engines). Under extreme isolation, built-in tools are the only weapon—capability shifts from tools to proficiency with the system's native commands.

### Egress Detection: Figuring Out How This Machine Can Talk to the Outside
**Q1**: I want to know whether the foothold can egress and how—how do I test this systematically?
**A1**: Test protocol by protocol: DNS exfiltration (almost always the most likely to work), direct HTTP/HTTPS, egress via proxy, ICMP, common ports (80/443/53) outbound. The criterion is "which protocol, which port, whether a proxy is needed to reach external assets I control." Don't conclude after testing just one.
**Q2**: Direct connection fails, but there's a proxy server in the intranet—how do you identify and use it?
**A2**: Look for proxy configs in the system/browser/environment variables (http_proxy, PAC, WPAD, registry ProxyServer). Corporate egress often forces traffic through a proxy; once you have the proxy config you can use it to egress. Proxy info itself is intelligence worth collecting in the first round.
**Q3**: Only DNS can get out—what can you do?
**A3**: Use DNS tunneling for C2 and data exfiltration: slow but extremely hard to block. The criterion is whether you can resolve arbitrary subdomains of a domain you control. DNS egress is the last lifeline in an environment where "nothing seems to work"—test it first.
**Q4**: Egress on all protocols is walled off (a truly isolated segment) and C2 can't be established—where do you turn?
**A4**: Switch to "intranet relay callback": don't connect directly to the internet; instead route traffic out through multi-level relays via another egress-capable machine in the intranet (a pivot chain). Egress capability can be "borrowed"—it doesn't have to be the local machine's own.
**Q5**: Does egress testing itself expose me?
**A5**: Yes—repeatedly hitting various ports/protocols outward is an obvious beacon and may trigger outbound alerts. So be restrained: first infer the egress method from passive clues (existing configs, existing outbound connections via netstat), then minimize active testing—don't turn egress probing into a scan.

### AV/EDR Identification: Know Who's Watching Before You Act
**Q1**: You've landed on a machine—before doing privilege escalation/credential capture, how do you first scope out the defenses?
**A1**: Enumerate security products: AV/EDR signatures in processes/services (common vendor process names), installed security software directories, Windows Defender status (Get-MpComputerStatus), kernel driver list, whether there's an EDR minifilter. The criterion is "will my next actions run into its line of fire."
**Q2**: Confirmed there's EDR—how should your operational strategy change?
**A2**: Shift from "run it if it runs" to "estimate the signature of every action first": avoid high-signature commands (classic mimikatz, obvious whoami /all combos, large-scale enumeration scripts), prefer native commands, in-memory operations, and split actions to reduce correlation. With EDR, slow is fast.
**Q3**: How do you tell whether the EDR is purely local blocking or reports to the cloud for correlation?
**A3**: Look for an outbound EDR cloud channel and whether there's SOC staffing hours. Conservatively assume "it definitely reports" and operate to the standard of being reviewed by a human. The criterion is to overestimate the adversary—underestimating gets your foothold torn out by the roots.
**Q4**: Your core tool is directly blocked by EDR and you can't do the privilege-escalation action—where do you turn?
**A4**: Switch "the technique, not the target": the same target (e.g., capturing lsass) has multiple technical paths, and what's blocked is the signature of one path. Switch to a low-signature implementation, switch to a fileless approach, switch to dump-first-then-parse-offline. You can also blind/bypass the EDR first, then operate.
**Q5**: The EDR is too strong and any sensitive operation is hard—should you give up on this machine?
**A5**: Not necessarily give up, but switch to "downgrade it to pure intelligence/jump box": don't do dangerous actions on this heavily-defended machine, use it only for low-risk reconnaissance and network relay, and move the privilege escalation and credential capture work to less-defended neighbor machines. Hit the machine with the least resistance.
### Persistence Timing: When to Plant It, and at Which Layer
**Q1**: I've just gained a foothold—should I do persistence immediately?
**A1**: Look at it in layers. First leave a low-profile "lifeline channel" under the current privileges (even if not high-priv), to prevent losing the only entry point; but the heavy work (high-priv persistence) waits until privilege escalation is stable. Criterion: the more singular the entry, the earlier you need redundancy; the lower the privilege, the more limited the value of persistence.
**Q2**: How do I choose a persistence method that isn't easily discovered?
**A2**: Choose one that blends with the environment: prefer reusing mechanisms the system already has (legitimate-looking scheduled task styles, services, startup items, SSH authorized_keys, legitimate web paths), and avoid original, conspicuous backdoors. The criterion is "would this stand out when the blue team does a baseline comparison".
**Q3**: When should I do high-priv (domain-level) persistence, and what should I watch out for?
**A3**: After obtaining domain admin or other high privileges, do a small amount of stealthy domain-level persistence (such as ticket-based, certificate-based, specific account ACLs), but be restrained—the more you plant, the higher the chance of discovery. The criterion is "use the least persistence to buy the greatest re-entry guarantee".
**Q4**: My persistence got cleaned out / I still lost the foothold—what now?
**A4**: Switch to a "diversified redundancy" mindset: don't stake all persistence on the same mechanism/same machine. Spread implants across different hosts and different layers (userland/service/credentials/certificates), so that if one is cleaned, another can still re-enter. Losing it means single-point redundancy was insufficient—add redundancy.
**Q5**: Should I escalate privileges first or persist first—with limited resources I can only do one first?
**A5**: Let entry stability decide the order: if the entry is extremely unstable (could drop anytime) → leave a minimal lifeline channel first, then escalate; if the entry is solid → escalate first to get higher privileges, then do more solid persistence. Don't mechanically pick one of two—order by "whichever loss hurts most if lost first".

### Database Account Foothold: Prying the Local Host and Lateral Movement from DB Privileges
**Q1**: What I have is a database account (can connect to the DB but no system shell yet)—how do I escalate to the system layer?
**A1**: Follow the DB's capabilities to find an exit: can it write files (export a webshell to the web directory), can it read files (read configs/keys), can it execute system commands (UDF, xp_cmdshell-like, extensions). The criterion is "what capabilities beyond the data boundary this DB account has been granted".
**Q2**: The DB account is high-priv (e.g. DBA level)—what should I prioritize?
**A2**: A high-priv DB account can often directly command-execute or load extensions to escalate to the DB service account's privileges (often fairly high system privileges). At the same time, dump the credential tables in the database (application users, other systems' interface passwords)—passwords in the DB are a lateral-movement goldmine.
**Q3**: The DB account is very low-priv, can only read a few tables—is it still valuable?
**A3**: Yes—the business data/password hashes/tokens in the DB may themselves be the objective or lateral-movement fuel. Even with a low-priv DB, first scoop up all the credential-type data you can read, then consider privilege escalation. Data is the trophy; it's not only a shell that counts.
**Q4**: I want to write a webshell but don't know the absolute path of the web directory—what now?
**A4**: Infer the path from the DB side or existing information: read config tables, look at error messages leaking paths, try common paths, use the DB to read system files and reverse-infer the web root. When the path is unknown, file-write escalation is stuck at "where to write"—solve the locating first.
**Q5**: The DB has no file write, no command execution, is sandboxed—the DB escalation path is walled off, where to turn?
**A5**: Turn to "lateral movement using credentials scooped from the DB": even if you can't pry the local system, the passwords/keys in the DB used against other systems (password reuse) often hit on the first try. Half the value of a DB foothold is in system escalation, half in the credentials it stores.

### Web Directory / Source / Config: The Intelligence Goldmine Beneath the Foothold
**Q1**: I broke in through the web service—besides the current shell, what else is there to dig at my feet?
**A1**: Systematically rummage the web root and application directories: config files (DB/cache/message queue/third-party API credentials), hardcoded keys in source, upload directories, backups and temp files (.bak/.git/.svn), logs (may contain tokens/sessions). The criterion is "what secrets dev and ops left on this machine".
**Q2**: I found a .git directory exposed—how do I maximize its use?
**A2**: Pull the full git history: historical commits often contain "deleted" keys, passwords, intranet addresses, other systems' integration info. Current code being clean doesn't mean history is clean—git log/historical diffs are a dedicated intelligence dimension.
**Q3**: The config is all environment-variable placeholders with no actual values—what now?
**A3**: Turn to the runtime to get the values: the actual values of the env vars referenced by the config live in the process environment (/proc/PID/environ), in orchestration/container secrets, in CI/CD variables, in the key management service. The placeholders point out "what secrets exist"—follow the placeholder names to the runtime to find the real values.
**Q4**: I found internal API/other service addresses in the source—what use is that?
**A4**: This is a lateral-movement map: it exposes what other services exist on the intranet, their addresses and auth methods, and there may be weaker internal services to hit. The "internal dependencies" list in source often points to the next target more accurately than port scanning.
**Q5**: The web directory permissions are very tight, can't rummage any config—this path is walled off, where to turn?
**A5**: Turn to "system-level and user-level scavenging": outside the web directory, the system's /etc, user home directories, temp directories, memory, and command history may still hold credentials. The web directory is just one of many intelligence sources—if one is clean, switch layers.

### Lateral Target Prioritization: A Pile of Reachable Hosts, Which to Hit First
**Q1**: Intranet recon found a dozen reachable hosts, resources are limited—how do I prioritize?
**A1**: Rank by "value × reachability × resistance": domain controllers/file servers/DB/ops jump boxes are highest value; ones I have ready credentials to connect to directly are most reachable; weakly protected ones have least resistance. The criterion is to hit the intersection of "high value and I already have the key and weak protection" first—don't blindly hit in IP order.
**Q2**: How do I quickly judge whether a host is high value?
**A2**: Look at role clues: hostname/DNS (naming like dc, sql, backup, jump), open ports (domain controller's 88/389/445 combo, DB ports), who has logged into it (high-priv user sessions), how many machines depend on it. Role determines value more than IP.
**Q3**: There's a clearly high-value machine but it's extremely well protected—should I gnaw at it head-on?
**A3**: Generally no. Turn to "flanking": first take the weak machines around it, take the credentials of users who have sessions on it, find paths it trusts, and reach it indirectly. High-value, strongly protected targets are rarely taken head-on—they're usually outflanked by surrounding penetration.
**Q4**: I'm not sure which hosts are actually reachable (can connect)—how do I confirm with low noise?
**A4**: Use authenticated probing instead of scanning: take existing credentials and try SMB/WMI/WinRM connections—if it connects, it's reachable and you also verify credential validity, which is stealthier than port scanning. Reachability and credential validity are confirmed in one action.
**Q5**: None of the prioritized targets can be cracked (credentials don't reuse, all patched)—lateral movement is stuck, where to turn?
**A5**: Turn to "dig deeper on the local host for better credentials": lateral movement being stuck usually means the keys aren't enough—go back to already-controlled machines to grab more credentials (higher-priv accounts' tickets, domain credentials), or escalate to a layer that can access shared credentials, then re-prioritize targets. The bottleneck of lateral movement is often credentials, not targets.

### Kerberoast / AS-REP Roasting: Passwords Even a Low-Priv Domain Account Can Pry
**Q1**: I only have an ordinary domain account and want to get some high-priv passwords without touching the DC—any tricks?
**A1**: Try Kerberoasting: request the TGS tickets of service accounts with SPNs, and crack their passwords offline (service accounts often have weak passwords and high privileges). Any valid domain account can initiate it, low noise. The criterion is "are there service accounts with SPNs configured in the domain". Use setspn/query SPNs first to confirm the target pool.
**Q2**: I requested the tickets but can't crack them (strong passwords)—what now?
**A2**: Switch to AS-REP Roasting: find accounts with "do not require preauthentication" set, and directly get an offline-crackable hash without needing a ticket first. The two are complementary orthogonal techniques—if one fails, try the other. If both fail, passwords are generally strong enough—switch to another vector.
**Q3**: How do I pick the service accounts most worth cracking?
**A3**: Prioritize high-privilege SPN accounts (those in privileged groups, DA-level service accounts)—cracking them gives high privileges directly. The criterion is "is this account's password worth spending compute on". The SPN list should be viewed together with group membership info—don't crack indiscriminately.
**Q4**: Kerberoast requests get detected (blue team watching for anomalous TGS requests)—what now?
**A4**: Switch to low-frequency, targeted requests: only request tickets for a few high-value SPNs, rather than roasting the whole domain at once (full requests are a strong alert signal). Or switch to other lateral paths using existing credentials. Lower the frequency—don't turn roasting into scanning.
**Q5**: There are no roastable accounts in the domain at all (no SPNs, all require preauth)—this path is empty, where to turn?
**A5**: Turn to the "delegation / ACL / certificate" structural surface: Kerberoast is the password surface—if it fails, switch to AD's other misconfiguration surfaces—unconstrained/constrained delegation, dangerous ACLs, ADCS templates. No harvest on the password surface doesn't mean AD has no holes.

### ADCS Certificate Surface: The Underestimated Domain Escalation Highway
**Q1**: The domain's password surface and ACL surface are both unfavorable—should I look at the certificate service?
**A1**: Yes—ADCS is chronically an overlooked escalation highway. First determine whether the domain has a CA (certificate service), then enumerate the certificate templates' configuration. The criterion is "is there a template that allows low-priv users to request a certificate usable for authentication/escalation". If there's a CA, it's worth a dedicated round of checking for ESC-series misconfigurations.
**Q2**: Specifically, which template misconfigurations do I check?
**A2**: Look at several kinds: whether the template allows the requester to specify a custom SAN (can impersonate any user, ESC1-like), whether the enrollment permissions are too broad, whether the CA accepts arbitrary SANs, whether there's an abusable EKU, whether the CA server's own web endpoint can be relayed. The criterion is "which spot lets me get a certificate impersonating a high-priv user".
**Q3**: I found an abusable template—how do I turn the certificate into domain privileges?
**A3**: Use it to request a certificate impersonating the target (e.g. DA), then use the certificate to do Kerberos authentication (PKINIT) to get the target's ticket/hash. A certificate = a persistent, hard-to-revoke identity credential—getting it equals getting that identity.
**Q4**: The CA has no obvious template misconfiguration, the direct ADCS path is blocked—are there other angles?
**A4**: Turn to the relay/endpoint angle: the CA's web enrollment/certificate interface may be NTLM-relayable (ESC8-like)—combined with coercion, relay a machine account to the CA to get a certificate. When the template surface is clean, the endpoint surface is another ADCS path.
**Q5**: The domain has no ADCS deployed at all—the certificate path doesn't exist entirely, where to turn?
**A5**: Turn back to "delegation + key machine credentials": without ADCS, put effort into Kerberos delegation abuse, grabbing high-priv tickets on the DC/key servers, and trust relationships. ADCS is just one of many paths to the top—if it doesn't exist, take another.

### MS17-010 / SMB-Class Remote Surface: Should I Use Heavy Weapons on the Intranet
**Q1**: I scanned a few old machines with 445 open on the intranet and want to just MS17-010 them in one wave—should I?
**A1**: First judge "worth it + stable". Criterion: whether the target is really in the vulnerable version window, whether it's a production core machine (memory-corruption exploits carry BSOD risk), whether there's a more stable authenticated lateral alternative. Old unpatched machines are usable, but heavy weapons should be lower priority than "clean lateral movement with credentials".
**Q2**: How do I first confirm the target is actually likely vulnerable, to reduce blind hitting?
**A2**: Use safe probing (protocol fingerprinting/vulnerability detection scripts, judge only without exploiting) to confirm version and patch status, then decide whether to fire live rounds. The criterion is "detect first, then go"—don't gamble with BSOD risk.
**Q3**: When authenticated lateral movement (ready hash/password) is available, should I still use a remote exploit?
**A3**: Prefer authenticated lateral movement. Ticket-bearing PsExec/WMI/WinRM is both stable and looks like normal ops traffic—far better than a memory-corruption exploit. Heavy weapons are the fallback for "no credentials, and this old machine must be taken", not the first choice.
**Q4**: The exploit hit and the target BSOD'd/service crashed, instead alerting the blue team—how do I remedy it?
**A4**: Immediately stop using the same class of heavy weapons, switch to authenticated or gentler-exploit lateral movement. And assess the exposure level to decide whether to switch footholds/reduce activity. A BSOD is a strong alert—afterward, converge actions by the "already exposed" standard.
**Q5**: The targets are all patched, the SMB remote surface is all closed—this kind of path is walled off, where to turn?
**A5**: Turn to "credentials + application layer": when the SMB remote vulnerability surface is sealed off, the main force of intranet lateral movement returns to credential reuse and application-layer vulnerabilities (intranet web, middleware, DB). Remote memory-corruption vulnerabilities are just one small piece of lateral movement—if patches are complete, take another surface.

### Zerologon / DC Direct-Hit Class: Judging High Reward, High Risk
**Q1**: I've located the DC and heard there's a vulnerability that hits it directly—should I gamble?
**A1**: Be extremely cautious. Criterion: whether the DC is in the vulnerable version window, whether the exploit will damage the DC (some change the machine account password, and mishandling causes DC failure, production impact, strong alerts). A DC direct hit going wrong is a global disaster—you must first assess rollback/recovery capability.
**Q2**: Before deciding to use this kind of high-risk exploit, what must I prepare?
**A2**: Prepare a "restoration plan": figure out what the exploit will change (e.g. machine password), prepare recovery steps, and avoid crippling the DC with no way to restore it. The criterion is "can I hit it safely and then restore it"—if not, don't touch the production DC.
**Q3**: Is there a more stable way to take the DC that doesn't use this high-risk exploit?
**A3**: Yes—prefer the credential chain: through Kerberoast/delegation/ACL/certificates/grabbing high-priv sessions, step by step get DA or the DC machine account, then cleanly DCSync the hashes. This is far more stable than a destructive exploit and should be the first-choice path.
**Q4**: The high-risk exploit against the DC fails or gets blocked—what now?
**A4**: Decisively abandon this path and switch to structural escalation: a failed DC direct hit may already have alerted—switch back to ACL/delegation/certificate and other "looks like normal operation" paths to slowly grind to DA. A failed direct hit doesn't mean the domain can't be taken—it just means this shortcut didn't work.
**Q5**: After taking the DC, what's the first thing to do?
**A5**: DCSync to export the domain's hashes (especially krbtgt)—with krbtgt in hand you can make a golden ticket for long-term arbitrary identity. At the same time, quietly build domain-level persistence, and restrain actions to avoid immediate post-mortem detection. Taking the DC is the start of the harvest, not the end.
### Pass-the-Hash / Pass-the-Ticket: How to Best Use Credentials Once You Have Them
**Q1**: I have a pile of hashes and tickets—when doing lateral movement, which should I use, and how do I choose?
**A1**: Choose the protocol by credential type: NTLM hash→PtH (over NTLM-authenticated SMB/WMI); TGT/TGS→PtT (over Kerberos); plaintext→can be sprayed across all protocols. The criterion is "which authentication the target accepts + which type of key I have." Don't force a hash against a scenario that only accepts Kerberos.
**Q2**: PtH against a machine is rejected (hash is valid but can't connect)—what could be the cause?
**A2**: Troubleshoot: whether the target has disabled remote NTLM for local accounts (e.g. Restricted Admin mode/LAPS changed the password), whether a domain account is required while I'm using a local one, and whether the firewall is blocking the relevant port. Switch to domain account credentials or change protocol (Kerberos). Rejection is often "authentication method mismatch" rather than an invalid hash.
**Q3**: When should PtT be preferred over PtH?
**A3**: In a domain environment, Kerberos is more "normal" and less likely to trigger NTLM-related detection, and tickets can request multiple services. If you have tickets, prefer PtT. In addition, some hardened environments disable NTLM and only allow Kerberos; in that case PtT is the only option.
**Q4**: Credentials in hand hit walls everywhere during lateral movement (not reused, isolated)—what to do?
**A4**: Shift to "refining credential quality": if the current key doesn't work, go back and capture higher-value credentials—domain admin tickets, machine accounts, krbtgt. Lateral movement not working is usually because "the key level is insufficient," not because there is no path; upgrade the key and try again.
**Q5**: How do I avoid making too much noise when using credentials for lateral movement?
**A5**: Choose low-noise protocols and a low-frequency cadence: prefer WMI/WinRM over PsExec everywhere, don't spray the same hash across the whole network (spraying is a strong alert), and reuse existing sessions instead of repeatedly creating new ones. The stealth of credential-based lateral movement depends on "whether it looks like normal operations"; use it sparingly.

### Internal Network Port Scanning: How to Minimize Noise When You Must Scan
**Q1**: Passive intel isn't enough—I really need to actively probe internal ports now. How do I scan without setting off alerts?
**A1**: Three principles: narrow (scan only the target subnet/key ports such as 445/3389/22/80/443/DB ports, not all ports), slow (low concurrency and low rate, avoid scanner fingerprints), and distributed (in batches and at different times, not the whole network at once). The criterion is "make the traffic look like scattered normal access rather than a single scan."
**Q2**: I want to know which hosts are alive before deciding whom to scan—how do I do low-noise host discovery?
**A2**: Prioritize scan-free liveness intel: ARP neighbors, reverse DNS, domain computer object lists, existing netstat connections. If you really must probe, lightly probe a small number of high-hit ports (445/135) instead of pinging the whole segment. Determine liveness from "existing data" rather than "new traffic" as much as possible.
**Q3**: When scanning the internal network through a pivot proxy, how do I balance speed and stability?
**A3**: Scanning through a proxy is slower and more prone to packet loss, so lower concurrency even more. The criterion is "better slow and accurate than fast while losing results and blowing up the proxy." Scanning over a proxy chain should be more conservative than direct scanning; otherwise you both expose yourself and fail to get reliable results.
**Q4**: You start scanning and immediately find you've triggered an NDR alert—what now?
**A4**: Stop scanning immediately and switch to authenticated discovery: use existing credentials to connect (SMB/WinRM); if it connects, reachability is confirmed, with no scan traffic at all. When port scanning is blocked, "knocking with credentials" is a stealthy alternative discovery method.
**Q5**: When no active traffic is allowed at all (extremely sensitive environment), where does port intel come from?
**A5**: Pure passive reconstruction: use the local machine's netstat, ARP, hosts, known_hosts, peer addresses in application configs, and connection records in logs to piece together the internal topology. In extreme environments, all topology intel comes from "what already-compromised hosts remember."

### Building a Pivot: Turn a Foothold into a Tunnel to Deeper Network Segments
**Q1**: I find that only this foothold can reach the inner segment—how do I get my tools through?
**A1**: Build a proxy tunnel: a SOCKS proxy (via C2 or ssh -D) lets local tools access the inner network through the foothold. The criterion is "can my scanning/lateral movement tools transparently hit inner IPs?" Prefer reusing an existing stable channel (C2 built-in forwarding/ssh) over standing up a conspicuous new service.
**Q2**: The foothold has no ssh and it's inconvenient to transfer large tools—how do I build a tunnel?
**A2**: Use lightweight/in-memory forwarding: C2's built-in SOCKS, a small static forwarding binary, or native OS port forwarding. The criterion is "minimal landing footprint in exchange for traversal capability." The smaller and quieter the tool, the better.
**Q3**: The tunnel is up but slow and frequently drops—how do I stabilize it?
**A3**: Troubleshoot: single hop or multiple hops (more hops means less stability), bandwidth/latency, and C2 heartbeat configuration. Stability takes priority over speed—lower concurrency, add reconnects, and if necessary add a closer relay in the middle to shorten the link. Deep operations depend on a stable tunnel; don't perform critical actions over a jittery tunnel.
**Q4**: The foothold may be cleaned up at any time, and if the tunnel drops you lose contact with the deep layer—how do I prevent that?
**A4**: Shift to "multi-hop redundant entry": obtain another foothold in the deep segment as a second entry, and don't hang the entire channel on a single machine. If one machine is cleaned up, there is still another way into the deep layer. Pivots also need redundancy.
**Q5**: The target segment has strict ACLs, even the foothold can't reach the inner layer, and there's no way to build a tunnel—where do I turn?
**A5**: Shift to "find the real boundary machine": the current foothold is not on the path to the inner layer, so first find the dual-homed/authorized jump host that can access the inner layer (check routes, see who is communicating with the inner layer), take it over, then pivot. If you can't reach it, switch to a machine you can reach as the jump host.

### Cloud Foothold: Metadata Service and Cloud Credentials Are First Priority
**Q1**: I find the foothold is actually a cloud instance (ECS/EC2 type)—what should I grab first in the first round?
**A1**: Prioritize the cloud metadata service (IMDS, commonly 169.254.169.254): it may directly return temporary cloud credentials bound to the instance (role token). The criterion is "can I get STS/role credentials from IMDS?" If so, it's equivalent to obtaining this machine's cloud permissions, often more valuable than local system privilege escalation.
**Q2**: Once I get role credentials from IMDS, what can I do with them?
**A2**: Use them to call cloud APIs: enumerate permissions, list buckets/objects, read other resources, and see whether you can move laterally to other instances or escalate to a higher cloud role. Cloud credentials expand the battlefield from "this machine" to "the entire cloud account." First map the permission boundary of these credentials.
**Q3**: IMDS is hardened (token-required v2, or disabled) and this path is closed—what now?
**A3**: Switch to other cloud credential sources: ~/.aws / gcloud / az configs on the machine, AK/SK in environment variables, CI variables, cloud keys in application configs, and mounted cloud secrets. IMDS is only one source of cloud credentials; if hardened, go through what's on disk.
**Q4**: How do I quickly determine whether this is cloud and which cloud provider it is?
**A4**: Look at fingerprints: metadata address reachability, DMI/BIOS vendor info, cloud drivers in the kernel, NIC/hostname naming patterns, and whether cloud agent processes exist. Only after identifying the cloud provider do you know which metadata interface and credential files to look for.
**Q5**: Confirmed it's cloud but found no cloud credentials, so the cloud path is temporarily empty—where do I turn?
**A5**: Turn back to the traditional internal network/local dimensions: cloud environments also have ordinary system privilege escalation, internal lateral movement, DBs, and AD (there can be domains in the cloud too). Cloud credentials are an accelerator, not the only path; if you can't get them, continue with the standard internal network playbook.

### Containers / K8s: Look Out from a Pod to the Whole Cluster
**Q1**: Confirmed I'm in a K8s Pod—where do I look in the first round?
**A1**: First look at the serviceaccount: the token and CA under /var/run/secrets/kubernetes.io/serviceaccount. The criterion is "what can this SA token do against the API Server" (can it list/create Pods, read secrets, cross namespaces). SA permissions determine how far you can go in the cluster.
**Q2**: The SA token has decent permissions—how do I escalate to a control node/cluster?
**A2**: Common paths: if you can create Pods, mount the host root directory/use a privileged container to achieve node escape; if you can read secrets, grab other services'/cloud credentials; if you can cross namespaces, expand the surface. The criterion is "which API permission lets me reach the host or high-privilege secrets."
**Q3**: To escape from a container to the host, what should I determine first?
**A3**: Determine the escape surface: whether it's privileged, which capabilities it has, whether docker.sock or host directories are mounted, whether it can mount, and whether the kernel has a usable escape vulnerability. The criterion is "is there any point that lets me touch the host filesystem or kernel." Go through the escape checklist item by item.
**Q4**: SA token permissions are extremely narrow and the escape surface is fully closed—the K8s path is tight; where do I turn?
**A4**: Shift to the "application/network layer": the application running inside the container itself, internal services the Pod can reach (databases, internal APIs, other Pods), and east-west traffic in the cluster network. If you can't escape, move laterally within the network surface reachable from the container. The cluster may be hard, but the application may not be.
**Q5**: Got a high-privilege SA (e.g. cluster-admin level)—first thing to do?
**A5**: Stabilize control of the API surface and harvest: list secrets across all namespaces (the hub for all service/cloud/DB credentials in the cluster), find control-plane components, and establish stealthy persistence as needed (e.g. a trojaned DaemonSet). cluster-admin equals the whole cluster; the focus is harvesting credentials and stabilizing persistence.

### Identifying Honeypots / Honey Accounts / Decoys: Don't Fall Headfirst into the Trap
**Q1**: A machine appears in the internal network that's "too good to be true" (obvious weak password, full of tempting files)—should I be excited or wary?
**A1**: Be wary. The criterion: in a well-defended internal network, an unusually easy/unusually exposed target may be a honeypot. Check whether it's isolated from real business (no normal traffic, abrupt naming, files that look deliberately placed, accounts that never log in). Real assets have signs of life; decoys usually don't.
**Q2**: How do I identify honey accounts (honey account/honey token)?
**A2**: Look for anomalies: an account with a high-privilege name that never logs in, whose password never changes, and that is "deliberately" placed somewhere easy to find (e.g. blatant credentials in a config). Authenticating with such an account is highly likely to alert immediately. The criterion is "was this credential placed there waiting for me to use it?"
**Q3**: I suspect but am not sure it's a honeypot—how should I probe it?
**A3**: Low-commitment probing: first do only read-only/passive observation (look at its normal traffic, processes, and whom it communicates with), and don't immediately use high-signature actions or poisoning. The criterion is "confirm true or false with minimal exposure"; if confirmed as a decoy, bypass it; if real, then strike.
**Q4**: I suspect I've already stepped into a honeypot/been led into a monitored sandbox—what now?
**A4**: Shift to "assume already exposed" mode: immediately tighten actions, assess which techniques and entry points were exposed from this machine, and switch to an independent backup foothold and channel to continue. The biggest risk of stepping into a honeypot is that it leads back to your entire TTP set; breaking the association is most important.
**Q5**: The whole network seems heavily defended and full of traps—how do I keep moving?
**A5**: Shift to "stick to real business": touch only assets with real business traffic and real user activity, move laterally along normal business chains, and avoid all decoys that are "isolated, exposed, and show no signs of life." The heavier the defense, the more you need real traffic as cover rather than looking for shortcuts.

### Traces and Logs: Think "What Did I Leave Behind?" While Operating
**Q1**: After the first round of information gathering, how do I inventory the traces I've left?
**A1**: Inventory by category: landed files (tools, payloads, dumps), logs (logon, command, authentication events), newly created connections/processes/accounts/tasks, and shell history. The criterion is "if the blue team looked at this machine right now, which anomalies are mine?" Keep a mental list of your own "dirty data."
**Q2**: Should I clear logs? Would clearing them make me more conspicuous?
**A2**: Trade-off. Wiping/heavily modifying logs is itself a strong alert signal (log gaps stand out). The criterion: prioritize "leave less" over "clean up afterward"—use non-disk-writing methods, native commands, and reuse legitimate paths to reduce traces; if you really must clean, delete only your specific entries, not the entire log.
**Q3**: I left a bunch of sensitive commands in shell history—what's the safest way to handle it?
**A3**: Preferably don't write them in the first place (disable history recording/use execution methods that don't write history); if already written, clean only your specific lines and pay attention to timestamp consistency. The criterion is "changes should be minimal and not create new anomalies (e.g. sudden file timestamp changes)."
**Q4**: I realize some action has already triggered an alert and the trace is exposed—what now?
**A4**: Shift to "damage control": don't obsess over erasing the exposed trace (often too late); instead assess what it exposed and whether it implicates other footholds, and migrate critical capabilities to a clean backup channel. For an exposed trace, the focus is "cut the association," not "wipe it clean."
**Q5**: For long-term persistence, how do I continuously keep traces to a minimum?
**A5**: Shift to the "blend into daily routine" principle: align actions with normal admin hours and methods, reuse legitimate accounts and tools, control activity frequency, and avoid any "gap/sudden change/isolation" anomalies. Lasting stealth depends on looking like a normal user over time, not on one clever cleanup.

### Postmortem When Everything Is Stuck: How to Systematically Pivot When Privilege Escalation and Lateral Movement Won't Budge
**Q1**: I've tried every privilege escalation and lateral movement won't move either—completely stuck. How do I systematically find a breakthrough instead of flailing?
**A1**: Do a "dimension inventory": break the attack surface into orthogonal dimensions and self-check each for omissions—local (kernel/SUID/cron/sudo/services), credentials (memory/on-disk/history/browser/cloud), network (new segments/pivot/egress), identity (domain/service accounts/cloud roles), application (source/config/DB/internal services). Being stuck usually means one dimension was never checked at all, not that everything checked truly has no holes.
**Q2**: How do I tell whether it's "truly no holes" or "my intel isn't sufficient"?
**A2**: Ask yourself "where are my observation blind spots": is it that tools are insufficient to see (add tools), permissions are insufficient to read (do a small privilege escalation first, then look), or noise concerns prevent checking (switch to low-noise methods). Most "no holes" is actually "didn't see everything." Expand observation before concluding "no holes."
**Q3**: Every dimension seems to have been looked at shallowly but none yielded a breakthrough—what next?
**A3**: Shift from "breadth sweep" to "drill deep into one point": pick the most likely dimension (usually credential reuse or some custom application) and dig all the way down—read all source, crack all hashes, follow the entire call chain. When stuck, depth often produces results more than adding another layer of breadth.
**Q4**: If truly no movable foothold can be advanced, is it time to wrap up?
**A4**: First shift to "change foothold/change entry point" before talking about wrapping up: go back to the original attack surface and find a second entry (another vulnerability, another boundary machine), and use a fresh starting point to bypass the current deadlock. If one foothold is stuck, changing footholds often opens things up.
**Q5**: Time/resources are nearly exhausted and I must make trade-offs—how do I decide the final main direction?
**A5**: Rank by "expected gain/remaining resistance" and concentrate fire on one: usually the one where "I already have half a key and the target is high-value" (e.g. already captured a hash and just need the right target, already found a domain misconfiguration and just need to exploit it). In the endgame, stop casting a wide net; bet on the single point closest to success and break through with full force.
### Foothold Keep-Alive: Making the Entry Point Survive Longer in Adversarial Operations
**Q1**: During the first round of collection, how do I make sure this hard-won entry point isn't easily lost?
**A1**: Immediately build "redundant channels": don't rely only on the initial connection. As early as possible, land a backup channel with an independent mechanism and an independent egress method (different protocol, different port, different trigger method). The criterion is "if any single channel is cut, I can still get in." A single-point entry is the greatest fragility.
**Q2**: How should the primary and backup channels be designed so they don't get taken out together?
**A2**: Make them orthogonal: different landing locations, different C2/protocols, different persistence mechanisms, and ideally on different hosts. The criterion is "when the blue team discovers and remediates one, it won't incidentally expose the other." Multiple channels with the same origin and same characteristics are equivalent to a single channel.
**Q3**: I'm worried that too-frequent beacon heartbeats will be caught by traffic analysis. How do I balance survivability and stealth?
**A3**: Lower the heartbeat frequency + add jitter + blend in with normal business traffic characteristics. The criterion is "for a channel to live long, it must talk less and sound like normal traffic." Survivability and stealth are unified here: the noisier it is, the shorter its life.
**Q4**: The foothold host looks like it's about to be remediated (the blue team is acting on it). How do I salvage the gains?
**A4**: Switch to "salvage priority": while it's still there, first exfiltrate the credentials/intel already captured and migrate capabilities to a backup foothold elsewhere, rather than staying to fight and continue collecting. If the machine is about to be lost, secure the credentials already obtained and another entry point first—the stuff matters more than this machine.
**Q5**: The only foothold is already lost and all channels are down. What now?
**A5**: Switch to "cold-start re-entry using collected intel": the credentials captured earlier, the network segment topology you've mapped out, and other entry points you've discovered are the keys to getting back in. One of the greatest values of first-round information gathering is precisely that, after the foothold is lost, you can still walk the path again using intel. So exfiltrate intel promptly—don't keep it all piled up on that one machine.
