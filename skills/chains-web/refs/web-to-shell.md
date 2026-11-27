# Web · From web vulnerabilities to a system shell

### SQL Injection: From "can query the DB" to "can get a shell"
**Q1**: SQLi is confirmed and you can read data, but the goal is a system shell, not dumping the database. What do you determine first?
**A1**: Pin down three things first: database type (MySQL/MSSQL/Oracle/PG), current DB user privileges (`current_user`/`is_srvrolemember('sysadmin')`), and whether the DB and Web are on the same host. The path to a shell depends heavily on these three points — don't rush to pile on payloads; fill in these three cells first.

**Q2**: The target is MySQL and it's root — how do you land it?
**A2**: Check `secure_file_priv` first: if empty, use `INTO OUTFILE` to write a webshell into the web directory (prerequisites: know the absolute path + directory is writable + have a stacked or union write position). If you can't get the web absolute path, guess it via error messages/`@@datadir`/config leaks/phpinfo. If `secure_file_priv` is restricted, switch to UDF privilege escalation (write `lib_mysqludf_sys` into the plugin directory to execute system commands).

**Q3**: What about MSSQL with high privileges?
**A3**: Go straight for `xp_cmdshell` (if disabled, enable it via `sp_configure`); if it's been removed/disabled, use the `sp_OACreate` component, CLR assemblies, or Ole Automation as three fallbacks — the essence is finding a bridge from "stored procedure → execute system command".

**Q4**: You can't get the web physical path and `INTO OUTFILE` has nowhere to write — what then?
**A4**: Set this path aside for now and switch to an orthogonal dimension — don't write a webshell; instead go for "execute commands directly inside the DB" (UDF/xp_cmdshell/CLR), which doesn't depend on the web directory. If DB privileges also aren't enough to execute commands, step back another layer: treat SQLi as an **information source** — read configs/read credentials/dump hashes, and go laterally against other entry points.

**Q5**: You only have a low-privilege DB account that can neither write files nor execute commands — is the injection line dead?
**A5**: Not dead. The value of low-privilege injection shifts to: read `information_schema` to find sensitive tables, read application configs (connection strings often contain high-privilege accounts), dump admin hashes to brute-force the admin login, then getshell from admin panel features. **Pivot**: from "injection lands directly" to "injection → credentials → a fatter attack surface".

**Q6**: Why is judging "same host" critical?
**A6**: It determines which machine the shell from UDF/xp_cmdshell lands on. When DB and Web are separated, DB command execution gives you a foothold on the DB server, which may be closer to the internal network core; just re-plan the lateral path according to the objective.

---

### File Upload: Bypass validation to get a parseable webshell
**Q1**: You found an upload feature and want to upload a webshell — what do you figure out first?
**A1**: Figure out which layer the validation is at: front-end JS (bypass by modifying the request), Content-Type, extension blacklist/whitelist, file magic header, content scanning (WAF/AV scanning the payload). Also figure out whether the landing path is accessible and whether it can parse the corresponding script. Trying blindly without knowing the validation layer is like a blind man hitting a wall.

**Q2**: The extension is a whitelist that only allows images — how do you break through?
**A2**: Two main lines: one is **upload/parse separation** — upload an image polyglot and trigger it via LFI/inclusion/thumbnail processing; the other is finding a **parsing vulnerability or secondary extension** (`.php3/.phtml/.pht`, case variation, double extension, trailing special characters, `::$DATA`, path truncation). Parsing vulnerabilities are tightly bound to the middleware, so probe the middleware type first.

**Q3**: The whitelist is strict and there's no parsing vulnerability, but you control the upload directory?
**A3**: Switch to `.htaccess`/`web.config` attacks: upload a config file so that some "harmless extension" gets parsed as a script, then upload the shell with that extension. If Nginx has no htaccess, fall back to parsing vulnerabilities/image polyglot + inclusion chain.

**Q4**: It uploaded but accessing it returns 404 or returns source code without parsing — how do you pivot?
**A4**: This means the landing point isn't in a web-accessible path, or that directory is configured as static/execution-disabled. **Pivot**: find config leaks/errors to get the real landing point, or change to upload into a parseable directory; if the upload path is completely uncontrollable, abandon the webshell and turn the upload point into **another vector** — trigger backend processing component vulnerabilities (image library RCE, XXE, ZIP extraction traversal file write).

**Q5**: The content is scanned and killed by the WAF — a one-liner gets deleted right after upload?
**A5**: Switch to the evasion dimension: split/encode/mutate the one-liner, use dynamic invocation without sensitive literals, encrypted shells, a tiny loader with two-stage loading. When scanning is severe, prioritize a **memory shell** to reduce the window in which the landed file gets scanned.

**Q6**: All upload points site-wide are locked down — is the direction finished?
**A6**: Switch to an orthogonal surface: from "upload getshell" to "upload as a probe" — it often exposes physical paths, middleware versions, and the backend processing chain; feed this intel into SQLi file writes, LFI inclusion, and known component ndays. Even if the upload point doesn't give a shell, it's a high-value information source.

---

### SSTI: From template injection to command execution
**Q1**: The page renders input as a template (`{{7*7}}` returns 49) — next step?
**A1**: First **fingerprint the engine**: use a set of probes (`${7*7}`, `{{7*'7'}}`, `#{}`, `<%= %>`) to distinguish Jinja2/Twig/Freemarker/Velocity/Thymeleaf. Different engines have completely different exploit chains; a wrong fingerprint makes everything after it wrong.

**Q2**: Confirmed Python Jinja2 — how do you get to RCE?
**A2**: Climb the object chain: from built-in objects via `__class__`→`__mro__`→`__subclasses__()` find a class that can call `os`/`subprocess`/`Popen`, or go through `cycler/joiner/namespace`'s `__init__.__globals__` to get `os`. The core is "climbing from sandbox objects to an entry point that can execute commands".

**Q3**: The sandbox filters out `__`, `class`, and `os`?
**A3**: Switch to bypasses: the `attr()` filter to get attributes, `request.args` concatenation, `~` string concatenation, `|join`, hex/unicode encoding of keywords, dictionary value access to bypass dots. Use equivalent means to rebuild the banned attribute-access/global-access chain.

**Q4**: What about Java-based ones (Freemarker/Velocity)?
**A4**: Freemarker goes via `Execute`/`ObjectConstructor`/`JythonRuntime`; Velocity goes via `ClassTool`/reflection to call Runtime. The criterion is whether you can instantiate a utility class that can execute commands; if restricted, look for a reflection entry point among whitelisted static methods.

**Q5**: It can execute but there's **no output** — what then?
**A5**: Switch to blind confirmation: use DNSlog/HTTP out-of-band to verify the command actually executed, then use the command to write the result into a readable file/exfiltrate to a server/stuff it into another response position. Once confirmed, go straight to a reverse shell; don't obsess over page output.

**Q6**: The engine can't be identified and all arithmetic probes return nothing — is it SSTI?
**A6**: Very likely a **misjudgment**. **Pivot**: re-evaluate — it could be XSS (client-side), ordinary reflection, or the backend escaped it. Don't waste time; fall back to running conventional injection tests on that parameter (SQLi/command injection/OGNL/SpEL expression injection are separate), and switch to another vulnerability hypothesis.

---

### Deserialization: Identify the exploit chain and land RCE
**Q1**: In a captured request you see `rO0AB` (Java) or `O:` prefix (PHP) serialization signatures — how do you start?
**A1**: First determine the language and format, then determine **whether there's a usable gadget in the dependencies**. For Java, check whether CommonsCollections/Beanutils/Fastjson/Jackson are on the classpath; for PHP, check whether there are controllable magic methods (`__wakeup/__destruct/__toString`). The crux of deserialization is the gadget, not the entry point.

**Q2**: How do you quickly find a chain for Java deserialization?
**A2**: Use ysoserial chains one by one and observe the differences; pair with DNSlog probes (URLDNS/JRMP) to first confirm "deserialization actually happens and can egress", then use a chain with a command. When there are many chains, narrow down by the target's dependency versions; don't blind-fire everything and trigger alerts.

**Q3**: PHP with no ready-made POP chain?
**A3**: Switch to manual auditing: find the entry magic method, and chain together "controllable property → sensitive sink (`system/file_put_contents/call_user_func`)". If a sink is missing, look for a file-write/inclusion sink as a workaround.

**Q4**: The deserialization point is confirmed but all known gadgets fail (no egress/no output/errors)?
**A4**: Troubleshoot in layers: first use DNSlog to confirm whether it **didn't trigger at all** (maybe magic bytes are filtered or whitelist deserialization like Hessian/custom readObject is used); if it triggered but can't egress, switch to local gadgets (file landing/write a shell/write a scheduled task). If still failing, **pivot**: it may be protected by SerialKiller/lookahead — go after other entry points or component ndays.

**Q5**: How do you treat JSON deserialization like Fastjson/Jackson differently?
**A5**: They rely on `@type`/polymorphism to trigger arbitrary class loading; the exploitation point is whether you can specify a malicious class and make getters/setters perform actions (JNDI injection → remote loading). The criterion is whether the version is in the affected range and whether there's an autoType/blacklist bypass.

**Q6**: High-version JDK blocks JNDI remote codebase loading?
**A6**: Switch to bypasses that don't depend on remote class download, such as local factory/EL injection, or find a ready-made exploitable factory class in the target classpath (bean property gadgets in connection pools/template classes). The core shifts from "remote class loading" to "assembling execution from existing local classes".

---

### Command Injection: Bypass filters and get the command in
**Q1**: A parameter is suspected of being concatenated into a system command (ping, image processing, export) — how do you confirm?
**A1**: Probe with separators (`;`, `|`, `&&`, backticks, `$()`, newline `%0a`), paired with delays (`sleep`/`timeout`) or DNSlog to determine whether it executes; don't rely on output. Confirm the injection position before discussing bypasses.

**Q2**: Spaces are filtered — what then?
**A2**: Use `${IFS}`, `$IFS$9`, `<`, `{cmd,arg}`, Tab to replace spaces. If keywords are filtered, use variable concatenation, wildcards, backslash word-splitting, base64 decode-and-execute. The idea is "keep the semantics, change the literals".

**Q3**: It executes but there's **no output**?
**A3**: Go out-of-band: DNSlog exfiltrate the command result (stuff it into a subdomain), curl/wget exfiltrate, write to a web-readable file and access it. No output doesn't mean it's unexploitable.

**Q4**: The input looks like it's placed into a command but never triggers — how do you judge whether it's alive?
**A4**: Distinguish whether it's **filter interception** or **it never reaches the shell** (maybe a parameterized execve array or a safe API is used). For the former, change the bypass; for the latter, this parameter is a dead end. **Pivot**: probe other parameters/interfaces, or go after vulnerabilities in the component that feature calls (it invokes a command-line tool with an nday).

**Q5**: The WAF blocks command signatures at the transport layer?
**A5**: Switch to encoding and chunking: double URL encoding, parameter pollution, chunked transfer, Unicode, comments splitting keywords; if still blocked, **change dimension** — find entry points with weaker protection in the same application (internal interfaces, old APIs, unconventional methods).

**Q6**: Execution is confirmed — how do you land a stable shell?
**A6**: First probe the egress direction; if it can egress, go straight to a reverse shell and upgrade the tty; if it can't egress, first land a webshell or a forward bind port, upgrading one-shot command execution into sustainable interactive control.

---

### LFI/File Inclusion: From "can read files" to "can execute code"
**Q1**: LFI is confirmed (can read arbitrary files) — how do you escalate to RCE?
**A1**: The goal is "make the included content contain my code". Inventory poisonable landing points: access logs (UA/URL injection), SSH/mail logs, session files, temp files, uploaded files, `/proc/self/environ`. The criterion is "which file can I write controlled content into + that can also be included".

**Q2**: How exactly do you do log poisoning?
**A2**: Stuff PHP code into the UA so it's written into access.log, then include the log path to trigger execution. The prerequisite is knowing the log's absolute path and that it can be included (no open_basedir blocking). If the path is uncertain, first use LFI to read configs and guess the path.

**Q3**: PHP environment and wrappers are available?
**A3**: Try `php://filter` first to read source for auditing, `data://`/`php://input`/`expect://` for direct execution (config-dependent), `phar://` combined with deserialization. Whether wrappers are available depends heavily on `allow_url_include`/PHP version.

**Q4**: `allow_url_include=Off`, no log permissions, sessions uncontrollable — no way to poison?
**A4**: **Pivot**: use PHP temp file race inclusion (paired with phpinfo or racing the upload tmp), or `php://filter` chained conversion (filter chain) to directly construct executable content — the modern LFI2RCE that doesn't depend on an externally writable file. If still failing, fall back to treating LFI as pure reading, read source/keys and attack other surfaces.
**Q5**: There's an `open_basedir` restriction and I can't read the target?
**A5**: Pivot to bypasses: `glob://`, symlinks, the `chdir`+`ini_set` combo, known basedir bypasses; if you can't bypass it, hunt for usable files within the allowed directories (app logs/cache/session).

**Q6**: It's only remote file inclusion (RFI) — can it include files on my server?
**A6**: That's even more direct — make it include a shell on my VPS. But modern `allow_url_include` is mostly Off, so RFI is rare; when it works, mind the egress direction and the URL being blocked by WAF — use an IP, an unconventional port, or the data protocol to evade.

---

### RCE in hand but **no output**: confirm execution first, then take control
**Q1**: I hit what looks like RCE, but the page shows no output — how do I tell if it worked?
**A1**: Don't rely on your eyes. Use three side channels: DNSlog, HTTP callback (curl to your own server), time-based blind (`sleep 5` and watch the delay). Any one hitting proves code execution.

**Q2**: DNSlog receives but HTTP doesn't — what does that mean?
**A2**: It means **you can execute, DNS gets out, but HTTP/TCP egress is restricted** (typical intranet that only allows DNS). Key intel: a reverse shell probably won't get out either, so you need a DNS tunnel or a pure webshell foothold — don't waste time trying a normal reverse shell.

**Q3**: All three probes are silent — did I miss, or did it execute but is fully isolated?
**A3**: Add a time-based blind check: if `sleep` reliably lengthens the response, execution succeeded but there's **no egress at all**; if time-based blind shows no difference either, you probably missed. This fork decides whether you next "find a way to get output/land" or "swap payload/swap vuln".

**Q4**: Confirmed execution but zero egress — how do I get command results?
**A4**: Pivot to "in-place output": write command output into a web-accessible file and read it, write it into the database/log and query it, or stuff it into the next response field. Turn blind RCE into a two-step "command → land → read" output.

**Q5**: Even the web directory isn't writable, and there's no readable drop point?
**A5**: **Pivot**: give up on retrieving output and blindly fire "establish a persistent channel" commands — write an in-memory shell, add a scheduled task/service, create a backdoor account, and call back over an independent channel or wait for a trigger, bypassing the current request-response limits.

**Q6**: How do I avoid crashing the system or tripping alerts while blind-firing?
**A6**: Blind commands must be idempotent and non-destructive — probe the environment first (whoami/privileges/AV processes) before acting; consider retry-on-failure and the alert surface for each command, and don't dump a pile of high-risk commands at once and summon the response team.

---

### After getting a webshell: assess the situation first, don't rummage around
**Q1**: Webshell connected — what's the first thing to do?
**A1**: Four situational questions: who am I (whoami/privileges), where am I (intranet IP/hostname/in a domain?), can I get out (test DNS/HTTP/TCP each), what's around me (AV/EDR processes, ports, other sites). These four decide every next step.

**Q2**: Why test egress per protocol?
**A2**: Reverse shells, downloading tools, and tunnels all depend on the egress direction, and intranets often whitelist protocols (only DNS, or only a proxy's 80/443). Knowing which protocols pass directly decides which callback/tunnel to use, avoiding repeated trial-and-error that exposes you.

**Q3**: I spot EDR/AV — how do I adjust my actions?
**A3**: Prioritize low noise: land fewer files, keep commands away from high-risk signatures, use public tools sparingly (strong signatures). Gather info with built-in living-off-the-land commands and load tools in memory where possible. Identify the EDR model before deciding whether evasion is needed.

**Q4**: I'm currently low-priv www-data and the webshell is limited — what now?
**A4**: Totally normal. At the webshell stage, treat it as **intel and a springboard**: read configs for database/other-system credentials, dig through home dirs/history, check intranet connectivity. Privilege escalation is the next separate stage — don't force root-requiring tasks under web privileges.

**Q5**: The webshell keeps dropping and is unstable — what to do?
**A5**: ASAP upgrade from a "one-liner webshell" to a more stable control channel — bounce a tty shell or drop a stable C2 beacon, and put key operations on the stable channel; keep the webshell as an emergency backup entry, don't put all your eggs in one basket.

---

### Reverse shell blocked by firewall: change direction, protocol, posture
**Q1**: Command execution works but the reverse shell won't connect back — what to suspect first?
**A1**: First distinguish **outbound blocked** from **payload didn't execute**. Use the simplest egress probe (curl/dns to yourself) to confirm the egress direction; once execution is confirmed, the problem is likely outbound policy — the target restricts outbound ports/protocols.

**Q2**: High ports won't get out — how to adjust?
**A2**: Try outbound ports the target commonly allows (443/80/53) and have the reverse shell connect to a listener on those. Many environments only allow common web outbound ports; disguising C2 as those ports gets past most outbound ACLs.

**Q3**: All TCP egress is blocked, only DNS gets out?
**A3**: **Pivot** to a DNS tunnel: carry C2 traffic over DNS. Slow but it traverses DNS-only environments. Or use an ICMP tunnel (if ICMP is allowed). The core is finding the one allowed protocol to use as a carrier.

**Q4**: Egress fully sealed (pure isolated segment)?
**A4**: Reverse-shell thinking is void — **switch to bind**: bind a port on the target and wait for me to connect in (provided inbound is reachable, e.g. via a front-end pivot/port forward that can reach that port). If inbound is also unreachable, fall back to a pure webshell / landed foothold, relying on a low-frequency "poll-and-pull-task" style beacon.

**Q5**: The reverse shell came up but it's a crippled shell (no tab, no Ctrl-C, no interaction)?
**A5**: Upgrade the tty: `python -c 'pty.spawn'`/`script`/`socat` to allocate a pseudo-terminal, then `stty raw` and sync the terminal size. An interactive shell is crucial for later privilege escalation and intranet ops — don't settle for a crippled shell.

**Q6**: The reverse command never responds — suspect the AV blocked the payload?
**A6**: Change the payload form: swap shell type (bash/python/perl/php/powershell — pick what the target has), encode/obfuscate, execute in memory without landing. If still failing, change the **channel assumption** — don't reverse; instead use the existing web channel to deliver commands + out-of-band exfil, bypassing the need for a new connection.

---

### Linux low-priv shell privilege escalation: systematic path selection
**Q1**: Got a Linux low-priv shell — where to start escalation to avoid random guessing?
**A1**: Enumerate first (LinPEAS or manual): kernel version, SUID/SGID, sudo rights, cron, writable sensitive files, services and ports, capabilities, environment variables. Escalation is "find a high-priv entry I can touch" — enumeration first lists all entries.

**Q2**: `sudo -l` shows I can run some command passwordless — how to use it?
**A2**: Check GTFOBins: nearly every common binary has a "escape from legitimate function to shell" trick (e.g. `!` escape, `-exec`, overwriting files). A sudo-runnable command is the cleanest escalation path — take it first.

**Q3**: No sudo, but a pile of SUID binaries?
**A3**: Check each against GTFOBins' SUID section; for non-standard SUID programs, reverse them / see if they call external commands (PATH hijacking) / check for known CVEs. The criterion is "does this root-owned program have a gap letting me execute arbitrary code as root".

**Q4**: Enumerated sudo/SUID/cron and nothing works — where to turn when stuck?
**A4**: **Pivot to an orthogonal dimension**: switch to "credential reuse" — dig passwords from configs/history/memory, `su` to a high-priv user or reuse on other machines; failing that, look at **kernel escalation** (match the distro kernel version to a local root exploit, but mind crash risk — use cautiously in production); also check container/cloud metadata (if in a container, escape rather than local escalation).

**Q5**: Kernel is old but I dare not run the exploit directly for fear of crashing?
**A5**: Validate exploit stability in a same-version environment first; in production prefer lossless escalation (config/credential/service misconfig), treat kernel exploits as last resort, and pick widely-recognized stable implementations to limit blast radius.

**Q6**: Tried everything and still www-data — is escalation hopeless?
**A6**: Reassess the goal: maybe **you don't need root**. The database credentials/keys readable at current privilege may directly lateral to more valuable machines. **Pivot**: from "vertical escalation" to "horizontal movement" — use current privilege as a springboard into the intranet, often more worthwhile than grinding for local root.

---

### Windows low-priv shell privilege escalation: from service account to SYSTEM
**Q1**: Got a Windows low-priv (IIS/Network Service) — what to check first for escalation?
**A1**: First `whoami /priv` for token privileges, `whoami /groups`, patch level (`systeminfo`), services and paths, writable directories. Windows escalation depends heavily on "what privileges my token has + which patches the system lacks".

**Q2**: `whoami /priv` has `SeImpersonate`/`SeAssignPrimaryToken`?
**A2**: Go straight to the Potato family for token theft to SYSTEM — service accounts almost always carry these privileges, making this the most classic escalation after an IIS/MSSQL foothold. The criterion is simply whether these two privileges are present.

**Q3**: No exploitable privileges — which path?
**A3**: Check service misconfigs: unquoted service path, weak service permissions (modifiable binary/config), writable autorun programs, DLL hijacking, AlwaysInstallElevated. Scan these misconfigs with PowerUp/winPEAS.

**Q4**: Configs are all correct and patches are complete — where to turn when stuck?
**A4**: **Pivot** to credentials and lateral movement: dig passwords from registry/configs/Unattend/GPP, run mimikatz to grab current-session credentials, check if in a domain (if so, the escalation problem may become grabbing domain credentials to move laterally). If you can't escalate locally, use the captured credentials to move into the domain/other machines.

**Q5**: Want to grab credentials but EDR is watching lsass?
**A5**: Switch to evasion techniques: access lsass unconventionally, dump with built-in tools, or bypass/blind the EDR first then grab. If you can't, settle for **plaintext/reversible credentials** (config files, scheduled tasks, browser-saved, tickets) — you don't necessarily have to touch lsass.

**Q6**: Missing patches but unsure which kernel exp to use?
**A6**: Use Watson/WES-NG against the `systeminfo` output to pinpoint usable exps — don't blindly throw a pile of EXEs (easily killed and easily crash). Once chosen, prefer in-memory loading and single-shot validation to control noise.

---

### Known-component nday: fingerprint first, don't grind it like a 0day
**Q1**: Facing a web app/middleware, how to efficiently find a getshell point?
**A1**: **Fingerprint** first: middleware (Weblogic/Tomcat/JBoss/WebSphere), framework (Struts2/Spring/ThinkPHP/Shiro), CMS and version. 80% of web-to-shell is hitting a known nday — fingerprint + version is the key to picking an exp, don't start by hand-hunting a 0day.

**Q2**: Fingerprint is out but the version is fuzzy — how to pin down a usable exp?
**A2**: Narrow the version with differential fingerprints (specific static file hashes, error signatures, default paths) to bracket it into the nday's affected range. With the version pinned, exp hit rate and stability are far higher.

**Q3**: I have a PoC for the corresponding nday — what to watch before firing?
**A3**: Verify harmlessly first (probe-type payload/DNSlog) to confirm the vuln truly exists and isn't patched, then send the getshell payload. Many targets "look vulnerable by version but actually have a hotfix/WAF virtual patch" — verifying first saves exposure.

**Q4**: PoC verified but the getshell payload won't land (blocked/ineffective)?
**A4**: Layer it: is it WAF blocking signatures (switch to encoding/mutation/payload variants) or the environment not meeting requirements (e.g. a specific component needed on the classpath). **Pivot**: the same vuln often has multiple exploitation postures (file write/in-memory shell/JNDI/reverse) — switch the landing method to bypass the currently blocked one.

**Q5**: The target component truly has the vuln but is fully protected by virtual patches/WAF — what now?
**A5**: **Change the attack surface**: an app usually has more than one component — scan other ports/sub-apps/old endpoints; or find the latest bypass variant of that nday. Grinding a heavily-protected point is low value — pivot to weakly-protected spots.

**Q6**: Can't find any corresponding nday at all — is it hopeless?
**A6**: Turn to two directions: one, config-type issues (default passwords, unauthorized access, exposed consoles) — a component with no vuln but misconfigured still getshells; two, treat it as a known-class vuln and hand-test (the framework class's generic injection/deserialization patterns). Not finding an nday doesn't mean there's no config vuln.

---

### No front-end vuln: bypass auth into the admin panel, getshell from feature points
**Q1**: Scanned the front end and found no directly exploitable vuln — how to continue?
**A1**: Turn your eyes to the admin panel. Admin feature points (template editing, plugin upload, database backup, scheduled tasks, SQL query boxes) are often by-design getshell entries. The question becomes "how to get into the admin panel".
**Q2**: Backend login panel — what to try first?
**A2**: Weak/default credentials (admin-type), brute force (mind the lockout policy), and auth-bypass classes (SQLi magic password, logic bypass, JWT forgery, privilege escalation). Try low-cost weak creds first while hunting for flaws in the auth logic.

**Q3**: Got into the backend but the feature points all look "clean", no obvious upload?
**A3**: Look closer: template/theme editing (write PHP), log/config writes, DB backup with changed extension to land a webshell, import/export, scheduled task commands, arbitrary file download to read source then find bugs. Backend getshell often hides in "seemingly normal" admin features.

**Q4**: Backend weak creds won't crack, auth can't be bypassed, stuck — what now?
**A4**: **Pivot**: change entry to obtain backend credentials — SQLi dump admin hash and crack, dig default accounts from source leak, phishing/credential reuse, find session/token leaks. There's more than one road into the backend; steal the key from elsewhere and walk in the door.

**Q5**: Got the backend but current account is low-priv, can't reach getshell features?
**A5**: Find **privilege escalation/horizontal escalation** inside the backend to reach admin, or find write points a low-priv account can touch. The backend has its own permission boundaries too — don't assume "in the backend = top privilege".

**Q6**: Backend features truly have no getshell point (pure display type)?
**A6**: Then the backend's value shifts to info and credential surface: configs read, connection strings, API keys, internal addresses — feed them to direct attacks on the infrastructure (DB/middleware/intranet services). A backend that won't getshell can still be an intelligence goldmine.

---

### WAF blocking everything: identify the WAF, locate the rule, bypass precisely
**Q1**: Payload gets blocked on send (block page/403) — how to respond systematically instead of random tweaking?
**A1**: First confirm whether it's the WAF or the app itself rejecting. Use progressive payloads to locate the **specific triggering character/keyword** (binary-search by deleting/altering), know what's blocked to bypass it targeted, not random mutation and luck.

**Q2**: Located it to a keyword (e.g. `union`/`select`/`script`) being blocked?
**A2**: Use equivalent mutations: case, inline comments to split words, encoding (URL/hex/unicode/double-encoding), synonym substitution, whitespace substitution. Goal is to keep semantics while breaking the WAF's literal match.

**Q3**: It's length/frequency/behavior-based blocking (not a single keyword)?
**A3**: Move to the strategy layer: slow the rate to avoid frequency bans, chunked transfer to split the payload, parameter pollution (HPP) to make WAF and backend parse inconsistently, switch HTTP method/Content-Type to make the WAF take a different parse path.

**Q4**: Tried every bypass and still blocked — where to turn?
**A4**: **Pivot** to a different attack surface instead of hammering this one: find entries the WAF doesn't cover — direct-to-origin IP (bypass CDN/cloud WAF), internal/legacy interfaces, unusual subdomains, API endpoints. WAFs usually guard only the main surface; edge entries are often naked.

**Q5**: Suspect it's a cloud WAF (CDN-fronted) — how to bypass?
**A5**: Find the real origin IP (historical DNS, certificates, subdomains, SSRF probing), connect directly to origin to bypass the front protection. When the origin has no independent protection, bypassing the CDN WAF removes most of the defense.

**Q6**: Bypass succeeded but is flaky (works sometimes)?
**A6**: Means you're walking the edge of the rule, will get banned or trigger a response anytime. **Pivot** to stability first: once you get one execution chance, immediately land a persistent channel that doesn't depend on re-bypassing the WAF (memory shell/out-of-band channel), don't repeatedly cross the WAF and take repeated risks.

---

### Memory shell vs landed webshell: trade-offs in residency
**Q1**: RCE in hand — land a file webshell or drop a memory shell?
**A1**: Two factors: adversarial strength (strong EDR/file monitoring → memory shell) and stability needs (must survive restart → land or add persistence). Memory shell is stealthy (no file, disk scan won't find it) but dies on process/app restart — a trade-off, not a superiority.

**Q2**: Decided on a memory shell — what are the preconditions?
**A2**: Need to inject a Handler into the target runtime (Java Servlet/Filter/Listener/Interceptor type, or middleware layer). Precondition is one code execution and understanding of the runtime framework. The criterion is "can I hook my own handler into its request-processing chain".

**Q3**: After injecting a memory shell, how to ensure I can find it and others can't?
**A3**: Use covert trigger conditions (respond only to a specific header/param/path), avoid registering on conspicuous routes. Also record the injection method for revisits; stealth comes from "responding only to my secret signal".

**Q4**: App restart loses the memory shell — what now?
**A4**: That's the inherent cost of a memory shell. **Pivot** to redundant residency: memory shell + a low-key landed backdoor + system-level persistence (scheduled task/service/startup item) in three layers, any one alive lets you return. Don't bet residency on a single volatile point.

**Q5**: Landed webshell but worried about file scans/traffic signatures?
**A5**: Reduce signatures from both file and traffic: file uses encrypted shell/malformed structure to evade static scans, traffic uses encrypted comms to evade signature detection; then hide the webshell inside normal business files, in inconspicuous paths. File shell's fight is on both file + traffic lines.

**Q6**: Target is highly adversarial, both are easily caught — how to weigh?
**A6**: Prioritize "hit and run + minimal residency": after getting key results (credentials/lateral foothold), move on quickly to reduce exposure from long-term residency on a high-adversarial single point; keep only the minimal, most covert emergency entry for residency.

---

### Redis unauthorized access: from cache service to system shell
**Q1**: Found an unauthorized Redis (direct connect) — how to think of landing a shell?
**A1**: Redis's ability to write files is the key. First confirm whether `config set` can change dir/dbfilename, write content to a sensitive location. Criterion is whether permissions suffice to change config + target dir is writable and parseable/loadable.

**Q2**: Web service on the same host — how to use Redis to land a webshell?
**A2**: `config set dir` to the web directory, `dbfilename` set to a script name, write a key containing the shell then save, land the webshell. Precondition is knowing the web absolute path, Redis process has write permission, directory is parseable.

**Q3**: Not web co-hosted / can't get web path — what other tricks?
**A3**: Switch to SSH public key write (write authorized_keys, needs redis user home writable and SSH on) or write cron (Linux scheduled task reverse shell, needs crontab dir writable, distro compatible). Three roads (webshell/SSH key/cron) — pick one that fits the target's conditions.

**Q4**: All three writes blocked (low privilege, dir not writable, monitored)?
**A4**: **Pivot** to master-slave replication RCE (use a malicious master to load a .so module and execute commands), which doesn't depend on writing specific files; if that fails, treat Redis as a **data/intel source** — it often stores sessions, tokens, business data, other systems' credentials — pivot to lateral.

**Q5**: Redis has a password but weak / or SSRF can hit intranet Redis?
**A5**: Weak creds — brute force to authenticate; SSRF scenario — use gopher protocol to craft Redis protocol packets to hit intranet unauthorized Redis, turning SSRF into Redis file-write RCE. Criterion is whether SSRF can send arbitrary TCP payloads.

**Q6**: Newer Redis has protected-mode on / config disabled, write path blocked?
**A6**: Master-slave replication module loading often still works (different precondition); if all defended, fall back to intel exploitation. Don't burn time on the single "write file" path — Redis shell-landing has multiple orthogonal roads, filter each by precondition.

---

### SSRF: from "make the server send requests" to intranet shell
**Q1**: Confirmed SSRF (can make target send requests for me) — how far from shell, what first?
**A1**: SSRF itself isn't a shell, it's an **intranet entry**. First probe capability boundaries: which protocols (http/https/gopher/dict/file), whether responses are readable (reflected SSRF or blind SSRF), which intranet addresses/ports reachable. Capability determines what you can hit next.

**Q2**: Can hit gopher and reach intranet — how to escalate?
**A2**: gopher can craft arbitrary TCP payloads, equivalent to turning SSRF into an "intranet arbitrary service client" — hit unauthorized Redis file-write, hit intranet MySQL, send intranet app POST exploits. Criterion is whether the target intranet has such "send a packet and RCE" services.

**Q3**: Can only send GET, no gopher, limited capability?
**A3**: Switch to "hitting GET-based intranet entries": intranet unauthorized admin interfaces, cloud metadata (grab temporary credentials), other web apps' GET-type RCE/reflected bugs. GET-only SSRF's value is hitting targets exploitable with a single URL.

**Q4**: It's blind SSRF (no response reflection) — how to tell if it hit?
**A4**: Rely on out-of-band and behavioral differences: DNSlog to confirm egress, response time differences to judge port open/closed (SSRF port scan). Blind SSRF can still do intranet probing + exploits needing no reflection (e.g. Redis file-write), just can't retrieve data.

**Q5**: SSRF has various protocol/address filters (only allows specific domains/IPs)?
**A5**: Switch to bypass: DNS rebinding, IP mutation (decimal/octal/IPv6/short domain), `@`/`#` confusion, redirect (make whitelisted URL 302 to intranet), parse inconsistency. Goal is to make the filter see a legit target while the actual request hits intranet.

**Q6**: Probed the intranet with SSRF and no directly RCE-able service, stuck — where to turn?
**A6**: **Pivot**: use SSRF as a recon tool — probe intranet live hosts and open ports, draw the intranet map; feed the asset info to follow-up (if another foothold exists for lateral), or focus on the cloud metadata credential path that doesn't depend on intranet service bugs.

---

### Source/config leak: white-box audit to find landing points
**Q1**: Found `.git`/`.svn`/backup package/`.DS_Store` etc. source leak — how to use the value?
**A1**: This is the chance to turn black-box into white-box. First fully dump the source, then audit two things: **hardcoded keys/passwords/connection strings** (use directly) and **bugs in code** (upload validation logic, injection points, deserialization, auth flaws). Source in hand doubles bug-finding efficiency.

**Q2**: After dumping source, where to look first?
**A2**: First search sensitive constants (password/secret/key/token/appid), config files, DB connections; then look at auth and upload/file operation code for exploitable logic. Grab the low-hanging credentials first, then do logic audit.

**Q3**: Got the framework's crypto key/signing key (e.g. session/JWT/serialization key) — what does it mean?
**A3**: May lead directly to RCE or auth bypass — use the leaked key to forge signatures, craft valid encrypted serialized data (with framework deserialization), forge admin token. Hardcoded keys are often the web-to-shell shortcut.

**Q4**: Source is compiled/obfuscated, or only partially dumped, can't audit?
**A4**: **Pivot**: even partial source can locate tech stack, routes, hidden interfaces, versions — use these for targeted black-box testing; for obfuscated code prioritize only finding config/keys that need no logic reading. Don't get stuck reading all obfuscated code, grab what's immediately usable.

**Q5**: `.git` leaked but dump tools can't get full history?
**A5**: Switch tools/manually pull by object hash, focus on **keys deleted in historical commits** (devs often commit keys then delete, but history remains). Git history is a credential-leak hotspot, don't just look at the current version.

**Q6**: Bugs found in audit and leaked credentials both unusable (environment hardened)?
**A6**: Leaked info still has lateral value: internal domains, API addresses, employee naming patterns, other system entries. **Pivot** to using it as intranet/lateral map and dictionary source, rather than only staring at the current app's getshell.

---

### Shell in a container: first judge "am I in a container", then decide escape
**Q1**: After getting a shell, how to judge whether I'm in a container?
**A1**: Check features: `/.dockerenv`, docker/kubepods strings in cgroup, PID 1 being the app not init, hostname like a random hash, minimal filesystem. Judging container or not decides whether next is "local privilege escalation" or "container escape".

**Q2**: Confirmed in a container — what to look at before escaping?
**A2**: Look at the container config surface: privileged container or not, which host dirs mounted (`/`, docker.sock, host devices), capabilities (e.g. `SYS_ADMIN`), whether docker/k8s API reachable. Escape opportunities almost all come from these config errors.

**Q3**: Found docker.sock mounted or privileged container — how to escape?
**A3**: docker.sock → directly call docker API to start a new container mounting host root to grab host files/execute; privileged container → classic escapes via cgroup release_agent, mounting host devices, etc. Criterion is "does this config error give me a handle to touch the host".

**Q4**: Container config very clean (non-privileged, no dangerous mounts, minimal cap) can't escape, stuck — what now?
**A4**: **Pivot**: escape isn't the only goal — inside the container there's often a service account token (k8s serviceaccount), credentials in env vars, reachable intranet services. Use these for **lateral/hitting k8s API**, possibly more valuable than escaping to the current host.
**Q5**: In a k8s pod, what can a serviceaccount token do?
**A5**: Use the token to hit kube-apiserver: with enough permissions you can create privileged pods, read secrets, schedule onto target nodes — equivalent to cluster-level lateral movement or even escape. The deciding factor is how large this SA's RBAC permissions are; enumerate permissions first, then act.

**Q6**: Escaped to the host, but the host is just a worker in the cluster — how to continue?
**A6**: Depends on the objective: the worker may hold other pods' secrets, kubelet credentials, and an internal network position on the node. **Pivot** by treating the host as a new springboard for intra-cluster lateral movement, upgrading the path from "single-host escape" to "cluster penetration."

---

### Multiple coexisting holes: which to hit first (attack surface ranking)
**Q1**: A target simultaneously reveals multiple suspicious holes (an SQLi, an upload, an old component) — which to hit first?
**A1**: Rank by "distance to shell × success probability × noise/risk." A known stable nday is usually the shortest path and takes priority; anything that directly getshells (upload/RCE) outranks read-only (SQLi). Don't greedily fire everything in parallel — pick the shortest, most stable path and land a foothold first.

**Q2**: How to quickly estimate "distance to shell"?
**A2**: Direct command execution / file write = shortest distance; injection/LFI needing a second-stage upgrade = medium; info disclosure = farthest (needs another hop). Also assess how well preconditions are met (need extra info, permissions?). Hit the close ones with all preconditions satisfied first.

**Q3**: The optimal option failed several times — when to switch instead of grinding?
**A3**: Set a **stop-loss line**: once you've tried several mainstream techniques on the same path and have localized it to a hard block (patch/strong WAF/environment mismatch) rather than your own technique being wrong, switch to the next candidate. Avoid sunk cost — once a path is verified as "structurally blocked," move on.

**Q4**: All candidate holes are unpunchable — where to turn?
**A4**: **Pivot** back to reconnaissance and expand the surface: rescan ports/subdomains/adjacent sites, find new entry points, finer fingerprinting, overlooked endpoints. Usually the attack surface isn't broad enough, not that "there really are no holes." When web-to-shell is stuck, falling back to information gathering often opens a new game.

**Q5**: A hole is very noisy (easily triggers alerts) but has a high success rate — hit it or not?
**A5**: Depends on the operational objective and adversary strength: for stealth/long-term persistence, try the low-noise path first; for pure flag/fast points, noise is acceptable. If you must hit a high-noise hole, prepare a fallback to "reduce noise/relocate immediately after entry" — don't stand naked in place after the hit.

**Q6**: After breaking through one, do the other holes still matter?
**A6**: They retain value: other holes serve as **backup entry points** (revisit when the main channel is blocked) and may lead to different privileges/different machines. After landing a foothold, record unused holes as redundancy — don't discard the other entries the moment you get a shell.

---

### XXE: judging whether it can actually lead to a shell
**Q1**: Confirmed XXE (XML external entity injection) — can it directly getshell, and what to judge first?
**A1**: XXE direct RCE has harsh conditions; set expectations straight first. Determine what the parser supports: `file://` file reads, http internal probing (SSRF), `php://filter` reading PHP source, `expect://` (only with a specific PHP extension, rare). Most XXE's real value is file read + SSRF, not a direct shell.

**Q2**: It's reflected XXE — what's the maximum exploitation?
**A2**: Read sensitive files (configs/keys/source), then feed the read credentials/keys into another attack chain (e.g. grab a serialization key to hit deserialization RCE). Reflected XXE = powerful arbitrary file read; the value lies in "reading out something that leads to a shell."

**Q3**: It's blind XXE (no reflection) — what to do?
**A3**: Go OOB (out-of-band): use an external DTD to exfiltrate the read data to your own server (error-based or parameter-entity exfiltration). Blind XXE can still read files, just requires an out-of-band channel to retrieve them, and construction is a bit more complex.

**Q4**: The parser disabled external entities / all protocols are blocked — is the XXE path dead?
**A4**: **Pivot**: downgrade XXE to SSRF (if it can still send internal requests) to hit internal services; if even SSRF is sealed off, this point is void — fall back to other vulnerability hypotheses for that endpoint (injection/deserialization — XML endpoint backends often have deserialization).

**Q5**: XXE can read files, but what to read to get closest to a shell?
**A5**: Prioritize reading: application configs (DB/other-system credentials), framework keys (signing/encryption keys), source (to audit out upload/injection points), SSH/cloud credentials. Clear objective — read files that "let me go one step further to RCE or lateral movement," not aimlessly reading system files.

**Q6**: How to chain credentials/keys read via XXE to a shell?
**A6**: Split by type: DB credentials → connect to the DB and use the injection-landing playbook; framework keys → forge signatures/construct deserialization RCE; SSH/cloud credentials → direct login/call cloud APIs. XXE's finale is "feeding what you read into a chain that actually getshells."

---

### Crypto-class vulnerabilities (e.g. framework fixed keys): get the key first, then talk exploitation
**Q1**: Suspect the target framework has a "controllable encrypted data via fixed/leaked key" issue (e.g. some frameworks' cookie encryption, serialization signing) — how to start?
**A1**: First confirm the framework and crypto characteristics (cookie format, field structure), then determine **where the key comes from**: default hardcoded key, key in source leak, brute-forceable weak key. The whole chain's threshold is the key — no key, no further discussion.

**Q2**: How to judge whether a default/weak key is used?
**A2**: Validate with a set of known default-key dictionaries (whether you can correctly decrypt/construct data the server accepts). With a reflection characteristic (response difference between successful vs failed decryption) you can blind-verify. A key hit proves exploitability.

**Q3**: Key obtained — how to reach RCE?
**A3**: Use the key to construct a valid encrypted payload, stuff it into data the server will **deserialize**, and trigger RCE with an available gadget. The criteria: can construct valid ciphertext + backend deserializes + gadget on classpath — all three must hold.

**Q4**: Key hit but no usable gadget (no chain in dependencies)?
**A4**: **Pivot**: the key still has value — forge auth cookies/tokens for identity forgery, privilege-escalate to log in as admin. If deserialization is dead, fall back to the "forge identity with valid encrypted data" exploitation surface that needs no gadget.

**Q5**: Key dictionary all misses and no source leak — stuck, what to do?
**A5**: **Pivot** — don't burn time brute-forcing the key: switch to other attack surfaces of this app. Fixed-key-class vulnerabilities are "instant if present, don't linger if absent" — if you can't get the key, you should basically switch holes.

**Q6**: Broke in but find it's a new version already fixed / switched to a random key — how to judge quickly?
**A6**: See whether your constructed payload is accepted: under a random key, your forged data uniformly fails to decrypt/is rejected. Once confirmed as a random key, immediately judge this path dead and pivot — don't repeatedly retry the same payload.

---

### Auth bypass/privilege escalation: from anonymous or low-priv straight to getshell functionality
**Q1**: A feature can getshell but needs admin, and you can't obtain admin credentials head-on — how to bypass?
**A1**: Find the cracks in authentication and authorization: unauthenticated direct access (admin interface with no auth), horizontal/vertical privilege escalation (change id/role to escalate), JWT forgery (weak signature/none algorithm/leaked key), logic bypass (skip steps in a multi-step flow). The goal is "reach that getshell feature without logging in as admin."

**Q2**: Suspect JWT is flawed — what to test first?
**A2**: Test in order: `alg:none`, weak-key brute force (HS256 weak secret), algorithm confusion (RS256→HS256 using the public key as secret), kid injection. Any one holding lets you forge any user/admin token straight to high-priv features.

**Q3**: Find an admin API callable without auth — how to exploit to a shell?
**A3**: See what this unauthenticated endpoint can do — can it trigger file write, command execution, config modification, create an admin. Unauthenticated access + dangerous feature = direct getshell, or first create an admin then log in and use the normal getshell feature.

**Q4**: All auth/escalation attempts fail (auth is strict) — stuck, where to turn?
**A4**: **Pivot**: from "bypass auth" to "obtain real credentials" — SQLi dump, source leak, credential reuse, phishing, session leak. If you can't pick the lock, steal the key. The two paths (bypass auth vs get credentials) are orthogonal — one blocked, switch to the other.

**Q5**: Got a normal user identity but can't reach the getshell feature?
**A5**: Find **vertical privilege escalation** to admin: change the role in requests/escalate to admin endpoints/exploit flaws where permission checks only exist on the frontend. Many systems' auth only guards the UI, not backend endpoints — hit the backend endpoints directly.

**Q6**: Logic is complex and unbudgeable — give up on this feature point?
**A6**: Not necessarily give up the feature point, but switch the path to reach it: maybe there's a second entry that calls the same backend logic (different API, old-version endpoint, internal interface). **Pivot** to find "another unguarded door leading to the same getshell capability."

---

### PHP webshell command execution restricted: disable_functions / open_basedir bypass
**Q1**: Webshell connected but `system/exec` all disabled by `disable_functions` — how to judge the way out first?
**A1**: Enumerate the environment first: `phpinfo`/`ini_get` to see which functions are disabled, PHP version, SAPI (fpm/cgi/apache module), whether there are obscure exploitable functions like `putenv/mail/imap`. Bypass techniques are strongly bound to PHP version and remaining usable functions — first list clearly "what's left."

**Q2**: Several functions remain enabled — how to choose a bypass path?
**A2**: Pick the chain by remaining functions: `LD_PRELOAD` (needs `putenv` + ability to trigger a new process like `mail`/`error_log`), `imap_open` (command injection), `FFI` (PHP7.4+ direct libc call), `proc_open` slipped through. The criterion is "which chain's dependent function happens to be un-disabled."

**Q3**: Functions disabled very cleanly, not a single usable one left?
**A3**: **Pivot** to bypass via PHP low-level vulnerability classes: version-specific bugs (e.g. fpm/opcache-related), or a `pwnkit`-style approach via file write to trigger. If all fail, step back — command execution isn't the only goal; the webshell itself can read/write files, so use it for **file read/write + lateral intel**, downgrading "get system commands" to "get data and credentials."

**Q4**: Is it `open_basedir` restricting reading of target files?
**A4**: Switch to classic bypasses: `ini_set`/`chdir` combos, `glob://`, symlinks, `realpath` cache, etc.; if the PHP layer can't bypass, rely on existing command execution (if some disable bypass succeeded) to read at the system layer directly — attack the two restrictions separately.

**Q5**: Finally bypassed and executed a command but it's very unstable (intermittent success)?
**A5**: Means the bypass relies on races/specific timing. **Pivot**: the moment you get one stable execution window, immediately land a channel that doesn't depend on that bypass — write a new executable entry, add a scheduled task, or bounce a normal shell — don't re-walk the fragile bypass chain every time.

**Q6**: All bypasses fail — is this webshell worthless?
**A6**: No. A restricted webshell is still an internal info source and file channel: read configs, download source for local audit, rummage other sites. **Pivot** to use it as a "file-level foothold" to feed other attack chains — restricted command execution ≠ invalid foothold.

---

### Single-host shell to internal pivot: egress channel and proxy tunnel decisions
**Q1**: Got a shell on a boundary machine, want to hit the internal network — what to set up first?
**A1**: First determine egress capability (DNS/HTTP/TCP protocols already tested in the previous step), and choose the tunnel form accordingly. Principle: carry proxy traffic over a channel the target already permits. If TCP egress works, forward/reverse socks; if only HTTP, an HTTP tunnel; if only DNS, a DNS tunnel. Tunnel selection = a function of egress capability.

**Q2**: Egress works — direct reverse proxy (target connects to me) or forward (I connect to target)?
**A2**: Look at inbound reachability: target can actively connect to me (has egress) → reverse socks is easiest; I can directly touch some target port (boundary has mapping/same subnet) → forward. Most public-to-internal scenarios use **reverse**, because internal machines actively egressing are more likely permitted than passively being connected.

**Q3**: After the tunnel is up, how to plan the next hop for internal lateral movement?
**A3**: Route internal scanning/tool traffic through socks, do internal recon first (liveness, ports, in-domain or not), then pick targets. The pivot machine's value is "plugging external tools into the internal network" — map first, then act; don't blind-fire across the tunnel.

**Q4**: Tunnel frequently drops / latency too high to use?
**A4**: Diagnose whether it's rate-limited/detected or the link itself is bad. **Pivot**: change the carrier protocol (unstable TCP → HTTP/HTTPS over 443), add multi-stage pivots to spread load, or reduce dependence on the tunnel — move heavy work (brute force, big scans) to run locally on the pivot and only send results back, easing tunnel pressure.

**Q5**: The internal network is segmented, and the pivot can only reach a small subnet?
**A5**: Do **multi-stage tunneling**: take a second machine crossing subnets as a second-level pivot, extending the proxy chain deeper level by level. The first machine from web-to-shell is often just the periphery; lateral movement relies on chained pivots to go deeper layer by layer.
**Q6**: Outbound network completely blocked (isolated segment), so tunnels are out of the question?
**A6**: **Pivot to** non-real-time channels: rely on the web app itself as a relay (hide commands/results in normal business requests), or use shared storage/database/internal services for indirect communication. In fully isolated environments, abandon real-time interactive shell and switch to an "asynchronous delivery + asynchronous retrieval" job model.

---

### Arbitrary File Read/Download: Targeted Reading of Key Files Leading to Shell
**Q1**: You have an arbitrary file read/download vulnerability (controllable path parameter); how do you turn it into a step toward shell?
**A1**: It doesn't give shell by itself, but it can read things that lead to shell. Make a **reading checklist** (by priority): application config (DB/other system credentials), framework secrets, source code, SSH/cloud credentials, `/etc/passwd` + process info (to probe environment). Read with a clear goal: files that "let me go one step further."

**Q2**: If you don't know the target's absolute path, how do you read config and source code?
**A2**: First read files that can locate paths: middleware config (to get webroot), `/proc/self/cwd`, `/proc/self/cmdline`, startup scripts, gradually derive the application's absolute path, then read its config/source. When path is unknown, first "read metadata to locate", then "read target files."

**Q3**: Path traversal filtering (`../` blocked or normalized)?
**A3**: Pivot to bypass: encoding (`%2e`/double encoding/unicode), `....//`, absolute paths, null byte (legacy environments), protocol wrappers. The criterion is whether filtering is blacklist or whitelist—blacklists almost always have equivalent mutations that bypass.

**Q4**: You've read credentials/secrets from config; how do you connect that to landing a shell?
**A4**: Branch out: DB credentials -> connect to DB and land via injection/UDF; framework secrets -> forge signatures or construct deserialization RCE; SSH/cloud credentials -> log in directly or call cloud APIs. The closing move of arbitrary file read is always "connect what you read to a chain that can actually getshell."

**Q5**: Can only read specific types/directories, can't reach sensitive files; where to pivot when stuck?
**A5**: **Pivot**: extract value within readable scope (the app's own logs/cache may contain sessions/tokens/plaintext), or treat it as an **information surface** to support other bugs (get source snippets to audit upload/injection points). When read scope is limited, shift from "directly read credentials" to "read fragments that can combine with other bugs."

**Q6**: You can read files but the goal is actually write/execute; what do you do when reading hits its limit?
**A6**: Recognize the ceiling of arbitrary read—it is just read. **Pivot** to using the intelligence you read to find/construct a **write or execute** bug (read upload logic to find bypass, read secrets to hit deserialization). Don't expect a pure read bug to getshell directly; its role is "scout", not "assault trooper."

---

### Stored XSS/CSRF: Hijack the Admin Session, Get into the Backend, Then getshell
**Q1**: No direct bug in frontend or backend, but there is a stored XSS that can hit the admin; how do you plan the path to shell?
**A1**: Treat XSS as "borrowing the admin's hands." Path: when XSS triggers, use the admin identity to **call backend getshell functionality** (upload/template editing/command features), or steal cookie/token and log into the backend yourself. The criterion is whether the backend has a getshell-capable feature point worth this much effort to reach.

**Q2**: Steal cookie or directly use XSS to perform admin actions—which is better?
**A2**: With HttpOnly, cookies can't be stolen, so have XSS send requests directly in the admin's browser to complete the getshell action (e.g., fetch the backend upload API). Without HttpOnly and without strong binding, stealing the token and logging in yourself is more flexible. Let protections decide the posture.

**Q3**: CSRF token / SameSite protection present, and requests sent by XSS are rejected?
**A3**: XSS and CSRF protection can coexist and be bypassed: in the same-origin context, XSS can first read the page/API to get the CSRF token, then send the request with it; SameSite also doesn't block because it's same-origin. The criterion is whether XSS executes in the target's same origin—if so, CSRF token is basically useless.

**Q4**: Can't wait for admin to trigger XSS / the injection point receives no traffic; what to do when stuck?
**A4**: **Pivot**: XSS depends on "the victim taking the bait" and is highly uncertain. If there is a more proactive path (auth bypass, injection to get credentials), take it first; if XSS is mandatory, find ways to induce triggering (place the payload where the admin must see it, such as tickets/comments/log backend). Reduce dependence on passive triggering.

**Q5**: Even if you get into the backend, there's no getshell functionality; is this chain worth it?
**A5**: Reassess cost-effectiveness: if the backend is just data with no getshell point, spending great effort to phish the admin isn't worth it. **Pivot** to using admin privileges to obtain more valuable things (credentials, entry points to other systems) or switch attack surface. Don't enter the backend just for the sake of "entering the backend."

**Q6**: Can pure CSRF (no XSS) be pushed all the way to getshell?
**A6**: Yes, but more limited: CSRF can only blindly send preconstructed requests (cannot read responses). If some backend getshell operation can be completed with "one fixed request" (e.g., upload fixed content, enable a feature), CSRF can trigger it blindly. If it needs response reading/multi-step interaction, CSRF isn't enough; go back to XSS or another path.

---

### Lateral Movement from a Web Foothold to Other Systems Using Config Credentials
**Q1**: You've got shell on web and found a bunch of database/middleware/other-system credentials in configs; how should you prioritize lateral movement?
**A1**: First classify and rank credentials: directly connectable services (DB/Redis/middleware admin consoles), reusable accounts (same password to log into other machines), high-value credentials (domain accounts, cloud keys, ops jump hosts). Rank by "directly usable × closeness to the core", and hit the one-shot wins first.

**Q2**: With database credentials, besides reading data, how else can you expand privileges?
**A2**: Connect and check DB privileges—a high-privilege DB can use UDF/xp_cmdshell to land a shell directly on **another DB server** (when web and DB are separated, this is the second machine). DB credentials aren't just data; they may be "a shell ticket to another machine."

**Q3**: How do you systematically test credential reuse (same password) without triggering lockouts?
**A3**: First validate on a small scale (try this credential set against a few machines/services), confirm reuse holds, then expand; watch account lockout and login alerts, control rate and concurrency. Credential spraying should "validate the pattern first, then roll out carefully"; don't start with full-subnet brute force and trigger defenses.

**Q4**: Credentials are all application-specific and can't log into any other system; lateral movement stuck?
**A4**: **Pivot**: from "credential lateral movement" to "network lateral movement"—use the current foothold as a jump host to scan the internal network, looking for unauthenticated services, other vulnerable web apps, and exploitable middleware. If credentials don't work, take the vulnerability path; the two lateral dimensions are orthogonal and complementary.

**Q5**: You've got cloud platform AK/SK or metadata credentials; how do you use them?
**A5**: This may be worth far more than local root—call cloud APIs to check permissions: can you list/access other instances, read OSS/buckets, change security groups, get more credentials. **Pivot** to cloud control-plane lateral movement; a set of high-privilege cloud keys may be equivalent to the keys to the entire environment.

**Q6**: After laterally compromising a second machine, how do you avoid "losing clues with every machine you take"?
**A6**: At every foothold, repeat "situational awareness + credential/config harvesting", and feed new credentials into a credential repository for reuse (credentials -> new machine -> new credentials). Internal progression after web-to-shell is essentially "credential snowballing"; maintain a rolling inventory of credentials and assets so clues don't break.

---

### Stability and Persistence After Getting Shell: Keep the Foothold
**Q1**: You've finally succeeded at web-to-shell; how do you ensure a single disconnect/reboot doesn't waste all the effort?
**A1**: First assess the fragility of the current foothold: will the webshell be cleaned, will processes restart, is the connection stable. Use that to decide persistence strength. Principle: **solidify first, then go deeper**; don't dive into deep water when you only have one volatile entry point.

**Q2**: How many layers of persistence should you build, and how should they be distributed?
**A2**: Redundant layering: application layer (webshell/in-memory shell), system layer (scheduled tasks/services/startup items/backdoor accounts), credential layer (obtaining reusable credentials is itself the most stable "persistence"). Layers should differ in trigger method and survival conditions to avoid being wiped out all at once.

**Q3**: How should persistence be placed so it's not easily discovered/cleaned?
**A3**: Stealth comes from "blending into normal": hide in normal business files/common system locations, use inconspicuous names, covert trigger conditions (respond only to a secret signal). At the same time, record each backdoor's location and trigger method—you must be able to find them, while defenders struggle to discover them.

**Q4**: Worried that the persistence action itself triggers EDR/alerts?
**A4**: In high-adversarial environments, **switch strategy**: leave little or even no system-layer persistence, and rely instead on "credentials + covert memory residency + an entry point you can re-enter at any time." Persistence noise can sometimes outweigh its value; after weighing it, choose "light persistence + fast re-entry" rather than heavy backdoors.

**Q5**: The foothold suddenly drops (webshell deleted/connection lost); how do you recover quickly?
**A5**: Re-enter through the reserved redundant entry points—this is exactly the point of multi-layer persistence. If all are lost, **pivot** to logging in/reusing credentials captured earlier, or re-exploit the original entry bug. So from the start, be sure to "stockpile credentials and backup entry points while attacking."

**Q6**: Long-term residency vs hit-and-run; how do you decide?
**A6**: Look at the target and the adversarial context: if long-term control/continuous lateral movement is needed, emphasize persistence; if it's purely about quick results, take them and withdraw to reduce exposure. Default tendency: "after getting key results, move to a more covert foothold as soon as possible"; don't stay high-profile at the initial web foothold for long.

---

### When to Pivot from "Exploiting nday" to Manual 0day Hunting
**Q1**: Known ndays have all been tried and won't work (patched/protected); should you keep hunting 0day or switch targets?
**A1**: First calculate ROI: manual 0day hunting is costly and slow. The criteria are "is this target a must-have + are there source code/white-box conditions." Only when there is source leak or you can download the program for auditing is bug hunting cost-effective; pure black-box hard digging should be low priority.

**Q2**: Once you decide to hunt, which vulnerability type is most efficient to start with?
**A2**: Pick the types "most likely to getshell" for that tech stack and audit them intensively: upload logic, deserialization points, command concatenation, template/expression rendering, file operations. Audit with the mindset of "find sinks and work backward to controllable input"; don't read all the code. The goal is RCE-class bugs, not any bug.

**Q3**: Black-box with no source but suspected logic bugs; how do you hunt them at low cost?
**A3**: Focus on logic and configuration classes (no code reading needed): access control bypass/IDOR, auth bypass, unauthenticated endpoints, parameter tampering. These "black-box testable" bugs are much easier to find than memory/injection-class 0days. **Hunt what black-box can verify first, then consider what needs white-box.**

**Q4**: You've hunted for a while with no progress; when do you cut losses and pivot?
**A4**: Set a time/attempt limit. When reached, **pivot** back to reconnaissance and expanding surface—usually the attack surface wasn't covered enough (missed subdomains/adjacent sites/other ports/other entry points), rather than "there really is a 0day waiting for you at this point." When web-to-shell is stuck, the expected return from expanding surface is usually higher than stubbornly digging for bugs.

**Q5**: You found a suspected 0day but exploitation is unstable/demanding; is it worth polishing?
**A5**: See whether it's the only path. If there are other more stable entry candidates, don't polish a fragile 0day; if it truly is the only breakthrough, first reproduce it stably in the same environment before hitting the target, to avoid a one-shot unstable exploit tipping them off.

**Q6**: How should you allocate effort between 0day hunting and expanding attack surface?
**A6**: Default to **breadth first, depth second**: first cover assets/entry points fully, screen all ndays and config bugs, confirm "breadth is truly exhausted", then invest in deep bug hunting. The vast majority of web-to-shell failures die from insufficient breadth, not insufficient depth.

---

### Expression Injection (OGNL/SpEL/EL): Landing It, Distinct from Template SSTI
**Q1**: You suspect expression injection (e.g., Java OGNL/SpEL/EL) rather than template SSTI; how do you distinguish and confirm?
**A1**: Look at context: expression injection often appears in framework parameter binding, search/filter expressions, rule engines, and error messages, rather than page template rendering. Confirm with probes for the corresponding engine (SpEL `#{}`/`T()`, OGNL `%{}`/`@`, EL `${}`). Only when the engine is identified correctly will the exploit chain be correct.

**Q2**: Confirmed it's SpEL; how do you get to RCE?
**A2**: SpEL can use `T(java.lang.Runtime).getRuntime().exec(...)` or `new ProcessBuilder`; the core is referencing arbitrary classes via `T()` and calling static methods. The criterion is whether the expression is fully parsed in an "evaluable context."

**Q3**: What about OGNL (typically seen in certain MVC framework parameters)?
**A3**: OGNL goes through `@java.lang.Runtime@getRuntime().exec()` or calls via context; note that many frameworks add OGNL sandboxes/blacklists (ban `#` access, ban certain classes). The criterion is whether you can bypass the framework's expression security controls to reach Runtime.

**Q4**: Sandbox/blacklist present (key classes or syntax banned), and the expression won't run?
**A4**: Pivot to bypass: indirect reflection calls (use Class.forName to get banned classes), modify context variables to loosen restrictions (some versions let you turn off the sandbox switch first), encoding/concatenation to bypass keywords. **If the sandbox is a strict implementation in a new version**, **pivot**—expression injection in this framework version may be basically closed off; hit its other vulnerabilities or other components instead.

**Q5**: The expression evaluates but there's **no echo** (results not displayed)?
**A5**: Handle it like blind RCE: first use DNSlog/delay to confirm execution, then use the expression to write command results to a file or exfiltrate out-of-band. Once expression injection becomes blind RCE, the landing techniques are the same as ordinary RCE; don't get stuck on echo at the expression layer.
**Q6**: The probe responds but building a full exploit chain always fails—how do I pinpoint the issue?
**A6**: Distinguish between "the expression isn't fully evaluated" (maybe only partially parsed / truncated / escaped) and "it was evaluated but the sandbox blocked execution." For the former, adjust the injection point / closing; for the latter, switch to bypasses or a different bug. **First confirm the evaluation depth, then decide whether to fix the payload or change direction.**

---

### Cloud web-to-shell: after getting a shell, go for cloud metadata and cloud credentials
**Q1**: The web entry point is a cloud host (ECS/EC2 type). After getting a shell, besides local privilege escalation, what else should I look at?
**A1**: Immediately probe the cloud metadata service (internal 169.254.x-type addresses)—it often yields the instance's bound **temporary cloud credentials**. On the cloud, you often don't need root—a set of high-privilege cloud credentials is worth far more than local root. Look at cloud identity first, then talk about local privilege escalation.

**Q2**: I've got the instance's temporary credentials—how do I judge their value?
**A2**: Enumerate the permissions of this credential set (which cloud APIs it can call): if it can read storage buckets, list/enter other instances, modify security groups, or gain access to more machines, that amounts to lateral movement or even taking over the environment. The criterion is the permission scope of the bound role—map out the RBAC before planning actions.

**Q3**: I only have SSRF (no shell yet) but the target is on the cloud—can I reach metadata directly?
**A3**: Yes—SSRF against cloud metadata is a classic combo: make the server request the metadata endpoint on my behalf to grab credentials, skipping getshell and going straight for cloud control. The criterion is whether the metadata service has protections (e.g. IMDSv2 requires a specific header/token).

**Q4**: The metadata service is hardened (IMDSv2 / requires token / access disabled)—this path is dead, what now?
**A4**: **Pivot**: go back to the local machine and hunt other sources of cloud credentials—AK/SK in config files, CI/CD credentials, ops scripts, environment variables, cached credentials from the cloud CLI. Metadata being blocked doesn't mean cloud credentials don't exist; look in the filesystem instead. If still nothing, fall back to regular local privilege escalation / internal lateral movement.

**Q5**: I've got cloud credentials but low privilege (read-only on one bucket)—how do I expand?
**A5**: Look for cloud **privilege escalation**: high-privilege roles that can be assumed, transitive trust relationships, modifiable policies, higher-privilege credentials on other instances. Cloud lateral movement is often "low-priv credential → chain to high-priv role via misconfiguration," snowballing through cloud IAM just like internal credential snowballing.

**Q6**: It's a container/Serverless rather than a traditional host—does the metadata approach still apply?
**A6**: It applies and matters even more—containers/functions often operate on their bound cloud identity, so credentials in metadata/environment variables are the main loot. **Pivot** to the cloud identity dimension: in such environments "getting a shell" has limited meaning; "getting cloud credentials + attacking the cloud control plane" is the main line.

---

### Asset and entry discovery: attack surface mapping as the starting point of web-to-shell
**Q1**: Given only a domain / a single site for a target and no bugs found yet, what's the first step?
**A1**: Map the attack surface first rather than rushing to hit the one page in front of you. Systematically collect: subdomains, sibling sites / C-segments, port services, directories and hidden endpoints, fingerprints and versions, historical assets. Eighty percent of web-to-shell success depends on whether the attack surface is mapped broadly enough—the more entries, the more breach points.

**Q2**: The main site looks clean (well protected)—how do I find the soft targets?
**A2**: Turn to edge assets: old subdomains, test/staging environments, backup sites, admin panels, third-party components, forgotten endpoints. The core site being hardened doesn't mean the whole bundle is hardened—edge assets are chronically neglected and are the fattest entry points for web-to-shell.

**Q3**: What counts as valuable when scanning directories/endpoints?
**A3**: Watch for several high-value findings: upload points, admin logins, API docs/debug endpoints, backup files, source code leaks, `.git`, config files, known component paths. Scanning isn't about listing directories—it's about finding entries "that lead to a shell or credentials." Filter results around that goal.

**Q4**: I scanned around and found nothing useful—stuck at the starting point, what now?
**A4**: **Pivot** to different discovery dimensions: from "directory brute-forcing" to "fingerprint-driven" (identify components, then look up that component's known paths/bugs), from "main domain" to "related assets" (certificates, passive DNS, favicon hash to find other sites of the same org), from "HTTP" to "other port services." Being stuck at the start is often due to a single discovery method—switch to an orthogonal one.

**Q5**: Too many assets to hit them all—how do I prioritize?
**A5**: Filter by "distance to getshell": assets with uploads / admin panels / known-vulnerable components / leaks first; purely static showcase sites last. Don't spread effort evenly—concentrate on the few entries "most likely to land a shell in one shot." After breadth is covered, immediately do depth-based prioritization.

**Q6**: The attack surface is broad but every entry was only skimmed with no breakthrough?
**A6**: This is a common anti-pattern. **Pivot**: after enough breadth, go deep—pick 2~3 most promising entries and drill through them (try every bypass on one upload point, screen every nday and config bug on one component), rather than trying each of a hundred entries once. web-to-shell ultimately relies on "hitting the right entry deep enough."

---

### Upgrading a dumb shell to a fully interactive tty: the prerequisite that unlocks subsequent privilege escalation
**Q1**: A shell comes back, but there's no completion, Ctrl-C kills it, and `sudo`/`su` reports "must be run from a terminal." Why upgrade first?
**A1**: It's a dumb shell lacking a pseudo-terminal, and many privilege-escalation actions (interactive sudo, ssh, passwd, full-screen programs, internal tools) require a real tty. Upgrading the tty isn't perfectionism—it's the prerequisite that unlocks subsequent operations. Upgrade first, then work, saving lots of rework from failures caused by a missing terminal.

**Q2**: What's the standard upgrade chain?
**A2**: The classic chain: `python -c 'import pty;pty.spawn("/bin/bash")'` to spawn a pty → locally `Ctrl-Z` to suspend → `stty raw -echo; fg` to hand back raw mode → in the target `export TERM=xterm` and `stty rows/cols` to align the window size. Without python, use `script /dev/null`, a dual-ended `socat` pty, or `expect` to allocate a terminal.

**Q3**: The target is minimal—no python/script/socat at all?
**A3**: **Pivot**: upload a statically compiled socat/busybox to get a pty; or don't insist on upgrading the current channel—complete key actions in a "no-interaction" way (`sudo -S` feeding the password from stdin, writing authorized_keys then directly `ssh` in to naturally get a real tty). The cleanest way to get a real tty is often "find a way to ssh in" rather than forcing an upgrade of the current dumb shell.

**Q4**: During the upgrade the shell freezes / the terminal gets garbled / it disconnects—what now?
**A4**: Mostly caused by wrong stty parameters or fg ordering. First `reset` locally to restore the terminal. Key lesson: upgrading the tty carries a risk of disconnection, so before operating you must keep a **redundant channel** (another shell or the ability to re-trigger a callback). Don't do this risky operation when you have only a single entry, lest you lose connection and waste all prior effort.

**Q5**: After upgrading to full interactivity, what else is needed to be stable?
**A5**: Align the window size (otherwise vim/top render garbled), set TERM properly, and confirm job control works. Then immediately use this hard-won stable shell to "solidify the foothold" (drop persistence / harvest credentials), rather than continuing to run bare on the volatile initial channel.

**Q6**: Why not just keep making do with a dumb shell?
**A6**: A dumb shell stalls at critical moments—interactive privilege escalation won't run, password input has no echo, internal interactive tools die—which actually slows the overall pace. Spending a minute upgrading the tty early is an investment in every subsequent step; in an adversarial environment, if the upgrade is too noisy, **pivot** to going straight through ssh/C2 beacon for native interactivity, skipping the fiddling on a dumb shell.
