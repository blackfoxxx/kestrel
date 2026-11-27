# Web · File Upload Bypass Decision-Making

### Just Found an Upload Point: Map Out the "Echo Contract" Before Acting
**Q1**: You found a file upload feature but don't yet know how the server handles it. What's the first step?
**A1**: Don't rush to drop a webshell. First upload a "most benign" legitimate file (e.g. a 1x1 gif/png) and observe three things: whether the response echoes back the [storage path/filename/URL], whether the filename gets [renamed/random-prefixed/timestamped], and whether the just-uploaded file can be accessed directly. These three points determine every subsequent strategy — if the path is unknown you can't reach the shell, and if the filename is fully randomized you'll need another landing method.
**Q2**: The response contains no path at all, and accessing it gives a 404. How do you establish the "landing is accessible" premise?
**A2**: Look for indirect clues: image uploads often have thumbnail/avatar displays — inspect the page's img src to reverse-engineer the directory pattern; download/export features may expose the real path; error messages (deliberately upload an oversized or malformed file) often leak absolute paths. If there's truly no path, pivot to an "upload + another vulnerability" combo (e.g. upload paired with local file inclusion, LFI).
**Q3**: The server renames the file to a pure random hash with no echo, so upload alone can't do the job. Where do you pivot?
**A3**: Shelve this route (direct RCE) for now. Pivot to other exploits using [upload as a primitive]: ① upload to overwrite config/static files at a known path (race condition or path traversal); ② XXE/SSRF-style file parsing vulnerabilities (upload a malicious svg/xlsx/xml); ③ stored XSS (upload html/svg). Being able to land a file is itself an asset — RCE isn't the only goal.
**Q4**: How do you quickly judge whether an upload point is worth digging into?
**A4**: Criteria: whether the landing path is controllable + whether the filename extension is controllable + whether the server parses the file content. If all three are false, low value — prioritize other attack surfaces; if any one is true, there's a play — continue.
**Q5**: Try the extension first or the content first?
**A5**: Do a "baseline probe" first: upload a normal extension + webshell content, then a bad extension + normal content, and see where each gets blocked. This locates which layer the filtering is at — [frontend/extension blacklist-whitelist/content detection/server-side parsing] — avoiding blind brute-forcing.

### Frontend JS Validation: Flimsy by Nature, Don't Waste Time Fighting in the Browser
**Q1**: When selecting a file the page pops "only jpg/png supported" — which layer is this validation, and how do you handle it?
**A1**: Almost certainly frontend JS validation. Criterion: the block happens [the instant you click upload, with no network request sent]. This kind of validation is meaningless against a proxy. Just open Burp, first upload a legitimate file to get the request out, then in repeater change the filename and content, or simply disable JS/delete the validation function.
**Q2**: How do you confirm the block is truly frontend-only?
**A2**: Capture traffic and look: if when blocked there's [no corresponding POST request at all] in Burp, it's pure frontend; if the request goes out and the server returns a rejection, that's server-side validation, and frontend bypass is useless.
**Q3**: After bypassing the frontend the server blocks it again — what does that mean?
**A3**: It means multiple layers of validation exist, and the frontend is only the first gate. Now shift all attention to the server side; the frontend no longer matters. Start dismantling layer by layer: extension? content-type? file header? content signature?

### Extension Blacklist: Try Equivalent Executable Extensions One by One
**Q1**: The server rejects .php — you judge it's a blacklist. How do you bypass?
**A1**: A blacklist means "bad extensions are enumerated but not exhaustively." Systematically try equivalent executable extensions for the same engine: PHP family has php3/php4/php5/phtml/pht/phps/php7; ASP family has asp/aspx/asa/asax/cer/cdx; JSP family has jsp/jspx/jspf. Try each — whichever lands and gets parsed is the one.
**Q2**: All equivalent extensions are blocked — the blacklist is fairly complete. Next step?
**A2**: Pivot to [parsing-layer deception] rather than [the extension itself]: ① case confusion (.pHp, if the server's extension comparison is case-sensitive but parsing isn't); ② extension with special characters (.php space, .php., .php::$DATA [Windows], .php/ [certain environments]); ③ double-writing (.pphphp, if a one-time replacement is done).
**Q3**: These tricks all fail too — is the extension route dead?
**A3**: Basically dead. Pivot to orthogonal dimensions: [middleware parsing vulnerabilities] (Nginx/Apache config flaws that make images run as scripts) or [content-type attacks] (don't pursue script landing; attack file parsing instead). Stop grinding on extensions.
**Q4**: How do you know a bypassed extension is actually executed as a script, not just landed?
**A4**: Landing ≠ execution. After landing, access it — if it returns [source text or raw content] it wasn't parsed; if it returns [execution result/blank/expected output] it was parsed. Judge with a probe that has obvious output (e.g. print a fixed string), not by blindly connecting a pure webshell.

### Whitelist Extensions: Move the Battlefield from "Extension" to "Parsing"
**Q1**: The server only allows jpg/png/gif — the whitelist is strict and the extension can't be bypassed. What now?
**A1**: Under a whitelist, stop agonizing over the extension itself. The core idea shifts to: make a [file with a legitimate extension] execute as a script. Three main routes: ① middleware parsing vulnerabilities; ② the server splices the filename into include/parsing logic (paired with LFI); ③ the file content itself triggers parsing (e.g. uploading a config/template that gets included).
**Q2**: Is it possible the whitelist "takes the last dot's extension" — can multi-extension tricks fool it?
**A2**: Worth trying: shell.jpg.php (to fool the extension check into seeing .jpg? usually no, it takes the last dot), shell.php.jpg (the reverse — fool the middleware into parsing as .php, which relies on Apache's multi-extension feature of scanning right-to-left for a recognizable extension). The criterion is figuring out whether the server's [extension-extraction algorithm] and the middleware's [extension-parsing algorithm] are inconsistent — inconsistency means a seam.
**Q3**: Middleware parsing vulnerabilities don't exist either (fully patched), the whitelist is ironclad. Where do you pivot?
**A3**: Give up "upload = RCE." Pivot to [upload + secondary vulnerability] chains: upload a legitimate image whose content contains a phar/serialized payload, paired with phar:// deserialization; or upload svg/xml to hit XXE; or upload a file consumable by another component (an avatar rendered by the admin panel → stored XSS hitting the admin). Upload is just the entry point; the exploit is elsewhere.

### Content-Type Validation: Changing the MIME Header Is the Cheapest Strike
**Q1**: Upload is rejected and you suspect a Content-Type check. How do you bypass?
**A1**: This is the easiest layer to bypass. In Burp, change the `Content-Type: application/x-php` part of the multipart to `image/jpeg` or `image/png`, leaving the content and extension untouched. Because Content-Type is a client-controllable field, and the server trusting it is a design flaw.
**Q2**: Changed the MIME and it's still rejected — validation is more than MIME. How do you locate the real blocking point?
**A2**: Do controlled variables: fix bad content and change only MIME (blocked → not a pure MIME issue); fix good MIME and change only the extension (changes → extension check); fix the extension and change the file header (changes → magic bytes check). Isolate dimension by dimension, lock onto the real validation dimension, then target it.

### File Header/magic bytes Detection: Give the Shell an Image Hat
**Q1**: You suspect the server reads the file header to determine type (getimagesize-style). How do you pass?
**A1**: Prepend legitimate image magic bytes to the very front of the file: `GIF89a` for GIF, `FFD8FFE0` for JPG, `89504E47` for PNG. Follow with the script code. Make getimagesize/the file command misjudge it as an image while the script engine still executes the code within (provided the file ultimately gets parsed as a script).
**Q2**: getimagesize passes but it still doesn't execute — where's the problem?
**A2**: Distinguish two things: passing image validation (content layer) and being executed as a script (parsing layer) are independent. The image hat only solves the former. The latter needs an extension/parsing vulnerability to cooperate. If the parsing gate can't be passed, return to the "whitelist/middleware parsing" branch; if the server does secondary image rendering that washes out the appended data, pivot to the "secondary rendering countermeasures" section below.

### 00 Truncation: A One-Time Key for Old Environments
**Q1**: Under what conditions do you consider %00/0x00 truncation?
**A1**: Strict prerequisites: PHP < 5.3.4 or specific C functions handling paths, and [the path/filename is controllable and enters a filesystem call]. The scenario is `upload/shell.php%00.jpg`, where the system truncates at the 00, actually writing shell.php. Criterion: the target is an old environment. Essentially useless in modern environments.
**Q2**: 00 truncation is a no-go in modern environments — are there equivalent "truncation-style" ideas?
**A2**: Pivot to other path-handling flaws: path traversal (../ to control the landing directory), Windows' ::$DATA and trailing dots/spaces being stripped, and parsing ambiguity caused by newlines/special characters in the filename. The essence is all "filename controllable + inconsistent filename normalization by the system."

### Middleware Parsing Vulnerabilities: Let the Server Config Execute the Shell for You
**Q1**: The whitelist is ironclad but the target runs Nginx/Apache/IIS — how do you use the middleware?
**A1**: The goal is to exploit [the web server handing non-script files to the script interpreter] config flaws. The Nginx classic is `shell.jpg/x.php` (path info + cgi.fix_pathinfo=1, running the jpg as php); Apache parses multi-extensions right-to-left `shell.php.jpg`; IIS6 has `x.asp;.jpg` semicolon truncation and `x.asp/` directory parsing. First probe the middleware type and version, then pick the corresponding technique.
**Q2**: How do you confirm the target has such a parsing flaw rather than blindly trying?
**A2**: First fingerprint the middleware + version + PHP run mode (fpm/cgi/module) precisely. cgi.fix_pathinfo-related flaws only hold under specific configs. Upload a harmless probe file and access it via the corresponding path to see if parsing triggers. Don't waste time on architectures where it obviously doesn't apply.
**Q3**: The middleware is all new versions with secure configs — this route is completely cut. Where do you pivot?
**A3**: Back to application-layer logic: find where [the app itself splices the uploaded file path into include/require/template rendering] (LFI/template injection), or chains where [the uploaded file is secondarily processed by another feature]. If the middleware gives no opening, make the app give one.

### .htaccess/web.config: The Meta-Weapon That Rewrites Parsing Rules
**Q1**: You can upload but all extensions are restricted — can you change how the server "parses" things itself?
**A1**: If uploading .htaccess (Apache) or web.config (IIS) is allowed and takes effect in the directory, this is a dimensional strike: upload a .htaccess that makes .jpg parse as php (AddType/SetHandler), then upload an image-shell. Prerequisites are AllowOverride enabled and the upload directory able to hold .htaccess.
**Q2**: The .htaccess is uploaded but doesn't take effect — what could be the cause, and how do you troubleshoot?
**A2**: The cause is usually AllowOverride None, or the upload directory isn't in the parsing scope, or the file got renamed. Troubleshoot: confirm whether .htaccess landed under its original name (renaming kills it) and whether the directory is under Apache's control. If it's an IIS environment, switch to web.config via the same route.
**Q3**: Custom config file upload isn't allowed — this trick is unusable. Alternative?
**A3**: Pivot to "exploiting existing parsing rules" rather than "adding rules": i.e. the middleware's existing parsing flaws, or application-layer inclusion logic. If the meta-weapon is unavailable, fall back to the conventional upload bypass matrix — don't get stuck.

### Race Condition: Strike in the "Landing to Deletion" Time Window
**Q1**: The file is immediately detected and deleted after upload (land first, then validate) — is there still a chance?
**A1**: Yes — a race condition. There's a tiny time window between "written to disk" and "deleted." Use high concurrency to simultaneously [frantically upload the shell] and [frantically access the shell URL]; as long as some access hits the instant before deletion and triggers a more persistent landing (e.g. the shell itself writes a new file elsewhere), you win.
**Q2**: The race never gets won — the window is too small. How do you raise the success rate?
**A2**: Increase concurrency + make the payload "self-persist": the first thing the uploaded script does is write a new webshell to another directory (outside the deletion scope). That way one execution means permanent landing. Access with multiple threads; if a single machine isn't enough, go distributed.
**Q3**: The server changes to "land only after validation passes" (validate in memory) — the race window disappears. Where do you pivot?
**A3**: The race route is dead. Pivot back to content/extension bypass to make it "pass validation," or pivot to other attack surfaces. Race conditions only work against "land first, validate later" architectures — identify the architecture before deciding whether to use it.

### Secondary Rendering Countermeasures: Hide Code in the Compression Survivor Zone
**Q1**: The image is re-rendered by the GD library and conventional image-shells are all washed out — how do you make the code survive?
**A1**: You need to understand that rendering = decode then encode, and certain byte regions don't change in this process. Method: first upload a normal image, download the rendered output back, compare to find the [byte blocks unchanged before and after rendering], stuff the payload into those survivor zones, then upload. That way the code remains after secondary rendering.
**Q2**: Finding the survivor zone is too laborious — is there a lazier judgment?
**A2**: First judge whether it's worth it: if the image is only displayed and never parsed as a script, making an image-shell has no RCE meaning — better to pivot to stored XSS or XXE. Only when "the landed file can be parsed and executed" does secondary rendering countermeasures have final value. Confirm parsing is feasible before investing.
**Q3**: The rendering library is Imagick, not GD — does the countermeasure strategy change?
**A3**: Yes — Imagick has a larger attack surface; prioritize hitting its parsing vulnerabilities (MVG/MSL/svg triggering command execution, SSRF) rather than laboring over a survivor-zone image-shell. The stronger the library, the more you should "attack the library" rather than "bypass the library."

### Archive Upload: Decompression Landing and Traversal
**Q1**: What's uploaded is a zip/tar and the server auto-extracts it — what opportunities does this bring?
**A1**: Two kinds: ① [extraction path traversal] (Zip Slip): filenames inside the archive contain `../../`, escaping the target directory on extraction and overwriting files anywhere (e.g. writing a script into the web root, overwriting crontab/authorized_keys). ② The archive hides a file with an executable extension, using extraction to bypass the upload-time extension check (what's checked is .zip, what's extracted is .php).
**Q2**: Zip Slip writes files but you don't know where writing leads to RCE — how do you set the target?
**A2**: Prioritize overwriting: web directory scripts (direct RCE), scheduled task files, SSH authorized_keys, application config/autoload files. The criterion is "which file is actively executed/loaded by the system or app." When unsure of the web root path, first locate the absolute path via errors/info leaks.
**Q3**: Extraction has security checks (rejecting ../ and absolute paths), traversal is sealed off — can extraction still be exploited?
**A3**: Pivot to [symlinks] (tar preserves symlinks: first make the archive contain a symlink pointing to /etc/passwd, then trigger a read), or [decompression bomb/resource exhaustion] for a DoS probe, or fall back to the independent branch of "hiding a bad extension inside the archive." Traversal being sealed doesn't mean the extraction feature has no other seams.
### SVG Upload: The Double Opening of XSS and XXE
**Q1**: Allowing SVG upload — does that count as a "useless image"?
**A1**: Quite the opposite. SVG is XML, and it has two openings built in: ① embedded `<script>` → stored XSS (when the SVG is rendered directly by the browser); ② SVG supports external entities → XXE (file read/SSRF/internal network probing), especially when the backend processes it with an XML parser. Don't let SVG slide as just an ordinary image.
**Q2**: The script inside the SVG doesn't execute (it's referenced as an img src), the XSS falls flat — where do I pivot?
**A2**: An img reference indeed doesn't execute scripts. Pivot to XXE: craft an SVG with a DOCTYPE external entity, and see whether the backend parser (generating thumbnails/extracting dimensions) makes an outbound connection or echoes file contents. Use OOB (hit your own DNS/HTTP) to confirm blind XXE.
**Q3**: The backend parser has external entities disabled, so XXE is gone too — what's left with SVG?
**A3**: Pivot downstream in the rendering chain: if the SVG is converted to PNG (Imagick/rsvg), attack the converter's parsing vulnerabilities; if the SVG is stored and later included in [some page that actually executes scripts], go back to the script-execution angle. Once SVG is dead, keep following "who consumes it afterward."

### Upload + LFI Combo: If It Can't Execute Where It Lands, Find Someone to Include It
**Q1**: The file uploads but the server doesn't parse it (pure static directory), and the site has LFI — how do I chain them?
**A1**: Classic combo: upload a file [whose content is a script, extension whatever] (even a .jpg image polyglot), then use LFI to include it. LFI's include executes the file contents regardless of extension. This bypasses the "upload directory doesn't parse" restriction.
**Q2**: LFI has a path restriction (can only include specific directories), and can't reach the upload directory?
**A2**: Pivot to PHP pseudo-protocols and wrappers: `php://filter` to read source for locating, `data://`/`php://input` for direct execution (if allow_url_include), or phar:// combined with an uploaded image polyglot to trigger deserialization. If the uploaded file can't be included, let the protocols help.
**Q3**: The site has no LFI, so this combo doesn't hold — alternative inclusion points?
**A3**: Look for other features that "load file contents": template engines rendering user files (→SSTI), deserialization consuming uploaded files, log inclusion (first upload to poison the log, then include the log). The core question is "who will consume the bytes I landed as code/data."

### Phar Deserialization: The Image Is the Disguise, the Phar Is the Warhead
**Q1**: Upload only accepts images and can't execute scripts, but the code has file operations reachable via phar:// — how do I attack?
**A1**: Use phar deserialization: craft a phar file whose meta-data is a malicious serialized object, disguise the whole phar as a jpg (add an image header to fool validation) and upload it. Then find a way to make some file function (file_exists/fopen/getimagesize, etc.) trigger with `phar://upload-path`, and the deserialization executes the POP chain.
**Q2**: The upload passes but I can't find a sink triggerable by phar://, the chain is broken — what now?
**A2**: Go back to a code-audit perspective to find sinks: any function that accepts a file path with a partially controllable path is a candidate. If the target is black-box with no source, first infer from features (file preview, image processing, attachment validation) where the uploaded file gets read a second time. If no sink is found, the chain doesn't hold — pivot elsewhere.
**Q3**: PHP versions no longer parse phar metadata by default (8.0+), the phar chain is dead — where to pivot?
**A3**: Pivot to other deserialization entry points (the framework's unserialize points, session deserialization) or abandon deserialization and return to the regular RCE bypass matrix. Phar has a version window; when it expires, switch ammo.

### Path Traversal to Control the Landing Location
**Q1**: The upload directory is fixed and doesn't parse, but the filename field seems controllable — can I change the landing directory?
**A1**: Try path traversal: stuff `../../` into the filename to write the file into a web-parseable directory or a sensitive system location. The criterion: whether the server normalizes/basename's the filename. If not, you can escape the isolated directory and turn non-parseable into parseable.
**Q2**: Direct ../ is filtered, traversal is blocked — what variants do I try?
**A2**: Try encodings and variants: `..%2f`, `..%252f` (double encoding), `....//` (residue after filtering ../ once), `..\` on Windows, absolute path injection. The essence is finding the inconsistency between the filter logic and the filesystem normalization.
**Q3**: The filename is force-basename'd + renamed by the server, traversal is completely useless — where to pivot?
**A3**: If the landing location is uncontrollable, give up on "moving the shell to a parseable directory." Pivot back to middleware parsing, LFI inclusion, or making the current directory parseable (.htaccess). When the path is uncontrollable, changing the "parsing rules" is more realistic than changing the "file location."

### Filename Injection: The Landing Path Enters Commands/SQL
**Q1**: Besides being executed as a script, how else can the filename itself be exploited?
**A1**: If the server splices the filename into [shell commands] (e.g. calling convert/ffmpeg to process) or [SQL statements] or [logs], the filename is the injection point. Craft a filename containing command separators `;$(...)` or SQL syntax or an XSS payload — don't chase file execution, chase "triggering when the filename is consumed."
**Q2**: How do I determine whether the filename flows into command execution?
**A2**: Upload a filename containing an OOB probe (e.g. `` `curl my-server` `` or `$(nslookup my-domain)`), and see whether an outbound connection comes back. Blind-injection mindset: confirm via an out-of-band channel, don't rely on echo.
**Q3**: The filename is strictly filtered of special characters, injection fails — are there similar surfaces?
**A3**: Pivot to other controllable metadata: image EXIF/document metadata may be extracted and displayed by the backend (→stored XSS/injection), other form fields at upload time. Any field that is "user-controllable and reprocessed by the server" is a candidate — not just the filename.

### Case and Extension Normalization Inconsistency
**Q1**: The extension blacklist looks pretty complete — is there a "case/normalization"-level gap?
**A1**: Try: ① pure case `.PHP/.pHp` (bypassable when the server compares lowercase but the filesystem/parser is case-insensitive, especially Windows); ② extension with trailing dot/space `.php.` `.php ` (Windows auto-strips it, landing as .php); ③ `.php::$DATA` (NTFS data stream, ::$DATA stripped on landing). These all exploit the inconsistency between "the string at check time" and "the real name after landing."
**Q2**: These tricks are mostly useless on Linux — the platform is wrong, what now?
**A2**: First confirm the target OS: Windows features (trailing dot, space, ::$DATA, case-insensitivity) basically fail on Linux. The criterion is OS fingerprinting. On a Linux environment, shift effort to extension-equivalent names, middleware parsing, and the content layer — don't burn time on Windows-only tricks.

### Double Extension vs. Parsing Algorithm
**Q1**: The server "takes the extension after the last dot" for whitelisting — can I fool it with a double extension?
**A1**: The key is making [the extension-extraction algorithm of upload validation] and [the extension-extraction algorithm of middleware parsing] inconsistent. If upload validation takes the last segment (sees .jpg and lets it through), while Apache scans right-to-left for the first recognizable extension (hits .php and parses), then `shell.php.jpg` both passes validation and gets parsed. This is the product of two algorithms fighting.
**Q2**: The middleware also takes the last extension (no fight), double extension is useless — where to pivot?
**A2**: Introduce separators to create third-party ambiguity: `.php%00.jpg` (truncation class), `.php;.jpg` (IIS semicolon), `.php#.jpg`. Or fall back to making the middleware rules themselves err (parsing vulnerabilities). If the algorithms agree, create "character-level ambiguity" to make one side misjudge.

### Null Byte/Special Characters Poisoning Filename Parsing
**Q1**: I want to use invisible/special characters in the filename to create parsing ambiguity — what directions are there?
**A1**: Directions: null byte (truncation), newline/CR (poisoning multipart header parsing, possibly splitting out extra fields), semicolon (IIS), slash (creating directories), Unicode homoglyph/normalization (overlong UTF-8, fullwidth dot). Each is a bet that "the parser and the validator understand the same byte string differently."
**Q2**: These characters are mostly normalized away by WAF/frameworks, poisoning fails — still worth trying?
**A2**: Modern frameworks mostly normalize already; diminishing returns. The criterion: send one or two probes first to see whether they're sanitized; if sanitized, don't brute-force. Pivoting to logic-layer flaws (algorithm inconsistency, reprocessing) is more worthwhile than character-level poisoning.

### Multipart Protocol-Layer Malformation to Bypass WAF
**Q1**: The WAF blocks the upload request, but I suspect it parses multipart incompletely — how do I bypass?
**A1**: Attack the parsing difference between the WAF and the backend for multipart: ① filename with quote/encoding variants, multiple filename parameters, case-varied `Content-Disposition`; ② extra parameters or newlines after Content-Type; ③ boundary tricks (overlong, special characters, case). The goal is to make the WAF unable to parse the malicious field while the backend can.
**Q2**: Which variant do I try first — is there a priority?
**A2**: Prioritize "rare for the WAF but lenient for the backend": filename double-writing/encoding, charset confusion, stuffing junk fields into multipart to disrupt the WAF state machine. The criterion is finding the parsing crack where "the WAF sees A, the backend sees B." Use response differences (blocked/not blocked, landed/not landed) to binary-search the effective variant.
**Q3**: The WAF parses robustly, protocol-layer bypass fails — where to pivot?
**A3**: Pivot to "content-layer evasion" rather than "protocol-layer deception": the WAF may be blocking payload signatures (like `eval/system`), so obfuscate the webshell content (variable functions, encoding, no echo) to defeat signature matching. If you can't bypass the protocol, bypass the signature.

### Webshell Content Evasion: Passing Static Detection
**Q1**: The file lands successfully and gets parsed, but the one-liner content is detected/blocked by the WAF — what now?
**A1**: This is the content-adversarial layer. Abandon high-signature forms like `eval($_POST)` and pivot to: ① dynamic function-name concatenation/callbacks (call_user_func, variable functions); ② payload encoding (base64/xor/gzip) decoded at runtime; ③ using unconventional execution functions (backticks, assert substitutes, pcntl, old-version preg_replace /e); ④ a one-liner with no obvious keywords. The goal is eliminating static signatures.
**Q2**: The evasion shell connects but traffic is detected (behavior layer) — how to go further?
**A2**: Pivot to traffic-layer adversarial: use encrypted-traffic shells (Behinder/Godzilla-style — AES-encrypted comms), hide the C2 in normal parameters, lower interaction frequency. Static is passed, but there's still the traffic gate — pass them layer by layer.
**Q3**: The environment's detection is extremely strict, it's deleted the moment it lands, content evasion can't hold either — where to pivot?
**A3**: Pivot to "non-landing" exploitation: memory shells (register an in-memory malicious filter/servlet/middleware via deserialization/expression injection, without writing to disk). If detection watches the disk, hit memory. This is an orthogonal dimension, a complete pivot away from "upload landing."

### Memory Shell: When the Disk-Landing Path Is Cut Off
**Q1**: All landed files are instantly deleted/killed, the upload-landing path is completely dead — how do I maintain execution?
**A1**: Pivot to a memory shell. The prerequisite is having code-execution capability once (even a brief RCE triggered via upload, or deserialization, or expression injection). Use that execution to dynamically register a resident in-memory malicious component (Java's Filter/Servlet/Listener, PHP's resident process/extension, .NET's module), then trigger it via specific requests — no file on disk.
**Q2**: I have brief RCE but it's gone on restart, and the memory shell is lost too — how to weigh it?
**A2**: A memory shell trades persistence: sacrifice "survives restart" for "no disk trace." The criterion depends on the target: in a high-adversarial environment (EDR killing the disk), prioritize the memory shell; if long-term residency is needed, find a way to land in a monitoring blind spot (non-web directory, disguised system file) or add a scheduled task. Choose by adversarial intensity.
**Q3**: I haven't even gotten code execution once, only upload landing — the memory shell prerequisite doesn't hold?
**A3**: Right, a memory shell needs an RCE entry point first. If you only have upload, go back to all the branches of "turning upload into RCE" (parsing/inclusion/deserialization). A memory shell is a "residency means after you already have execution," not a means of gaining execution — don't put the cart before the horse.

### Cloud Storage/OSS Direct Upload: The Entire Attack Surface Changes
**Q1**: Upload goes directly through object storage (S3/OSS) presigned URLs, the traditional webshell approach doesn't apply at all — what now?
**A1**: The attack surface has changed. Object storage buckets usually don't execute scripts — don't count on RCE. Pivot to: ① whether the presigned URL/policy parameters can be tampered with (change the key to overwrite others' files, change content-type, upload to unexpected paths); ② whether the bucket is configured with a CDN origin pointing to an execution environment; ③ whether there's SSRF via upload callbacks hitting the internal network; ④ stored XSS (bucket-hosted html/svg loaded same-origin).
**Q2**: The presign policy is strict, the bucket is well-isolated, direct upload itself has no gap — where to pivot?
**A2**: Pivot to the "before/after logic" of upload: whether the API that issues presigned URLs has broken access control (generating for others, enumerating keys), whether the upload-completion callback can be forged (call the callback directly to make the system think it's uploaded, inject callback parameters), and places where metadata is consumed by the backend. The gaps in cloud upload are often in "business logic," not "the file itself."

### Upload + SSRF: Make the Server Fetch Files for You
**Q1**: The upload feature supports "import file from URL" — what does that imply?
**A1**: Natural SSRF. The server will request the URL I give it. Exploit: ① probe the internal network (give internal addresses and watch response differences), ② hit cloud metadata (169.254.169.254 to grab temporary credentials), ③ protocol smuggling (file:// gopher:// to read files or hit internal services). The upload feature becomes an SSRF entry point.
**Q2**: The URL has a protocol/domain whitelist, SSRF is limited — how to bypass?
**A2**: Pivot to standard SSRF bypasses: DNS rebinding, 302 redirect to the internal network, IP encoding variants (decimal/octal/short address), @ confusion, open redirect under a trusted domain. The goal is making the whitelist-validated URL differ from the actually-requested URL.
**Q3**: SSRF bypass fails, but the import feature stores and parses the remote content — how else can I use it?
**A3**: Back to the content layer: make the remote return a malicious svg/xml (XXE), an image (triggering a processing-library vulnerability), or an oversized file (DoS). If SSRF can't be pushed, exploit "how it processes this content after fetching it."
### Document Uploads: Macros and Parsing of Office/PDF

**Q1**: The target only accepts office documents like docx/xlsx/pdf — how can these be attacked?
**A1**: These are compound/structured files; the attack surface lies in "parsing and downstream consumption": ① docx/xlsx are essentially zip+xml → inject external entities for XXE, or Zip Slip; ② if the document is converted/previewed (LibreOffice/wkhtmltopdf) → attack the converter (e.g. wkhtmltopdf's file:// SSRF/LFI, macro execution); ③ if it's downloaded and opened by a human → macro phishing (social-engineering oriented).
**Q2**: The document is only archived, never parsed, never opened by anyone, just sitting statically — is it still valuable?
**A2**: Low value; pivot to other upload points or attack surfaces. The lethality of documents lies entirely in the secondary action of "being parsed/opened" — pure archiving means no trigger condition. Criterion: trace who will consume this document afterward and in what manner.
**Q3**: The document gets converted to PDF preview server-side, and the converter is the focal point — what to try first?
**A3**: First probe the converter type (response characteristics/metadata), then target accordingly: LibreOffice's macros/formulas, wkhtmltopdf/Chrome-headless's SSRF + local file read (put file:// or an iframe to the intranet in the html), ImageMagick's delegate command injection. The conversion chain is the fattest surface in document uploads.

### Avatars/Resources Rendered by the Backend: Stored XSS Against Admins
**Q1**: Uploaded images/data get displayed in the backend admin interface, with no RCE from a normal user's perspective — how to escalate?
**A1**: Pivot to stored XSS against the admin. If you can upload svg/html or make the filename/EXIF contain an XSS payload, and the backend admin page renders it as-is, the admin gets hit the moment they open it — steal cookies/CSRF tokens, act on their behalf, or even leverage backend admin functionality for further RCE. Low-privilege upload becomes lateral movement against high privilege.
**Q2**: The backend escapes the displayed content, so XSS doesn't fire — alternatives?
**A2**: Pivot to other injections "consumed by the backend": filename/metadata flowing into backend SQL, the backend invoking commands to process files (command injection), backend file preview triggering SSRF/XXE. Escaping blocks XSS, but not other sinks. Switch sinks and keep going.
**Q3**: Completely unsure whether the file will be viewed by the backend — how to handle the blind spot?
**A3**: Plant blind-fire probes: upload payloads with OOB callbacks (e.g. add an external link in svg, put an XSS beacon in EXIF), and wait for the outbound callback when the admin triggers it. Use out-of-band channels to detect "invisible consumers" — a callback means this chain is live.

### No-Echo Blind Upload: Building Feedback via OOB and Differentials
**Q1**: After upload there's no echo at all, it's unreachable, and you don't know if it landed — like firing into a black hole. How to judge effectiveness?
**A1**: Establish out-of-band feedback. Make the payload carry its own callback (first line of the webshell content curls/DNSes my server; svg/xml uses external entities to call out; filename injection uses OOB probes). A callback = it was parsed/consumed. No echo doesn't mean no feedback — use OOB to create feedback.
**Q2**: Even OOB doesn't come back — did it truly miss, or is egress restricted?
**A2**: Distinguish the two: switch to DNS callbacks (easier to egress than HTTP) to test whether egress is restricted; if even DNS doesn't return, it may be pure intranet with no egress. Pivot to OAST multi-protocol attempts, or switch to "time/response differential" blind criteria that need no egress (e.g. trigger sleep and watch for slower responses).
**Q3**: The target has no egress at all and no differential to measure — blind upload has zero feedback. Where to pivot?
**A3**: Abandon blind-firing at this point; pivot to attack surfaces with echo to accumulate information, or first solve egress (find a proxy/tunnel) and come back. A no-feedback point has extremely low ROI — don't get stuck; record it and move on.

### File Overwrite: Rewriting Known Critical Files Instead of Adding a Shell
**Q1**: You can't add executable files, but you can upload and control the target path — any other way to win?
**A1**: Yes — overwrite existing critical files. Targets: config files (change to malicious config/enable debug), auto-loaded/included files, static resources (attack the frontend supply chain), dependency/template files, even overwrite auth-related files. Don't add new — tamper with files the system already executes/trusts.
**Q2**: How to find files "worth overwriting and overwritable"?
**A2**: Two criteria: the file is actively loaded or executed by the system/application (has trigger value) + the upload can write to its path (reachable). Prioritize the framework's auto-loaded files, scheduled tasks, writable template caches. First locate the real path via info leaks/errors, then assess writability.
**Q3**: The target file is read-only and overwrite fails — where to pivot?
**A3**: Pivot to other writable and valuable locations (temp dirs, cache dirs, logs), or return to the main line of "add new + make it get parsed". Overwrite is constrained by permissions; if you can't write, switch targets or techniques — no need to fixate on a specific file.

### Boundary Attacks Arising from Upload Size/Type Limits
**Q1**: Uploads have strict size/count limits — besides bypassing them, can the limits themselves be an attack point?
**A1**: Yes: ① upload huge files/many files to attempt resource-exhaustion DoS; ② if size validation is frontend-only or bypassable and the backend has no fallback, you can upload files beyond expectations to break storage; ③ chunked upload/resumable upload interfaces often have logic flaws (chunk index out of bounds, path traversal during merge, total size unvalidated). The limiting mechanism itself may be flawed in implementation.
**Q2**: For chunked upload interfaces, what to focus on?
**A2**: Look at the merge logic: are chunk filenames/paths controllable (traversal), can the chunk mechanism bypass the extension/content check on the final file (is the check before or after merge), races from concurrent uploads of same-named chunks. Chunking splits "one upload" into multiple steps, and every handoff point may have a seam.

### Multiple Upload Points: Cross-Compare to Find the Weakest
**Q1**: The site has several upload features (avatar, attachments, import, rich-text inline images) — which to pick?
**A1**: Don't fixate on one. Cross-compare: different upload points are often written by different code/different people, with varying validation strength. Rich-text editor inline images, backend import, and legacy feature modules are often the loosest. First do a quick baseline probe on each point, then hit the one with "weakest validation + most likely to be parsed after landing".
**Q2**: The main upload point is airtight, but there's another hidden upload endpoint with no protection — how to find such points?
**A2**: Actively dig: capture site-wide traffic to see all multipart requests, directory brute-force for upload/import/api endpoints, dig through JS for hidden upload endpoints, check the editor/plugin's built-in upload routes. Protection is often only added to "obvious" points — hidden points are the breakthrough.
**Q3**: All upload points are equally strict (unified gateway validation), can't tell strong from weak — where to pivot?
**A3**: That means there's a unified validation layer — then attack that layer's generic bypasses (protocol malformation, parsing differentials); bypass one, bypass all. Or pivot entirely away from the upload attack surface. Unified protection means "bypass one = bypass all" — concentrate fire on finding cracks in that layer.

### All Lines Blocked: Step Back and Reassess the Upload Point's True Value
**Q1**: You've tried extension, content, parsing, races, combinations — this upload point just won't budge. Keep grinding?
**A1**: Stop and reassess. Red teaming means controlling time cost. Criterion: is this point the only path? If not, record the dimensions already tried and pivot to other attack surfaces (other features, other hosts, other protocols). Fixating on a single point is a novice's disease; veterans do "opportunity cost" assessment.
**Q2**: How to systematically confirm "the upload dimensions are truly exhausted" before withdrawing?
**A2**: Go through the matrix checklist: frontend/MIME/extension blacklist-whitelist/file header/secondary rendering/middleware parsing/htaccess/races/traversal/double extension/protocol malformation/content evasion/combination exploitation (LFI/phar/XXE/SSRF)/cloud direct upload/document parsing/stored XSS. Tick each dimension. Only when all are ticked and seamless is it exhausted and you may withdraw.
**Q3**: After withdrawing, how not to waste this reconnaissance?
**A3**: Intelligence accumulated during the upload process (absolute paths, OS/middleware versions, backend framework, egress situation, internal endpoints) is equally useful for other attack surfaces. Feed it into overall decision-making, letting this "failure point" pave the way for other paths. In red teaming there are no wasted points — only intelligence not put to good use.
