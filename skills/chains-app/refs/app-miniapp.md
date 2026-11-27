# App Client · Mini-program/H5/Mobile API Attack Surface

### When you get an APK/IPA/mini-program package, do you do static inventory first or go straight to packet capture?
**Q1**: Target X just landed in my hands, and I only have an installer (or a store link). Should I do dynamic packet capture first or static unpacking first?
**A1**: Do static inventory first — lowest cost and doesn't trip risk controls. Unpack and look at three things to set direction: ① network domains/interface list (search strings, resources, configs for http, api, host, Base_URL); ② auth and encryption clues (sign, token, secret, AES, RSA, appKey keywords); ③ hardening/packer and SDK list. Statically sketch "what the backend looks like" first, then go dynamic with questions in hand — an order of magnitude more efficient than blind capture.
**Q2**: Static analysis shows very few domains and interfaces, almost no strings — how do I tell if they're hidden or genuinely absent?
**A2**: Most likely hardening/string encryption. Indicators: abnormally small DEX, obvious native so carrying the logic, strings mostly ciphertext or reflection calls. At this point static returns diminish — switch to dynamic.
**Q3**: So what's the highest-value "single point" to extract first during the static phase?
**A3**: Hardcoded credentials (third-party cloud AK/SK, push/SMS/map keys), test/debug switches, and the overall naming convention of interfaces (RESTful path prefixes, version numbers /v1/ /api/). Naming conventions let you later enumerate undisclosed interfaces.
**Q4**: What if the static path is completely dead (fully hardened, no readable info)?
**A4**: Switch to an orthogonal dimension — give up "reading the client" and instead "watch what the client says." Go straight to dynamic capture/instrumentation, shifting attention from "reverse-engineering files" to "reverse-engineering traffic and runtime." No matter how hardened the client, it must eventually send network requests — traffic is an unavoidable exposure surface.
**Q5**: Dynamic capture also needs direction — what "hooks" should static leave for dynamic?
**A5**: Leave behind: domains of core business interfaces, suspected auth parameter names, encryption algorithm types (symmetric/asymmetric). That way when you capture ciphertext dynamically you can match it immediately instead of guessing from scratch.

### Can't capture HTTPS packets — what to suspect first
**Q1**: Proxy cert installed, browser captures fine, but the target App's traffic doesn't appear at all in the capture tool or errors out — how to locate?
**A1**: Troubleshoot by probability: ① App doesn't respect the system proxy (many use custom OkHttp, bypassing system proxy) → need transparent proxy/VPN mode capture; ② certificate pinning SSL Pinning → handshake fails outright; ③ App has its own built-in CA validation or mutual auth. Look at symptoms first: no traffic at all usually means "doesn't go through proxy"; handshake alert/disconnect usually means Pinning.
**Q2**: After switching to transparent proxy/VPN capture mode, TLS handshake breaks immediately — what does that mean?
**A2**: Basically confirms SSL Pinning. Don't fight it at the proxy layer — switch to runtime, use an instrumentation framework to hook out the certificate validation function.
**Q3**: What if even non-HTTPS traffic is completely absent, and the App seems "offline"?
**A3**: Suspect three things: forced native-layer network stack, detects proxy and just gives up, or uses non-HTTP protocols (custom TCP/QUIC/WebSocket over 443). Capture a full-port pcap to see where it actually connects and with what protocol — don't just stare at HTTP.
**Q4**: What if the entire "network-layer capture" is sealed off (proxy detection + Pinning + anti-debugging all present)?
**A4**: Switch to an orthogonal dimension: from "man-in-the-middle" to "endpoint bypass." Since you can't intercept in the middle, intercept inside the client process — hook the plaintext entry/exit of encryption functions (grab plaintext before encrypt, after decrypt), or read the buffer before sending. Bypass TLS itself and grab data at the application logic layer.
**Q5**: Endpoint bypass also needs to land — which layer is most stable to hook?
**A5**: Prefer hooking high-level APIs in the language runtime (e.g. OkHttp's Request/Response, system HTTP clients) — data is more structured and readable than hooking low-level sockets. If that fails, sink down to the encryption/decryption functions.

### Which SSL Pinning bypass approach to choose
**Q1**: Confirmed certificate pinning — bypass options are universal scripts, hand-editing smali and repacking, or hooking. Which first?
**A1**: Try universal hook scripts first (covering common network libraries and system validation points) — lowest cost, effective in five minutes. Criterion: whether the handshake recovers after script injection. It handles the vast majority of "standard-style" Pinning.
**Q2**: Universal script fails, handshake still breaks — where is the Pinning written?
**A2**: It's a non-standard implementation: possibly certificate comparison in native so, or custom validation, or obfuscated validation points. Universal scripts only cover high-level Java/system APIs, not native. Pivot: locate the validation function in the so.
**Q3**: How to quickly locate the native-layer validation point?
**A3**: Dynamically trace so functions called around the network handshake, or search the so for certificate/public-key fingerprint constants (Pinning necessarily embeds an expected fingerprint). Find the comparison function and hook its return value to always true.
**Q4**: What if even native hooking is blocked by anti-debugging (crashes on instrumentation)?
**A4**: Switch to an orthogonal dimension: give up "making the App trust my certificate" and instead "use the App's own certificate channel." Since it trusts its own built-in public key, don't be a MITM — go back to endpoint bypass, hook plaintext directly, and make Pinning moot. Bypassing auth ≠ must do MITM.
**Q5**: When is the repack-and-edit-smali path worth using?
**A5**: Only when the target has no App-level signature verification and you need long-term stable reproduction (for teammates/automation). It's one-and-done but heavy, and hitting signature verification triggers a chain of another bypass task — not worth it for short-term footholds.

### Client reverse-engineering too hard — pivot to attacking the API itself
**Q1**: Can't unpack the hardening, can't bypass Pinning, time is ticking — should I give up on the client?
**A1**: Yes, reassess: the client is just "the caller of interfaces"; the real attack surface is the backend API. As long as you've captured even one complete request for one interface (domain + path + one valid signature), you have a fulcrum for API fuzzing. Shift effort from "breaking through the client" to "talking directly to the API."
**Q2**: I only have one capturable interface sample — how to expand to the whole API surface?
**A2**: Three directions: ① enumerate similar interfaces by path convention (/user/info → /user/list, /order/detail); ② check the mini-program/H5 version (often less hardened, consistent interfaces) for a fuller interface list; ③ find leaked interface docs (swagger, api-docs, test environments).
**Q3**: What about the signature parameter — can't compute sign without the client?
**A3**: First determine the signature's coverage: many signs only sign part of the parameters or only prevent tampering, not replay. Test: change a parameter not covered by the signature and see if it still succeeds; or directly replay the original request with a changed privilege target (swap id to someone else's) — replaying a valid signature often achieves privilege escalation without recomputing sign at all.
**Q4**: What if all interfaces require strong signatures, strong timestamps, and must involve the client?
**A4**: Switch to an orthogonal dimension: turn "offline signature computation" into "online signature borrowing." Run the real client, expose a local signing service via hook (feed in data to sign, get signature out), and have your fuzz tool call it. Make its own algorithm work for you without reverse-engineering it.
**Q5**: Last resort when you can't capture even one valid sample (all conditions fail)?
**A5**: Fall back to the outermost layer — find other entry points to the same backend: official site/PC client/partner open APIs/historical App versions, which often share the backend but have looser auth. The attack surface is "the backend," not "this one App."

### Identify the hardening packer and decide whether to unpack
**Q1**: Got an APK, DEX is all packer loaders — how to first judge whether unpacking is necessary?
**A1**: Ask yourself: am I unpacking to get strings/interfaces, or to modify logic? If you just want interfaces and encryption algorithms, dynamic hooking is often much faster than unpacking — unpacking is heavy work, only worth it when you need full static auditing. First identify the packer vendor (signature directories, so naming, loading flow) and judge whether a mature unpacking solution already exists.
**Q2**: It's a mainstream commercial packer with a ready-made unpacker — just use it?
**A2**: Yes, but watch version countermeasures — new packers often have anti-unpacking. Criterion: whether the dumped DEX is complete (method bodies emptied, CodeItem nop'd). Extraction-type packers may dump only empty shell methods, requiring active invocation/memory dump to complete.
**Q3**: Dumped and found key method bodies empty (function extraction/VMP) — what now?
**A3**: That means high-strength protection, and static restoration is extremely costly. Don't gnaw at a single function. Pivot: observe only this function's input/output at runtime (hook the boundary), treat it as a black box — you want behavior, not source.
**Q4**: What if the entire unpacking path is completely blocked by anti-unpacking?
**A4**: Switch to an orthogonal dimension: from "restoring code" to "observing runtime state." The packer protects the static form, not runtime memory — it must eventually restore plaintext DEX/keys in memory to execute. Switch to memory dump / runtime trace, and grab things at its most vulnerable "execution instant."
**Q5**: How to avoid investing unlimited time in unpacking?
**A5**: Set a time box (e.g. 1 hour). Unpacking is a means, not an end — on timeout, switch to hooking or the API surface. Red teams want a breakthrough, not to fully understand the packer.

### How to obtain and restore mini-program packages
**Q1**: Target is a WeChat mini-program — how do I get its code to audit?
**A1**: Mini-program packages are cached locally on the device (encrypted wxapkg). Path: open the mini-program once on a rooted Android/emulator to trigger download, grab the package from the WeChat data directory, then use a ready-made unpacking tool to restore to wxml/wxss/js. Mini-programs are easier than Apps — code is almost plaintext JS, very weakly hardened.
**Q2**: The extracted package is encrypted (.wxapkg won't open) — what now?
**A2**: Newer packages have simple encryption, but the algorithm is public and there are ready-made decryption scripts (needing device-related decryption parameters). Once you have the decryption key, one-click restore. This step is basically procedural — getting stuck is usually a package path or version mismatch.
**Q3**: After restoring, tons of JS — what to look at first?
**A3**: Go straight to three places: ① request/interface calls (mini-program network request domains are whitelisted in backend config — reverse-lookup gets you all backend domains); ② hardcoded appid/key/cloud environment ID; ③ business logic judgments (auth/amount validation done on the frontend, almost certainly bypassable). Mini-programs put a lot of logic on the frontend — a goldmine for privilege escalation and logic flaws.
**Q4**: What if the mini-program uses cloud development (serverless) and interfaces aren't traditional HTTP?
**A4**: Pivot to the cloud development attack surface: cloud function invocation, direct cloud database connection. Frontend code reveals the cloud environment ID and database collection names; mini-program cloud databases often have overly loose security rules (frontend reads/writes directly) — construct cloud calls directly to attempt unauthorized read/write of entire tables. This is a completely orthogonal line from "attacking HTTP interfaces."
**Q5**: What if real-device debugging/packet capture of the mini-program is restricted?
**A5**: Pivot — a mini-program is essentially H5+JS; load the restored source locally in developer tools, or just use the obtained domain list to attack the backend API, bypassing the mini-program client itself.

### After finding hardcoded keys, how to judge their value
**Q1**: Found a suspected AccessKey/Secret statically — how to judge if it's useful?
**A1**: Classify first, then verify liveness. See which cloud/service it belongs to (object storage, SMS, push, map, IM) — impact varies wildly by service. Verification: use the corresponding cloud's CLI/SDK to do a minimal-privilege probe (list resources) with this key pair. Criterion: whether the call succeeds. A dead key is worthless; a live object-storage key may directly take over the entire bucket.
**Q2**: Key works but reports insufficient permission — still hope?
**A2**: Yes. Enumerate what it can actually do — many Apps grant excessive permissions for convenience. Probe boundaries service by service/action by action. Even read-only may read all user-uploaded files/backups. Don't discard it because one action is denied.
**Q3**: Found an RSA/AES key rather than cloud credentials — how to use it?
**A3**: Its value is in "decrypting traffic/forging signatures." A symmetric key can decrypt request-body ciphertext and forge valid requests; an RSA private key on the client (a dangerous design error) can forge server signatures or decrypt. First confirm its role in communication, then decide whether to use it for unpacking or forging.
**Q4**: What if all hardcoded keys are dead/placeholder/test values and this path is broken?
**A4**: Switch to an orthogonal dimension: from "statically picking up ready-made keys" to "dynamically grabbing live keys from memory." Many real keys are issued by the server at runtime or generated locally — not present statically at all. Switch to runtime — dump parameters when encryption/decryption functions are called, grab keys live.
**Q5**: How to avoid wasting lots of time verifying a pile of invalid strings?
**A5**: Establish priority: cloud object storage/SMS/payment keys first; map/analytics keys low priority. Sort by "impact if leaked," not by discovery order.

### How to dismantle mobile API signature mechanisms
**Q1**: Every request has a sign parameter, changing any parameter gives 403 — how to systematically dismantle it?
**A1**: The goal is to figure out "sign = f(which data, what algorithm, what key)." Method: capture multiple requests and diff — compare how sign changes when only one parameter changes, infer which fields participate in signing, whether timestamp/nonce is included. Meanwhile locate the signing function statically/via hook. First clarify "which fields the signature covers" — often you find it doesn't sign everything.
**Q2**: Diffing shows sign only covers part of the key parameters — what does that mean?
**A2**: It means uncovered parameters can be changed freely while the signature remains valid — that's the breakthrough. E.g. if sign signs business parameters but not userId/orderId, privilege escalation holds directly. Attack the "signature blind spot" first — far better value than reversing the algorithm.
**Q3**: Signature covers all parameters, can only reverse the algorithm — how to reverse efficiently?
**A3**: Don't grind at decompilation. Hook the signing function entry, print the raw to-be-signed string and output it receives — you can see the concatenation rule and algorithm at a glance (MD5/HMAC length characteristics are obvious). The key is in the input too. Runtime observation >> static reverse-engineering.
**Q4**: What if the algorithm is in native/VMP and can't be reversed?
**A4**: Switch to an orthogonal dimension: don't reverse the algorithm, build a "signing oracle." Keep the client running, hook out an externally callable signing interface; your tool sends any payload to it and gets back a valid sign. Turn the irreversible black box into your signing service.
**Q5**: What if the signature also carries a server-issued dynamic salt/one-time token?
**A5**: That means the signature has session dependency. Pivot: first go through the normal login flow to get the current session's salt, then batch replay/construct within the session's validity. Or just use the signing oracle approach — it carries session state itself, so you don't manage the salt manually.
### Advancing IDOR Testing and Criteria
**Q1**: The API has a userId/id parameter; you want to test horizontal IDOR. How do you start?
**A1**: Prepare two accounts, A and B (or one account plus a known ID belonging to someone else). Use A's session to request B's resource ID and see whether B's data is returned. The criterion is strict: if data that does not belong to A is returned, IDOR is confirmed. If you do not have a second account, first modify the ID to probe response differences (404 vs 403 vs 200 with data).
**Q2**: If directly changing the plaintext ID is blocked (returns no permission), does that mean there is no IDOR?
**A2**: Not necessarily. Check whether the ID is indirectly referenced/encrypted: try changing it to an encrypted ID, a username, a phone number, or another identifier. Many systems only validate the primary ID and do not validate alternate identifiers. Also test batch APIs, export APIs, and old-version APIs—validation strength is often inconsistent.
**Q3**: The ID is encrypted (e.g., a ciphertext string). How do you test IDOR?
**A3**: First see whether you can obtain someone else's encrypted ID (list APIs, share links, and message pushes often leak other users' encrypted IDs); once obtained, you can directly substitute it. Encryption is only obfuscation, not authorization validation. Alternatively, combine the signature/encryption algorithm to forge the ciphertext yourself.
**Q4**: If IDOR is strictly validated across the entire site and this path is dead, what do you do?
**A4**: Switch to an orthogonal dimension: from "horizontal IDOR" to "vertical IDOR/functional IDOR." A normal user calls admin APIs (admin paths, backend APIs) or functions that should not appear under their role. Frontend hiding ≠ backend authorization; many admin APIs are "protected" only by the frontend not showing buttons.
**Q5**: If vertical IDOR is also absent, where else can you pivot?
**A5**: Pivot to "IDOR read/write asymmetry"—many APIs validate reads strictly but validate writes/deletes loosely, or vice versa. Test GET and POST/DELETE separately. Then pivot to "IDOR timing"—state-transition APIs (order pending payment → paid) often lack validation, allowing steps to be skipped.

### Decisions on SMS/Verification Code Logic Vulnerabilities
**Q1**: Login/registration uses SMS verification codes; you want to find logic vulnerabilities. From which directions do you start?
**A1**: Investigate five classic directions in parallel: ① the verification code is brute-forceable (4 digits, no lockout/no rate limit); ② the verification code is echoed in the response (the response packet directly contains the code); ③ the verification code is not bound to the phone number (the code for phone A can verify phone B); ④ SMS bombing (no rate limit); ⑤ universal/test codes (000000, 123456). Check the response packet first—echoing is the fastest one-shot kill.
**Q2**: The verification code is 6 digits and has a failure-count lockout, so brute force is hopeless. What do you do?
**A2**: Pivot to attacking "binding relationships" and "reuse": whether the same code can be used multiple times, whether it becomes invalid after successful verification, and whether A's verified state can be used for B's operations. Logic vulnerabilities are often not in "guessing the code correctly" but in poorly implemented "binding/lifecycle between code and identity."
**Q3**: You find that the verification API and business API are separated (first verify the code to exchange for a token, then use the token for business). What can you attack?
**A3**: Attack the "token exchange" step: whether a token obtained by verifying a code once can be reused for multiple operations/multiple users, whether it can be exchanged for someone else's token via IDOR, and whether the token is predictable. Separated designs often miss validation at the "code → credential" conversion point.
**Q4**: All SMS logic is strict, and this business line cannot be broken. What do you do?
**A4**: Switch to an orthogonal dimension: from "the verification code itself" to "the functions protected by the verification code." Look for entry points that should require code verification but miss it—password change, phone rebinding, payment confirmation—and see whether there are bypass APIs that do not require code verification (old APIs, H5 APIs, internal APIs). The same sensitive operation often has multiple entry points with inconsistent validation strength.
**Q5**: You want to go deeper; are credentials other than the verification code promising?
**A5**: Yes. Pivot to bypassing graphical captchas/sliders (recognition, captcha-solving platforms, parameter reuse) as a prelude to brute force, and to user enumeration on login/registration APIs (different error messages distinguish whether an account exists), paving the way for subsequent password spraying.

### How to Find Bugs in H5/WebView Hybrid Apps
**Q1**: The app embeds many H5 pages (WebView). How do you approach this attack surface?
**A1**: First locate the URLs loaded by the WebView and the capabilities it exposes. Key things to check: ① whether it loads controllable URLs (external links, URLs with controllable parameters) → possible XSS/phishing; ② whether addJavascriptInterface exposes native methods to JS (JSBridge) → JS can invoke native capabilities, a huge risk; ③ whether file:// access and setAllowUniversalAccessFromFileURLs are enabled.
**Q2**: You find that the URL loaded by the WebView can be controlled via parameters or deeplink. What can you do?
**A2**: Try loading your own page into its WebView, thereby invoking the JSBridge it injects. Criterion: whether you can make the WebView navigate to an arbitrary domain. If so, your JS runs in a context with a native bridge and can call exposed native methods (read files, obtain tokens, invoke payments).
**Q3**: JSBridge has a domain whitelist and only allows calls from its own domain. What do you do?
**A3**: Find whitelist bypasses: XSS on its own domain (reflected/stored XSS lets you execute JS within the whitelisted domain), subdomain takeover, or weak matching in whitelist validation (domain suffix/contains checks can be bypassed by evil.com/self.com or self.com.evil.com). Bridge security strongly depends on "who can execute JS on the whitelisted domain."
**Q4**: The WebView is very strict (does not load external links, no bridge, strict whitelist), and this area is dead. What do you do?
**A4**: Switch to an orthogonal dimension: from "client-side WebView" to "the backend corresponding to the H5 page itself." The APIs called by H5 pages share a backend with the app or use an independent backend; open the H5 directly in a browser and capture its APIs to attack—H5 authentication and encryption are usually much weaker than those of the native app, making it a soft entry point to the same backend.
**Q5**: Are there other WebView-related surfaces?
**A5**: Yes: path traversal in local HTML/resources, sensitive data in WebView cache, and parameter injection when invoking the WebView via intent scheme / custom scheme. Treat the WebView as "a browser inside the app"; it can basically have any browser vulnerability.

### Deeplink/URL Scheme Hijacking and Abuse
**Q1**: The app registers custom schemes and deeplinks. How do I determine whether this is an attack surface?
**A1**: First enumerate which schemes/hosts/paths it registers (they are all in the manifest), then see to whom these entry points pass parameters. Key question: whether externally invocable components handle untrusted parameters—redirect URLs, WebView loading, action execution. Invocable by any app/web page + parameters flowing into sensitive operations = attack surface.
**Q2**: You find that a deeplink can carry a redirect URL parameter. How do you exploit it?
**A2**: Test open redirect and WebView injection: make it redirect to your own page. If the target WebView has JSBridge or carries a login state, you can phish tokens and invoke native capabilities. Criterion: whether an externally crafted link can make the app load/navigate to an arbitrary address.
**Q3**: The deeplink triggers a sensitive action (e.g., opening payment, binding, authorization) rather than a redirect. How do you attack it?
**A3**: Test "one-click action hijacking"—induce the user to click a link and complete a sensitive operation (CSRF-style). Check whether the action requires secondary confirmation and whether it validates the source. Mobile component invocation often lacks source validation and can be triggered silently from outside.
**Q4**: The scheme has source/signature validation and cannot be invoked. What do you do?
**A4**: Switch to an orthogonal dimension: from "external invocation" to "component export" itself. Exported Activities/Services/Providers (exported=true) in the same app can be called directly by other apps on the same device, bypassing the scheme layer. ContentProvider IDOR read/write and parameter injection into exported Activities are a local attack line orthogonal to deeplink.
**Q5**: In a remote scenario with no other malicious app on the device, what value does deeplink still have?
**A5**: The remaining value is "web page → app" cross-boundary attacks: a link on a web page can trigger app behavior, and combined with the WebView trust chain, it can enable remote phishing/token theft. This is a rare "remotely reachable" surface on mobile and is worth digging into.

### Sensitive Data in Client-Side Local Storage
**Q1**: You want to see what sensitive data the app stores locally on the device. Where do you look?
**A1**: Systematically go through local storage: SharedPreferences/plist, SQLite databases, cache files, SD card directories, keystore/keychain. Search for keywords token, password, secret, id. Criterion: whether credentials are stored in plaintext. Many apps write tokens, or even account passwords, in plaintext locally.
**Q2**: The storage is encrypted (databases/files are ciphertext). What do you do?
**A2**: Find where the decryption key is located—nine times out of ten it is also on the client (hardcoded, derived from the device ID, or in the keystore). The paradox of client-side storage encryption is that "the key must also be on the client," so it can almost always be decrypted locally. Locate the encryption function, hook it, or extract the key.
**Q3**: After obtaining a local token/credential, how do you maximize its value?
**A3**: Verify its permissions and validity period: is it a long-lived or short-lived token? Can it be used directly for API calls (take it and hit the APIs)? Can it be reused across devices (indicating the server does not bind it to a device)? Long-lived token + no device binding = the account can be persistently taken over.
**Q4**: If no sensitive data is stored locally (it is all in memory and burned after use), what do you do?
**A4**: Switch to an orthogonal dimension: from "on-disk storage" to "runtime memory." Data not written to disk does not mean it does not exist; it must have appeared in memory. Switch to memory dump/runtime hooking and capture the token at the moment it is used. If storage scanning comes up empty, pivot to memory forensics.
**Q5**: Reading storage requires physical/root access to the device, but you do not have it. What do you do?
**A5**: Pivot to two soft paths: "backup" and "logs"—whether the app allows debug backup (backup=true allows data export without root), and whether it prints sensitive information to system logs/crash reports. These two often allow data retrieval without root.

### Root/Jailbreak Detection Blocks Dynamic Analysis
**Q1**: On a rooted device, the app exits/prompts an environment risk as soon as it starts. How do you continue?
**A1**: First confirm it is root detection. Bypass it in layers: first try generic root hiding solutions (hide su, denylist, hook common detection points). Criterion: whether the app can enter normally. Most apps use standard detection (checking su files, package names, properties), and a universal solution can get past it.
**Q2**: Generic hiding is ineffective and the app still detects it. What does that indicate about where the detection is?
**A2**: It indicates custom/native detection points. Pivot: trace which files the app reads at startup, which system properties it calls, and what processes it forks; locate its detection logic one by one and hook it in a targeted way to return "clean." No matter how many detection points there are, it is a finite set—knock them out one by one.
**Q3**: The detection is in native code and linked with anti-debugging (it crashes as soon as you hook). What do you do?
**A3**: Do not clash head-on in a rooted environment. Switch to an orthogonal dimension: move to "analysis paths that do not require root"—non-root packet capture (VPN mode), non-root frida gadget injection (repackaged and embedded), or run directly on an emulator/cloud real device (some detection is actually weaker on emulators, or you can modify the lower layers). Change the battlefield instead of fighting head-on on the original one.
**Q4**: Even non-root packet capture is blocked by Pinning, and the emulator is also detected. What do you do?
**A4**: Return to the most orthogonal move: abandon dynamic analysis of the client environment and fully pivot to the API surface. Root detection protects the "client runtime environment"; it cannot protect backend APIs. If you have already obtained the APIs from static analysis or a single packet capture, bypass the client and hit the APIs directly.
**Q5**: How do you decide how much effort to spend bypassing root detection?
**A5**: Look at your goal: if it is only to capture APIs, bypassing detection often costs more than it is worth; direct VPN packet capture or hitting the API is faster. Only when the core logic must run on a real device is it worth investing in bypassing detection. The means serve the goal.

### How to Break Through Anti-Detection Against Frida/Instrumentation
**Q1**: As soon as frida is injected, the app crashes or detects it, and dynamic hooking cannot proceed. What do you do?
**A1**: First confirm it is anti-frida. Characteristics: crashes on injection, exits after detecting frida port/process/memory features. First try countermeasures: change the frida default port, change the process name, use gadget mode instead of server mode, hide memory features. Criterion: whether you can inject stably without crashing.
**Q2**: After changing the port and name, it is still detected. What is it detecting?
**A2**: Common detection points: scanning memory for frida strings, checking maps for suspicious libraries, detecting specific threads/file descriptors, TracerPid. Pivot: locate its detection function (trace the call stack before the crash), hook the detection itself, or use a stealthier injection method (inject first, then erase traces).
**Q3**: Anti-debugging + anti-frida + integrity checking combined into one makes instrumentation extremely difficult. What do you do?
**A3**: Switch to an orthogonal dimension: change the instrumentation carrier. Move from frida to other mechanisms—ptrace-based debuggers, kernel-level hooks, or simply static patching (nop out the detection jumps and repackage, but handle signature validation). Different instrumentation techniques have different detection coverage; change weapons to change its detection surface.
**Q4**: All runtime instrumentation is sealed off. What do you do?
**A4**: Fall back to two paths that do not require in-process instrumentation: pure static + network—static algorithm recovery (slow but does not trigger runtime detection), and purely passive traffic analysis (if you can break Pinning, observe at the network layer). Also return to hitting the API directly—if you do not enter its process, its anti-instrumentation cannot hit you.
**Q5**: How do you avoid an endless tug-of-war with anti-detection?
**A5**: Set boundaries: anti-detection is an arms race, and the return on investment drops sharply. Once the core assets (keys, algorithms) are obtained, withdraw and pivot to using the results to attack the backend, rather than studying every protection in the app thoroughly. Red teaming is about getting results, not writing a reverse-engineering textbook.

### Analysis Path for Session/Token Mechanisms
**Q1**: You want to understand the app's session mechanism in order to forge/hijack identities. What do you look at first?
**A1**: Capture the login flow and see what credential it issues: JWT, opaque token, cookie, or a custom signature. Key criterion: whether the token is self-contained (JWT can be decoded) or server-stored. For JWT, decode it first and look at the payload (role, userId, expiration); there are often tamperable points.
**Q2**: It is a JWT. How do you find attack points?
**A2**: Four classic checks: ① whether alg=none is accepted; ② weak keys allow HMAC brute force; ③ kid injection/jku pointing to a controllable location; ④ whether the server validates after the role/id in the payload is modified. Modify one field and replay to see whether it takes effect. JWT trust is often placed in the wrong place.
**Q3**: The token is a server-stored opaque string and its content cannot be modified. How do you attack it?
**A3**: Pivot to attacking the token's "lifecycle and binding": whether it never expires for a long time, whether it truly becomes invalid after logout, whether it is bound to a device/IP, and whether it is predictable/enumerable. How long a token can be used and where it can be used are more important than what its content is.
**Q4**: The session mechanism is very strict (short-lived token + refresh + device binding), and there is no way to hijack. What do you do?
**A4**: Switch to an orthogonal dimension: from "forging/tampering with tokens" to "legitimately obtaining someone else's token." Through IDOR APIs, log leaks, WebView phishing, local storage reads, and other methods, directly obtain someone else's legitimate token—you do not need to break the session mechanism, only steal a valid key. If analyzing the mechanism yields nothing, pivot to stealing the real thing.
**Q5**: Is the refresh token mechanism itself attackable?
**A5**: Yes. Refresh tokens are often overlooked: whether they are long-lived, whether a leaked one can be used to extend the session indefinitely, and whether the refresh API has IDOR (use A's refresh to get B's access). The authentication on the refresh path is often looser than on the main APIs.
### How to Continue When the API Is Rate-Limited/Blocked by Risk Control
**Q1**: Halfway through fuzzing/brute-forcing, the endpoint starts returning 429 or directly bans the IP. What do I do?
**A1**: First determine the ban dimension: is it banning the IP, the account, the device fingerprint, or the token? Only testing each separately will tell. Criteria: switching IP restores access = IP ban; switching IP doesn't restore but switching account does = account/device ban. Treat the cause accordingly—don't blindly rotate IPs.
**Q2**: Confirmed it's an IP ban. How do I keep working continuously?
**A2**: Bring in an IP pool/proxy rotation, and drop the request rate below the risk-control threshold (slow is fast). At the same time, check whether there are exempt paths—some endpoints (H5, old versions, internal) may not fall under the same risk-control policy.
**Q3**: What if it's the device fingerprint/risk-control parameters being banned (switching IP doesn't help)?
**A3**: Locate the risk-control parameters: the deviceId, fingerprint string, and risk-control-SDK-generated token carried in the request. These are often generated client-side. Pivot to hooking the generation functions of the risk-control parameters, achieving "one fingerprint per device" mass forgery so every request looks like it comes from a different device.
**Q4**: What if risk control is extremely strong (behavior analysis, ML interception) and conventional bypasses don't work?
**A4**: Pivot to an orthogonal dimension: from "high-frequency attacks against risk control" to "low-frequency precision strikes." Many high-value vulnerabilities (IDOR, logic flaws, hardcoded leaks) don't need high-frequency requests at all—one correct IDOR request is enough. Abandon the brute-force mindset, pivot to single-point logic flaws, and risk control loses its target.
**Q5**: How do I plan ahead before triggering risk control?
**A5**: First recon the risk-control boundary (small-scale probing of thresholds, ban dimensions, recovery time), then design the attack rhythm. Treat risk control as an opponent whose rules you must first figure out, rather than reacting only after hitting it.

### The Request Body Is Fully Encrypted—Can't Tell What's Being Sent
**Q1**: The captured request body is one blob of ciphertext, parameters completely invisible. How do I start?
**A1**: The goal is to obtain the plaintext and algorithm for encryption/decryption. Don't guess at the ciphertext. Hook directly: in the App process, the input to the encryption function before the call is the plaintext, and the return of the decryption function is the plaintext. Locate these two functions (search for encrypt/decrypt, AES/RSA calls, or trace back upward from the network send function), and once you have the plaintext everything falls into place.
**Q2**: How do I quickly locate the encryption function?
**A2**: Two paths: ① statically search for encryption API call sites (calls to the system crypto library must exist); ② dynamically set a breakpoint on the network send function, see who passed in the ciphertext, and trace back upward to the encryption point. Dynamic tracing is usually faster than static search because the send point is very clear.
**Q3**: Once I have the algorithm and key, how do I use them to attack rather than just decrypt and look?
**A3**: Build your own encryption/decryption toolchain: decrypt to view the request (find parameters) → tamper with the plaintext → re-encrypt with the same algorithm → send. This lets you run full parameter tampering/IDOR/injection tests against encrypted endpoints—encryption becomes transparent to you. Or make it an encryption/decryption oracle (hook and expose a service) to avoid implementing it yourself.
**Q4**: What if encryption is in native/VMP, the key is dynamically generated, and it can't be reversed?
**A4**: Pivot to an orthogonal dimension: don't reverse the algorithm, use an "encryption/decryption oracle." Hook out the encrypt/decrypt functions for external calls; your fuzz tool: plaintext → call encrypt to get ciphertext → send; receive ciphertext → call decrypt to see the result. Let the client be your encryption/decryption engine, without touching the algorithm itself at all.
**Q5**: What if the purpose of encryption is only to prevent packet capture, and changing parameters breaks the signature?
**A5**: Note that encryption and signing are two different things: encryption solves "can't see," signing solves "can't change." After decrypting and seeing the parameters, if there's still an independent signature, go back to handling the signing mechanism. The two mechanisms are often independent—break them down one by one.

### How to Systematically Find Business Logic Flaws (Payment/Coupons/Points)
**Q1**: I want to find logic flaws in top-up/payment/coupons that "can be monetized." Where do I start?
**A1**: Focus on the trust boundary between client and server for the three parameter types: "amount/quantity/state." Classic plays: ① amount tampering (change payment amount, set unit price negative/zero/decimal overflow); ② quantity tampering (negative, huge numbers, out of bounds); ③ order state jumps (skip payment and set directly to paid); ④ coupon stacking/reuse. Criterion: whether the server re-validates, or trusts the value passed by the client.
**Q2**: Directly changing the amount was rejected by the server—is it hopeless?
**A2**: No. Pivot to attacking the "computation process" rather than the "final result": change the unit price rather than the total, change the discount rate, change the points deduction ratio, change the quantity so the server miscalculates itself. The server often only validates the total amount but trusts the intermediate parameters involved in the computation. Attack the inputs to the computation chain, not the output.
**Q3**: How do I find coupon/points flaws?
**A3**: Attack "concurrency" and "timing": submit the same coupon concurrently multiple times (race condition, condition competition bypassing one-time validation), place an order to lock a coupon then cancel the order but the coupon consumption rollback is abnormal, points not reclaimed after refund. Concurrency and state rollback are the disaster zones of logic flaws—single-threaded testing won't find them; you need concurrent pressure.
**Q4**: What if payment logic is very strict (full server-side validation, idempotency, concurrency locks) and this angle won't budge?
**A4**: Pivot to an orthogonal dimension: from "tampering with transaction parameters" to "tampering with payment callbacks/credentials." Whether the third-party payment async notification callback verifies the signature, whether the payment result credential can be forged/replayed, whether the binding between order and payment slip can be mismatched (use the success callback of a small payment to settle a large order). The callback chain is often more loosely validated than the order-placement chain.
**Q5**: I want to go deeper—are there more hidden logic surfaces?
**A5**: Yes: refund logic (over-refund, duplicate refund, refund to someone else's account), cross-business quota sharing (race conditions where one quota is consumed in multiple places), and test-product/internal-price endpoint leaks. The essence of logic flaws is "the boundary of business rules isn't held on the server side"—walk along the money and state flows and there will be cracks.

### Reverse-Engineering Hidden/Internal APIs from the Client
**Q1**: I've hit all known endpoints with no findings. I suspect there are unexposed internal APIs. How do I dig?
**A1**: Three sources: ① endpoints that appear in client code but aren't hit by normal flows (debug, admin, beta features); ② extrapolating from endpoint path patterns (/api/v1/user → try /api/v1/admin, /internal/, /api/v2/); ③ endpoint documentation leaks (swagger, api-docs, the endpoint map in JS). The endpoints "mentioned but unused" in the client are the most worth trying.
**Q2**: Most extrapolated paths return 404. How do I improve the hit rate?
**A2**: Use real naming conventions rather than random guessing: extract the naming style from known endpoints (underscore vs camelCase, version number format, verb habits) and construct in the same style. Also distinguish 404 (doesn't exist) from 403/401 (exists but no permission)—the latter is a goldmine, meaning the endpoint exists but you lack permission; pivot to IDOR.
**Q3**: I found a batch of 403 endpoints (exist but denied). What do I do?
**A3**: This is exactly the signal of internal APIs. Pivot to attacking authentication: switch to a higher-privilege token, add internal marker headers (X-Internal, forged source-IP headers), try sibling endpoints without auth. Internal APIs often assume "only the intranet/internal client will call" and thus have very weak auth.
**Q4**: What if path extrapolation and documentation leaks both yield nothing?
**A4**: Pivot to an orthogonal dimension: from "guessing endpoints" to "making the server tell you the endpoints." Find information-leak entry points—error stacks, GraphQL introspection (if GraphQL is used, one introspection gets the entire schema and endpoints), health-check/actuator-type endpoints, and the difference set of endpoints exposed by different clients (PC, H5, partner SDK). A different client may expose endpoints the App doesn't have.
**Q5**: How do I prioritize these suspected internal APIs?
**A5**: Rank by expected impact: those with admin/manage/internal/export/config in the name first; data export, user management, and config modification types first. Once these lack auth, it's a major breakthrough.

### API Version Rollback/Old Endpoint Attacks
**Q1**: The current version's endpoints have strict auth/encryption. I suspect old versions are looser. How do I verify?
**A1**: Old endpoints are the classic soft spot of mobile—to stay compatible with old Apps, the backend often keeps old-version endpoints and dares not take them offline, while security hardening lags behind. Method: lower the version number in the request path (/v3/ → /v2/ → /v1/), or remove the version number, and see whether the old endpoint is still alive and whether auth is looser.
**Q2**: How do I know which old versions exist?
**A2**: Piece it together from multiple sources: historical APK versions (download old packages and reverse out the endpoints of their era), old docs in the web archive, and directly enumerating version numbers. Old clients often use plaintext, weak signatures, and lack certain new validations—attack the new backend using the old client's calling style.
**Q3**: What if the old endpoint is still alive but also has auth?
**A3**: Find the "capability difference set and validation difference set" between new and old endpoints: the same feature's new endpoint added IDOR checks while the old one didn't; the new endpoint added parameter signing while the old one only needs a token. Use the old endpoint to do IDOR/tampering the new endpoint can't. The difference itself is the vulnerability.
**Q4**: What if all old endpoints are offline or equally strict?
**A4**: Pivot to an orthogonal dimension: from "version rollback" to "client differences." Different clients of the same backend service (Android/iOS/H5/mini-program/PC/open platform) may implement endpoint auth inconsistently. Find endpoints "callable from one client but blocked from this one" and attack using the weak client's calling style. Version is one dimension; client type is another orthogonal dimension.
**Q5**: How do I solidify this type of attack into a methodology?
**A5**: Build an "endpoint version × client type" matrix and test auth strength for the same feature across all versions and all clients. Security depends on the weakest combination, and defenders can almost never harden every combination.

### Debug/Test Environment/Beta Switch Leaks
**Q1**: I want to find test environments and debug entry points. What can I dig from the client?
**A1**: Statically search for debug/test/dev/beta/staging keywords, search for test domains that are commented out or conditionally disabled, search for hidden debug menu switches. Many Apps leave test environment addresses, debug switches, and mock data in the release package. Criterion: whether there's a non-production domain or an enable-able debug feature.
**Q2**: Found the test environment domain—attack it directly?
**A2**: Attack, but assess first: test environments often ① have no WAF/no risk control; ② use weak passwords/default accounts; ③ hold real data that isn't thoroughly desensitized; ④ have various debug endpoints open. It's the "naked version" of the same codebase. But mind the data authenticity and authorization boundary of the test environment—don't hit unrelated systems.
**Q3**: The client has a hidden debug switch (e.g., tap the logo repeatedly to enter debug mode). What can I do with it?
**A3**: Once enabled it often exposes: environment switching, endpoint logs, mock login, backdoors that skip validation. These are convenience backdoors left by developers, possibly letting you switch directly to the test backend, see plaintext requests, or even log in without auth. Find a way to trigger this switch (change config, hook the switch check to true).
**Q4**: What if there's no test environment leak and no debug switch?
**A4**: Pivot to an orthogonal dimension: from "finding non-production environments" to "finding debug residue in production." Whether production endpoints have verbose errors enabled (stacktrace leaks), whether there are actuator/monitoring endpoints, whether there are unclosed endpoint docs, whether logs print sensitive info. "Debug not cleaned up in production" and "a test environment exists" are two orthogonal information-leak lines.
**Q5**: I got into the test environment—how do I leverage it into production?
**A5**: Look at the connection between the two: whether they share databases/caches/account systems, whether keys/tokens obtained from the test environment are also valid in production, whether test-environment vulnerabilities (like SSRF, command execution) can pivot laterally into the production network. The test environment is often a springboard into the production intranet.

### App-Level Signature Verification Blocks Repackaging
**Q1**: I modified smali and repackaged to instrument, but the App detects the signature mismatch on install and exits. What do I do?
**A1**: Confirm it's signature verification (the App verifies its own signature fingerprint). Bypass at two layers: ① find the verification function and patch it (but verification may be in native, may be multi-point); ② use a non-repackaging injection method to avoid repackaging (e.g., system-level injection, frida server rather than gadget). First judge whether you must repackage—often runtime injection avoids changing the package and thus doesn't trigger signature verification.
**Q2**: I must repackage (e.g., embed a gadget for rootless injection). How do I bypass signature verification?
**A2**: Locate the verification points: search for getPackageInfo, signatures, certificate fingerprint constant comparisons. The verification logic is essentially "actual signature == built-in expected value"—hook/patch it to always be true. Note there may be multiple verification points and native verification; trace them all.
**Q3**: What if signature verification is in native and linked with integrity verification (changing any byte crashes it)?
**A3**: Pivot to an orthogonal dimension: from "fooling verification after repackaging" to "not repackaging." Use techniques that don't modify the APK file to achieve the same goal—the on-disk file stays untouched, injecting/hooking only in runtime memory. Signature and integrity verification check the on-disk file; runtime memory injection is invisible to it.
**Q4**: What if even runtime injection is blocked by anti-debugging, and repackaging can't pass signature verification—stuck on both ends?
**A4**: Fall back to a non-in-process route: purely static recovery of the key algorithm (without running the App) + attacking the API surface directly. Signature verification, integrity verification, and anti-debugging are all "client self-protection," all acting on "running this client." As long as you get the algorithm and endpoints and bypass the client, these protections are zero against you.
**Q5**: How do I judge whether the repackaging route is worth it?
**A5**: Repackaging triggers a chain of two bypass tasks—signature verification + integrity verification—a heavy investment. It's only worth it when you need to "distribute a modified version for automation/teammates to use long-term." For temporary instrumentation, prefer the non-repackaging runtime approach.

### Extracting Keys/Plaintext from Memory at Runtime
**Q1**: I can't find the key statically, the algorithm is in native and can't be reversed, but I know the key is in memory. How do I get it?
**A1**: Core idea: intercept the key at the instant it "must appear in plaintext." No matter how the key is protected, when encryption/decryption executes it must be restored to plaintext and fed to the crypto operation. Method: hook the system crypto API (almost all encryption ultimately calls the system library), and dump the passed-in key and data when it's called. The system library is the convergence point of all encryption—it can't be defended against.
**Q2**: What if it doesn't call the system crypto library and runs a self-developed algorithm in memory?
**A2**: Pivot to memory search/dump: dump process memory before and after the crypto operation, use known ciphertext/plaintext pairs to diff and locate the memory region where the key resides; or set an access breakpoint on the suspected key memory region to see who's using it. A self-developed algorithm can't escape "data must enter memory to be read/written."
**Q3**: What if anti-debugging prevents attaching, and setting a breakpoint crashes it?
**A3**: Pivot to "offline memory snapshots": find a way to get a memory dump of the process (core dump, emulator memory snapshot), and statically search the offline snapshot for key characteristics (high-entropy strings, keys of known format). Offline analysis doesn't trigger runtime anti-debugging. Change "when you take the memory."
**Q4**: What if the key in memory is also obfuscated/sharded (assembled only when used)?
**A4**: Pivot to an orthogonal dimension: don't look for "the static object that is the key," but for "the function where the key is used." Hook at the crypto operation function (not the key variable)—at that moment the key must already be assembled and restored to a usable form. From "finding the stored key" to "intercepting the key in use."
**Q5**: After getting the key from memory, what should I watch out for?
**A5**: Confirm whether it's a long-term key or a session temporary key. A session key is only valid for the current session; what you may need is the master key or algorithm that can derive all session keys. If it's a temporary key, going back to hook its generation function is the root.

### GraphQL / Modern API Attack Surface
**Q1**: Packet capture reveals the endpoint is GraphQL (or a similar aggregated query interface). How does the approach differ from attacking REST?
**A1**: GraphQL's biggest gift is introspection. First try an introspection query to see if you can pull the full schema — a single request returns all types, fields, queries, and mutations, which is equivalent to getting the entire API documentation. The criterion: whether introspection is enabled. If it's on, the target has handed you the API map; focus on finding sensitive queries/mutations.
**Q2**: What if introspection is disabled?
**A2**: Pivot to field brute-forcing and error-message exploitation: GraphQL errors often suggest "did you mean field X", which you can use to gradually infer the schema; or extract the queries the client actually uses from client-side code. Introspection being off doesn't mean the interface is gone — you just have to assemble the map yourself.
**Q3**: Which GraphQL-specific vulnerabilities should be prioritized in testing?
**A3**: ① Broken authorization: GraphQL often gets field-level authorization wrong — a single field missing a permission check can expose sensitive data; ② Nested-query DoS (deep nesting exhausts resources); ③ Batch queries bypassing rate limits (packing multiple operations into one request to evade frequency limits, useful for brute-forcing verification codes/enumeration); ④ Mutation-level broken authorization (modifying other people's data). Field-level broken authorization is GraphQL's number-one problem.
**Q4**: What if GraphQL authorization is implemented very strictly?
**A4**: Pivot to an orthogonal dimension: exploit GraphQL's "aggregation" nature to do what other APIs can't — use aliases/batching to fire a large number of operations in a single request, bypassing request-count-based rate limiting, and use GraphQL as a tool to bypass rate limits while attacking other vulnerabilities (brute-forcing, enumeration). Shift from "attacking GraphQL itself" to "using GraphQL features to attack other surfaces."
**Q5**: How do you quickly determine the priority actions for a GraphQL target?
**A5**: Opening three-step combo: try introspection (get the schema) → scan the schema for sensitive mutations (password change/role change/transfer-type) and sensitive queries (user lookup/config lookup) → pick one and test field-level broken authorization. GraphQL exposes the attack surface in a structured way, making systematic mapping easier than with REST — make good use of this trait.
