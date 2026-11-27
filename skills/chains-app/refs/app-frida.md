# App Client · Frida/Hook Dynamic Analysis Decision Guide

### What to do first with an unknown APK/IPA
**Q1**: You have an unfamiliar client installer package, and the goal is to analyze its communication with the backend / crack some validation. What should the first step be instead of rushing to hook?
**A1**: Do static reconnaissance first to build a map, then decide what to hook. Order: unpack and inspect the directory structure, `AndroidManifest.xml` (permissions, Activity/Service, `android:debuggable`, `networkSecurityConfig`), identify the language stack (Java/Kotlin/Flutter/RN/Unity/native so). Criterion: if `lib/` is full of `libflutter.so`/`libil2cpp.so`, the business logic is not in the Java layer, and the hooking strategy must switch dimensions entirely. Don't start with `frida-trace`; first know which layer the logic is in.
**Q2**: How do you quickly determine whether the logic is mainly in the Java layer or the native layer?
**A2**: After decompiling (jadx/apktool), look at Java code density and the number of `System.loadLibrary` calls. If key function bodies are `native` declarations, the Java layer is just a shell, or there are many JNI calls, the logic has sunk into the so. In that case, Java hooking can only see the input/output boundaries; internally you need native hooking (`Interceptor.attach` + module base + offset).
**Q3**: What if static analysis can't reveal the encryption algorithm?
**A3**: Switch to dynamic. First cast a wide net with broad-spectrum hooks: hook `javax.crypto.Cipher`, `Mac`, `MessageDigest`, `java.util.Base64`, and dump the algorithm name, key, iv, and plaintext/ciphertext of every call. Let runtime tell you what it uses instead of grinding through reverse engineering.
**Q4**: Pitfalls in environment preparation?
**A4**: The frida-server version must strictly match the host-side frida version, and the architecture (arm64/arm) must be correct. Root/jailbreak environment, SELinux, frida-server port (default 27042). Criterion: `frida-ps -U` listing processes means the channel works.

### App exits immediately upon detecting root/jailbreak
**Q1**: The App immediately pops "risky environment detected" on launch and then crashes, not even reaching the main screen. How to break it?
**A1**: This is root/jailbreak detection. First locate the detection point: hook common indicator functions — `Runtime.exec` (looking for su), `File.exists` (checking /system/xbin/su, Magisk paths), `getprop` (ro.debuggable, ro.secure), `PackageManager` checking known root manager package names. Criterion: whichever function is immediately followed by the exit branch after returning is the detection point.
**Q2**: You hooked and bypassed one point, then another detection pops up?
**A2**: Detection is usually multiply redundant. Don't hook them one by one; switch to mature anti-detection solutions: Magisk Hide/Zygisk + DenyList, or a frida script that batch-stubs out a class of detections. Also hook `System.exit`/`Process.killProcess` as a fallback — even if detection triggers, block its suicide action.
**Q3**: Changed approach but still detected, and you find it's checked at the native layer?
**A3**: Switch to the native dimension. The detection logic directly does `fopen("/system/bin/su")` or reads `/proc/mounts` in the so. Hook libc's `fopen`/`open`/`stat`/`access` and return ENOENT for sensitive paths. This is the orthogonal play for bypassing low-level detection.
**Q4**: Even frida is detected (anti-debugging)?
**A4**: See the "App detects frida injection" entry; this is another orthogonal problem. Handle root detection and anti-frida separately, don't debug them mixed together.

### App crashes immediately upon detecting frida injection
**Q1**: The App crashes instantly when frida attaches, or crashes a few seconds after running. You suspect anti-frida. How to confirm and bypass?
**A1**: First confirm whether it's frida detection: use spawn mode instead of attach, and see whether it crashes at startup or after startup. Common detections: scanning `/proc/self/maps` for `frida`/`gum-js-loop`/`gadget` strings, scanning port 27042, detecting the `frida-server` process name, detecting thread names `gmain`/`gdbus`. Criterion: if it stops crashing after switching to a non-default port with `frida-server -l 0.0.0.0:PORT`, it's port detection.
**Q2**: Still crashes after changing the port — is it scanning maps strings?
**A2**: Use a modified frida (change the characteristic strings in memory, change the pipe name), or repackage and inject `frida-gadget` instead of server mode. Criterion: gadget is embedded in-process, with no standalone server process and no default port signature.
**Q3**: Spawn timing is too early to hook, attach gets detected — how to balance?
**A3**: Use `spawn` + `gating`/`-f` to suspend, then inject the script, then resume, so you hook the detection function before the detection code executes. The core is to complete the hook before detection. You can hook `pthread_create` to intercept the creation of the detection thread in advance.
**Q4**: What if you've tried everything and still can't bypass anti-debugging?
**A4**: Turn to orthogonal paths that don't inject: switch to MITM packet capture (see the SSL pinning entry) to get data from the network side, or statically instrument and repackage (smali patch out the detection) and then run frida, or use objection's patchapk. Don't grind on the same injection dimension.

### Can't capture HTTPS traffic (certificate pinning)
**Q1**: You configured a system proxy and installed the CA certificate; the browser can capture the App's HTTPS but the capture tool can't. Most likely SSL Pinning — how to locate it?
**A1**: First confirm it's pinning rather than the proxy not being used. Look at the error: network failure in the App but no request in the capture tool = traffic didn't go through the proxy or the handshake was rejected. Criterion: hook `SSLContext`/`TrustManager`/`X509TrustManager.checkServerTrusted` and see whether a custom implementation throws an exception.
**Q2**: Confirmed it's pinning — how to bypass?
**A2**: Try in layers. OkHttp uses `CertificatePinner` — hook its `check` method to return directly. For a general solution, use objection's `android sslpinning disable` or a mature universal unpinning frida script (covering TrustManager, OkHttp, Conscrypt, WebView, etc.). Criterion: after the script loads, the proxy can see plaintext requests.
**Q3**: The universal script doesn't work — pinning is at the native layer (BoringSSL/custom)?
**A3**: Switch to native. Flutter/custom network stacks do `ssl_verify` in `libssl.so`/`boringssl`. Hook `SSL_get_verify_result` to return 0, or hook `ssl_crypto_x509_session_verify_cert_chain`. Flutter also doesn't use the system proxy, so you need a transparent proxy (iptables redirect) + hook `BoringSSL`.
**Q4**: Certificate verification is bypassed but the App doesn't use my proxy?
**A4**: This is an orthogonal problem — proxy awareness. The App may hardcode not reading the system proxy (Flutter/some SDKs). Switch to VPN-mode capture (e.g. tun2socks/ProxyDroid) or iptables `REDIRECT` to a transparent proxy port to force traffic into your capture tool.
**Q5**: Still failing — mutual TLS (mTLS)?
**A5**: The client also carries a certificate. Dump the client certificate and private key from the App (hook `KeyStore.load`/`PrivateKey`, or find `.p12`/`.bks` files + password), and import them into the capture tool for client authentication.

### Can't find the key function — where to hook
**Q1**: You want to crack some VIP check/signature generation, but the code is heavily obfuscated and you don't know which method to hook. How to locate quickly?
**A1**: Work backward from "observable anchors." Does the UI show hint text? Search string resources to find the class referencing it. Is there a network request? Reverse-lookup from the request parameter name to the method that generates it. Criterion: first lock onto a behavior you can trigger, then follow the call chain.
**Q2**: Strings are encrypted and can't be searched?
**A2**: Use runtime stack backtracing. Hook a mandatory low-level function (e.g. encryption, `toString`, `StringBuilder`), print `Thread.currentThread().getStackTrace()`, and see from the call stack which business class called over. Let runtime expose the call relationships.
**Q3**: Class and method names are all a/b/c obfuscated — how to lock on?
**A3**: Use `frida-trace` or objection's `android hooking search classes/methods` to cast a keyword net, combined with triggering operations to see which methods are called when you click. Or hook `ClassLoader.loadClass` to see what's dynamically loaded. You can also filter by method signature characteristics (parameter types, return types).
**Q4**: Too much noise from the wide-net hook drowning out the signal?
**A4**: Narrow the time window. Start tracing right before the trigger operation and stop immediately after, looking only at that segment's calls. Or use diffing: do operation A and record one set of calls, do operation B and record another, and take the difference.
**Q5**: Completely can't locate — is the method native or dynamically generated?
**A5**: Switch dimensions. It may be DEX dynamic loading/hotfix/packing, and the class isn't in the original APK at all. Hook `DexClassLoader`/`InMemoryDexClassLoader` to dump runtime DEX, or use an unpacking tool (FRIDA-DEXDump) to fish the real DEX out of memory and then analyze statically.

### Hardened packer makes code invisible
**Q1**: jadx opens to only a shell Application and a few classes; all the real business code is gone — it's packed. What to do?
**A1**: First identify the packer vendor (360, Tencent Legu, Ijiami, Bangcle, etc. have characteristic so names and directories). Criterion: characteristic so under `lib/`, encrypted dex under `assets/`. Different packers unpack differently, but the general idea is memory dump — the packer ultimately has to decrypt and load the real DEX into memory.
**Q2**: How exactly to dump from memory?
**A2**: Hook the DEX loading point. On ART, hook `OpenMemory`/`DefineClass`/`DexFile`-related, or use an off-the-shelf unpacking frida script (FRIDA-DEXDump) to scan process memory for dex magic (`dex\n035`) and dump whole regions. Criterion: the dumped DEX can be opened in jadx and shows real logic.
**Q3**: First-gen packers are easy, but with function extraction (second-gen packers) the dumped method bodies are empty?
**A3**: Second-gen packers backfill method bodies only at runtime (instruction extraction). You need to actively invoke to trigger backfilling of each method, or hook the interpreter execution entry (`ExecuteSwitchImpl`/`artInterpreterToInterpreterBridge`) to dump CodeItem method by method and backfill. This is a heavier orthogonal play.
**Q4**: VMP packer (instruction virtualization) — completely undumpable?
**A4**: Switch strategy — give up restoring the code and switch to behavior observation. Since static restoration is impossible, hook at the boundaries where it calls system APIs (crypto, network, files) and infer logic black-box from inputs and outputs. Red team goals are usually to get data/bypass validation, not necessarily to read the code.

### Hooked but the method has overloads and won't call
**Q1**: You wrote a hook, and frida errors that the method has multiple overloads. How to handle?
**A1**: You must explicitly specify the overload signature: `.overload('java.lang.String', 'int').implementation = ...`. Criterion: first use `.overloads` to print all overloads, or when unsure use `.overload('...')` with `Java.enumerateMethods` to see the full signature. Parameter types must be fully qualified names.
**Q2**: You don't know which overload is actually called?
**A2**: Use `.overloads.forEach` to hook all overloads, each printing its own signature and arguments, and see at runtime which one is triggered. After locating, precisely hook the target one.
**Q3**: Hooked, but calling the original method via `this.method()` inside implementation errors?
**A3**: To call the original implementation in an overload context, use `this.methodName.overload(...).call(this, args)` or directly `this.methodName.apply(this, arguments)`, keeping the this binding. The return value type must also match; don't return undefined for primitive types.
**Q4**: Can't hook inner class/anonymous class methods?
**A4**: Inner classes use `$`: `Outer$Inner`; anonymous classes are `Outer$1`. Use `Java.enumerateLoadedClasses` or `enumerateMethods` to confirm the real class name before hooking.
### Timing Too Early — Class Not Loaded Yet
**Q1**: In spawn-mode injection, hooking the target class throws ClassNotFoundException because the class isn't loaded yet. What do I do?
**A1**: Classes are loaded at runtime. Don't call `Java.use` directly at the top level of the script — wrap it in `Java.perform` and delay until after the class is loaded. Criterion: if it errors immediately on startup, the class hasn't been loaded by the ClassLoader yet.
**Q2**: How do I wait until the class is loaded before hooking?
**A2**: Hook `ClassLoader.loadClass` and run your hook when the target class name is loaded. Or, for dynamically loaded DEX, use `Java.enumerateClassLoaders` to find the ClassLoader carrying the target class, switch with `Java.classFactory.loader = thatLoader`, then `Java.use`.
**Q3**: In a multi-ClassLoader environment (plugins/hotfix), `Java.use` can't find the class?
**A3**: The default factory only searches the default loader. Iterate all classloaders to find the one that can load the target class, and create a corresponding `Java.ClassFactory` instance to use it. This is a common pitfall in plugin-based apps.
**Q4**: Still can't catch the load timing?
**A4**: Switch to passive observation — don't actively search; instead hook a parent class/interface method that the target method's class must pass through, or just hook `DexFile.defineClass` to log everything and let class-load events surface on their own.

### Changed Parameters/Return Values Don't Take Effect
**Q1**: I changed the return value in the hook to bypass validation, but the app behavior didn't change. What's going on?
**A1**: First confirm the hook actually hit — add logging inside the implementation. If nothing prints, you hooked the wrong spot (wrong overload, wrong class, or the method isn't even called). If it prints but changing the value has no effect, the validation result may be cached or there's a second check. Criterion: logging is the starting point for all troubleshooting.
**Q2**: Confirmed it hit, but the app doesn't accept the changed return value?
**A2**: You may have changed it too late — the real decision uses a different intermediate variable, or the result is already fixed at the native layer. Hook further upstream, or find where this value is actually consumed. There may also be an integrity self-check (see the signature verification entry) that detects the hook and takes a degraded path.
**Q3**: Changing a primitive return value throws an error?
**A3**: Types must match strictly: `boolean` returns `true`, not `1`; for `long` don't use a JS number (precision loss beyond 2^53) — use `.valueOf` or Frida's Int64/UInt64. When returning objects, construct them correctly.
**Q4**: The parameter is a complex object and I can't modify it?
**A4**: Modify the object through its methods/fields, or construct a new instance to replace it. To change a field use `obj._fieldName.value = ...` (private fields get an underscore or use reflection). Handle arrays and ByteArrays with `Java.array`.
**Q5**: Everything's correct but it still doesn't work — I suspect the logic isn't at this layer?
**A5**: Switch to native. This Java-layer method may just be forwarding; the real decision is in JNI. Use `Interceptor.attach` to hook the corresponding native exported function and change the native return value (`retval.replace()`).

### Can Only Hook the Boundary, Can't See Inside
**Q1**: The key logic is a native function; Java hooking only shows the JNI boundary's inputs/outputs. How do I see inside?
**A1**: Switch to native hooking. First locate it: `Module.getBaseAddress('libxxx.so')` + function offset (use `Module.findExportByName` for exported functions, compute the offset with IDA/Ghidra for non-exported ones). `Interceptor.attach` reads registers and memory in `onEnter`/`onLeave`.
**Q2**: The function isn't exported, only an offset address — how do I attach?
**A2**: `base.add(0xOFFSET)` to get the absolute address, then attach. Note Thumb-mode addresses need `|1` (arm32). Criterion: get the offset from static analysis (IDA), get the base at runtime, add the two. Under PIE the base changes each time, so you must fetch it at runtime.
**Q3**: Parameters are pointers/structs and I can't read them?
**A3**: Use `args[n]` to get register values, `Memory.read*` to read memory: `ptr.readCString()`, `readByteArray(len)`, `readPointer()`. Read structs field by field by offset. ARM64 parameters are in x0-x7. To see the data flow, `hexdump(args[0])`.
**Q4**: The .so has anti-debugging/self-integrity checks and crashes on attach?
**A4**: The .so may check the `.text` segment CRC to detect inline hooks. Switch to `Stalker` for instruction-level tracing (without modifying memory), or first hook its integrity-check function, or use hardware breakpoints (`Process.setExceptionHandler`) instead of inline patching.

### Can't Reverse the Algorithm for Encrypted Parameters
**Q1**: There's a sign/token parameter in requests whose generation I don't know, and I want to forge it. Reversing the algorithm is too slow — is there a shortcut?
**A1**: Red teams don't need to reverse the algorithm — do black-box RPC calls. Use frida to expose the app's signing function as a remotely callable interface (`rpc.exports`); you pass parameters and it returns the signature. Criterion: if you can reliably feed a payload and get the correct sign, you effectively own the signing capability without understanding the algorithm.
**Q2**: The signing function depends on internal app state (device fingerprint, session)?
**A2**: Keep the app running and do RPC so it computes with real context. Or first hook and dump these dependencies to hardcode them. Criterion: the sign returned by RPC passes server-side validation when used in a request.
**Q3**: I want to call it in bulk but a single app instance is slow?
**A3**: Scale up: run multiple app instances + a frida pool, or extract the key .so and run it in bulk with unidbg in a pure emulated environment (off-device). unidbg suits portable pure-computation .so files.
**Q4**: unidbg won't run (too many syscall dependencies)?
**A4**: Fill in the environment or fall back to on-device RPC. unidbg needs JNI/syscall environment emulation, which is costly when dependencies are heavy. Criterion: if the .so heavily depends on the Android framework, on-device frida RPC is faster.

### Want to Actively Call an Internal Function
**Q1**: I've located an internal method (e.g. decryption, invite-code generation) and want to call it directly to get the result without going through the UI. How?
**A1**: Active invocation. For static methods, call `Java.use('Cls').method(args)` wrapped in `Java.perform`. Instance methods need an instance. Criterion: static methods with no side-effect dependencies are easiest to call.
**Q2**: It's an instance method and there's no existing instance?
**A2**: Two paths: `Java.choose('Cls', {onMatch})` to grab an existing live instance from the heap (with real state); or `Java.use('Cls').$new(...)` to create one yourself (requires correct constructor args). Criterion: choose for state-dependent ones, $new for stateless ones.
**Q3**: `Java.choose` can't find an instance in the heap?
**A3**: The instance may not be created yet or already collected. Trigger it via the UI first, or hook the constructor to store the instance in a global variable for later use. For native-side objects, hook and cache the pointer.
**Q4**: The call throws an exception/crashes?
**A4**: Mostly JNI/thread-context issues. Active invocation must be inside `Java.perform` and on the correct thread. UI-related methods need attaching to the main thread (`Java.scheduleOnMainThread`). Mismatched parameter types also crash — verify signatures one by one.

### WebView / Hybrid App Logic in JS
**Q1**: The app UI is a WebView-hosted H5 page with business logic in JS; frida hooking Java shows nothing. How do I analyze it?
**A1**: Switch battlegrounds to the web layer. Enable WebView remote debugging: hook `WebView.setWebContentsDebuggingEnabled(true)` to force it on, then connect via Chrome `chrome://inspect` and set breakpoints directly on the JS. Criterion: success means you can see the page DOM and scripts in devtools.
**Q2**: The app disables debugging and detects it?
**A2**: Force the switch on via hook (above) and hook the detection points. Or hook `WebView.loadUrl`/`evaluateJavascript` to see loaded URLs and injected scripts. For JS-native bridging, look at `addJavascriptInterface` — hooking it reveals the native methods exposed to JS.
**Q3**: The key logic is in the bridge calls between native and JS?
**A3**: Hook methods annotated with `@JavascriptInterface` (JS→native entry) and `evaluateJavascript`/`WebMessage` (native→JS). These two directions cover all hybrid communication.
**Q4**: The H5 is encrypted/packed JS?
**A4**: Switch to the front-end reversing dimension — deobfuscate at runtime in devtools, set XHR breakpoints to capture request generation, or call its exposed global functions directly in the console for RPC. Same approach as pure web reversing.

### Flutter App — All Conventional Hooks Fail
**Q1**: The target is written in Flutter; Java hooks catch no business logic, the proxy catches no packets, all conventional tricks are dead. How do I start?
**A1**: Recognize Flutter's traits: business logic is compiled into `libapp.so` (Dart AOT), it doesn't use the system proxy, and it ships its own BoringSSL for TLS. So two main lines: for packet capture, use a transparent proxy + hook BoringSSL; for logic analysis, dig into the native .so. Criterion: proxy sees no traffic but the device is online normally = Flutter ignores the system proxy.
**Q2**: How do I capture Flutter's HTTPS?
**A2**: Use iptables/tun to transparently redirect traffic to the capture tool, then hook `ssl_verify_result` in `libflutter.so` (locate the offset with reFlutter or community scripts) to disable certificate verification. The reFlutter tool can repackage to route traffic through a proxy and dump it.
**Q3**: I want to analyze the Dart logic in `libapp.so`?
**A3**: Use Dart AOT-specific tools (e.g. reFlutter, Doldrums, blutter) to parse the Dart snapshot and recover class/method name structure. Reading the Dart runtime in plain IDA is painful; dedicated tools can restore symbols.
**Q4**: The version is too new for the tools to support?
**A4**: Go black-box — give up on recovery, just use a transparent proxy to observe network behavior, or hook `libflutter`'s HTTP-layer functions to dump plaintext requests. Red teams need data, not necessarily full code recovery.

### Frida Script Loads with No Response / Hangs
**Q1**: After injecting the script the app hangs or frida gives no output. How do I tell whether it's a script problem or an environment problem?
**A1**: Bisect. First inject an empty script or just `console.log('ok')`; if that works, the environment is fine and it's a script logic issue; if even the empty script hangs, it's an environment/injection issue. Criterion: whether the empty script can output.
**Q2**: Empty script works, but adding hooks hangs?
**A2**: Common causes of death: hooking high-frequency functions (e.g. `StringBuilder.toString`) causing an IO storm; synchronous blocking in the implementation; infinite loops; heavy work on the main thread. Narrow the hook scope, remove high-frequency hooks, reduce or async the console.log.
**Q3**: Attach succeeds but the target method never triggers?
**A3**: The code path may not be taken, the class name/overload may be wrong, or it's been inlined. Add logging to confirm the hook attached (print once on attach), then confirm the method is actually called (switch to a method that must be called to verify the hook mechanism itself works).
**Q4**: Intermittent — works sometimes, not others?
**A4**: A race — spawn injection timing competing with class loading. Switch to suspended injection (`-f` + delay/wait for class loading in the script). Or frida-server is unstable — restart the server, switch to a stable version.

### Data Is Plaintext in Memory but Needs Precise Capture
**Q1**: I know sensitive data (keys, plaintext) is in memory at some moment, but I don't know which function handles it and want to capture it. How?
**A1**: Two paths: if you know the data's characteristics (e.g. fixed prefix/length), use `Memory.scan` to scan memory for a match; if you don't know the exact value, hook the processing function the data must pass through. Criterion: with a plaintext sample or characteristic pattern, scan directly to locate the address, then set a memory breakpoint to see who accesses it.
**Q2**: After scanning to the address, I want to know who reads/writes it?
**A2**: Use `MemoryAccessMonitor` or a hardware breakpoint to monitor reads/writes to that address, printing the call stack on trigger to locate the accessing code. This is the "reverse from data to code" play.
**Q3**: The data is zeroed immediately after use and I can't catch it?
**A3**: Seize the timing — hook the zeroing function (`memset`/Arrays.fill) and grab it just before, or hook its producer function and dump at the moment of generation. Don't wait for it to enter memory and then scan; intercept at the source.
**Q4**: It's encrypted in memory and I can't scan for plaintext?
**A4**: Move to the decryption boundary. Since it's ciphertext in memory too, decryption happens at the last moment of use. Hook the crypto decrypt function and grab the decrypted plaintext output in `onLeave`.
### Anti-debugging causes the process to be killed after attach
**Q1**: A few seconds after attaching, the process dies on its own, and the logs show it was kicked out by anti-debugging. How do I keep the debug session alive?
**A1**: Locate the anti-debugging mechanism. Common ones: `ptrace(PTRACE_TRACEME)` self-protection, checking `TracerPid` in `/proc/self/status`, and periodically detecting frida signature threads. Criterion: a non-zero TracerPid triggers exit. Hook `ptrace` so it returns success without actually calling it, and hook `fopen("/proc/self/status")` to tamper TracerPid to 0.
**Q2**: What if there's a separate watchdog thread that checks periodically?
**A2**: Hook `pthread_create`, identify the watchdog thread's entry function, and intercept its creation or make its function body spin idle. Or find the detection function and directly `Interceptor.replace` it with an empty implementation.
**Q3**: The native-layer `ptrace` detection runs during so initialization (JNI_OnLoad), so hooking is too late?
**A3**: Hook before the so loads. Hook `dlopen`/`android_dlopen_ext` and insert your hook after the target so finishes loading but before `JNI_OnLoad` executes. Or hook the linker's `call_constructors`. Timing is key.
**Q4**: Can't bypass it at all, the anti-debugging is too stubborn?
**A4**: Switch to a path that doesn't rely on attach: statically patch out the anti-debugging smali/machine code and repackage, or use an emulator/unidbg to escape the real-device anti-debugging environment, or grab data via network-side MITM. Change the dimension instead of fighting head-on.

### Want to batch-automate App operations (farming APIs)
**Q1**: The signing logic is fully analyzed and I want to batch-hit APIs/automate, but clicking by hand each time is too slow. How do I scale it?
**A1**: Split into two layers: expose the signing capability via frida RPC (covered in an earlier item), and organize batch requests with an external script (Python). The App only computes signatures; the script sends requests. Criterion: get one successful run using pure HTTP + RPC signing, decoupled from the UICI.
**Q2**: What if there's device fingerprinting/risk control bound to a single device?
**A2**: Hook the fingerprint collection points (IMEI, Android ID, MAC, device model) and forge them all into one consistent set, or run multiple instances with multiple fingerprint sets. Analyze specifically what dimensions the risk control collects, and make each one controllable.
**Q3**: What if the server has rate limiting/behavioral risk control?
**A3**: This shifts to the business risk-control adversarial dimension: pace requests to look human, rotate IPs (proxy pool), rotate device fingerprints and tokens. Don't hammer at high frequency with the same fingerprint.
**Q4**: Does the App crash or mix up identities under RPC concurrency?
**A4**: A single App instance isn't thread-safe and easily mixes identities. Switch to multi-instance isolation (one context per instance), or serialize RPC calls with a lock. Or extract the so and compute signatures statelessly and concurrently with unidbg.

### Captured an encrypted body but want to tamper and replay
**Q1**: I captured the request but the body is encrypted. I want to tamper with parameters and replay to test IDOR/price manipulation, but can't modify the encryption. What do I do?
**A1**: Don't modify at the network layer; modify before encryption. Hook the encryption function's `onEnter` to get the plaintext payload, tamper with parameters there, and let the App re-encrypt and send your modified plaintext. Criterion: the captured ciphertext changes and the server accepts it = tampering succeeded.
**Q2**: What if I want to modify the response (e.g. change the server's "no permission" into "has permission")?
**A2**: Hook the decryption function's `onLeave`, get the decrypted plaintext response, tamper with it, and return it to the business logic. This is a common point for client-side IDOR testing. But note this only affects local display; real IDOR depends on the server.
**Q3**: The encryption carries a timestamp/nonce for anti-replay, and replay fails?
**A3**: Use RPC to re-sign in real time rather than replaying old packets. Compute sign + timestamp fresh for each request. Anti-replay requires you to have the signing capability (see the RPC item), not simple replay.
**Q4**: I modified the plaintext but a body integrity HMAC check doesn't match?
**A4**: The HMAC is also computed client-side; hook its input to use the modified body so it computes a matching new HMAC. As long as the key/algorithm is on the client, every check can be recomputed along the way.

### Signature/integrity check detects tampering
**Q1**: After repackaging (patching smali), the App reports "app has been tampered with" and exits — the signature check triggers. How do I pass it?
**A1**: Locate the check point: the App verifies its own signature (`PackageManager.getPackageInfo` to get signatures and compare hashes). Hook `getPackageInfo`/`GET_SIGNATURES` to return the original signature info. Criterion: no more tampering report after hooking.
**Q2**: What if the check reads the APK file in the native layer and computes a hash?
**A2**: Move to native. In the so, `fopen` the APK itself and compute CRC/hash to compare. Hook the file read to return the original content, or hook the comparison function to return equal. Or simply don't repackage — use frida runtime patching instead (no file change means no file integrity check triggered).
**Q3**: What if there's SafetyNet/Play Integrity remote attestation?
**A3**: This is a server-side check; local hooking treats the symptom, not the cause. Pivot: use an environment that can pass attestation (hardware-level is hard to bypass), or attack the verification logic itself (how the server uses this attestation result), or accept degraded functionality. Hardware attestation is an orthogonal, strong defense.
**Q4**: What if multiple checks (signature + CRC + SafetyNet) stack up?
**A4**: Prefer the path that triggers no checks: pure frida runtime injection rather than repackaging, avoiding file integrity and signature checks at the root. Not changing files when you can avoid it is the best strategy for bypassing all static integrity checks.

### Hook differences in a jailbroken iOS environment
**Q1**: The target is an iOS App, analyzed on a jailbroken device. What decision differences are there versus Android, and what do I do first?
**A1**: iOS logic lives mainly in Objective-C/Swift Mach-O. First decrypt it (App Store packages are encrypted): use frida-ios-dump/dumpdecrypted to dump the shell and get the plaintext executable. Criterion: class-dump can list classes and methods, meaning the dump succeeded.
**Q2**: How do I hook OC methods?
**A2**: Use frida's `ObjC.classes['ClassName']['- methodName:'].implementation` to hook, or `ObjC.chooseSync` to grab instances. The OC runtime is reflective, making it easier to hook than Android. Use `frida-trace -m '-[Class method]'` to cast a wide net.
**Q3**: Can't hook Swift methods (no OC runtime)?
**A3**: Pure Swift methods without OC bridging require native hooking by symbol/offset (`Interceptor.attach` + `Module.findExportByName`). Or hook the OC/Foundation boundary they call. Swift names are mangled; use a demangler to restore them.
**Q4**: SSL pinning / jailbreak detection?
**A4**: Same idea as Android but different tools: jailbreak detection hooks `fork`/`stat` (checking /Applications/Cydia.app)/`dyld` to find injected libraries; pinning uses SSL Kill Switch or frida unpinning. The detection principles are the same, just with iOS APIs.
**Q5**: What about non-jailbroken devices?
**A5**: Switch to re-sign injection: re-sign and package with frida-gadget (requires a developer certificate), or use objection patchipa. Without jailbreak, use the gadget-embedded approach, trading convenience for feasibility.

### Hook location is right but got inlined/optimized away
**Q1**: I want to hook a small function but it never triggers; I suspect the compiler inlined it. How do I confirm and deal with it?
**A1**: Small native functions are often inlined, with the call site expanded directly, leaving no standalone function entry to attach. Criterion: no call to the function visible in IDA, or the function is very small. Response: hook its caller at the position where it's expanded, or use Stalker instruction-level tracing to find the corresponding instruction segment.
**Q2**: Java-layer methods optimized by ART (AOT-compiled to machine code) hook unreliably?
**A2**: frida Java hooks rely on the interpreter/JIT entry, and AOT methods may bypass it. Use the relevant `frida --runtime` settings, or force deoptimization. Newer objection/frida handle AOT. You can also hook a higher-level entry that isn't optimized.
**Q3**: Want to hook but the function has no stable entry address?
**A3**: Use Stalker to do instruction tracing over the whole module/thread, locate the target code segment's execution, and observe register changes at the instruction level. Stalker doesn't need function boundaries, making it suitable for code inlined/obfuscated to have no clear entry.
**Q4**: Stalker is too slow and drowns in data?
**A4**: Limit the scope — follow only a specific thread, trace only within the time window of the triggering operation, and use `Stalker.exclude` to exclude irrelevant modules. Or first roughly locate the module, then trace locally in detail.

### Multi-process App, injected into the wrong process
**Q1**: The hook doesn't respond; I find the App is multi-process (e.g. :push, :remote separate processes), and I injected into the main process but the logic is in a child process. What do I do?
**A1**: First enumerate processes: `frida-ps -Ua` to see all processes of the App. Criterion: the process hosting the target functionality may not be the main process (push, payment are often separate processes). Find the process hosting the target class, then attach.
**Q2**: The child process is dynamically forked and hasn't started yet — how do I attach?
**A2**: Use frida's child gating (`enable_child_gating`) to pause and inject when a child process is forked/spawned. Or hook `Process.fork`/`Runtime.exec` to catch child process creation. This catches newly born child processes.
**Q3**: Not sure which process the logic is in?
**A3**: Inject a probe script into every process (`Java.enumerateLoadedClasses` grep the target class name); whichever process can enumerate the target class is where the logic is. Go through the process list one by one.
**Q4**: Is inter-process communication (AIDL/Binder) the key?
**A4**: Switch to the IPC dimension — hook Binder transactions (`transact`/`onTransact`) to see data passed across processes, or hook the `Messenger`/`ContentProvider` boundary. Logic may be spread across multi-process collaboration; capturing the IPC data flow is most direct.

### Time/environment dependence makes behavior non-reproducible
**Q1**: A bug/feature only triggers under specific conditions (specific time, region, version), and I want to reproduce it stably for analysis. What do I do?
**A1**: Hook the environment collection points and forge them uniformly. For time dependence hook `System.currentTimeMillis`/`Date`; for region hook `Locale`/`TelephonyManager`'s country code; for version checks hook the version-reading function. Turn environment variables into constants you control.
**Q2**: Depends on a server-delivered switch (feature flag)?
**A2**: Hook the config parsing point and change the server-returned switch field to the desired value. Find the method that reads that flag and tamper with it on return. This force-enables grayed-out features locally.
**Q3**: Depends on A/B grouping and your device isn't in the experiment group?
**A3**: Hook the grouping decision logic or the group ID generation (often based on a device ID hash) and forge it into the target group's value. Or directly hook the "is in experiment group" decision function to return true.
**Q4**: Everything is server-controlled and client-side hooking is ineffective?
**A4**: Switch to the server perspective — if the client can't be changed, directly construct requests with the target parameters and hit the server API, bypassing client-side gray release. Gray release is often just client-side display control; the API itself can be hit directly.

### frida detects the App uses dual-process mutual watchdog
**Q1**: The App has a watchdog process; when you kill the main process or injection causes it to crash, the watchdog immediately pulls it back up and all state is lost. How do I analyze stably?
**A1**: First identify the watchdog mechanism: dual processes monitoring each other, `JobScheduler`/`AlarmManager` periodic revival, native `fork` watchdog. Criterion: the process is immediately reborn after being killed. Response: freeze/inject both processes simultaneously, or first hook the revival logic to disable it.
**Q2**: The watchdog also detects debugging and exits in tandem?
**A2**: Use child gating to take over both parent and child processes at once, injecting the anti-detection script uniformly. Treat the two processes as one whole; don't focus on just one.
**Q3**: Revival is too fast to catch the timing?
**A3**: First hook the watchdog/revival trigger points (`AlarmManager.set`, `startService`, native fork) to disable the watchdog, break the rebirth chain, then analyze the main process at leisure. Dismantle the watchdog first, then analyze.
**Q4**: The watchdog is at the system level (account sync, accessibility) and hard to disable?
**A4**: Switch to environment isolation — cut the network/freeze specific components in a controlled emulator, or take over at the Xposed/LSPosed module level, suppressing revival behavior from the framework layer rather than fighting inside the process.
### Determining whether captured data points to a client-side or server-side vulnerability
**Q1**: Via hooking I found the client has a local "is VIP" check that can be modified, and modifying it locally unlocks the feature. Does this count as a vulnerability, and how do I determine the next step?
**A1**: The key criterion: after modifying the client, does the feature actually take effect and does the server honor it? If a local hook unlocks the UI but the server still rejects requests for restricted data, it's a pure client-side display bypass with low value. If the server also allows it, it's a real privilege escalation with high value. You must send actual requests to verify the server's stance.
**Q2**: How do I distinguish "client-side fake unlock" from a "real server-side vulnerability"?
**A2**: Run a controlled experiment: after hooking to unlock, trigger a restricted operation and capture traffic to see the server's response. If the server returns real restricted data, the server trusted the client (vulnerability); if the server returns a rejection, it's only a local bypass. Always take the server's response as authoritative.
**Q3**: I found the server also trusts the client-supplied "vip=true"?
**A3**: Pivot to server-side privilege escalation testing — this means the server delegated authorization decisions to the client, a classic client-trust vulnerability. Directly craft requests that modify this field, and batch-test whether every endpoint's server-side authorization is this lax.
**Q4**: Want to expand the impact?
**A4**: Pivot laterally from this trust flaw: what other fields does the client send that "should be decided server-side" (price, user ID, permission bits)? Test each one to see whether the server validates it. The value of client-side reverse engineering is exposing server-side endpoints and parameters for deeper server-side digging.

### Key is hardcoded but plaintext can't be obtained
**Q1**: I suspect the encryption key is hardcoded in the App, but static search can't find it and the string is assembled at runtime. How do I get the real key?
**A1**: Don't statically reverse the assembly logic; capture it dynamically at the point of use. Hook the `SecretKeySpec` constructor and `Cipher.init`; when the key is passed as an argument, dump it directly. Criterion: hooking the key's byte array means you've got the plaintext key.
**Q2**: The key is generated in the native layer and never enters Java?
**A2**: Pivot to native. Hook the key-setting functions of the native crypto library (`libcrypto`/in-house) such as `AES_set_encrypt_key`, `EVP_EncryptInit`, and read the key from the arguments. Or dump the key buffer at the entry of the encryption function.
**Q3**: The key uses white-box cryptography (white-box AES) with no standalone key?
**A3**: White-box folds the key into lookup tables, so there's no extractable key. Pivot to black-box — give up on extracting the key and directly RPC-call its encrypt/decrypt functions as an oracle. Having encrypt/decrypt capability is enough; you don't need to own the key.
**Q4**: The key is stored in the hardware keystore (TEE)?
**A4**: Keys in the TEE can't be exported. Again pivot to the RPC/oracle approach — have the App use the keystore key to encrypt/decrypt for you. Or analyze whether the business truly depends on this key's confidentiality, and attack its usage logic rather than the key itself.

### Reverse engineering reveals a custom protocol (non-HTTP)
**Q1**: Traffic capture shows the App and backend don't use HTTP but a custom binary protocol over TCP, which capture tools can't parse. How do I analyze it?
**A1**: Hook at the socket boundary. Hook `SocketOutputStream.write`/`InputStream.read` (Java) or `send`/`recv` (native) and dump the raw bytes sent and received. Criterion: once you have the plaintext byte stream, analyze the protocol structure (length header, type, payload).
**Q2**: The payload is also encrypted/serialized (protobuf, etc.)?
**A2**: Hook further upstream — capture at the business object layer before serialization/encryption. Hook the object before protobuf's `toByteArray`, or the plaintext before encryption. The socket layer is the outermost layer; the truly readable data is at the business layer.
**Q3**: The protocol has a handshake/heartbeat that's hard to replay offline?
**A3**: Use RPC to keep a live connection inside the App and send your crafted packets over its connection. Or restore the protocol and implement the full handshake in a script. For custom protocols, borrowing a connection via RPC is often the least effort.
**Q4**: Can't decode the binary format at all?
**A4**: Pivot to differential analysis — fix all other conditions, change only one operation, compare byte-stream differences, and infer field meanings one by one. Combine with hooking the serialization point to see the mapping from field names to bytes. Black-box differential analysis is faster than brute-forcing the protocol format.

### Whether to use frida or Xposed/LSPosed
**Q1**: In an analysis task, when should I use frida and when should I switch to Xposed/LSPosed? How do I choose?
**A1**: The criterion depends on the scenario. For fast iterative debugging, native hooking, and ad-hoc exploration, choose frida (script changes take effect immediately, no restart needed). For persistence, auto-start on boot, framework-level stable takeover, and long-term residency, choose Xposed/LSPosed. Use frida during red-team reconnaissance, and Xposed for weaponized exploitation/long-term persistence.
**Q2**: frida is detected too aggressively and I want something stealthier?
**A2**: Pivot to LSPosed (based on Zygisk, in-process hooking, no standalone server/port signature), which is relatively stealthy, or Xposed modules. Or modify frida to strip its signatures. Tool selection itself is an anti-detection pivot.
**Q3**: Both are detected?
**A3**: Pivot to static instrumentation — directly modify smali/dex and repackage to achieve the hook effect, with no injection-framework signature at runtime. Trade flexibility for zero runtime signature. Or use VirtualApp/sandbox containers to load the target App and hook it in a controlled environment.
**Q4**: Want both flexibility and stealth?
**A4**: Repackage frida-gadget into the App as a library, with no standalone process; or use a custom hook framework. Choose a point on the "flexibility-stealth" axis according to detection intensity; there's no universal solution, adjust to the level of adversarial pressure.

### Key App operations require human verification/slider
**Q1**: During automation I hit a slider/behavioral CAPTCHA that hooking can't get past, stuck at human verification. How do I pivot?
**A1**: First analyze how the CAPTCHA is integrated: is it an SDK (Geetest/Tencent Captcha type) or in-house? The criterion is where the verification token in the request comes from. If it's a standard SDK, try hooking its result callback to directly return "verification passed" and see whether the server only trusts this token.
**Q2**: Hooking the callback passes, but the server re-validates the token's validity?
**A2**: This means verification is strongly bound to the server and local hooking is ineffective. Pivot: analyze whether the verification SDK's request generation can be reused via RPC (have the App actually pass verification once to get a token), or reduce automation's dependence on that operation.
**Q3**: Can't bypass the CAPTCHA at all?
**A3**: Pivot the attack surface — bypass the endpoint that requires verification and find a same-function endpoint that doesn't (sometimes other clients/older API versions have no verification). Or verification is only on key operations, so change the automation target to steps that need no verification.
**Q4**: I just want to analyze, not mass-request?
**A4**: Then you don't need to bypass it; manually pass verification and use frida to observe the subsequent logic. Distinguish goals: for analysis, manually pass the CAPTCHA + hook observation; only for batch operations do you need to bypass verification. Don't mistake an analysis problem for an adversarial one.

### All offsets break after a version update
**Q1**: My previously written native hook scripts (based on so offsets) all break after an App update, and recalculating offsets every update is tedious. What should I do?
**A1**: Replace hardcoded offsets with dynamic signature-based location. Use byte patterns with `Memory.scan` to search for function signatures, or locate by exported symbols, or cross-reference by string references to find function entries. Criterion: still locatable after a version change without modifying the script = signature matching succeeded.
**Q2**: The function has no symbol, and signatures change with versions too?
**A2**: Use relative location — start from a stable anchor (constant string, syscall, stable exported function) and derive the target by call relationships or relative offsets. The more stable the anchor, the more update-resistant the script.
**Q3**: Want to completely eliminate offset dependence?
**A3**: Move up to layers with symbols/stable APIs as much as possible. Java-layer method names are more stable than native offsets; system APIs (libc, JNI) are more stable than business so files. Hooking at a stable layer survives business updates.
**Q4**: Must hook a volatile native function?
**A4**: Pivot to automated location — write scripts that automatically produce offsets from static analysis (IDA/Ghidra scripts finding functions by signature) and feed them to frida, turning "manual calculation each time" into "automatic calculation each time." Engineer your way against version iteration.

### Only a production environment, afraid to test recklessly
**Q1**: The target App only has a production environment, and direct automation/repackaging risks triggering risk controls, getting accounts banned, or affecting real data. How do I proceed cautiously?
**A1**: Do read-only observation first before acting. In the first phase, purely hook and observe (read parameters, watch logic) without sending anomalous requests, to build understanding. Criterion: the observation phase generates no anomalous traffic, mapping out the mechanism at zero risk.
**Q2**: Must send requests to verify the vulnerability?
**A2**: First verify with a test account, small amounts, and rollback-able operations; don't hit high-risk operations with the main account. Control the blast radius: first prove the vulnerability exists (a single small sample), then assess whether to expand. Red teams must also control collateral damage.
**Q3**: Worried the hooking behavior itself gets flagged by risk controls?
**A3**: Humanize + low frequency + isolated environment. Use a separate device/account, mimic normal usage rhythm, and avoid exposing machine signatures. Risk-control adversarial play is a constraint throughout, not something to consider only at the end.
**Q4**: The environment is really too sensitive?
**A4**: Pivot to an offline/mirrored environment — extract the key so and run it offline with unidbg, or set up a local mock server to reproduce the protocol, or request a test environment. Move destructive verification into a sandbox that doesn't affect production.

### How to systematically pivot when analysis hits a dead end
**Q1**: A client-side analysis has been stuck for a long time; I've hooked everything hookable and still can't get what I want. How do I systematically decide where to pivot instead of trying randomly?
**A1**: Go back to the "which layer is the logic in" coordinate system: Java layer → native so → Dart/Unity/JS → server. Wherever you're currently stuck, look in the adjacent layer. Criterion: if at the Java boundary you see data go into native and never come out, the answer is in native; if native is also just forwarding, the answer is on the server. Eliminate layer by layer.
**Q2**: Checked all the layers and still stuck?
**A2**: Change the observation dimension: from "modifying code logic" to "observing data flow" (hook the three major boundaries: crypto/socket/file IO), from "static restoration" to "dynamic black-box RPC", from "client" to "direct server endpoint connection". Among these three orthogonal dimensions, one will always break through.
**Q3**: Suspect the direction was wrong from the start?
**A3**: Re-examine the essence of the goal. Want the data? → Capture the data boundary without understanding the code. Want to bypass validation? → Find the validation point without understanding the algorithm. Want signing capability? → RPC without reversing the algorithm. Many dead ends come from mistaking a "red-team goal" for a "full reverse-engineering goal."
**Q4**: Time cost too high, should I cut losses?
**A4**: Evaluate the marginal return of this path. If the goal can be reached with less effort from another attack surface (web side, mini-program, open API, older App version), pivot to that attack surface. Client-side reverse engineering is a means, not an end; take whichever path is shortest to the goal.
**Q5**: Completely out of ideas?
**A5**: Go back to reconnaissance — redo information gathering; there are often clues missed the first time (unanalyzed so files, hidden Activities, debug endpoints, test addresses in comments, other endpoints). When stuck, supplementing reconnaissance is often more effective than adding more hooks in place.
