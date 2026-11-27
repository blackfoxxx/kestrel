# Web · Identifying Deserialization Vulnerabilities and Constructing Chains

### Determining Whether an Input Parameter Is Actually a Deserialization Entry Point
**Q1**: Facing a controllable parameter on target X, stuffed with an unreadable blob of binary/base64, how do I tell whether it's a deserialization entry point rather than encrypted data?
**A1**: Start with encoding stripping and magic-number comparison — this is the first-principles action for the determination. After base64 decoding, look at the first few bytes: `AC ED 00 05` (base64 prefix `rO0`) is a Java native serialization stream; a leading `{` is JSON (possibly fastjson/jackson); PHP's `O:number:"ClassName"` is PHP serialization; `\x80\x04`/`\x80\x03` is Python pickle; around `04 08` is Ruby Marshal. The criterion is structural regularity rather than random entropy — encrypted data is usually high-entropy with no fixed header.
**Q2**: What if it decodes to gzip-compressed-then-base64 multi-layer, and after stripping it's still gibberish?
**A2**: Multiple encoding is the norm; strip layer by layer "outside-in": base64→gzip/zlib→possibly another base64 layer. Write a loop that auto-detects each layer's characteristic bytes. Stop when a class name/magic number appears. If after stripping to the bottom it's still pure high-entropy binary and the length is a multiple of 16, lean toward symmetric encryption (e.g. Shiro rememberMe) — in that case the entry point is "after decryption" rather than at the current layer.
**Q3**: None of the criteria are satisfied, and it looks like a homegrown binary format — what then?
**A3**: Switch to side-channel criteria: flip one byte and watch the server error. Deserialization points often leak `ObjectInputStream`, `unserialize()`, `pickle.loads`, `readObject` and similar stack frames or class names in exceptions — this is faster than blindly guessing the format.
**Q4**: What if this path dead-ends — any byte change yields a stable 400 with no stack info?
**A4**: Switch to an orthogonal dimension: stop obsessing over this parameter and go back to site-wide traffic mapping. Deserialization points often live in Cookies, rememberMe, ViewState, RPC ports (Java RMI 1099/T3 7001/Hessian), and message-queue deserialization — switching the entry surface is more efficient than grinding on a single parameter.
**Q5**: How do I quickly confirm "it will be deserialized" rather than merely stored?
**A5**: Send a payload that is structurally valid but has an anomalous field (e.g. a valid Java stream but a nonexistent class); if it returns a semantic error like `ClassNotFoundException`, the server really is reconstructing objects — the determination holds.

### Confirming the Language/Framework Stack to Pick the Right Arsenal
**Q1**: Once I've confirmed a deserialization point, should I spend effort determining the language first?
**A1**: You must determine it first, because gadget libraries are strongly language-bound — getting the language wrong equals zero. Besides magic numbers, use circumstantial evidence: response headers `X-Powered-By`, `Server`, Set-Cookie names (`JSESSIONID`=Java, `PHPSESSID`=PHP, `ASP.NET_SessionId`=.NET), error page style, URL suffixes (`.jsp/.do/.action` vs `.php` vs `.aspx`).
**Q2**: Java is confirmed — do I still need to sub-classify the framework?
**A2**: Yes. Under Java, "native serialization / fastjson / jackson / Shiro / WebLogic T3 / Dubbo Hessian" are played completely differently. Look at the serialization stream itself: `rO0`=native; JSON+`@type`=fastjson; JSON+`$type`=Json.NET (actually .NET); Cookie name `rememberMe`=Shiro.
**Q3**: Determined it's PHP but unsure whether it's native unserialize or phar?
**A3**: Check whether there's an explicit deserialization parameter. If there's no controllable unserialize entry but there are file-operation functions (file_exists/fopen/getimagesize), switch to the phar deserialization dimension — trigger via `phar://`.
**Q4**: Language criteria contradict each other (header says nginx but the stream is Java) — what then?
**A4**: Take "the data stream's magic number" as the highest-priority criterion; HTTP headers can be tampered with by reverse proxies/CDNs. nginx is only the front end; the backend can still be a Java application server.
**Q5**: Can't determine the language at all, black-box with no fingerprint whatsoever?
**A5**: Switch to DNSLog blind probing: send one probe per language that "only triggers a DNS request without depending on a gadget" (Java URLDNS, PHP DNS via SoapClient/phar, os-triggered in Python); whichever one calls back locks in the language — use probing to infer the fingerprint.

### No-Echo Blind Spot After Confirming Java Native Serialization
**Q1**: Confirmed Java native deserialization, but the page shows no change after firing — how do I confirm whether it's exploitable?
**A1**: First use the URLDNS chain, which doesn't depend on third-party libraries, to verify "the stream is deserialized and can reach the network." It uses only JDK built-in classes and triggers one DNS resolution. Receiving the DNSLog proves: the entry is live, controllable, and the target can reach the network — this is the cleanest determination probe, introducing no gadget variables.
**Q2**: URLDNS received the DNS, but switching to a CommonsCollections command-execution chain gets no reaction?
**A2**: This means "the entry works but gadget dependencies are missing." URLDNS success only proves deserialization itself works, not that the classpath has usable chains like CC/Spring. Switch to dependency probing: blind-fire each ysoserial chain one by one, or probe the classpath first (see dependency-probing chain).
**Q3**: DNSLog never comes back — is it no vulnerability or no network egress?
**A3**: The two possibilities must be judged separately. First confirm the DNSLog platform itself works (self-test), then judge whether the target is network-isolated. Switch to in-band criteria: if some gadget throws a different exception due to a missing class, use response differences (error type/response time) as a boolean criterion, independent of network egress.
**Q4**: Completely no egress, no echo, no error difference — the blind spot is too deep, what then?
**A4**: Switch to a timing side channel: construct a chain that causes measurable delay (e.g. triggering large objects/recursion/sleep-like behavior), and use response time as a 1-bit criterion to confirm execution. After confirming execution, switch to memory shells/reverse connections to establish real echo.
**Q5**: The timing side channel is also unstable?
**A5**: Switch to an orthogonal entry. The same target may have multiple deserialization surfaces (RMI/JMX/T3 ports, other HTTP parameters); abandon the current blind spot and hit the surface with echo potential.

### Blind-Firing Strategy for the Full ysoserial Chain Set
**Q1**: To blind-fire ysoserial, in what order should I fire the dozens of chains to be efficient?
**A1**: Order by "dependency prevalence × harmless-probe-first." First URLDNS/JRMPClient to verify the path, then fire the most common dependency chains: the CommonsCollections series (1-7, covering different CC versions), CommonsBeanutils, the Spring series. For each, first do a harmless verification with DNS/delay to confirm which one triggers, then switch that chain to command execution — avoid firing RCE right away and alerting defenses.
**Q2**: CC1 doesn't work but CC6 does — what does that indicate?
**A2**: It indicates the target JDK is higher or the CC version is newer. CC1 depends on `AnnotationInvocationHandler`, which was reworked and rendered ineffective in higher JDK versions; CC6 uses `TiedMapEntry` to bypass that restriction and doesn't care about JDK version. Hitting CC6/CC5 usually points to a "high-version JDK + commons-collections 3.1+" environment — use it from then on.
**Q3**: All CC chains fail, but deserialization is confirmed?
**A3**: Switch to non-CC dependencies: CommonsBeanutils (often on the classpath with Shiro/other frameworks), C3P0, Rome, Hibernate, Groovy, Clojure. Probe each. The hit surface often depends on business dependencies rather than common libraries.
**Q4**: The ysoserial-generated stream returns `invalid stream header` or is blocked by a filter?
**A4**: The former is mostly an encoding-layer mismatch (should have gzipped/base64'd but didn't) — align the outer wrapping and resend. The latter is JEP290/custom ObjectInputFilter interception — switch to the "filter bypass" dimension (see related chain).
**Q5**: All chains fail — should I give up on the Java native path?
**A5**: First self-check the tool and JDK: ysoserial must be compiled/generated with a JDK close to the target's (streams generated by a higher-version JDK may carry classes the target doesn't recognize). Regenerate with a lower-version JDK and retry. If still failing, switch to other protocol vulnerabilities on that port (e.g. T3/IIOP-specific plays) or change the entry.

### Blind Probing of classpath Dependencies — Not Knowing Which Gadgets Exist
**Q1**: Blind-firing is too time-consuming — can I first probe which libraries are actually on the classpath and then pick chains precisely?
**A1**: Yes; the idea is "use class existence to cause an observable difference." Construct a serialization stream whose success depends on whether a specific gadget class is present. Class present→behavior A, absent→`ClassNotFoundException`. Probe class by class using error/delay/DNS differences, assemble the dependency fingerprint, then strike precisely.
**Q2**: Errors are all swallowed by a unified error page, so I can't see ClassNotFoundException?
**A2**: Switch to a DNS-difference probe: design a construct that "only reaches the DNS-triggering branch when the target class exists." DNS received=class exists, not received=doesn't exist. Replace the in-band criterion with an out-of-band one.
**Q3**: Egress is also blocked — no difference signal in-band or out-of-band?
**A3**: Switch to a timing criterion: make the "class exists" path measurably slower than the "doesn't exist" path. Sample multiple times and take the median to resist jitter.
**Q4**: Probing cost is too high and there are too many libraries to probe them all?
**A4**: Change strategy: don't exhaustively enumerate; first assume high-frequency dependencies based on the target's tech stack (e.g. Shiro surely has CommonsBeanutils, Spring apps very likely have spring-core), and do targeted verification of 3-5 high-value hypotheses — use it once hit, don't pursue complete mapping.
**Q5**: After probing, find there's no known usable gadget at all?
**A5**: Switch to orthogonal dimensions that "work even without a gadget": URLDNS for SSRF, constructing large objects for DoS, or exploiting the file/property side effects of deserialization itself. Or switch to JNDI-injection-type vulnerabilities (if a JNDI lookup surface exists), bypassing the dependency on local gadgets.

### JEP290 / ObjectInputFilter Interception
**Q1**: On a high-version JDK target, the stream is blocked by `filter status: REJECTED` — is there still hope?
**A1**: Yes, but it depends on whether the filter is a blacklist or a whitelist. Determine the type first: probe with different gadgets' top-level classes; if only a few classes are rejected and others pass, it's a blacklist — find an equivalent chain not on the list; if almost all non-whitelisted classes are rejected, it's a whitelist, which is much harder.
**Q2**: It's a blacklist — how do I find a bypass chain?
**A2**: Switch to a gadget with a different "top-level entry class" but equivalent effect. Many filters only block well-known class names like `InvokerTransformer`/`TemplatesImpl`; switch to CommonsBeanutils, Rome, or a chain going through a different trigger path — a different top-level class name is enough to bypass.
**Q3**: It's a whitelist — almost impossible to break?
**A3**: Switch to "exploitable classes within the protocol-layer/application-layer's own whitelist." Some middleware whitelists still retain business-essential but abusable classes (e.g. a specific RPC's parser class), or go for double deserialization — the outer layer uses a whitelist-allowed container class, and the inner layer triggers another deserialization to bypass the outer filter.
**Q4**: How is double deserialization implemented?
**A4**: Find a class that is whitelist-allowed but internally calls deserialization again on some byte array (e.g. certain Hessian/custom readObject nesting). The outer layer passes the filter; the inner deserialization may not be constrained by the same filter. This is the classic orthogonal surface for bypassing filters.
**Q5**: All fail — the filter is a strict global whitelist?
**A5**: Abandon this deserialization point and switch to other attack surfaces on the target. A strict whitelist filter is strong defense; red teams should invest time in softer entries (other services, logic flaws) rather than grinding away.

### PHP unserialize + POP Chain Construction
**Q1**: A PHP target has a controllable `unserialize`, but I don't know which classes are usable — how do I start constructing a POP chain?
**A1**: First map out the available classes and magic methods. What deserialization can auto-trigger is `__wakeup`, `__destruct`; afterward it relies on `__toString` (object treated as string), `__get/__set`, `__call` to chain together. The criterion is: starting from a "deserialization-executes" magic method, find a property-call path that can advance to a dangerous sink (system/eval/file_put_contents/call_user_func).
**Q2**: There's source code but too many classes — how do I quickly locate the chain head and tail?
**A2**: Search bidirectionally. Chain tail: grep dangerous functions (system/exec/eval/include/file_put_contents/unserialize) and trace back who calls them; chain head: grep `__destruct`/`__wakeup`. In the middle, use `__toString`/`__call` etc. to connect head and tail. For tooling, use phpggc to directly generate ready-made POP chains for common frameworks (Laravel/Symfony/ThinkPHP, etc.).
**Q3**: No source code, pure black-box PHP deserialization?
**A3**: Switch to blind-firing known framework chains: determine the framework version from the fingerprint, and blind-fire the corresponding version chain with phpggc. The criterion is response difference. Under black-box, building your own POP is nearly infeasible — rely on public chain libraries.
**Q4**: `__wakeup` blocks my exploit (validating/resetting properties) — what then?
**A4**: Classic bypass: when the object property count annotated in the serialized string is **greater** than the actual count, older PHP versions (<5.6.25/<7.0.10) skip `__wakeup`. Change the N in `O:4:"Xxxx":N` to be greater than the real property count to bypass. This hole is fixed in higher versions — go to the next item.
**Q5**: Can't bypass __wakeup in higher versions, or there's no usable __destruct at all?
**A5**: Switch to the phar dimension or find a trigger point other than `__destruct`. Or exploit string escape/property injection (see string-escape chain). If all roads are blocked, switch to whether this parameter can do something else (SQLi/file inclusion) — don't get stuck on deserialization.
### PHP phar Deserialization (No Explicit unserialize)
**Q1**: The PHP target has no controllable unserialize, but it does have file operation functions — can we still hit deserialization?
**A1**: Yes, via phar. When the `phar://` wrapper is processed by file-type functions (file_exists/is_dir/fopen/getimagesize/file_get_contents, etc.), it automatically deserializes the object in the phar file's meta-data, triggering the POP chain. Criterion: does the target have "a controllable file path + the ability to upload or write a file with arbitrary content".
**Q2**: How do we get a malicious phar into the target?
**A2**: You need a file upload point (even if the extension is restricted). A phar can be disguised as any extension (rename to .jpg/.gif), because triggering relies on `phar://` protocol parsing, not the file extension. After uploading, reference it with a file function as `phar://path/to/file.jpg`.
**Q3**: The upload has image format validation (getimagesize check)?
**A3**: When building the phar, prepend a valid image magic number (e.g. GIF89a) before the file header, making a "image + phar" polyglot file. getimagesize sees the header as a valid image, while the phar parser can still read the phar structure after it.
**Q4**: On a PHP 8+ target, does phar still work?
**A4**: PHP 8 tightened phar deserialization triggering (some functions no longer automatically deserialize meta-data). The criterion gets stricter: prioritize functions that still trigger. If all are blocked, pivot to other deserialization surfaces or give up on phar.
**Q5**: No file function accepts a controllable path — is phar completely without a trigger point?
**A5**: Pivot to orthogonal surfaces: find an explicit unserialize, or whether phar can be used in SSRF, or switch the whole attack chain (if the upload itself can directly land a webshell, no need to go through phar).

### PHP Character Escape (Deserialization String Injection)
**Q1**: The target does string replacement on data before unserialize (e.g. length changes after filtering) — can this be exploited?
**A1**: Yes, this is deserialization character escape. When replacement causes a string to "grow longer or shorter", it disrupts the length annotations of the serialization format, letting the attacker controllably "eat" or "inject" subsequent object properties. Criterion: does a "str_replace etc. before deserialization that changes the byte count" exist.
**Q2**: How is length-growing escape (characters increase after filtering) exploited?
**A2**: Every extra byte lets you "push out" 1 byte for controllable injection. Use enough replaceable characters to fill the extra space with a forged property/object serialization fragment, thereby injecting property values that shouldn't be under my control.
**Q3**: What about length-shrinking escape (characters decrease after filtering)?
**A3**: Shrinking "sucks" the following legitimate data into some string property. When constructing, place the property serialization fragment you want to inject after the swallowed region, so that after the length misalignment my fragment is parsed as an independent property.
**Q4**: Can't calculate the offset, construction always fails to deserialize?
**A4**: Pivot to local reproduction: replicate the target's filtering logic in local PHP, adjust the offset byte by byte until `unserialize` returns the expected object. The deserialization format is extremely sensitive to length, so you must align precisely locally — don't blind-test on the target.
**Q5**: The target's filtering doesn't change length (equal-length replacement)?
**A5**: Equal-length replacement produces no escape; this path is dead. Pivot to a standard POP chain/phar, or find another deserialization entry that doesn't pass through that filter.

### Python pickle Identification and Exploitation
**Q1**: Seeing `\x80\x04`/something like pickle in base64 — how to confirm and exploit?
**A1**: pickle is extremely easy to exploit, because `__reduce__` can directly return `(os.system, ('cmd',))` to achieve arbitrary execution, with almost no gadget chain needed. First confirm the target really does `pickle.loads` on controllable input (not json), then build a class with `__reduce__` for a harmless probe (DNS/delay).
**Q2**: How to verify harmlessly before going for RCE?
**A2**: First make `__reduce__` return a call that only triggers DNS or a delay, confirm execution, then swap in the command. pickle is too powerful; directly hitting RCE is risky, so probe liveness first.
**Q3**: The target uses `pickle` but with restrictions (custom `find_class` whitelist/RestrictedUnpickler)?
**A3**: Pivot to abusable classes within the whitelist. If only specific modules are allowed, look for callable objects in that module that can indirectly trigger execution/file operations. Or find classes in the whitelist that can load code a second time (e.g. some object that can eval/import is allowed).
**Q4**: It's not pickle at all, but PyYAML/jsonpickle?
**A4**: Switch criteria and tactics. PyYAML `yaml.load` (not safe_load) can execute via `!!python/object/apply:os.system`; jsonpickle deserializing `py/object` can instantiate arbitrary classes. Switch weapons based on data format characteristics.
**Q5**: Everything is safe deserialization (json/safe_load), no code execution surface?
**A5**: Pivot orthogonally: safe deserialization may still have type confusion/DoS/key-override logic flaws, but RCE is hopeless. Abandon the deserialization RCE idea and return to the target's other attack surfaces.

### .NET Deserialization Identification
**Q1**: On a .NET target, how to determine whether there's a deserialization surface and which kind?
**A1**: .NET deserialization falls into several categories with different criteria: `BinaryFormatter` (binary, `AAEAAAD` base64 signature), `Json.NET` with `$type` (improper TypeNameHandling), `ViewState` (ASP.NET `__VIEWSTATE` parameter), `LosFormatter`, `NetDataContractSerializer`. First look at the data format and parameter names to locate the type.
**Q2**: Identified Json.NET and the response contains `$type` — how to exploit?
**A2**: If the server's `TypeNameHandling` is not None, you can use `$type` to specify an arbitrary type to trigger a gadget (e.g. `ObjectDataProvider` invoking an arbitrary method). Use ysoserial.net to generate the payload for the corresponding formatter. The criterion is whether you can inject `$type` and have it parsed.
**Q3**: It's ViewState, but a machineKey is needed?
**A3**: Pivot to the machineKey dimension. ViewState deserialization exploitation requires a valid `validationKey/decryptionKey` (unless `enableViewStateMac=false`). Key sources: config file leaks, known default/weak keys, other vulnerabilities reading web.config. Once you have the key, generate with ysoserial.net's ViewState plugin.
**Q4**: Can't get the machineKey — ViewState is unusable?
**A4**: Determine whether `enableViewStateMac` is disabled (old apps/specific configs). If disabled, no key is needed. Otherwise pivot to other .NET deserialization surfaces or give up on ViewState — don't waste time brute-forcing the key (brute-forcing modern key strength is unrealistic).
**Q5**: None of the ysoserial.net formatter chains work?
**A5**: Pivot orthogonally: under .NET, gadgets depend on assemblies available at runtime. Try different formatter/gadget combinations one by one (TypeConfuseDelegate, ObjectDataProvider, WindowsIdentity, etc.). If still nothing, switch attack surface.

### Node.js Deserialization
**Q1**: On a Node target, suspecting deserialization — how to identify?
**A1**: Common dangerous Node libraries: `node-serialize` (`unserialize`), `funcster`, `serialize-to-js`. The signature is serialized data containing `_$$ND_FUNC$$_` or function strings. The exploitation point is that `node-serialize` executes immediately-invoked function expressions (IIFE) serialized into it.
**Q2**: How to construct the payload?
**A2**: Put `"_$$ND_FUNC$$_function(){...}()"` in some object property; during deserialization the function is eval'd and immediately executed due to the trailing `()`. Inside, use `require('child_process').exec` to call back. First do a harmless DNS/delay verification.
**Q3**: The target uses safe JSON.parse, no function deserialization?
**A3**: JSON.parse itself doesn't execute code, so no such surface. Pivot to prototype pollution — if the target recursively merges the deserialized object, `__proto__` injection may indirectly lead to RCE. This is the orthogonal high-value surface of Node deserialization.
**Q4**: Prototype pollution confirmed but can't find a gadget from pollution to RCE?
**A4**: Look for pollutable options in template engines/subprocess spawn (e.g. EJS/Pug compile options, child_process shell parameters). Only polluting these "config properties" can escalate to RCE. The criterion is whether the application subsequently reads the polluted prototype properties.
**Q5**: None of it holds?
**A5**: Return to the conventional: SSRF/command injection/path traversal in Node apps are often easier to land than deserialization — don't get stuck here.

### fastjson autoType Identification and Version Detection
**Q1**: A Java JSON entry with `@type`, suspecting fastjson — what do I do first?
**A1**: First determine whether it's fastjson and the approximate version, because autoType switches and bypass techniques differ vastly across versions. Use a DNS probe: submit an `@type` pointing to a class that triggers DNS (e.g. JdbcRowSetImpl/JNDI classes or a probe class), see if it calls back, and use exception echoes to infer the version range.
**Q2**: DNS called back — what does that mean?
**A2**: It means autoType at least allows that class, so an exploitation surface exists. Next confirm whether you can escalate to JNDI RCE: make `@type` point to `JdbcRowSetImpl` and set `dataSourceName` to our RMI/LDAP. JNDI injection is the main path from fastjson to RCE.
**Q3**: The target's fastjson version is higher, autoType off by default, common classes banned?
**A3**: Pivot to the bypass dimension: different versions have different bypasses (e.g. exploiting `Class` cache, exception classes, `java.lang.` prefix obfuscation, `L;` wrapping, double-write, and other historical bypasses). The criterion is the version number — pinpoint the version first, then choose the corresponding public bypass; don't try randomly.
**Q4**: JNDI is sent, but the target's high-version JDK doesn't load remote classes?
**A4**: Pivot to the high-version JNDI bypass dimension (see JNDI chain): local factory, EL, Groovy, Tomcat/Spring BeanFactory, and other exploits that don't rely on a remote codebase.
**Q5**: All blocked, can't confirm fastjson or can't get it to work?
**A5**: Switch to jackson (`@class`/`enableDefaultTyping`) criteria, or confirm whether it's fastjson2 (format and bypasses differ again). If still nothing, pivot to other attack surfaces.

### Shiro rememberMe Deserialization
**Q1**: Seeing a `rememberMe` Cookie — how to determine whether it's a Shiro deserialization surface?
**A1**: The signature is very obvious: login-related requests' Set-Cookie contains `rememberMe=deleteMe`, or the Cookie has a long base64 named `rememberMe`. Shiro AES-CBC encrypts the serialized object and puts it in the Cookie, decrypting before deserialization. Decision chain: confirm rememberMe exists → need the AES key → then can trigger deserialization.
**Q2**: How to get the AES key?
**A2**: First brute-force the set of known default/leaked keys (historical hardcoded default keys are widely circulated, plus various leaked-key dictionaries). Criterion: encrypt a payload with a candidate key; if the response **does not contain** `rememberMe=deleteMe` (i.e. decryption succeeded without throwing), the key hit. This is pure key probing without gadgets.
**Q3**: Key brute-force hits nothing — what then?
**A3**: Pivot to key leak channels: config files, source code leaks, other vulnerabilities reading files. If the Shiro key is a randomly generated strong key, offline brute-force is unrealistic — you must get it via a leak; don't stubbornly brute-force.
**Q4**: Key obtained, but the deserialization gadget doesn't work?
**A4**: Early Shiro (1.2.4-) can use CommonsCollections; but Shiro's default dependency is CommonsBeanutils, so prioritize the CB chain. Criterion: Shiro environments almost always ship commons-beanutils, so running the CB chain with tools like ShiroAttack has the highest hit rate.
**Q5**: Key is right, CB chain also fails — could it be a higher-version Shiro?
**A5**: Higher versions (1.4.2+) default to AES-GCM, the old CBC padding bypass fails, and there may be a filter. Pivot: confirm the encryption mode (GCM needs a different construction), or switch to the app's other attack surfaces. Shiro key leaks often accompany other config leaks — follow the trail to find more.
### JNDI Injection High-Version Bypass
**Q1**: Deserialization/fastjson/log4j-type vulnerabilities let me control the JNDI lookup, but the target's high-version JDK won't load a remote codebase — what do I do?
**A1**: High-version JDKs (8u191+/11+) default to `com.sun.jndi.ldap.object.trustURLCodebase=false` and no longer load factory classes from remote URLs. Pivot to "local gadget" exploitation: make the LDAP/RMI return a reference to a factory that already exists in the local classpath and can be abused, without relying on remote loading.
**Q2**: What exactly should I look for in a local factory?
**A2**: The classic is `org.apache.naming.factory.BeanFactory` (bundled with Tomcat) combined with `javax.el.ELProcessor`, executing commands via EL expressions; or the corresponding bean in a Groovy/Spring environment. The criterion: does the target classpath have dependencies like Tomcat/Spring/Groovy that contain an abusable factory.
**Q3**: The target is neither Tomcat nor has EL/Groovy?
**A3**: Pivot to deserialization-style JNDI: make the LDAP return an entry with a `javaSerializedData` attribute, which the client will deserialize — this loops back to "local gadget chains" (CC/CB etc.). Essentially using JNDI as a deserialization trigger to bypass the codebase restriction.
**Q4**: Deserialization JNDI is also blocked by a filter?
**A4**: Try the RMI path (RMI and LDAP have different JEP restriction timelines; on some versions RMI can still bypass); or combine local factory + deserialization as a dual attempt. Cycling through protocols one by one is the orthogonal move here.
**Q5**: All high-version protections are in place — is JNDI completely dead?
**A5**: Abandon the JNDI RCE path and fall back to using the same vulnerability for low-severity exploitation (SSRF to probe the internal network, DNS outbound mapping), or switch attack surface. Accept that JNDI has been greatly narrowed on modern JDKs; don't force it.

### No Echo, No Outbound — Deserialization to In-Memory Shell
**Q1**: Confirmed deserialization RCE but no echo and no outbound, command executes but I can't see the result — how do I get real control?
**A1**: Pivot to an in-memory shell (fileless webshell). Since I can execute Java code, I don't need a reverse connection — instead dynamically register a malicious Servlet/Filter/Listener/Interceptor in the current JVM, then trigger commands and echo via ordinary HTTP requests with specific headers/parameters. The criterion: the target is a web middleware (Tomcat/Spring/WebLogic) and I can obtain its context.
**Q2**: Deserialization can only execute a small snippet — how do I fit in a full in-memory shell?
**A2**: Use the gadget to execute a loader: obtain the current thread's `StandardContext`/Spring `WebApplicationContext` via reflection and dynamically register a Filter/Controller. If the code is long, first deserialize-write a defineClass bytes, or split into segments. The core is "using minimal execution privilege to obtain the container context."
**Q3**: Can't get the container context (non-standard web container)?
**A3**: Pivot to an Agent-type in-memory shell: use Java Instrumentation/JVMTI, load an agent via `Runtime`, or inject directly via `ClassLoader` defineClass. Or fall back to the plainest "write-file webshell" if there's a writable directory.
**Q4**: Even in-memory shell injection fails (high-version security manager/RASP interception)?
**A4**: Pivot to RASP bypass or downgrade the target: first use the execution capability to disable/blind the RASP (if possible), or switch to an execution primitive the RASP doesn't hook. If the RASP is too strong, go orthogonal — use the current execution capability for internal reconnaissance (read env vars/config/credentials) and lateral movement, rather than forcing a stable shell on this box.
**Q5**: Everything is blocked, can't even execute a substantive command?
**A5**: Fall back to the lowest-value exploitation: confirming the vulnerability exists is enough as foothold intel; pivot to softer targets in the same subnet, don't invest endlessly in a hard target.

### Black-Box Fuzzing to Locate Deserialization Points
**Q1**: Black-box on a large site, don't know where deserialization is — how do I find it efficiently?
**A1**: First enumerate high-probability locations: all base64/hex-form parameters, cookies, hidden form fields, RPC/custom protocol ports, message queues. Send a "generic probe payload" (DNS-triggering payloads for each language) in bulk to each, and use DNSLog to see which location calls back. Bulk out-of-band probing is the main weapon for black-box location.
**Q2**: DNSLog receives a callback but I don't know which parameter triggered it?
**A2**: Mark each payload with a unique subdomain (`param1.xxx.dnslog`); the callback subdomain points directly to the source parameter. This is an essential trick for black-box bulk testing — fire them all at once, then see which domain comes back.
**Q3**: The target has no outbound, DNSLog gets nothing?
**A3**: Pivot to in-band differential fuzzing: send "valid header + corrupted body" to suspected deserialization parameters and see whether the response shows deserialization-characteristic anomalies (class names/stack traces). Locate via response differences rather than out-of-band signals.
**Q4**: Responses are swallowed by a unified error page, no difference?
**A4**: Pivot to timing differential fuzzing: some deserialization takes abnormally long when processing certain constructs; use response-time clustering to find parameters that "behave differently."
**Q5**: No signal at all, fuzzing yields nothing?
**A5**: Pivot to intel-driven: from fingerprint/version/open-source code, locate the exact entry path of a known deserialization CVE for that framework and hit it precisely, rather than continuing to blind-fuzz. When black-box fuzzing fails, precise reproduction of a known vulnerability is more worthwhile.

### Gadget Class Loaded but Execution Errors — Dependency Conflict Debugging
**Q1**: My gadget's top-level class is accepted by the target (no ClassNotFound), but execution throws another exception with no RCE — where's the problem?
**A1**: Most likely some class in the middle of the chain has a **version** inconsistent with local, causing field/method signatures to mismatch. The criterion: the exception is `NoSuchMethodError`/`NoSuchFieldException`/`InvalidClassException(serialVersionUID mismatch)` rather than ClassNotFound — meaning the class exists but the version is misaligned.
**Q2**: How exactly do I resolve `InvalidClassException: serialVersionUID mismatch`?
**A2**: The target's version of that class differs from the version I used to generate the payload, so the serialVersionUID mismatch is rejected. Countermeasure: probe the target's exact dependency version (errors often leak the version, or infer from frontend resources/error pages), and regenerate the gadget with the same version library.
**Q3**: Can't probe the exact version?
**A3**: Pivot to multi-version bombardment: generate the same chain with a set of common versions and send them in bulk; a hit is a hit. Deserialization is version-sensitive; brute-forcing versions is sometimes faster than precise probing.
**Q4**: Changed the version but still reports a middle-class method doesn't exist?
**A4**: That means the chain is incomplete in the target environment; switch to an equivalent chain that's less version-sensitive (different gadgets have different version tolerance). Or switch the trigger path to bypass the missing middle class.
**Q5**: All versions, all chains stuck at the execution stage?
**A5**: Pivot to exploitation that "only needs class loading, not full execution": e.g. TemplatesImpl carries its own bytecode execution and doesn't depend on the completeness of a third-party chain; or fall back to URLDNS for SSRF/DoS. Accept that this RCE chain doesn't work in this environment and go orthogonal.

### Deserialization Point Confirmed but Input Not Fully Controllable
**Q1**: There's a readObject in the code, but the input seems to go through partial validation/wrapping — I'm not sure I can fully control the byte stream. How do I judge?
**A1**: Do taint-boundary testing: change different segments of the input and observe which changes affect the deserialization result and which are blocked by validation. The criterion is "can I make the first byte my object header." If there's a fixed wrapper in front (length header/signature), I must first satisfy the wrapper format.
**Q2**: There's a signature/HMAC in front, and changing bytes gets rejected?
**A2**: This is "signed deserialization" — without the signing key you can't construct a valid stream. Pivot to obtaining the key (config leak/weak key/other vuln to read files), or find whether there's a bypass entry that doesn't verify the signature. A signature is a hard gate; don't ram it.
**Q3**: It's just a length prefix, not a signature?
**A3**: Then it's easy: just fill in the correct length prefix per the format — controllable. When constructing, align the prefix format with a local reproduction first, then send.
**Q4**: The input is deserialized into a fixed type, and `@type`/class can't be changed?
**A4**: If the class is fixed but fields are controllable, pivot to "whether the fixed class's own fields can lead to dangerous behavior" (e.g. a field being a URL/file path leading to SSRF/file read). When you can't change the class, look for side effects within the allowed classes.
**Q5**: Completely uncontrollable, purely server-internal data?
**A5**: Not an attack surface, don't waste time. Pivot to genuinely externally controllable input points. Judging "controllability" is key to avoiding time wasted on dead points.

### Secondary/Nested Deserialization (Hessian/Kryo/Custom)
**Q1**: Encountering Hessian/Kryo and other non-native Java serialization — ysoserial's native chains don't work. What do I do?
**A1**: Switch to protocol-specific gadgets. Hessian has its own gadget ecosystem (exploiting the map/comparator trigger chains it calls during deserialization, such as Rome, SpringPartiallyComparableAdvisorHolder, etc.). The criterion: first confirm it's Hessian (characteristic bytes), then choose a Hessian-specific chain — don't apply native chains.
**Q2**: Hessian-specific chains are also blocked by a filter?
**A2**: Pivot to the secondary-deserialization idea: make Hessian deserialization trigger an "inner native deserialization" (some classes call ObjectInputStream in readResolve), using a Hessian whitelisted class as the shell and hitting the native gadget on the inside to bypass the outer restriction.
**Q3**: What about Kryo/Protostuff and the like?
**A3**: These aren't as generically exploitable as native by default; the criterion is whether the target has "arbitrary class registration/polymorphism" enabled. If polymorphism is off, the deserialization RCE surface is small — pivot to logic vulnerabilities.
**Q4**: The middleware uses Dubbo/RMI to carry these serializations?
**A4**: Pivot to the RPC-layer approach: Dubbo supports multiple serializations (Hessian2 by default); hit its deserialization port directly with Dubbo-specific chains. The criterion is the port protocol fingerprint.
**Q5**: All non-native serializations have no usable chain?
**A5**: Pivot to the RPC/middleware's own known CVEs (auth bypass, other RCE), or switch attack surface. Non-native serialization RCE has a high bar; not every one can be broken through — pivot in time.

### Path Decision for Deserialization Landing a Webshell
**Q1**: I can write files via deserialization and want to land a webshell, but I don't know which path to write to — how do I decide?
**A1**: First determine the web root. Criteria sources: absolute paths leaked by error pages, default install paths (inferred by middleware/OS combination), configs read via other vulnerabilities. Writing to a directory that's web-accessible and executes scripts is the only thing that matters; blind writing is useless.
**Q2**: Can't get the web root path?
**A2**: Pivot to "path-independent" exploitation: in-memory shell (no disk landing), reverse connection, or writing to a known fixed parseable directory (some middleware have predictable upload/temp directories). Write-file webshell is the most path-dependent method; if you can't get the path, switch to a pathless approach.
**Q3**: Know the path but the directory isn't writable?
**A3**: Pivot to other writable directories: temp directory, log directory, upload directory. If the log directory is writable and logs get parsed as scripts (rare config), or combine with log inclusion. Otherwise return to the in-memory shell.
**Q4**: Written in but the script isn't parsed (static directory/permissions)?
**A4**: That means the directory isn't within the script handler mapping. Switch to a directory confirmed to execute scripts (usually the application home directory). The criterion: first write a probe file and access it with a browser to confirm whether it parses.
**Q5**: No writable directory parses scripts?
**A5**: Abandon the webshell, pivot to in-memory shell or direct command execution for lateral movement. Landing a webshell is only one means, not the goal; once you have execution capability, choose the least-effort persistence per the environment.

### Misjudging Deserialization from "Suspected XXE/SSRF"
**Q1**: I thought it was deserialization, but after hammering for ages there's no response — how do I check whether I misjudged the vulnerability type?
**A1**: Go back to the source of judgment and re-verify magic bytes and language. XML data can also look like it might be misjudged; starting with `<` is XML (XXE/XStream), not native serialization. Although XStream "deserializes XML," the approach (using XML gadgets) is completely different. Misjudging the type is the most common cause of wasted time.
**Q2**: Confirmed it's XStream (XML deserialization)?
**A2**: Pivot to XStream-specific chains: exploit its ability to instantiate arbitrary classes + dynamic proxies to trigger EventHandler/command execution chains. The criterion is whether you can inject arbitrary type tags in the XML. Not interchangeable with Java native chains.
**Q3**: It's XML but not XStream — just ordinary parsing?
**A3**: Pivot to the XXE dimension: external entity file read/SSRF/out-of-band. Not a deserialization surface. Switch the mental model of the vulnerability type in time.
**Q4**: The data is JSON but I've been hammering it as native binary?
**A4**: Stop and re-judge. JSON deserialization (fastjson/jackson/Json.NET) and binary native serialization weapons are completely different. Spending 1 minute redoing the magic-byte/format judgment beats blind-hammering for 1 hour.
**Q5**: Repeatedly can't judge the type accurately?
**A5**: Pivot to the dumbest but most reliable method: send one harmless probe specific to each type (different magic bytes/formats); whichever probe causes a change in server behavior is the type. Let the target tell you the type itself.
### Deserialization-triggered SSRF / Internal Network Recon (Value When No RCE)

**Q1**: Deserialization can't achieve RCE, but it can trigger URLDNS / network requests — what use is that?
**A1**: Pivot to the SSRF dimension to extract value. URLDNS-style chains make the server issue controllable DNS/HTTP requests, usable for: probing live internal hosts, probing cloud metadata (169.254.169.254), hitting unauthenticated internal services. No RCE doesn't mean the bug is worthless.
**Q2**: It can only trigger DNS, not send full HTTP?
**A2**: DNS-only still enables internal hostname resolution probing and data exfiltration (encoding info into subdomains). Criterion: can you control the domain being resolved? If yes, you can do out-of-band data exfiltration.
**Q3**: It can send HTTP — how do you escalate?
**A3**: Pivot to internal service exploitation chains: SSRF against internal Redis / unauthenticated RPC / admin interfaces, possibly escalating from SSRF to RCE a second time. Deserialization SSRF is an internal pivot, not just probing.
**Q4**: The internal network is fully isolated, and SSRF can't reach anything valuable either?
**A4**: Pivot to data exfiltration / cloud metadata: even if you can only reach local metadata, you might still grab cloud credentials for lateral movement. Point the SSRF at local/metadata endpoints rather than the remote internal network.
**Q5**: Even outbound is completely blocked?
**A5**: Downgrade the bug to "vulnerability existence intel," record it, and pivot to other surfaces. Not every deserialization point can be monetized — accept it and move on.

### Distinguishing log4j-style "expression/lookup injection" from deserialization

**Q1**: I'm hunting deserialization, but I find some input gets parsed as an expression (e.g. `${...}`) — does that count as deserialization?
**A1**: No, but it's equally high-risk — don't conflate them. `${jndi:...}`/SpEL/OGNL/EL are expression injection, triggering JNDI/direct execution; the mechanism differs but often shares the JNDI exploitation backend with deserialization. Criterion: if `${}`/`#{}`/`%{}` in the input gets evaluated, it's expression injection.
**Q2**: Confirmed expression injection can trigger JNDI?
**A2**: Reuse the earlier JNDI exploitation chain (remote codebase or local factory, depending on JDK version). Expression injection is the "trigger," JNDI exploitation is the "payload" — the latter half is identical to fastjson JNDI.
**Q3**: The expression gets blocked by a WAF on `jndi`/`${}` keywords?
**A3**: Pivot to expression-layer obfuscation: various lookup nesting / case variation / environment-variable concatenation to bypass keywords, or switch to non-JNDI expression exploitation (direct SpEL/OGNL execution, skipping JNDI). Bypass happens at the expression syntax layer.
**Q4**: High-version JDK JNDI won't work?
**A4**: If it's SpEL/OGNL, you don't need to rely on JNDI at all — directly call `Runtime.exec` via the expression to execute, bypassing the JDK's JNDI restrictions. This is where expression injection is more flexible than log4j-jndi.
**Q5**: The expression is sandboxed (read-only evaluation)?
**A5**: Pivot to data leakage: use the expression to read environment variables / system properties / config (possibly containing credentials), even without RCE. Or pivot back to the real deserialization surface.

### Bypassing WAF interception of serialized streams

**Q1**: My Java serialized payload is blocked by a WAF based on signatures (e.g. rO0/class names) — how do I bypass?
**A1**: Serialized streams have multiple equivalent encodings that can disrupt signatures. First try: drop unnecessary base64 for raw, change the layering order of gzip and base64, exploit the multiple legal representations of the same object in the Java serialization protocol (TC_ marker variants). The goal is to defeat static signature matching while keeping the stream valid.
**Q2**: The WAF blocks class-name strings (plaintext class names)?
**A2**: Class names in Java serialized streams are plaintext by default. Pivot to chains that "reduce plaintext class-name exposure," or use the serialization protocol's reference mechanism / string block fragmentation to break up contiguous class-name signatures. Some tools support stream obfuscation.
**Q3**: The WAF blocks Content-Type / parameter location?
**A3**: Pivot the delivery method: change request method, change parameter location (body↔cookie↔header), chunked transfer, charset obfuscation. Sometimes the same payload passes just by moving it. This is an orthogonal delivery-layer action.
**Q4**: After stream obfuscation, the target's deserialization also fails?
**A4**: That means the obfuscation broke stream validity. Fall back: deserialization is extremely format-sensitive — obfuscation must keep the stream parseable. Locally verify the obfuscated stream still readObject's before sending; don't blindly modify on the target.
**Q5**: The WAF is too strong and blocks any serialization signature?
**A5**: Pivot the attack surface: hit entry points that don't pass through that WAF (internal RPC ports, other subsystems), or switch to non-deserialization bugs. Hard-bypassing a strong WAF has poor ROI.

### Ruby deserialization (Marshal/YAML)

**Q1**: Ruby/Rails target, suspecting deserialization — what's the criterion?
**A1**: Signatures: Marshal data starts with `\x04\x08` (after base64, `BAg`); Rails cookies/sessions may be Marshal. YAML (`yaml.load`) can also deserialize objects. The criterion is the data header + framework (Rails/Sinatra).
**Q2**: It's Marshal and controllable — how to exploit?
**A2**: Use public Ruby universal gadget chains (triggered via `Gem::Requirement`/`Gem::DependencyList` etc.) to achieve RCE. Criterion: whether the chain matching the target Ruby/Rails version is available.
**Q3**: It's a Rails cookie but signed (secret_key_base)?
**A3**: Similar to Shiro — you need `secret_key_base` to forge. Pivot to obtaining the secret (config leak / source / other bugs). When the signature is valid, you can't forge without the key — don't brute-force it.
**Q4**: It's YAML.load?
**A4**: Pivot to YAML-specific exploitation: the `!ruby/object:` tag instantiates arbitrary classes to trigger chains. If the target uses `safe_load`, there's no object deserialization — pivot to other surfaces.
**Q5**: Everything is blocked by safe deserialization / signing?
**A5**: Pivot to other classic Rails surfaces (mass assignment, dynamic render, SQLi) — when Ruby deserialization doesn't work, the framework layer often has other paths.

### Determining whether deserialization actually "reaches the sink"

**Q1**: The payload gets sent and there's an exception echoed back, but I'm not sure whether it's "deserialized to a dangerous sink" or "just a parse error" — how do I tell?
**A1**: Look at the depth where the exception occurs. If the stack is early in `readObject`/`resolveClass`, it's entry-layer rejection (filter/class not found), not reaching the sink; if the exception is in a method of a mid-chain gadget class (e.g. InvokerTransformer/TemplatesImpl-related), it means you've gone deep into the chain execution stage, close to the sink. Stack depth is the criterion.
**Q2**: Can't see the stack, only boolean success/failure?
**A2**: Use "segmented verification" chains: first send a construct that triggers DNS halfway down the chain, then one that triggers DNS all the way. Whichever segment's DNS callback fires tells you how far the chain advanced. Break black-box sink determination into observable segments.
**Q3**: Mid-segment callback fires, final segment doesn't — stuck at the chain tail?
**A3**: The tail class is missing or version-mismatched on the target. Pivot to an equivalent tail (a different final sink class), or swap the whole chain. Once you've located "which segment it's stuck at," swap that specifically rather than blindly swapping the whole chain.
**Q4**: Even the first segment doesn't call back?
**A4**: That means the entry point isn't consuming it at all — fall back to checking controllability/encoding layer/filter, rather than continuing to tune the chain. Determine whether the sticking point is at the entry or inside the chain, and that decides which direction to fix.
**Q5**: Can't even do segmented verification (no outbound, no difference)?
**A5**: Pivot to time segmentation: give different chain segments different delays. If that still fails, pivot to other entry points — don't exhaustively tune in a blind spot.

### Lateral movement decisions after deserialization + memory shell

**Q1**: Deserialization got me a memory shell / command execution — what next, go lateral immediately?
**A1**: Do local intel gathering first, then decide — don't rush to scan and alert the IDS. Prioritize reading: application config (DB/Redis/middleware credentials), environment variables, cloud metadata, `~/.ssh`, history, internal hosts. Deserialization landing points are often app servers, and credentials in config are the fastest lateral fuel.
**Q2**: Got DB/Redis credentials — how to use them?
**A2**: Determine whether they're reused: app credentials are often reused in multiple places internally. Use them to connect to internal DB/Redis; unauthenticated Redis / master-slave replication can land another point. Credential reuse is the first lever of internal lateral movement.
**Q3**: The privilege is a low-priv web user, lateral movement is limited?
**A3**: First do local privilege escalation (SUID/kernel/service config/scheduled tasks) to get high privilege, then go lateral. Or skip escalation and directly use harvested credentials to move laterally to other machines (lateral movement doesn't necessarily need local root). Evaluate both paths in parallel for which is closer.
**Q4**: The internal network is strictly segmented, and this box can't reach anything else?
**A4**: Pivot to using this box as a pivot/tunnel (port forwarding/socks proxy), letting subsequent tools reach the internal network through it. In a segmented network, the landing point's value is as a "channel," not a "target."
**Q5**: This box is a pure DMZ dead end, can't reach anything?
**A5**: Pivot to using the credentials/info harvested from this box to hit other external entry points (e.g. use leaked accounts against VPN/email/other internet-facing systems), entering the internal network from another direction. Accept that this point is a dead end and enter from a different dimension.

### Handling target crashes/alerts caused by deserialization probing

**Q1**: When I blind-fire gadgets, the target app seems to crash / lots of 500s — keep going or stop?
**A1**: Immediately slow down and assess. Blind deserialization firing (especially malformed streams) easily triggers OOM/thread pileup; crashing the app both exposes you and cuts off your own path. Criterion: if the target process crashes, the current session/token may be invalidated with it — stop and observe recovery.
**Q2**: How to avoid crashing it again?
**A2**: Pivot to precise firing: first use URLDNS/segmented probing to minimize blind firing, and once the chain is confirmed, send only one effective payload. Reduce "broadcast-style garbage streams" — both stealthier and less damaging to target availability.
**Q3**: Already triggered WAF/IDS alerts, IP may be blocked?
**A3**: Pivot the egress/rhythm: lower frequency, change proxy egress, stretch the time window. Deserialization exploitation doesn't need high frequency — slow and accurate beats fast and noisy.
**Q4**: After the target recovers, it added defenses (previously exploitable, now not)?
**A4**: That means you triggered incident response. Pivot to blue-team blind spots: change entry, change time window, use stealthier exploitation (memory shell instead of reverse connection). Assume the defenders are now watching this surface — switch to an orthogonal surface.
**Q5**: The target is completely down / unrecoverable?
**A5**: This surface is temporarily scrapped — pivot to other targets/surfaces, record the known bug for later. Red teams must preserve long-term access; don't kill the target over one point.

### Second-order deserialization of serialized data in DB/cache

**Q1**: My controlled input isn't deserialized immediately but first stored in DB/cache — suspecting second-order deserialization, how to confirm?
**A1**: Find the "read path." The data is stored, and only deserialized when another function reads it. Criterion: after submitting, go trigger other interfaces that "read that data" (e.g. backend display, scheduled tasks, cache reads), and observe whether it triggers then. Second-order exploitation requires finding the "injection point" and the "trigger point" separately.
**Q2**: Don't know which function will read it?
**A2**: Use out-of-band probes to "plant mines": store a URLDNS payload, then broadly click through functions / wait for scheduled tasks — whichever moment DNSLog calls back locates the triggering function. Let time and function expose the trigger point themselves.
**Q3**: It gets escaped/encoded when stored, and the format is broken before deserialization?
**A3**: Check whether the storage layer alters bytes (encoding conversion, escaping). If the DB charset causes byte changes, you need to reverse-engineer the construction based on the storage encoding. This is like character escaping — locally simulate the store/retrieve chain to align.
**Q4**: The trigger point is asynchronous/delayed (scheduled task), verification is slow?
**A4**: Pivot to patient out-of-band verification: after planting the mine, keep DNSLog listening long-term and go do other things without blocking. Second-order deserialization triggers are often delayed — harvest asynchronously via the out-of-band channel.
**Q5**: Can't find any read/deserialization trigger point?
**A5**: Maybe what's stored is just data that never gets deserialized. Pivot to other exploitation of that stored data (stored XSS/second-order SQL injection), or switch surfaces. Don't assume "stored means it will definitely be deserialized."

### Using exception echoes for version and dependency fingerprinting

**Q1**: The target's deserialization throws exceptions and echoes part of the stack — how do I turn that into intel?
**A1**: The exception stack is free dependency mapping. Package/class names in the stack expose the framework (spring/shiro/dubbo), exception messages may carry library versions, and `serialVersionUID` mismatch errors directly give the target class's UID. Systematically collect these to assemble precise gadget selection criteria.
**Q2**: Only the exception type is echoed, not the stack?
**A2**: Use "probe classes" to actively induce exceptions: send classes known to exist only in specific libraries/versions; existence or not returns different exceptions, and the exception-type difference reveals dependencies. Squeeze every bit of the echo into a fingerprint.
**Q3**: How to directly use a serialVersionUID mismatch error?
**A3**: Once you have the target class's UID, locally regenerate the gadget with the same UID (or find the matching library version) to eliminate the mismatch. This is the shortest path from "error" directly to "working."
**Q4**: All exceptions are swallowed into a blank 500 page?
**A4**: The echo-intel path is broken — pivot to out-of-band (DNS) or timing side-channels for dependency probing. When there's no echo, don't rely on exceptions — switch the probing channel.
**Q5**: Not even the response status code differs?
**A5**: Pivot to pure timing probing or switch entry points. When the target leaks no information at all, blind firing is extremely costly — prioritize finding other surfaces with echoes.
### Trade-off When a Deserialization Point Exists but Only Yields DoS, Not RCE
**Q1**: I've confirmed the deserialization is controllable, but repeated attempts only cause crashes/resource exhaustion and I can't get execution. How do I weigh the cost/benefit here?
**A1**: First determine whether what's missing is a "gadget" or "controllability." If the classpath has no usable chain at all (clean environment), the RCE surface may inherently not exist, and continuing to hunt for chains is sunk cost. Criterion: dependency probing shows no known chains + strict filter → RCE probability is extremely low.
**Q2**: Confirmed there's no RCE surface—does DoS have any exploitation value?
**A2**: In red team objectives, DoS is usually not the main line (it hurts availability and exposes you). Unless the goal is specifically to validate availability risk, record the vulnerability and pivot to surfaces that can yield access.
**Q3**: Could I be missing some class of gadget?
**A3**: Pivot to "non-conventional gadget sources": the target's in-house classes may hide exploitable readObject/reflection logic. If you have source, audit the deserialization side effects of business classes rather than only staring at public gadget libraries. In-house chains are often overlooked.
**Q4**: No source, so business classes can't be audited?
**A4**: Pivot to other attack surfaces. A deserialization point with no source, no public chain, and a filter is extremely hard to RCE black-box; time should go to softer targets.
**Q5**: But this is the only entry point—I'm reluctant to give up?
**A5**: Then maximize it as an SSRF/intel point (internal network probing, data exfiltration), and keep watching for dependency changes on the target (newly deployed components may introduce usable chains), rather than grinding on RCE in the current state.

### Determining jackson enableDefaultTyping
**Q1**: The JSON entry has no fastjson `@type` but shows jackson signs—how do I judge whether there's polymorphic deserialization risk?
**A1**: jackson's dangerous switch is `enableDefaultTyping()` or `@JsonTypeInfo`; once enabled, the JSON can carry the array-wrapped form `["classname", {...}]` or `@class` to specify the type. Criterion: try injecting a type marker and see whether it gets instantiated (DNS probe).
**Q2**: Confirmed types can be injected—how do I exploit it?
**A2**: Use known jackson gadgets (via JNDI classes like `com.sun.rowset.JdbcRowSetImpl`, or C3P0/various beans that can load remotely) to trigger JNDI/RCE. The approach parallels fastjson; the gadget class list differs slightly.
**Q3**: The jackson version is fairly high, and the blacklist has been updated?
**A3**: Pivot to new gadget classes outside the blacklist (jackson's CVE sequence keeps adding exploitable classes). Try public exploit classes matching the version one by one; the criterion is the version range.
**Q4**: The JNDI backend is restricted by a high-version JDK?
**A4**: Same as before—pivot to local factory/deserialization-style JNDI to bypass the codebase restriction. jackson→JNDI→local gadget is a general downgrade path.
**Q5**: Everything is blocked, or it's not default typing?
**A5**: If default typing isn't enabled, the jackson deserialization surface basically doesn't exist; pivot to other surfaces. Don't assume all jackson is exploitable—most default configurations are safe.

### WebLogic/Middleware T3-IIOP Protocol Deserialization
**Q1**: I've scanned a Java application server management port (e.g. T3/IIOP) and suspect protocol-layer deserialization—how do I start?
**A1**: These middleware protocols deserialize client data after the handshake, an attack surface independent of HTTP. First do protocol probing to confirm the port and version, then pick a payload against the corresponding known protocol deserialization CVE. The criterion is port fingerprint + version.
**Q2**: I hit it but it's patched (the known CVE is fixed)?
**A2**: Pivot to other gadgets/bypass variants for the same protocol. Middleware deserialization patches are often just "adding a blacklist," which historically has been bypassed repeatedly with variants. Find the post-patch bypass variant for the version.
**Q3**: HTTP won't budge but the protocol port is reachable?
**A3**: That's exactly the value—protocol ports are often poorly defended (WAF only watches HTTP). Shifting fire from HTTP to the raw protocol port is an orthogonal dimension for bypassing web-layer defenses.
**Q4**: The protocol port is restricted by firewall to certain source IPs?
**A4**: Pivot: if you already have a foothold in the internal network, hit that port from inside (management ports are often only open to the internal network). Middleware ports unreachable from outside are often wide open once you have an internal pivot.
**Q5**: The management port is completely unreachable?
**A5**: Fall back to the HTTP surface to find other holes in that middleware (path traversal, SSRF to hit the management port back), or switch targets. Middleware protocol RCE is powerful but needs reachability; when unreachable, it's not worth it.

### Final Fallback—Global Pivot When the Entire Deserialization Main Line Dead-Ends
**Q1**: I've tried this deserialization point through determination, dependencies, gadgets, and bypasses, and nothing works. How do I systematically decide to give up and pivot?
**A1**: Use "blocker classification" to decide the pivot direction, rather than giving up emotionally. Classify: is it entry uncontrollable / no usable gadget / filter too strict / no outbound and no echo / version mismatch. Each class maps to a different orthogonal exit; first clarify which layer you're stuck at.
**Q2**: Stuck at "no usable gadget"?
**A2**: Pivot to other vulnerability types (SQLi/SSTI/file upload/logic); they don't depend on classpath gadgets and may have a higher success probability. Deserialization isn't the only RCE path.
**Q3**: Stuck at "no outbound and no echo"?
**A3**: Pivot to in-band exploitation (memory shell/echo construction) or downgrade it to an SSRF/intel point. The blocker is the "channel," not the "vulnerability"—work on the channel dimension.
**Q4**: Stuck at "filter/WAF too strict"?
**A4**: Pivot to attack surface migration—find entries that don't pass through that protection (internal ports, other subdomains, API version differences). Protection is the outer layer; if you can't bypass it, change the door.
**Q5**: All surfaces dead-end, and the whole target looks like an iron wall?
**A5**: Pivot to the human/supply chain/information surface: config leaks, third-party components, employee credentials, related assets. When the technical frontal assault won't budge, the red team's value lies in changing dimensions (asset mapping to find shadow assets, supply chain weaknesses), not in endlessly investing in the hardest frontal target. Record current progress and make a strategic shift.
