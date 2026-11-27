# App Client · C/S Architecture Traffic Capture and Protocol Analysis

### Three Opening Questions: Capture First, Reverse First, or Check the Permission Manifest First?
**Q1**: You get an unfamiliar App (Android/iOS/PC rich client) and want to attack its APIs, but time is limited. Where do you start?
**A1**: Judge the cost of three paths in parallel: (a) run a transparent proxy capture first to see whether traffic goes over HTTP — a conclusion in 20 minutes; (b) statically inspect the apk/ipa for AndroidManifest / Info.plist, check usesCleartextTraffic, network_security_config, and whether there is any pin declaration — a conclusion in 10 minutes; (c) check whether there is public API documentation or a same-origin API on the web version. Start all three at once; follow whichever yields a clue first.
**Q2**: None of the three goes smoothly. Which one do you keep grinding on?
**A2**: Prioritize filling in the [fingerprint]: open the APK with apktool + jadx, search keywords okhttp/retrofit/pinner/certificate/x509/protobuf/grpc/websocket/xxtea/aes, and locate what its network stack actually is within 15 minutes; once the protocol stack is determined, all subsequent tool choices have a basis.
**Q3**: Static analysis shows it is all packed (360/爱加密/娜迦/梆梆) and no source code is visible at all. What then?
**A3**: Switch to runtime: install on a real device, first run a logcat capture to look for crashes/log leaks; at the same time use frida-ps / objection to probe the runtime process — whether you can attach determines all subsequent hook strategy.
**Q4**: Static and dynamic are both blocked, and even attach is not allowed?
**A4**: Orthogonal pivot: don't attack the client, attack the server. Using even one captured request, extract the domain/API path and directly do API enumeration against the web surface/H5 version/mini-program version — these usually share the backend and have weaker pinning.
**Q5**: What is the criterion? When do you give up on the App side and pivot to the server?
**A5**: Criterion: within 2–4 hours plaintext traffic has not appeared in the proxy + static is highly obfuscated + non-jailbroken iOS. At this point the marginal return from continuing on the client drops rapidly, and pivoting directly to the backend is more worthwhile.

### After Installing the HTTPS Certificate, the App Loses Network as Soon as It Starts
**Q1**: The proxy and CA certificate are both installed, the browser can capture, but as soon as the App opens it says "network error". What should the first reaction be?
**A1**: Investigate three possibilities at once: (1) the App has SSL Pinning; (2) the App uses SNI or a non-HTTP protocol and never passes through the proxy; (3) the system-level user CA is not trusted by the App on Android 7+ (needs to be installed as a system CA or network_security_config modified). Use mitmproxy's tls_passthrough to observe whether the handshake is actively RST by the client.
**Q2**: The handshake completes but immediately sends close_notify — who is closing?
**A2**: Most likely the client actively disconnects after pin verification fails. Check logcat for SSLHandshakeException / certificate pinning failure / trust anchor type logs; such stack traces are ironclad evidence of a pin hit.
**Q3**: The handshake never reaches the proxy — what does that mean?
**A3**: It means the App uses its own TCP/UDP channel or a protocol other than SNI over TLS (e.g. QUIC/self-built protocol). Pivot to tcpdump to see the real ports and protocol characteristics.
**Q4**: Confirmed it is pin, but you don't want to modify the apk and repackage — is there a faster way?
**A4**: Prefer objection --gadget xxx explore + android sslpinning disable as a one-shot; it kills common okhttp / trustmanager / conscrypt, with a success rate above 60%; if that fails, go to a custom frida script.
**Q5**: objection's one-shot fails, and the stack has none of the classes it hooks. What then?
**A5**: Pivot to the [native layer], where pin verification has been pushed down into the so (SSL_CTX_set_verify / SSL_get_verify_result). Use frida's Interceptor.attach + Module.findExportByName to find boringssl's SSL_verify function and make it return 1 directly.
**Q6**: This path is walled off (so is packed, exported symbols stripped)?
**A6**: Orthogonal pivot: don't bypass the pin, instead [replace the server certificate chain] — if the App pins the public key of the root CA or intermediate CA rather than the leaf certificate, you can sign a certificate with the same CN using the system CA; or directly [downgrade the protocol path] and see whether the App has an HTTP fallback (some Apps fall back to HTTP after repeated HTTPS failures).

### Determining the Specific Type of SSL Pinning
**Q1**: Pin is confirmed; before deciding which bypass to use, you first need to know which layer the pin is on. How do you judge quickly?
**A1**: Investigate four layers: (a) Java-layer self-implemented X509TrustManager; (b) OkHttp CertificatePinner; (c) hooks on the Conscrypt/TrustManagerImpl layer; (d) BoringSSL/OpenSSL SSL_CTX_set_verify or self-written verification in native so. Use frida to log each layer; whichever layer enters checkServerTrusted / verify is the main battlefield.
**Q2**: All four layers are hooked and logging, none is entered, yet the request breaks?
**A2**: It means the pin is at an earlier stage — possibly a raw DER byte comparison [before certificate chain parsing], or simply an SPKI hash comparison. Pivot to hooking read/recv or SSL_read to see the raw bytes during the handshake and locate the comparison logic.
**Q3**: The client doesn't verify the certificate but verifies the [signature of business fields returned by the server], and the pin is just a decoy?
**A3**: Pivot to business-layer reverse calls, search verifySign / checkResponse / RSA.verify; at this point bypassing only the TLS layer is useless — you must also forge the signature on the business response.

### Where Does the Mutual TLS (mTLS) Client Certificate Come From
**Q1**: You capture the handshake and find the server requests Certificate, and the client dutifully presents one. What is the first step?
**A1**: Extract the client certificate and private key. Three possible hiding places: (1) .p12/.pfx/.bks/.jks files in apk/ipa assets; (2) DER bytes hardcoded in so; (3) delivered from the server at runtime and stored in keystore. First grep -r "BEGIN CERTIFICATE" and grep for the characteristic bytes 30 82 (DER header).
**Q2**: Found the p12 but need the password?
**A2**: Hook the char[] password parameter of KeyStore.load and print it directly; or hook PKCS12-related calls to intercept the password. On iOS hook SecPKCS12Import.
**Q3**: The certificate is dynamically requested at runtime (device fingerprint exchanged for a certificate)?
**A3**: Pivot to session reuse: hook SSLContext.init, then get the already-initialized KeyManager, export the in-memory PrivateKey.getEncoded(), or directly dump the entire SSLContext and reuse it in your own proxy.
**Q4**: The certificate is in TEE / SE / Keychain, the private key is non-exportable, and signing can only be done inside the device?
**A4**: Orthogonal pivot: don't reuse the private key, instead [turn the device into a signing oracle] — keep the App process alive and let the App complete the TLS handshake or data signing for you, while you only manipulate what it sends (via frida rpc / man-in-the-middle hijacking of business function inputs).

### Plaintext Captured but the Body Is Ciphertext
**Q1**: TLS is bypassed and the request reaches the proxy, but the body is a blob of unreadable base64/hex. How do you determine the encryption type?
**A1**: Look at length and entropy. (a) Length is a multiple of 16 → most likely AES-CBC/ECB; (b) length varies but has a fixed first 12/16 bytes → GCM/CCM with nonce; (c) there is a fixed-length block of 128/256 bytes at the front → session key wrapped by RSA/ECDH; (d) high entropy and completely random → already the final ciphertext, you need to find the key source.
**Q2**: The key is not found hardcoded; it is negotiated at runtime?
**A2**: Hook the encryption function entry. Search SecretKeySpec/Cipher.init/Cipher.doFinal (Java), CCCryptorCreate (iOS), EVP_EncryptInit_ex (native), and print the key and iv. Once you capture the key you can decrypt everything offline.
**Q3**: Encryption is pushed down into so, function names are stripped, and it is VMP-protected?
**A3**: Pivot to [no reversing, only observing the data flow]: hook the network egress (SSL_write / send) and the bytes at the encryption function's exit, and at the same time hook the plaintext entry (the String parameter before the business layer calls encrypt in the App). You don't need to understand the code along the plaintext-to-ciphertext path; aligning the bytes at both ends is equivalent to knowing the encryption/decryption result.
**Q4**: The plaintext entry is also unavailable (e.g. it is protobuf-serialized and then immediately encrypted)?
**A4**: Orthogonal pivot: turn the App into an [encryption/decryption oracle]. Write frida rpc, give it arbitrary input and let it return the encryption result / decryption result; construct attack payloads externally without needing to know the algorithm.
**Q5**: What is the criterion for when to stop grinding on encryption?
**A5**: If within 2–3 hours you cannot locate the key, while the App can continuously be hooked and used as an oracle, switch directly to oracle mode and push forward — the time saved goes to attacking business logic.

### Reverse-Locating the Request Signature Field (sign/token)
**Q1**: The request has sign=xxx or an X-Signature header, and changing one byte on replay gives 400. How do you locate the signature generation point?
**A1**: Hook three entries at once: (1) hook java.security.MessageDigest.update/digest to print the MD5/SHA input; (2) hook javax.crypto.Mac.doFinal to capture the HMAC input; (3) frida search for "sign" / "signature" string references. Before signature generation there must be an update; concatenating the update inputs in call order gives the signature plaintext.
**Q2**: A bunch of updates are printed; how do you know which one it is?
**A2**: Use the [backtracking method] — take the value of sign first, then filter in the hook for "which digest's return value equals this sign"; that call's input is the signature plaintext.
**Q3**: The signature doesn't use the standard library; it is a self-written xxtea / murmur / crc variant?
**A3**: Infer from string constants: search for magic numbers (e.g. xxtea's 0x9E3779B9), search for salt strings, search for fixed prefixes/suffixes concatenated with user info. For the native layer, search .rodata.
**Q4**: Part of the signature plaintext is device fingerprint/timestamp/nonce, and offline recomputation is always off by a few bits?
**A4**: Align field by field. Write a script to enumerate: is the timestamp precision seconds or milliseconds? Is the nonce a UUID? Is deviceId IMEI or androidId or a self-built UUID? Is the field order lexicographic by parameter name or a fixed order by API? If it is off once, check these four points.
**Q5**: Everything is aligned and it is still off — what does that mean?
**A5**: There is a [hidden field] — something that does not appear in the request is mixed into the signature plaintext (app version, channel number, token from the previous response). Pivot to dumping all String variables in the context of the signature function call stack; you will definitely find it.
**Q6**: The signature logic is in so, VMP-protected, and the inputs are unavailable?
**A6**: Switch to oracle mode: hook the signature function, feed arbitrary plaintext to get arbitrary signatures, and construct externally yourself.

### Reverse Engineering a Private Binary Protocol from Scratch
**Q1**: tcpdump captures TCP traffic, not HTTP, but a custom binary. How do you make the first cut?
**A1**: Find the [length prefix] and [magic]. Check whether the first 4 bytes equal the remaining length (try both big/little endian), and whether the first 2/4 bytes are a fixed magic (e.g. 0xDEADBEEF, 0xAABBCCDD). Only after finding frame boundaries can you discuss anything else.
**Q2**: The length prefix doesn't match; multiple frames are packed into one TCP message?
**A2**: Observe the first-byte distribution across multiple connections; usually the header structure is consistent. Use a statistical method: frequency-analyze the first N bytes of each message; positions with fixed values are magic/type, positions that vary but correlate are length/seq.
**Q3**: Fields in the protocol are TLV-structured but the tag numbers are unknown?
**A3**: Combine with App reversing. In the native layer, hook the buffer construction functions before write/send; there are usually helper functions like pack_uint32 / write_varint that write tag and value separately — hooking them reconstructs tag semantics.
**Q4**: The whole protocol is encrypted, and the first few packets before the handshake are DH/ECDH exchange?
**A4**: Hook the client's EC_POINT_mul / X25519 / DH_compute_key; once you get the shared secret you can decrypt all subsequent frames. For the ECDH curve, search native for P256/curve25519.
**Q5**: The protocol looks private but is actually a standard protocol (MQTT/AMQP/RTMP/self-built wrapping protobuf)?
**A5**: Compare the first 3 bytes and bytes 5–10 against standard protocol magics; this can save days. The signature of protobuf serialization is tag<<3|wiretype, and the first byte is often 0x08/0x10/0x1A.
**Q6**: No clue at all, and dynamic analysis is not allowed either?
**A6**: Orthogonal pivot: observe [server behavior]. Different requests trigger different response sizes and different latencies, from which the protocol structure can be inferred. Or check whether the vendor has open-sourced a similar SDK / whether an old version of the code has leaked on GitHub.
### protobuf field recovery without a .proto file
**Q1**: Confirmed it's protobuf, but there's no .proto file. How do I recover the fields?
**A1**: Use `protoc --decode_raw` or blackboxprotobuf to first decode the bytes into a tree of field number + wiretype + value triples. At this point the field [types] and [nested structure] are out; only the field names are missing.
**Q2**: Do field names affect subsequent fuzzing?
**A2**: They don't affect construction, only readability. When attacking, you can construct by field number alone. Field names are only useful for guessing business semantics.
**Q3**: Want to know the field semantics?
**A3**: Reverse from the App side: search jadx for protobuf-generated classes (those with GeneratedMessageLite or protobuf-related base classes); the field names in those classes map to field numbers and are directly readable. Or hook the protobuf class's getXxx() methods and watch the return values.
**Q4**: The client is also pure binary with no generated classes — is it nanopb or C++ doing encode/decode directly?
**A4**: Switch to correlation observation: send one request while changing one parameter (e.g. change the username length on login), and see which protobuf field changes — one-to-one correspondence.
**Q5**: Field changes are too noisy to spot the correspondence?
**A5**: Use differential capture + variable fixing — change only one variable each time, capture 10 samples in a row, do a field-level diff; the only field that changes is the target.

### gRPC / HTTP2 capture
**Q1**: What I captured is HTTP/2, the body is binary and :path is in the /svc/method form — determined to be gRPC. How do I decode it?
**A1**: mitmproxy supports HTTP/2; the first 5 bytes of the payload are the gRPC frame header (1-byte compression flag + 4-byte length), followed by protobuf. Decode it following the protobuf workflow.
**Q2**: gRPC over TLS with a client certificate?
**A2**: Follow the mTLS chain's solution — extract the client certificate and reuse it.
**Q3**: It uses gRPC-Web or a Connect protocol variant?
**A3**: The signature is content-type: application/grpc-web or application/connect+proto. Use the corresponding proxy (e.g. Envoy or grpcurl) to forward; plain mitmproxy may not intercept it cleanly.

### WebSocket long-connection capture and replay
**Q1**: The App's main business runs over WebSocket; after the upgrade, capture shows no more plaintext?
**A1**: Use mitmproxy's websocket mode, or Charles/Burp's WS panel, which display each text/binary frame. Once TLS is bypassed, WS frames are directly visible.
**Q2**: Are the messages inside WS also encrypted/custom-wrapped?
**A2**: Follow the [body ciphertext] chain — first locate the encrypt/decrypt functions before and after WS onMessage / send.
**Q3**: WS has heartbeats and the server kicks invalid clients — how do I replay?
**A3**: You can't replay offline; you must [maintain a real connection]. Write a script: first let the App establish the connection and grab the sessionid / cookie, then take over the connection yourself with wscat / the websockets library, or keep the App online and inject the specified message yourself via frida.
**Q4**: WS carries a sequence number and the server strictly enforces incrementing?
**A4**: Hook the client's send function to get the current seq and continue from that seq when you take over; or simply have the App send on your behalf the whole time via frida rpc.

### QUIC / HTTP3 can't be captured
**Q1**: Nothing in the proxy, tcpdump shows lots of UDP:443 — determined to be QUIC. What now?
**A1**: Three paths: (1) force downgrade — iptables/firewall drop UDP:443, and the App usually falls back to HTTP/2 over TCP; (2) use a QUIC-capable mitm (e.g. a newer mitmproxy, or a dedicated QUIC proxy); (3) export session keys via the SSLKEYLOGFILE environment variable and decrypt in Wireshark.
**Q2**: The App doesn't fall back, runs QUIC only, and has pinning?
**A2**: Switch to hooking the client's QUIC library (commonly cronet / quiche) and grab plaintext at the application layer instead of decrypting at the network layer.
**Q3**: The client has cronet statically compiled into the .so?
**A3**: Hook cronet's high-level API directly (UrlRequest.write / onResponseStarted); at that layer the bytes are still plaintext.

### Emulator detection preventing debugging
**Q1**: The App exits as soon as it enters the emulator, saying "emulator not supported". What now?
**A1**: Determine what it detects: ro.product.model / ro.hardware / ro.kernel.qemu in build.prop, qemu-related devices under /dev, Goldfish/Ranchu in CPU info, sensor count, Bluetooth, SIM card. Use magisk + modify build.prop, or frida hook the static fields of the Build class.
**Q2**: Still exits after the changes — so it has native-layer detection?
**A2**: Hook __system_property_get and tamper with all qemu-related key return values. Or just go to a real device + root and be done with it.
**Q3**: The real device is also flagged as an "abnormal environment"?
**A3**: Most likely magisk/root/frida was detected. Switch to hidden solutions: Magisk DenyList, Zygisk, shamiko; use frida-gadget static injection instead of attach for frida.
**Q4**: All detected, want to verify quickly without getting bogged down?
**A4**: Orthogonal pivot: don't fix the client environment — instead [take a real clean device] for real-device operation + capture at the network layer with tcpdump/pcap, without touching the client process. Pinning still has to be handled, but the detection hurdle is bypassed entirely.

### Root/jailbreak detection makes the App refuse to launch
**Q1**: The App crashes immediately on detecting root. How do I locate it within three minutes?
**A1**: Hook common detection points: File.exists checking /system/xbin/su, Runtime.exec("su"), getprop ro.build.tags for test-keys, PackageManager checking for Magisk/Xposed package names. iOS is similar: stat /Applications/Cydia.app, fork() != -1, searching dyld for substrate/substitute.
**Q2**: Too many detection points, hooking one by one is too slow?
**A2**: Use ready-made tools: RootBeer / anti-detect frida script, objection android root disable, A-Bypass / Shadow jailbreak-detection bypass tweaks on iOS. 80% of Apps pass directly.
**Q3**: Ready-made tools don't pass — so it has self-developed SDK-layer detection (e.g. Legu/NetEase Yidun)?
**A3**: Grab strings to locate that SDK's detection function, usually called checkEnv / isSafe / getSecInfo, returning a bool or error code; hook it to force a "safe" return.
**Q4**: That function is inside a VMP and can't be hooked?
**A4**: Switch to [hijacking the downstream consumption point] — no matter how it detects, it must ultimately decide "exit or not" based on the result; find that System.exit / abort / dialog call site and short-circuit the upstream condition.
**Q5**: Detection + exit are all in native and tightly coupled — any other way?
**A5**: Orthogonal pivot: don't root, use [no-root solutions] — sideload + TrollStore on iOS, VirtualApp/Taichi/Xposed no-root solutions on Android to run the App in a controlled container.

### Frida detected/killed
**Q1**: The App exits immediately after attach, or can't be attached at all?
**A1**: Common detection: searching /proc/self/maps for frida/gum/gadget, scanning port 27042, detecting D-Bus, detecting thread names. Use frida-gadget with a changed port + changed process/thread names + hook the relevant syscalls (intercept openat requests for /proc/self/maps and return filtered content).
**Q2**: All these conventional bypasses are targeted?
**A2**: Switch hook engines: use Xposed / LSPosed (zygote-based, no gadget injection), or use a non-intrusive approach like stalker + hardware breakpoints.
**Q3**: Want something lighter?
**A3**: Switch to unicorn/qiling for offline emulation — pull the crypto function out of the .so and run it in your own process, without touching the App process. Suited to "just want to solve one function" scenarios.
**Q4**: The target function depends on JNIEnv / external state and won't run under emulation?
**A4**: Orthogonal pivot: reverse the whole App to find the pure algorithm implementation and rewrite it in Python/JS; or take a sacrificial device as an oracle and have it compute for you via adb + socket.

### Hardcoded key not found, all assembled at runtime
**Q1**: Searched all strings statically, nothing key-like — it must be assembled at runtime?
**A1**: Check three assembly methods: (1) user info + constant salt hashed together; (2) delivered in the server's first response; (3) decrypted from a byte array in native. Respectively: hook the key parameter of Cipher.init, hook the field parsing in onResponse, hook the decryption function when the .so loads.
**Q2**: The key is delivered by the server, so how is the first request encrypted?
**A2**: There must be a [bootstrap protocol] — usually the first request completes the handshake with a fixed key (hardcoded / RSA-encrypted temporary key), then switches to a session key. Find the encryption function of that bootstrap packet; that's the dead point and is necessarily solvable.
**Q3**: The key differs on every launch, making offline reproduction hard?
**A3**: Give up on offline; go with [real-time proxy] mode: a mitmproxy addon grabs the key in the middle and decrypts on the spot, without pursuing offline replayability.
**Q4**: Want to be able to decrypt offline too?
**A4**: Persist the key — when hooking Cipher.init, store the key + request id into sqlite, and later look up the key by request id for offline analysis.

### How to capture in a non-jailbroken iOS environment
**Q1**: The client is an iOS App, no jailbroken device, and the budget isn't enough to buy one. What now?
**A1**: Three paths: (1) use sideloadly / AltStore to re-sign a version with the SSKS (SSL Kill Switch) dylib, kill the pinning, then install it on a normal device; (2) use TrollStore (on specific iOS versions), which is nearly equivalent to jailbreaking; (3) find an out-of-warranty old iPhone and just jailbreak it.
**Q2**: The target App has anti-resign detection (verifying the signature or embedded.mobileprovision)?
**A2**: Switch to hooking the detection points: code signature verification generally goes through SecCodeCopySelf or directly reads the __TEXT segment hash. Hook it at the dylib layer.
**Q3**: No iOS conditions at all?
**A3**: Orthogonal pivot: the Android version usually shares the backend API with iOS, so capturing Android equals capturing the protocol — unless it's a purely iOS-exclusive feature.

### Client anti-replay (timestamp+nonce+sign) blocks replay
**Q1**: A captured request replayed 5 seconds later reports "request expired" or "nonce duplicate"?
**A1**: The three fields are the resistance factors: timestamp (validity usually seconds to minutes), nonce (monotonically increasing or random dedup), sign (hash of the former two). To replay you must be able to [re-sign], and re-signing requires the key. Go back to the "signature field location" chain.
**Q2**: Got the signing algorithm and can re-sign, but the server still rejects?
**A2**: Check the nonce policy. If the server stores a nonce set for dedup, the same nonce can only be used once — every replay must use a new nonce. If it's a client-side monotonic seq, you have to predict the latest seq the server has recorded.
**Q3**: The nonce is a session-related UUID that can't be derived?
**A3**: Switch to [in-session construction] — don't replay offline; instead take over the current App session: hook or mitm-modify the content of the request [currently being sent], with timestamp/nonce both using legitimate values generated by the App itself.

### JSBridge / WebView hybrid app capture
**Q1**: The target App's main business is H5 running in a WebView, with Native only as a shell. How do I capture?
**A1**: If the WebView has proxy settings, use the system proxy (easy); pinning usually proceeds in WebViewClient.onReceivedSslError, easy to bypass. The real work is in the JSBridge — the interface between native and JS communication is the attack surface.
**Q2**: How do I enumerate JSBridge methods?
**A2**: Search addJavascriptInterface and list the registered object names and methods; on iOS search WKUserContentController.add. Once enumerated, call them directly from the JS console — the permissions are often beyond expectations.
**Q3**: The WebView uses a custom URL interception scheme (e.g. xxbridge://...)?
**A3**: Hook shouldInterceptRequest / shouldOverrideUrlLoading to print all URLs and reverse the protocol format.
**Q4**: The JSBridge has token validation so only trusted H5 can call it?
**A4**: Switch to [hijacking the trusted H5 domain] — MITM-replace the JS returned by that domain and inject your payload; or exploit the WebView vulnerability that allows file:// to load local resources.
### Packet capture environment is fine but business functionality is broken
**Q1**: Packet capture goes smoothly, but key endpoints like login/payment just don't work in the capture environment, yet work fine without capturing?
**A1**: Most likely 【risk-control reporting】 was triggered. The App deliberately fails the function in an abnormal environment, denying you usable response samples. Check whether extra requests are sent to risk-control endpoints (common domains of several cloud vendors' risk-control SDKs).
**Q2**: Found the risk-control reporting point, want to kill it?
**A2**: Three approaches: (1) hook the reporting request so it always returns "environment normal"; (2) hook the reporting result handling so the business layer always gets safe; (3) just cut off the network for reporting — block that domain with iptables; some Apps fall back to "trust" when offline.
**Q3**: The server doesn't trust client-side signals and does its own secondary check (device fingerprint reverse lookup)?
**A3**: Switch to 【device fingerprint forgery】 — uniformly forge IMEI/androidId/mac/screen resolution/timezone so the server thinks it's the same ordinary device.
**Q4**: Can't break the risk control, want to grab business samples quickly?
**A4**: Orthogonal pivot: use a real device + no capture, with 【physical-layer recording】 — phone screen recording + adb logcat + Charles only as an http observer (no TLS decryption), get runnable samples then analyze offline.

### Short connections vs long connections running mixed
**Q1**: The App uses both HTTP short connections (login, queries) and long connections (push, chat), want to capture everything?
**A1**: HTTP goes through the standard proxy; long connections are usually socket or WS, requiring a capture tool that supports arbitrary TCP. Use mitmproxy's tcp mode + wireshark as dual tools.
**Q2**: The long connection is a private protocol over custom TLS?
**A2**: Follow the "private binary protocol" chain. After bypassing TLS, enter application-layer byte stream analysis.
**Q3**: Fields on the short and long ends are related (the token issued by the short connection is used for long-connection auth)?
**A3**: Capture order matters — record the short-connection response first, then check whether the long connection's first handshake packet contains the same token, establish the mapping, then use the short-connection token to pry open the long connection.

### Client puts lots of business logic locally, server endpoints are thin
**Q1**: Capture reveals key business (e.g. price calculation, coupon judgment) is done on the client, and server endpoints don't validate?
**A1**: A godsend — directly tamper with local state or tamper with the request. Determine which fields are "computed by the client for its own display" and which are "sent back to the server". The former just needs local tampering; the latter depends on whether the server trusts them.
**Q2**: The server only trusts its own data and ignores client reports?
**A2**: Then local client tampering only fools your own UI. Pivot to finding endpoints where the server 【reads local data and uses it without validation】, usually in payment/ordering/points redemption business.
**Q3**: The server validates strictly, and the client also does secondary validation locally?
**A3**: Pivot to business logic flaws — races, negative amounts, coupon double redemption, order status privilege escalation. These have little to do with packet capture.

### Heartbeat/keepalive structure reverse engineering
**Q1**: The long connection sends a small packet every few seconds, content looks fixed or minimal. Worth analyzing?
**A1**: Yes — heartbeats often contain time sync, session token, location or device info, making them natural samples for studying protocol header structure. Capture 20 heartbeats and diff them; the changing bits are 【dynamic fields】, the fixed bits are the 【protocol skeleton】.
**Q2**: The heartbeat is completely fixed bytes, provides no info?
**A2**: Then it's just keepalive. Go look at 【the first business packet right after the heartbeat】 — usually handshake / catch-up packets trigger after the heartbeat is established.
**Q3**: The heartbeat period itself is an anti-capture signal (period drift detects the environment)?
**A3**: Pivot to strictly preserving network timing: don't add artificial delay in the proxy, or use a transparent proxy (not via proxy but route rewriting) to reduce observable differences.

### TLS fingerprint (JA3/JA4) identifying client environment
**Q1**: The server rejects mitmproxy/curl based on JA3, only trusting the real App's TLS stack?
**A1**: Symptom: the real App works, but your curl/burp handshake gets 403. The criterion is that the response difference only appears when the 【replayer】 differs.
**Q2**: How to bypass?
**A2**: Use curl-impersonate / mitmproxy's tls_start hook or a library that specifically forges fingerprints (e.g. utls), adjusting the order of cipher_suites / extensions / groups in the client hello to match the real device.
**Q3**: The server even fingerprints HTTP/2 SETTINGS frames and window_size?
**A3**: Pivot to 【physical device relay】 — deploy a proxy App on the real device (Termux + mitmproxy or self-built socks), have external machines egress through this real device, naturally matching the fingerprint.

### Can't reverse it at all, pivot to attacking server endpoints
**Q1**: Client protection is too tough, a week in and still haven't cracked the three layers of pin/encryption/risk control. Give up?
**A1**: Criterion: if the attack goal is "accessing server data/permissions" and the client is just the entry point, then when it won't budge, pivot to attacking the server. Because the server is usually the weaker link in the team.
**Q2**: Pivoting to the server, no API docs in hand, how to start?
**A2**: From other info sources: (1) H5/mini-program/Web versions usually have open APIs; (2) even one plaintext request you captured can serve as a seed for endpoint enumeration; (3) search Github/search engines for the domain + swagger/openapi/actuator/druid.
**Q3**: The server is also heavily defended (WAF + strong auth)?
**A3**: Pivot to 【subdomains/edge services】 — the main domain is heavily defended, but subdomain test/admin/internal/doc sites are often wide open. Recursive subdomain enumeration + port scanning.
**Q4**: When to completely give up on this App target?
**A4**: Client won't budge + all server exposure surfaces are seamless + no social engineering/supply chain entry. Then record per red-team rules, preserve evidence, write a non-exploitable conclusion, don't force-attack non-compliant targets.

### App actively detects proxy settings during capture
**Q1**: Turn on the system proxy and the App reports "network error", turn it off and it works again?
**A1**: The App detects via ProxySelector / System.getProperty("http.proxyHost") or NetworkInfo. Bypass: use a 【transparent proxy】 instead of a system proxy — iptables redirect to mitmproxy's transparent port, the App can't perceive it at all.
**Q2**: Transparent proxy also fails, meaning it detects deeper (e.g. abnormal NIC / connection source IP)?
**A2**: Pivot to 【gateway-level capture】: connect the phone to a WiFi you control, capture at the gateway (OpenWrt + tcpdump / mitmproxy), the App egresses normally from any angle.
**Q3**: All fail, the App has certificate pinning?
**A3**: Back to the pin bypass chain. The capture tool layer is already transparent, what's left is the head-on fight against pin.

### Locating the specific address of the encryption function in the Native layer
**Q1**: Already know encryption is in the so, but function names are stripped/static analysis takes time. How to speed up?
**A1**: Use behavior-based locating — hook libc's send/write, get the call stack of the ciphertext (Thread.backtrace), the topmost so address in the stack is near the encryption function; offset to the symbol table (even if stripped, there's a certain range).
**Q2**: The stack is all libc/libart, no business so visible?
**A2**: Means there's async (thread/handler) splitting in between. Instead hook the topmost call in the Java layer that can trigger encryption (e.g. request construction), then follow the JNI calls down.
**Q3**: The JNI layer uses dynamic registration (RegisterNatives), can't see the function name mapping?
**A3**: Hook RegisterNatives itself, print out the (name, signature, fnPtr) triple, directly obtaining the complete mapping table from java method names to native addresses.

### How to elegantly construct Fuzz after capturing data
**Q1**: Already can encrypt/decrypt arbitrarily, want to fuzz server endpoints, which parameters to start with?
**A1**: Priority: (1) numeric types (id, amount, offset, limit) — boundaries, negatives, oversized; (2) strings — SQLi/SSTI/XXE signatures; (3) state fields (status, role, type) — privilege escalation; (4) hidden fields not in docs but occasionally sent by the client (debug=1, mock=true).
**Q2**: The server rejects every time, can't tell whether the signature broke or the fuzz payload triggered the WAF?
**A2**: Fix a baseline. First send a known-valid request to confirm the signature and chain are fine, then change a single field; if the response differs, that's the semantic feedback of that field. Controlled variable method.
**Q3**: Fuzzing triggers a suspected SQL error but it's incomplete?
**A3**: Pivot to a dedicated approach — use sqlmap or write your own blind injection targeting that parameter; make the signature part an auto-recomputable middleware (mitmproxy addon) so every sqlmap request is automatically re-signed.
**Q4**: The server rate-limits strictly, fuzzing immediately gets 429?
**A4**: Orthogonal pivot: lower the rate + rotate multiple accounts/IPs; or abandon generic fuzzing and read the docs/endpoints carefully for targeted vulnerability hunting.

### Client has hot updates/remote config
**Q1**: Capture reveals a large zip/js/lua pushed after startup, possibly a hot update?
**A1**: Save it. It may contain new endpoints, test features, hidden configs, debug switches. The hot-update package decryption key is usually also on the client.
**Q2**: The hot-update package has strict signature validation, the client refuses to load after tampering?
**A2**: If the goal is just 【reading】, that's enough, no tampering needed; if you want to poison it, pivot to hooking the validation function to return true.
**Q3**: The hot-update trigger condition is a specific user/AB test?
**A3**: Pivot to modifying the user_group / abtest_id / version parameters reported by the client, so the server pushes the experimental group config.

### Analyzing session isolation related to multiple devices/accounts
**Q1**: Captured account A's session, want to use it for account B, but find the server strictly binds deviceId?
**A1**: Means the server does device-account binding validation. Changing deviceId requires changing the whole fingerprint set including pushToken, androidId, etc.; changing just one isn't enough.
**Q2**: Got account B's session sample to compare, what are the differing fields?
**A2**: Diff all fields, classify: 【true session credentials】(token), 【device dimension】(deviceId, uuid), 【business dimension】(uid, roleId). Cross-account access only needs the first two categories replaced wholesale.
**Q3**: The server actively compares the deviceId sent in A's request with the historical binding, impersonation triggers an alert?
**A3**: Pivot to 【obtaining account B's real device info】 — if the goal is to get data, not to attack B, don't force impersonation; instead find 【vertical privilege escalation】(use account A to access B's resource id).

### Captured data that looks like ciphertext but is actually compressed
**Q1**: Body is high-entropy, thought it was encrypted, no gzip/zstd header either?
**A1**: Don't rush to treat it as encryption. Look at the first 2 bytes: 0x1F8B is gzip, 0x789C/0x78DA is zlib, 0x28B52FFD is zstd, 0x04224D18 is lz4. Some Apps strip the magic and send raw deflate directly; try inflate(-15) directly.
**Q2**: Plaintext after decompression?
**A2**: Then it's not encryption at all, just compression. The attacker profits — analyze directly.
**Q3**: Still binary after decompression?
**A3**: Then it's "compress-then-encrypt" or "encrypt-then-compress", continue along the encryption chain.

### Deciding between Frida, Xposed, or static patch
**Q1**: Want a persistent bypass, frida / xposed / statically modifying the apk, which to choose?
**A1**: Scenario decides: (a) short-term debugging/multiple attempts → frida, fast iteration; (b) long-term use + multiple launches → xposed/lsposed, persistent and stable; (c) share with others / don't want to install root → static patch apk and repackage.
**Q2**: The target only needs to run once to get data, choose frida but the App has anti-frida?
**A2**: Pivot to frida-gadget static injection (pack the frida runtime into the apk), evading runtime detection.
**Q3**: Want a feature to be usable long-term in production?
**A3**: Static patching smali is the most stable, but must pass signature validation — after re-signing you need to bypass signature detection (hook PackageManager.getPackageInfo's signatures field to return the original signature).

### Data correlation analysis: how many requests behind one operation
**Q1**: Clicking a feature once, the App sends several requests, which is the "key one"?
**A1**: Sort by response body size, status code, path keywords. The endpoint that does the real work usually has business verbs (order/create/submit/pay/confirm), auxiliary endpoints have log/report verbs (report/track/log/stat).
**Q2**: The key endpoint depends on the return values of the previous ones (e.g. preOrder → order)?
**A2**: Build the dependency chain — execute once manually, record the input-output relationship of each request, mark which fields are "carried down from the previous response". This is the complete business flow; replay must be in order.
**Q3**: Want to skip the preceding steps and call the last step directly?
**A3**: Try it. If the server writes state at each step (sessionStorage/redis), missing prerequisites will error; if it's just the client's own guidance, skip directly. Criterion: whether the error message has semantics like "previous step not completed".
### Packet capture environment is fine, but only a certain type of request fails
**Q1**: Most requests go through, but one domain/endpoint doesn't?
**A1**: That endpoint may: (1) use pinning on its own separate domain; (2) use a different encrypted channel (e.g. payments go through a separate SDK); (3) force the use of a specific IP range/CDN. Use nslookup + tcpdump to pinpoint each case.
**Q2**: Is it the separate SDK's (e.g. payments/risk control) own channel?
**A2**: Bypass it separately — payment SDKs usually have their own pinning and encryption; the hook target is that SDK's classes, not the host App's.
**Q3**: This endpoint is extremely important and can't be bypassed, and time is tight?
**A3**: Pivot orthogonally: don't attack this endpoint, examine its [upstream/downstream] — payments always have a pre-order endpoint and a post-order endpoint, and both ends often have weak auth; you can cut across from there.

### Determining whether a field is a [timestamp], an [incrementing id], or a [random nonce]
**Q1**: There's a 13/10-digit numeric field in the request and you don't know what it is?
**A1**: Judge by length — 10 digits is a second-level timestamp, 13 digits is milliseconds. Sample it multiple times and look at the deltas: if the delta equals the actual interval between two requests → timestamp; if the delta is tiny and always increasing → seq; if the deltas are erratic → random nonce.
**Q2**: The length is neither 10 nor 13, but 16 digits?
**A2**: It could be a timestamp + random suffix, a nanosecond-level timestamp, or a snowflake id. Check whether the high bits track time.
**Q3**: The field is a short hex or base64 string?
**A3**: Most likely a uuid variant or a client request id, usually used only for log tracing and not involved in auth.
**Q4**: Not sure whether it affects auth?
**A4**: Binary-search test — send it once with the field emptied, or once with one byte changed, and look at the response: (a) succeeds directly → the server doesn't validate this field; (b) returns a signature error → it participates in signing but not necessarily in auth; (c) returns "expired/duplicate" → it participates in anti-replay. Use that to decide whether it's worth the effort to forge it.
