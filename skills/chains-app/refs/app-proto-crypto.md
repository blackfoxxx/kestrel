# App Client · Communication Protocol and Encryption Recovery

### Getting an Unfamiliar App: Traffic First or Static First?
**Q1**: The target gave you an apk/ipa and you need to recover its communication protocol. Should the first step be capturing traffic to see the flow, or decompiling first?
**A1**: Capture traffic first to characterize it, then locate statically. Traffic is "fact"—it immediately tells you: whether it uses HTTP, whether there's TLS, whether the body is plaintext/base64/ciphertext, and whether there are risk-control fields like sign/ts/nonce. Don't dive straight into the decompilation ocean; you'll easily get lost among tens of thousands of classes. Criterion: capture 5–10 typical requests (login, list, order), look at the request body shape, first form a hypothesis of "what kind of protocol this is," then go reverse with questions in hand.
**Q2**: You captured traffic, but the body is an incomprehensible string. How do you quickly characterize it?
**A2**: Three looks: check whether the length is a multiple of 16 bytes (suspicion of symmetric block cipher), check the character set (pure base64/hex/or binary), and check whether there's a fixed header magic number. For base64, decode one layer first to see if structure emerges; fixed-length and high-entropy → AES/SM4; starts with 30 82 and the like → ASN.1/RSA/certificate.
**Q3**: Which function is the most time-efficient entry point for static decompilation?
**A3**: Don't read through everything; do "keyword-driven search": search sign/encrypt/AES/doFinal/getBytes/Cipher, search path strings in request URLs, search Content-Type. String constants are the road signs of the reversing world—follow cross-references up the strings to find the layer that assembles the request.
**Q4**: The "capture traffic first" path failed—you can't capture any packets at all, and the proxy is blank. What now?
**A4**: Shift to the hypothesis dimension of "this isn't standard HTTP proxy traffic." It may use non-HTTP custom TCP, QUIC/UDP, or proxy escape (not reading the system proxy). Switch to transparent gateway capture (iptables redirect / VPN-mode capture tools) to intercept at the link layer rather than the application-layer proxy.
**Q5**: Transparent capture shows TCP streams but they're all binary, not HTTP?
**A5**: That means it's a custom binary protocol. Move to the "protocol structure recovery" subtask: first frame by TCP stream, find the length field (packet/fragment boundaries), then guess the TLV structure, while statically searching socket/OutputStream/ByteBuffer to locate the packing function.
**Q6**: Time is tight—how do you decide whether to keep digging statically or switch to dynamic hooking?
**A6**: The criterion is "is the key logic readable." If the decompiled output is clean Java and key functions are readable at a glance → continue statically, lowest cost. If heavily obfuscated / inside so / white-box → don't gnaw at it; switch to dynamic hooking to grab plaintext and keys at runtime, trading time for readability.

### HTTPS Capture Blocked by Certificate Pinning (SSL Pinning)
**Q1**: You installed the system certificate, the browser can capture, but the App errors out and disconnects as soon as it goes online—classic Pinning. How to break it?
**A1**: First confirm it's Pinning (SSL handshake / cert verification failure, not a business error). Break it in cost order: first try universal bypass scripts (Frida's universal unpinning) covering OkHttp/TrustManager/common frameworks; if that fails, locate the specific verification point and hook it individually.
**Q2**: The universal script ran but it still disconnects—does that mean verification isn't in the standard place?
**A2**: It means Pinning is at an unconventional layer: it may do certificate comparison in native so, use BoringSSL self-verification, or verify the response rather than the handshake. Move to the so layer, hook low-level functions like SSL_CTX_set_custom_verify / SSL_get_verify_result, or directly patch the verification return value.
**Q3**: You hooked the so layer too and it still fails—suspect mutual authentication (mTLS)?
**A3**: This is a key pivot: if the server requires a client certificate, simply bypassing server certificate verification is useless—you're missing the client certificate. Shift to the "extract client certificate/private key" dimension—look in apk resources, assets, encrypted p12/bks, or hook KeyStore/PrivateKey at runtime to get the key material.
**Q4**: The client certificate is an encrypted p12 and you don't know the password?
**A4**: Don't brute-force the password; hook the loading point. The App itself must load it with the plaintext password—hook KeyStore.load(InputStream, char[]) to read the second parameter directly, or hook where the SSLContext is generated to get the already-initialized object.
**Q5**: The target is iOS and the Frida environment won't cooperate?
**A5**: Shift to the platform-orthogonal dimension: on iOS, prefer jailbreak + SSL Kill Switch-type tools, or objection's pinning bypass; if you really can't jailbreak, go MITM + profile trust + binary-layer hooking. iOS pinning is often in NSURLSession delegate's didReceiveChallenge—locate that callback.
**Q6**: All bypasses failed and time is running out—what fallback is left?
**A6**: Fall back to the orthogonal idea of "don't decrypt the link, just get plaintext at the endpoint": give up viewing plaintext at the transport layer, and instead hook the App's internal encryption function entry (whose parameters are the plaintext), or hook the response decryption function exit. What you want is plaintext semantics—you don't necessarily have to get it at the network layer.

### Traffic Captured but the Body Is Wholly Encrypted—Can't Find the Encryption Entry
**Q1**: The request body is a whole block of ciphertext, and you want to modify parameters and replay. First you need to find the code that assembles + encrypts it. Where to start?
**A1**: Use "plaintext keyword reverse lookup." You know some plaintext parameter value (e.g. the phone number/username you entered). At runtime, hook common encoding/encryption entries (getBytes, String→byte, Cipher.doFinal, Base64.encode), search the stack for calls where this plaintext appears, and follow the call stack to locate the packing function.
**Q2**: You hooked doFinal but it triggers too much—too noisy to tell which is the target?
**A2**: Add filters: by data length, by the URL before/after the call, by thread, by whether it contains your marker plaintext. Or reverse-hook from the network send point (OkHttp Interceptor / write(byte[])) to get the ciphertext, then use the ciphertext to reverse-lookup which doFinal produced it.
**Q3**: You located the encryption function, but it calls a bunch of custom transforms and you can't be bothered to reverse line by line. How to go fast?
**A3**: Don't reverse the algorithm; do "function-level RPC": directly hook this function and expose it as an active-call interface—input plaintext get ciphertext, input ciphertext get plaintext. Use the App as an encryption/decryption black-box oracle, bypassing algorithm details.
**Q4**: The "find the encryption entry" path is completely stuck—you can't locate it no matter what?
**A4**: Shift to the "response side" orthogonal entry. When the request encryption function is hard to find, the response decryption function is often easier to catch—because after decryption it's immediately parsed as JSON and setText to display. Hook the JSON parsing entry (fromJson/JSONObject construction) or the UI render point, reverse-lookup the decryption function, then infer the request encryption by symmetry.
**Q5**: Switching to the response side also fails—suspect encryption is in native?
**A5**: Move to the so layer: use hooks to record the JNI boundary (RegisterNatives to get native function addresses), print the byte[] going in and out of native. Don't worry about how the so computes internally—first confirm the plaintext/ciphertext form at the JNI boundary, narrowing the black-box boundary to the native entry.
**Q6**: You just want to quickly verify a vulnerability, not fully recover the encryption—is there a shortcut?
**A6**: Yes—if the goal is just "send a specific encrypted request to hit some endpoint," use the App itself as the encryptor: via hooking, make the App run through its normal send flow with plaintext you control, intercept the legitimate ciphertext packet it produces, and directly replay/modify it—without recovering the algorithm at all.

### Determining Which Encryption Algorithm Is Used
**Q1**: You have the encryption function but no comments—how do you tell whether it's AES, DES, national crypto, or homegrown?
**A1**: Look at characteristic constants. AES has the S-box / Rijndael constant table, SHA-256 has K constants, MD5 has the magic number 0x67452301, SM4 has fixed CK/FK. Searching these constant tables in the decompiled code instantly identifies the algorithm. Block length 16 → AES/SM4, 8 → DES/3DES.
**Q2**: You see it calls the standard Cipher.getInstance—how do you confirm the mode and padding?
**A2**: Just read getInstance's string parameter—"AES/CBC/PKCS5Padding" and the like are obvious. Focus on the IV source: is it fixed, randomly prepended to the ciphertext header each time, or derived from the key. Getting IV handling wrong makes replay/construction fail.
**Q3**: The algorithm name in getInstance is a string assembled at runtime—invisible statically?
**A3**: Go dynamic: hook Cipher.getInstance to print the actual transformation string, hook init to print the key and IV byte[]. At runtime everything is clear—don't wrestle with string concatenation in the static code.
**Q4**: You determined it's a "standard algorithm" but your own reproduction just won't match—where's the error?
**A4**: Common pitfall checklist: character encoding (UTF-8 vs GBK), whether the key is used directly or first hashed/truncated, whether the IV is prepended, whether it's gzipped before encryption, whether base64 is standard or URL-safe, whether there's a trailing newline. Fix each variable one by one, and use a set of plaintext/ciphertext pairs measured from the App as the "gold standard" to align against.
**Q5**: Reproduction still won't match—suspect it's not a standard algorithm but modified?
**A5**: Shift to the "modified verification" dimension: many Apps modify the S-box, change the number of rounds, or add XOR/byte permutation before and after the standard algorithm. Stop assuming the standard library—go back to the decompiled code and compare round-function constants one by one, or simply give up reproduction and switch to the RPC black-box call mentioned earlier.
**Q6**: You determine it's national crypto SM2/SM4 but you're unfamiliar with the toolchain?
**A6**: Switch to national-crypto-specific tools/libraries (gmssl / bouncycastle national crypto extensions). SM4 usage is analogous to AES; SM2 is asymmetric, analogous to ECC (note the C1C2C3 vs C1C3C2 ciphertext arrangement order—this is the most commonly stepped-on pitfall).

### Locating Hardcoded Keys
**Q1**: You've confirmed it's AES and now need to find the key—suspect it's hardcoded. Where to look?
**A1**: Trace back from the second parameter of Cipher.init. Common key hiding places: string constants, strings.xml/resource files, assets, concatenated strings, obtained from native getKey(). First cross-reference the SecretKeySpec construction in the decompiled code—90% of the time you can trace it to the source.
**Q2**: The key is assembled from several string segments + transforms—static tracing is exhausting?
**A2**: Don't compute by hand—dynamically hook the SecretKeySpec constructor to directly print the final key's byte[]. No matter how it's concatenated or transformed, at the moment the key object is constructed it must be the complete plaintext key.
**Q3**: The printed key is different on every run?
**A3**: That means it's a dynamic key, not hardcoded. Shift to "key source" analysis: it may be derived from device fingerprint, delivered by the server, or a one-time-pad key negotiation. At this point looking for a single hardcoded key is the wrong direction—you need to recover the key generation/negotiation logic (see the key negotiation entry).
**Q4**: The key is in so, returned by native getKey, and static IDA is also obfuscated?
**A4**: Go dynamic: hook that native function's return value, or hook the JNI boundary to grab the returned jbyteArray. No matter how hard the so is obfuscated, it must eventually hand the key to the upper-layer Java Cipher—intercepting at the JNI handoff is the easiest.
**Q5**: The "find hardcoded key" path is completely dead (white-box cryptography, no independent key at all)?
**A5**: Key pivot: with white-box (WBC), the key is fused into table-lookup operations and no extractable key exists. Stop looking for the key—instead treat the entire white-box encryption/decryption function as a black-box RPC call, or extract the white-box tables + reverse the lookup logic (high cost, prefer RPC).
**Q6**: You found the key but it's only "one layer"—the decrypted result is still garbled?
**A6**: That means multi-layer encryption/encoding nesting. Switch to the "peel the onion layer by layer" strategy: after each layer, re-characterize the form (is it another layer of base64, is it the gzip magic 1f8b, is it another block of ciphertext), peel one layer at a time—don't expect to get it in one step.

### Frida Won't Attach / Anti-Debugging
**Q1**: You want to hook dynamically, but Frida crashes the target on attach or gets detected. What to do?
**A1**: First locate what it detects. Common: detecting the frida-server port/process name, detecting frida in /proc/self/maps, detecting TracerPid, ptrace self-attach. Treat the cause: change the frida-server name and port, use gadget injection, hook the detection function's return.
**Q2**: You changed to a non-standard port and it still gets killed—suspect maps scanning?
**A2**: Hook the maps read/string comparison and filter out lines containing "frida"/"gum"; or use a portless injection method (pack the gadget into the apk and repackage) to avoid network-feature scanning.
**Q3**: Anti-debugging is too stubborn—it keeps crashing, and hooking detection points is like whack-a-mole?
**A3**: Shift to the "lower-level runtime" dimension: use a modified kernel/LSPosed/Zygisk-type framework to hide from the system layer, or use an emulator/unidbg to pull the target so out and run it in a controlled environment, completely escaping the App's anti-debugging self-check environment.
**Q4**: Root detection makes the App not even start, so there's no chance to hook?
**A4**: Pass root detection before talking about hooking: hook File.exists to block su/magisk paths, hook common RootBeer-type libraries to return false, use Zygisk-denylist/hide the mask. When you can't even get it to start, root hiding takes priority over everything.
**Q5**: You simply can't connect to the device/the environment crashes daily, and all your time goes into the environment?
**A5**: Strategic pivot to "static first": if the dynamic environment cost spirals out of control, fall back to pure static reversing + unidbg environment supplementation to emulate key functions. Don't invest infinitely in the environment quagmire—solve what can be solved statically first.
**Q6**: The target does integrity checks, and repackaging to inject the gadget makes it error on startup?
**A6**: Switch injection method: give up repackaging and use runtime injection (ptrace-inject the gadget / LSPosed module)—bypass signature and integrity checks without modifying the apk itself. What's checked is the file; you don't touch the file.
### Can't Capture Traffic — Not HTTP Protocol
**Q1**: The proxy and transparent gateway are all set up, but I just can't capture the business traffic, yet the App is clearly going online. What's going on?
**A1**: Assume it uses a non-HTTP transport. First look at connections on the device: use netstat/ss to see which TCP/UDP connections the App has established and what ports it's connecting to. Odd ports other than 443 and UDP connections all suggest a custom protocol or QUIC.
**Q2**: I see it connecting to a non-443 TCP port, with a persistent long-lived connection?
**A2**: Long-lived connection + custom port → very likely a self-built persistent connection (IM/push/RPC). Switch to "binary protocol reconstruction": capture the raw bytes of this stream, analyze the framing, and at the same time statically search for Socket/Netty/mars/self-developed network libraries to locate the codec.
**Q3**: It's UDP, and I suspect QUIC or a self-developed UDP protocol?
**A3**: QUIC is encrypted by nature, so capturing it just gives you ciphertext — don't grind away at the link layer. Switch to endpoint hooking: hook the App's network send functions (sendto / the network library's write) to grab plaintext before encryption / after decryption; QUIC's encryption is transparent to you.
**Q4**: In the static analysis the network library is self-developed, and there's no standard send to find?
**A4**: Switch to the "data tracing" method: start from a plaintext field you know (username) and hook the encoding entry point, then follow the call stack down to the final byte write-out point — no matter what the intermediate functions are called, the endpoint is always some write(byte[]).
**Q5**: This path is a total dead end — I can't even locate the connections it establishes (possibly multi-process / native direct connections)?
**A5**: Move to the syscall layer: use strace/ltrace or eBPF to capture connect/sendto/write at the syscall layer, bypassing all application-layer wrappers. Syscalls are the last observable boundary — the App can't escape them.
**Q6**: I captured a binary stream but it's completely unstructured — how do I get started?
**A6**: Do differential analysis: perform the same operation multiple times and compare byte differences (which bytes change, which stay the same). The changing ones are usually sequence numbers/timestamps/random numbers; the unchanging ones are protocol headers/magic numbers/command words. Use behavioral diffing to infer field semantics.

### Reconstructing protobuf Without a .proto File
**Q1**: The captured body is protobuf binary, but there's no .proto definition — how do I read the fields?
**A1**: First hard-decode using protobuf's self-describing nature: protoc --decode_raw or an online raw decoder can extract the skeleton of field number + wire type + value. This step doesn't need a .proto — first get the structural outline.
**Q2**: Raw decode only gives numbers and types, not field meanings?
**A2**: Align with known semantics: you know the request contains a phone number/amount, so match by value in the raw output (a phone number will be a string, an amount an int), name each field number, and gradually rebuild a semantic .proto.
**Q3**: I want to reconstruct reliably and in bulk, rather than guessing one by one?
**A3**: Extract the ready-made descriptors from the App. Many Apps ship protobuf FileDescriptors (for reflection registration) when packaged — search the decompiled code for generated protobuf classes or .proto descriptor bytes and directly recover the full definition.
**Q4**: The fields nest messages, and there's another layer of encrypted bytes?
**A4**: A bytes field in protobuf is very likely another ciphertext or nested message. Switch to "layered form determination": judge each bytes field individually (nested pb, ciphertext, or raw binary); if it's nested pb, keep recursing with decode_raw.
**Q5**: decode_raw fails outright, reporting it's not valid protobuf?
**A5**: Switch to assumption correction: there may be another layer wrapped around it (encryption/compression/custom header). Strip the header/decrypt/gunzip first, then decode; or it isn't protobuf at all but thrift/flatbuffers/custom TLV — go back to form determination and re-classify.
**Q6**: I want to modify fields and replay, but hand-crafting protobuf is too painful?
**A6**: Use the recovered .proto to generate encode/decode code, or modify the App directly: hook the message object before serialization and change fields, letting the App serialize + encrypt + sign itself — you only change semantics, never touch bytes.

### Bypassing / Reproducing Request Signature (sign) Validation
**Q1**: I changed request parameters and replayed, and the server reports a signature error — there's a sign field. How do I reproduce the signature?
**A1**: First recover the signing algorithm: sign is usually parameter sorting + concatenation + salt/key + hash (MD5/HMAC/SM3). Hook the function that computes sign, print its input string and output, and you'll know the two keys: "concatenation rule + salt".
**Q2**: I found the sign function and figured out the input string rule, but where does the salt come from?
**A2**: The salt (appsecret) is usually hidden in constants/native/resources just like the key — same method as key location. Hooking the complete string ultimately fed to the hash is fastest — the salt will definitely appear in plaintext in that string.
**Q3**: The parameter sorting rule is complex (some fields don't participate in signing, there's nesting), and reproduction never matches?
**A3**: Align precisely: print the actual original string the App computes with, and character-by-character diff it against your own concatenation — you'll immediately see which field wasn't included, where the order is wrong, and whether there's a URL-encoding difference. Treat the App's original string as the single source of truth.
**Q4**: I simply don't want to reproduce it — can I avoid computing sign at all?
**A4**: Switch to the "borrow the knife" approach: hook the sign function and expose it as a signing oracle — you pass parameters, it returns the sign; or let the App sign for you — use a hook to inject your parameters into the normal request flow, and the App signs and sends it itself. This saves reproducing the whole algorithm.
**Q5**: This path fails — the server also validates the full encryption of the body, so changing parameters alone never passes?
**A5**: This means the signature covers the entire encrypted body — switch to "start before encryption": don't struggle at the ciphertext/signature layer, go back to the plaintext layer — use a hook to modify the plaintext parameter object before the App encrypts + signs; the subsequent encryption and signing are done automatically by the App and are naturally valid. This is the general play against interfaces with both encryption and signature double protection.
**Q6**: I also want to do unauthorized/privilege-escalation testing, but legally signing every request is too slow?
**A6**: Turn the App into a "signing proxy service": a resident hook + a local HTTP interface; your fuzz/privilege-escalation scripts send plaintext, and the App side automatically encrypts, signs, and forwards. This lets you hit this encrypted interface with conventional web testing tools.

### Timestamp + nonce Anti-Replay
**Q1**: I reproduced the encryption and signature, a single request passes, but after a while resending fails. What's going on?
**A1**: Most likely a ts (timestamp) window + nonce anti-replay. First confirm: are there timestamp and random nonce fields in the request, and do they participate in the signature? The server validates that ts is within a few-minute window and that the nonce isn't reused.
**Q2**: Confirmed there's a ts — how do I keep replay working continuously?
**A2**: Don't replay old packets — "re-sign in real time": before each request, generate ts from the current time, generate a new nonce, and recompute the signature. In other words, upgrade static replay to dynamic construction.
**Q3**: The nonce has a server-issued challenge value, not a client-side random one?
**A3**: Switch to a two-step "fetch challenge, then respond" flow: first request to get the server nonce/challenge, then use it to construct the response. What reverse engineering needs to recover is the "challenge→response" computation relationship, not a fixed value.
**Q4**: The timestamp also involves client clock sync / server time offset correction?
**A4**: Hook the place where time is obtained and see whether it uses local time or a server-issued baseline time; if it's a server baseline, first hit a time-sync endpoint once to get the offset, and use "server time" rather than local time when constructing requests.
**Q5**: Everything is correct and it still fails — the anti-replay mechanism simply can't be bypassed?
**A5**: Switch to the orthogonal dimension of "don't replay, go live": give up offline construction and turn the App directly into a real-time proxy (hook plaintext injection), so every request is a legitimate request generated live by the App, with ts/nonce/signature all produced by the App in real time — anti-replay is powerless against you.
**Q6**: I want to run interfaces in bulk but the nonce has rate limits / is single-use?
**A6**: When assessing that this is a protection rather than a bypassable point, adjust the testing strategy: lower concurrency, fetch nonces serially, or focus on logic flaws (verify privilege escalation/parameter tampering with a small number of legitimate requests) rather than high-frequency fuzzing. Recognize "this is a design limitation" to avoid wasting effort here.

### Unpacking a Packed App
**Q1**: Opening the decompiler shows very few classes, or class names are all the packer's loader — it's packed. How do I unpack it?
**A1**: First identify the packer type (look at package names/characteristic .so files: several common commercial packers have fingerprints). Unpack by generation: first-generation packers keep the whole dex in memory — use memory-dump tools to pull the dex out at runtime; higher-generation extraction packers (method-level extraction) require active-invocation/dex-patching unpackers.
**Q2**: The dumped dex has empty method bodies (CodeItem extracted)?
**A2**: This is a function-extraction packer. Switch to "active-invocation unpacking": use frameworks like FART/Beidou to traverse all methods and trigger decryption/recovery, dumping CodeItem before method execution and backfilling it, reassembling a complete dex.
**Q3**: I only care about a few key encryption functions and don't want to unpack the whole App?
**A3**: Precision strike: locate the target class/method and use a hook to single-point dump at the moment it's called and the code has been restored to memory, or simply hook its inputs/outputs to get plaintext without unpacking at all. Unpacking is a means, not the goal.
**Q4**: The unpacked dex still fails to decompile / has a broken structure?
**A4**: Repair the dex header and references (with the unpacker's built-in repair or a dedicated tool), or switch to another decompiler for cross-validation. Breakage is often due to a wrong dump timing — retry with a later dump point.
**Q5**: The key logic isn't in the dex at all — it's all been moved into .so?
**A5**: Switch to the .so layer: the packer has nativized the core logic, so unpacking the dex is wasted effort. Reverse the .so instead (IDA/Ghidra), or hook the JNI boundary / emulate with unidbg — the battlefield moves from the Java layer to the native layer.
**Q6**: The unpacking environment keeps crashing (the packer has strong anti-debugging)?
**A6**: Switch to the "environment isolation" dimension: use a custom ROM / specific Android version / emulator to evade the packer's environment self-checks, or use a cloud real device. A packer's anti-debugging is often tied to specific detection surfaces — changing the environment is faster than fighting the detection points head-on.

### Reverse Engineering .so-Layer Native Encryption
**Q1**: The encryption is all in libxxx.so, and IDA opens a pile of assembly — where do I start?
**A1**: Locate the entry first: look at RegisterNatives in JNI_OnLoad to get the mapping from native methods to addresses inside the .so, and jump straight to the target native function instead of wandering around the whole .so.
**Q2**: I found the function but it's too long — I don't want to read the assembly line by line?
**A2**: Observe dynamically first, then decide whether to read it closely: hook this native function's input (plaintext byte[]) and return (ciphertext); if the input-output relationship is stable, just use it as a black-box RPC and skip reading the .so internals entirely.
**Q3**: I must recover the algorithm (e.g. to compute offline in bulk), and the .so is OLLVM-obfuscated (control-flow flattening)?
**A3**: Switch to deobfuscation: use symbolic execution/deflattening scripts (based on IDA/Miasm/Triton) to recover the original control flow, or use unicorn/unidbg to directly emulate this code — feed inputs and take outputs as a black box, bypassing the pain of reading obfuscated static code.
**Q4**: The .so also has native anti-debugging (ptrace self-attach, detection)?
**A4**: Hook/patch out the native anti-debugging: hook ptrace to make it return success, patch the detection branches. Or run it in a pure emulated environment with unidbg — there's no real ptrace environment at all, so the anti-debugging logic naturally fails.
**Q5**: unidbg environment patching is half done, and a pile of JNI/syscalls are missing and can't be patched?
**A5**: Weigh a pivot: if the cost of patching the environment exceeds the benefit, fall back to "real-device hook black-box invocation" — don't pursue independent reproduction detached from the App; accept an RPC solution that "requires the App to be present". unidbg suits scenarios with pure functions and few dependencies; cut losses in time when dependencies explode.
**Q6**: The .so is packed (the .so is also protected/encrypted sections)?
**A6**: Switch to .so unpacking: much .so protection decrypts code sections at runtime — after the .so is loaded and the function executes, dump the decrypted .so from memory and then take it to static analysis; or hook directly in the decrypted memory.

### White-Box Cryptography (WBC) Identification and Response
**Q1**: Looking for the encryption function, I find no independent key, just a pile of huge lookup tables and bit operations — I suspect white-box. How do I confirm?
**A1**: White-box characteristics: oversized static tables (tens of KB to MB lookup tables), dense byte substitution + XOR, no identifiable independent key variable, and an algorithm structure that looks like AES but is stuffed into tables. Seeing "big tables + table-lookup pipeline" is basically enough to judge it white-box.
**Q2**: After confirming white-box, should I still try to extract the key?
**A2**: Usually don't bother. White-box is designed precisely so the key doesn't exist in plaintext; extraction requires specialized white-box attacks like DFA/BGE at extremely high cost. Red-team practical priority: first use the white-box function as a black-box RPC — being able to encrypt/decrypt is enough.
**Q3**: But I need to encrypt/decrypt offline in bulk, detached from the device?
**A3**: Extract and move the entire white-box implementation: fully dump the lookup-table data + operation logic, and emulate it with unidbg/unicorn or port it into a standalone program. What you move is "an encryption machine with tables", not the key.
**Q4**: The white-box is in the .so and bound tightly to anti-debugging/integrity checks — it crashes as soon as you touch it?
**A4**: Switch to a "use it in place" strategy: don't move it — expose the white-box function as a local service on the real device (hook + local interface), let it run normally in its native environment, and call it remotely. This bypasses all environment dependencies triggered by relocation.
**Q5**: I want to actually break the white-box and get the key (e.g. to forge a large number of credentials) — is it worth it?
**A5**: Make an ROI judgment: white-box differential fault analysis can indeed yield the key, but it requires specialized cryptanalysis investment. Unless the target is extremely valuable and large-scale offline forgery is mandatory, this path is usually not worth it on a red-team timeline — go back to the RPC/black-box solution.
**Q6**: White-box plus dynamic key negotiation stacked (the tables are also delivered)?
**A6**: Switch to the "negotiation flow recovery" dimension: if the tables/parameters are delivered by the server, there's a key/parameter distribution protocol layer — first recover the distribution protocol to get the current session's tables, then talk about using the tables. The battlefield shifts from "breaking the tables" to "capturing the distribution".
### Key negotiation / one-time pad (DH/ECDH/delivery)
**Q1**: The hooked key changes every time, confirming it's a dynamic key — how do I recover it?
**A1**: First distinguish "negotiation" from "delivery". Look for a handshake request: client sends public key/nonce, server returns public key/encrypted session key → negotiation (DH/ECDH/RSA wrapping). An endpoint directly delivering a ciphertext key → server-side delivery. Capture the handshake messages to classify it.
**Q2**: It's ECDH negotiation, and I want to recover the session key?
**A2**: Since you have full control on the client, you don't need to break DH — hook the session key generated after negotiation completes (at the KDF output / SecretKeySpec construction), grab the symmetric key for this session directly, and use it to decrypt the whole session's traffic afterward.
**Q3**: I want to decrypt a previously captured traffic segment offline (post-mortem forensics style)?
**A3**: You need the session key or private key from that time. If the client private key is static (RSA wrapping scenario), extracting the private key lets you decrypt historical traffic; if it's an ephemeral ECDH key, without the intermediate values from that time you can't decrypt it — you must hook in real time. Determine which case it is before deciding whether "post-mortem decryption" is possible.
**Q4**: The server-delivered key is itself encrypted by an upper-layer key (key chain)?
**A4**: Peel up the key chain: find the upper-layer key that decrypts the "delivered key ciphertext" (often a hardcoded root key or device-derived key) and decrypt the session key. With layer upon layer of nesting, the easiest approach each layer is to "hook the exit of the decryption function" to grab the next layer's plaintext.
**Q5**: The negotiation mixes in a server nonce, and I want to MITM-tamper but can't get through?
**A5**: Pivot: if the goal is decryption/construction rather than MITM, don't do MITM. On the client you are a "legitimate party" — just operate with the session key hooked on the client; you don't need to meddle in the negotiation. MITM is a tool only for when "I'm not a communicating party".
**Q6**: The whole negotiation is in native and also white-boxed, so even real-time hooking can't get a clean symmetric key?
**A6**: Fall back to the final usage point: no matter how complex the negotiation, business data always has to pass through some key once via Cipher.doFinal / a native encryption function. Hooking the parameters at "the one call that actually encrypts/decrypts business data" is the final convergence point for all the complexity of key negotiation.

### Hybrid apps / mini-programs / H5 traffic capture
**Q1**: The target is a mini-program or an H5 page inside an App; normal capture shows WebView traffic, and it's encrypted — how do I proceed?
**A1**: Separate the layers: H5/mini-program encryption logic lives in JS, not native. First capture traffic to see the request shape, then go get the JS source — mini-programs have wxapkg packages that can be unpacked to obtain source, and for H5 you just look at the remote js. The battlefield shifts from binary reversing to JS reversing.
**Q2**: The JS unpacked from the mini-program package is compressed/obfuscated?
**A2**: Use JS deobfuscation (AST restoration, variable renaming) + formatting, then search for encrypt/sign/CryptoJS keywords. JS reversing is far friendlier than native, and you can debug/execute/verify directly in a browser/node.
**Q3**: The encryption function is in JS but depends on the mini-program runtime environment (wx.xxx), so it can't be extracted to run standalone?
**A3**: Patch the environment or call it in place: fill in mocks for globals like wx to run it in node, or set breakpoints/hook directly in the mini-program devtools/debug environment and let it compute in the native environment while you grab the values. Analogous to the native RPC approach.
**Q4**: It's H5 in a WebView, and the JS calls native JSBridge for encryption?
**A4**: Pivot to the JSBridge boundary: hook the WebView's addJavascriptInterface / the bridge methods JS calls into native, and grab plaintext/ciphertext at the bridge layer. JSBridge is the handoff point between H5 and native, and encryption often happens when crossing it.
**Q5**: WebView traffic can't be captured at all (custom WebView/kernel)?
**A5**: Pivot to JS-layer hooking: directly hook XMLHttpRequest/fetch/request-sending functions in the JS engine, or inject JS to print the plaintext before the request. Bypass the link layer and grab data in the JS runtime.
**Q6**: The encryption key is in JS but is also server-delivered/dynamic?
**A6**: Converge to the usage point, same as the native approach: hook the JS encryption call (CryptoJS.AES.encrypt and the like) to print the key and plaintext — no matter where the key comes from, it's plaintext at the moment of the call. In JS you don't even need to compile to set breakpoints, which is more convenient.

### Device fingerprinting / risk-control interception
**Q1**: I've fully reproduced the encryption and signature correctly, but the request is blocked by risk control (returns a risk code/slider) — what now?
**A1**: First classify the interception cause: missing device fingerprint fields, environment identified (root/frida/emulator), abnormal behavior (frequency/no normal preceding requests). See which headers/fields the blocked request lacks that normal requests have — risk control often relies on a pile of environment-collection fields.
**Q2**: I found a device-id / risk-control token field in the request headers — is it an encrypted device fingerprint?
**A2**: Pivot to "fingerprint generation recovery": hook the function that generates this field; it collects IMEI/mac/sensors/system properties etc. into a fingerprint and then encrypts it. What you need is to have it generate a "normal-looking" fingerprint — just use the one the App generates live (hook the value), don't build your own.
**Q3**: The environment itself is judged risky (hook/root detected), causing the fingerprint to carry a risk flag?
**A3**: Go back to the environment-hiding dimension: first hide root/frida cleanly (Zygisk hiding, de-fingerprinting), let the App collect a "clean environment" before generating the fingerprint. The fingerprint is a snapshot of the environment — a dirty environment makes a dirty fingerprint, so the order is clean environment first, then grab fingerprint.
**Q4**: Risk control requires a human behavior sequence (browse first, then order), and hitting the API directly triggers risk control?
**A4**: Pivot to "behavior-chain completion": don't just send the target endpoint — fill in the normal business preceding requests (init, tracking, list), simulating a reasonable timing. Risk control looks at the behavior graph, not a single request.
**Q5**: Can't get past risk control no matter what — is this protocol-reproduction route still worth continuing?
**A5**: Make an orthogonal pivot judgment: if risk control is a hard nut, evaluate switching to a "live App proxy" — let the normal App on a real device send requests for you (hook-inject the payload), so your attack hides inside a legitimate environment and legitimate behavior, and risk control can barely distinguish it. This is the most reliable general fallback against strong risk control.
**Q6**: The goal is actually finding vulnerabilities, not bulk scraping, and risk control is just in the way?
**A6**: Set the goal straight: risk control mainly guards against bulk/automation, and logic-vulnerability verification only needs a few legitimate requests. Use "App proxy + manual/low-frequency" to send a few carefully crafted requests to verify IDOR/parameter vulnerabilities, fully avoiding the high-frequency behavior that triggers risk control.

### Requests pass but the server re-validates parameters
**Q1**: I changed the amount/ID and replayed it, the signature and encryption are all valid, but the server errors out or it doesn't take effect — why?
**A1**: The server does business-side re-validation (amount doesn't match the product, ID doesn't belong to the current user, state machine disallows it). Don't doubt the encryption reproduction — this is the logic layer. First read the error-code semantics to distinguish "technical rejection (signature/format)" from "business rejection (logic validation)".
**Q2**: How do I confirm the encryption reproduction is fine and the problem is in business logic?
**A2**: Control the variables: first replay as-is without changing any parameter — if it succeeds, the encryption chain is OK, and the failure is caused by the business validation triggered by the parameter you changed. This step separates "I encrypted it wrong" from "the server won't let me change this".
**Q3**: Confirmed it's IDOR-type business validation — how do I find changeable points?
**A3**: Pivot to the Web logic-vulnerability mindset: enumerate which parameters the server doesn't validate ownership for (changing someone else's order_id, changing quantity, changing state), and do horizontal/vertical IDOR testing. Encryption is just the shell; inside is the standard Web IDOR/logic-vulnerability battlefield.
**Q4**: Every parameter change requires re-encrypting and re-signing, making testing extremely inefficient?
**A4**: Set up an "encryption proxy": turn the App into a local encrypt/decrypt/sign proxy service, let Burp/scripts send plaintext, and have the proxy layer auto-encrypt/sign and forward, and decrypt responses back to plaintext. This lets you fuzz encrypted endpoints smoothly with mature Web testing tools.
**Q5**: One field in the re-validation is a server-computed hash/token, and it doesn't match after changing the main parameter?
**A5**: Trace the source of this associated field: is it client-computed (then recompute it too) or returned by the previous endpoint (then go through the previous step first to get a matching value). Pivot to "multi-step business flow" recovery and assemble the dependent fields in call-chain order.
**Q6**: After all this effort, the server really does validate strictly and a single endpoint won't budge?
**A6**: Pivot the attack surface: switch to other endpoints. The same App has dozens to hundreds of endpoints with uneven protection strength — old endpoints/internal endpoints/newly launched endpoints often have weak spots. Use the reproduced encryption capability to scan endpoints broadly instead of grinding on one hard point.

### Heavy obfuscation (OLLVM / control-flow flattening) that can't be read
**Q1**: Decompilation or IDA output has control-flow flattening and fake branches everywhere, impossible to read — what now?
**A1**: Don't force yourself to read it first. Assess whether you need to "understand the algorithm" — if you only need input/output, just dynamically hook/emulate execution and take values black-box; no matter how vicious the obfuscation, it doesn't affect black-box behavior. Reading source is the highest-cost path; avoid it if you can.
**Q2**: You really must recover the logic (offline bulk / can't carry the App) — how do I deal with flattening?
**A2**: Use a deobfuscation toolchain: symbolic execution (Triton/Miasm/angr) to recover the real control flow and remove the dispatcher, or IDA plugins to deflatten. Restore the obfuscated CFG into readable original logic before analyzing.
**Q3**: Strings are also encrypted (dynamically decrypted), so cross-references find no landmarks?
**A3**: Pivot to dynamic string extraction: hook the string-decryption function to bulk-dump all decrypted strings, or dump the already-decrypted string table from memory at runtime. With plaintext strings, the cross-reference landmarks come back.
**Q4**: OLLVM is also stacked with virtualization (VMP-like) protection?
**A4**: Virtualization is the hardest; reversing the VM interpreter is extremely costly. Strategic pivot: resolutely go black-box — unidbg/real-device hook lets the virtualized function execute normally while you just take input/output. Reverse the VM only as a last resort (must fully recover and can't execute).
**Q5**: angr/symbolic execution path-explodes and won't finish?
**A5**: Narrow the scope + switch to execution-style emulation: only do symbolic execution on key small functions, and use unicorn concrete execution over large ranges — feed real inputs and run once to get results, avoiding path explosion. Hybrid concrete + symbolic is more practical than pure symbolic.
**Q6**: Time budget is nearly exhausted and still can't read it?
**A6**: Cut losses in time and pivot to black-box: admit the "understand it" path isn't worth it, and go back to hook black-box RPC to meet the practical need. The red-team goal is to complete the attack chain, not publish a reversing paper — usable is enough.

### Hooked plaintext but only at specific times / unstable
**Q1**: The hook is on, occasionally it prints plaintext, but most of the time it misses or leaks — what's going on?
**A1**: Check the trigger conditions: is it multi-process (hooked the wrong process), are there multiple overloads and you only hooked one, is the timing too early and the function not loaded yet. First confirm you're hooking the process and method that actually runs the business.
**Q2**: Confirmed multi-process, and the business is in a child/native process?
**A2**: Pivot to multi-process injection: have the hook framework inject into all processes on spawn or into the specified target process, filtering by process name. Apps often put networking/encryption in a separate process, so hooking the main process naturally misses.
**Q3**: The function has multiple overloads / generic erasure causing incomplete hooking?
**A3**: Enumerate and hook all overloads, or hook a lower convergence point (the base function all overloads eventually call). Looking downstream in the call chain for the single mandatory path is more stable than chasing multiple forks upstream.
**Q4**: Timing problem — the function executes before the hook script loads?
**A4**: Switch to spawn mode (suspend on start, release after injection completes) instead of attach mode, ensuring the hook runs before the target code. Attach is one step slow and misses early calls.
**Q5**: The hook itself changes App behavior / crashes it (observer effect)?
**A5**: Reduce intrusion: don't do heavy operations in the hook (avoid heavy logging/blocking), read-only without modifying; or switch to a lighter observation method (memory breakpoints/sampling). If the App detects hook side effects, go back to the anti-debugging hiding dimension.
**Q6**: Hooked for a long time and it's always unstable — are there other ways to get the data?
**A6**: Pivot to orthogonal observation means: switch to memory scanning (scan memory for plaintext residue before ciphertext is sent), or core dump then offline analysis, or eBPF observation at the syscall layer. Hooking isn't the only runtime observation method — switch the observation surface.

### Both request and response are encrypted and both must be recovered
**Q1**: The request body is encrypted and the response body is encrypted too, both must be recovered — which first?
**A1**: Do response decryption first — because the decrypted data is immediately JSON-parsed/displayed, making it easier to locate (hook the UI or reverse-lookup the JSON entry). Also, request encryption and response decryption often use the same key/algorithm, so cracking one side basically gives the other for free.
**Q2**: After cracking the response, I find the request algorithm is different (asymmetric)?
**A2**: Handle them separately: many Apps use one set for requests (possibly with asymmetric key wrapping) and symmetric for responses. Hook the Cipher calls in both directions separately and record each algorithm/key/IV. Don't assume both sides are necessarily symmetric.
**Q3**: I want a full middle-layer recovery (able to both read responses and modify requests)?
**A3**: Build a bidirectional encrypt/decrypt proxy: request direction plaintext→encrypt→send, response direction ciphertext→decrypt→give to you. Implement this proxy with the App's hook capability or the reproduced algorithm, and you get a "plaintext view" of the target App.
**Q4**: Response decryption is stuck (the response is decrypted then signature-verified, and it discards itself if verification fails)?
**A4**: Pivot to hooking further downstream: hook where it actually parses business data after signature verification passes; or hook the signature-verification function to make it always true, letting the flow proceed to the decrypted plaintext. Follow the data flow to the moment "it's already plaintext".
**Q5**: Both sides are recovered but I just want to quickly verify a vulnerability, not build a full proxy?
**A5**: Simplify as needed: when verifying a single vulnerability, manually decrypt a response once to see the result and manually encrypt a request once to send it — no need to engineer it. An engineered proxy is for large-scale testing; don't over-invest in small-scale verification.
**Q6**: The response also nests encrypted fields (after overall decryption, some field is ciphertext again)?
**A6**: Peel layer by layer: after overall decryption gives you JSON, judge the shape of suspicious fields individually and decrypt them. Multi-layer encryption is common for sensitive fields (password/payment) — outer session encryption + inner field encryption, handled layer by layer.
### Decision: Pure Static Reversing vs Dynamic Hook vs RPC/unidbg
**Q1**: For a crypto reversing task, which of the three paths (static algorithm reversing / dynamic hook to extract values / unidbg emulation) should you choose?
**A1**: Decide along three dimensions: goal + readability + whether offline is needed. If you only need input/output and can run with the App → dynamic hook RPC (fastest). If you must run offline in batches and the function is pure → unidbg. If you must fully understand the algorithm (write a report / cannot execute) → static reversing. By default, start with hooking; it has the lowest cost.
**Q2**: How do you quickly determine which path to take at the start, so you don't choose wrong and waste time?
**A2**: Spend 10 minutes on reconnaissance first: decompile and check the readability of key functions (clear Java? obfuscated? native?), check for anti-debugging (can you hook?), and check requirements (do you need to run without the device?). The reconnaissance result maps directly to one of the three paths; don't choose blindly.
**Q3**: You chose hook, but the requirement actually needs offline large-batch processing, and hooking with the App is too slow?
**A3**: Switch to unidbg in time: pull the key .so functions into unidbg emulation, fill in the minimal environment, and get high-speed encryption/decryption without the device. The criterion is "whether you need to run without the App and with high throughput"; if so, it's worth paying the cost of building the environment.
**Q4**: You chose unidbg but the environment dependencies exploded and you can't fill them in?
**A4**: Switch back to hook RPC: admit that this function has too-heavy dependencies and isn't suitable for emulation, fall back to black-box calls via hooking on a real device, and accept the cost of "running with the App". The three paths must be switchable back and forth; when you find the cost of this path is out of control, switch, and don't be held hostage by sunk cost.
**Q5**: You've tried all three paths and they're all painful—does that mean the direction is wrong?
**A5**: Reconsider the attack objective itself: maybe you don't need to reverse this encryption at all. Re-examine the goal—if you just need to hit a certain API, the previously mentioned "App as encryptor/proxy" may take only a few minutes and is more elegant than reversing the algorithm. First ask "what do I actually want", and avoid reversing for reversing's sake.
**Q6**: For team collaboration, how do you make the reversing results reusable?
**A6**: Produce an API-ized encryption/decryption capability (local service/library), not a one-off script. No matter which path you take, ultimately wrap it into a stable interface of "plaintext in, ciphertext out", and all subsequent attacks (fuzzing/privilege escalation/replay) reuse it.

### Proxy Escape — Some Traffic Bypasses the System Proxy
**Q1**: You configured a system proxy; login traffic is captured, but key APIs aren't—it looks like they bypass the proxy?
**A1**: This is proxy escape (the App actively ignores the system proxy and connects directly via socket). First confirm: are the captured and uncaptured ones different domains/different network libraries? If the key API creates its own new Socket and connects directly, it bypasses the system proxy settings.
**Q2**: Once you confirm it connects directly, how do you pull that traffic back?
**A2**: Use transparent proxy/VPN mode to force redirection at the network layer (iptables REDIRECT / tun packet capture), without relying on the App actively using the proxy. Link-layer hijacking is immune to proxy escape because it hijacks packets, not proxy configuration.
**Q3**: Transparent proxy still can't capture it (it also does TLS Pinning or raw TCP)?
**A3**: Two cases: if it's HTTPS+Pinning, add the previously mentioned unpinning; if it's custom TCP, go back to binary protocol + endpoint hook. Proxy escape often appears combined with Pinning/custom protocols; solve it layer by layer.
**Q4**: It even uses DNS-over-HTTPS / custom DNS to bypass my resolution hijacking?
**A4**: Switch to endpoint hook: when DoH/custom DNS defeats link hijacking, directly hook the network send function inside the App to get plaintext, or hook its DNS resolution/connection functions. Any bypass inside the App is ineffective against "hooking inside the App".
**Q5**: You've tried both link-layer and hook and still miss traffic—how do you systematically find which traffic is missed?
**A5**: Switch to full syscall/eBPF observation: record all connect/write at the system call layer, compare with what you captured, and pinpoint which connections were missed and where they connect. Use the lowest-level observation surface for traffic auditing, leaving no blind spots.
**Q6**: You just want to see all outbound traffic of the App thoroughly—is there a fallback solution?
**A6**: The ultimate fallback is to intercept "between the App and the kernel": tun mode full takeover + hook plaintext before encryption, combining both. The link layer guarantees capturing all packets (even ciphertext), and the hook layer guarantees obtaining plaintext semantics; together there are no omissions.

### Differentiated Decisions for iOS App Reversing
**Q1**: The target changes from Android to iOS, and you still need to reverse the encryption—how should the approach be adjusted?
**A1**: The core methodology is the same (capture traffic to characterize → locate encryption → hook to extract values), but the toolchain and environment differ: iOS uses Mach-O/Objective-C/Swift, with sandbox and signing restrictions. First decide whether to jailbreak or not; this determines all subsequent techniques.
**Q2**: With a jailbroken device, how do you get started quickly?
**A2**: Under jailbreak it's similar to Android: use Frida/objection for hooking, class-dump/Hopper/IDA to inspect OC methods, and SSL Kill Switch to break pinning. OC method names are usually not obfuscated and are even easier to read than Android; follow method names to find encrypt/sign.
**Q3**: You can't get a jailbroken device, only a normal device?
**A3**: Switch to the jailbreak-free route: re-sign and inject Frida gadget (using objection patchipa / manual dylib injection), or use non-jailbreak packet capture + provisioning profiles. Capabilities are limited but can cover most hooking needs.
**Q4**: The encryption is in Swift, symbols are stripped, and names are mangled and hard to read?
**A4**: Swift is harder to reverse than OC: demangle symbols first, but the focus is still on switching to dynamic hooking (just hook the method; you don't need to understand the Swift implementation). Static reversing of Swift is costly, so rely more on runtime value extraction.
**Q5**: iOS-specific protections (jailbreak detection, hardening) prevent the hook environment from starting?
**A5**: Switch to jailbreak hiding + environment handling: use jailbreak-hiding tools to bypass detection, or switch to a cleaner jailbreak solution. If hardening is too aggressive, fall back to "packet capture only + endpoint hook on key functions", without pursuing full control.
**Q6**: The key logic is still moved into native (C/C++ static library)?
**A6**: Handle it the same as Android .so: reverse the native functions in the Mach-O or hook them; the battlefield shifts from the OC/Swift layer to the native layer, and the methodology fully reuses the Android .so playbook.

### JSON Field Still Garbled After base64 Decoding
**Q1**: The response is JSON; after base64-decoding a field you expect plaintext, but get a bunch of garbled bytes—what went wrong?
**A1**: It means there's another layer inside the base64. Judge the garbled data by its form: high entropy → still ciphertext (needs decryption), starts with 1f8b → gzip, starts with 78 9c → zlib, looks like base64 again → decode another layer. base64 is only encoding, not the endpoint.
**Q2**: If you determine it's gzip inside, will it be plaintext after decompression?
**A2**: Try gunzip; if structured data comes out (JSON/text), you've reached the bottom; if it's still high entropy, then it's "encrypt then compress" or "compress then encrypt"; continue peeling according to the form. Remember the peeling order must be the reverse of the encryption order.
**Q3**: Inside is ciphertext, but I don't know which key/algorithm to use to decrypt this layer?
**A3**: Go back to hooking: rather than guessing how this layer is decrypted, hook the decryption function that processes this field and directly see how it decrypts and what key it uses. The fastest way to break field-level nested encryption is to observe that processing code at runtime.
**Q4**: base64 decode directly errors out (not valid base64)?
**A4**: Check variants: URL-safe base64 (- _ replacing + /), no padding, or it's not base64 at all but base62/base58/hex/custom alphabet. Switch to the corresponding decoder, or inspect the encoding function in the App to confirm the alphabet.
**Q5**: After peeling several layers it's still garbled—do you suspect a step in the judgment chain is wrong?
**A5**: Switch to "hook as source of truth" verification: stop blindly guessing layers; hook the complete processing chain of this field from ciphertext to plaintext inside the App, print the intermediate value of each layer, see the real encoding/encryption order, and then implement accordingly.
**Q6**: Want to process such nested fields in batches?
**A6**: Recover a stable peeling pipeline (fixed order: decode→decrypt→decompress) and wrap it into a function, or directly reuse the App's decryption function via RPC. Figure out the structure once, then apply it in batches later.

### WebSocket / Long-Connection Protocol Reversing
**Q1**: The App uses a WebSocket long connection to push messages, and frame contents are encrypted—how do you reverse it?
**A1**: First capture the WS handshake and frames: confirm whether it's standard WS (with an Upgrade handshake) or a custom long connection. Standard WS capture tools can split frames; inspect each frame's payload form (text/binary/encrypted). After characterization, locate the encryption.
**Q2**: WS frames are encrypted binary, and there may be a sub-protocol inside (command word + body)?
**A2**: Split into two layers: WS is the transport layer, and the encrypted payload inside is the business protocol. First decrypt a single frame, then analyze the business protocol structure (command word, sequence number, body is often protobuf/JSON). Don't conflate WS frame structure with the business protocol.
**Q3**: WS uses wss (TLS) and has pinning, so frames can't be captured?
**A3**: Add unpinning, or switch to endpoint hook: hook the WebSocket send/onMessage callbacks and get plaintext frames before encryption/after decryption. The send/receive callbacks of the long-connection framework are the best hook points.
**Q4**: It's a custom long connection (non-standard WS), and capture tools can't split frames?
**A4**: Switch to custom binary protocol reversing: find the length field in the TCP stream for framing, handle sticky packets/split packets, then determine the structure frame by frame. At the same time, hook the codec of the long-connection library to locate the packing function.
**Q5**: The long connection has heartbeats/encrypted handshake, so replaying a single frame is meaningless?
**A5**: Switch to the "inject within the connection" approach: long connections are stateful (sequence numbers, session keys), so offline replay of a single frame is useless. Instead, hook an established connection and inject your frame in its send function, reusing its session state and encryption.
**Q6**: Want to actively construct messages to attack the server (e.g., forge push/privilege-escalation commands)?
**A6**: Use a live connection: after the App establishes the connection, use a hook to send your constructed business frames over this authenticated connection. You're borrowing the handshake + authentication + encryption context that the App has already completed; establishing a connection from scratch yourself is nearly impossible.

### Binary Custom Protocol: Packet Splitting, Sticky Packets, and TLV
**Q1**: You captured a TCP stream that's all binary and need to split it into individual messages—how do you find message boundaries?
**A1**: Find the length field. Most custom protocols use a "length prefix": the first 2/4 bytes are the length of this message. Compare multiple messages and see which bytes at the start have a value exactly equal to the length of the following content; that's the length field. Locating the length field = solving packet splitting/sticky packets.
**Q2**: After finding the length field, how do you split the internal message structure?
**A2**: Common structures are TLV (Type-Length-Value) or fixed header + body. Do differential analysis: send several different operations and see which bytes are fixed (magic/version/command word) and which change (sequence number/timestamp/payload). The fixed parts are the protocol skeleton; guess the changing parts by semantics.
**Q3**: Can't match command words (cmd) to their corresponding operations?
**A3**: Correlate behavior: capture each operation once, record its cmd value, and build a cmd→function mapping table. At the same time, search statically for switch/case or cmd constant definitions; the cmd dispatch logic in the decompilation directly gives you the complete command table.
**Q4**: The body is encrypted, and even after framing you can't understand the content?
**A4**: Layer it: first solve the protocol framework (framing + header); body decryption is another subtask—switch to the crypto reversing workflow (hook the encryption/decryption functions). Attack the framework layer and encryption layer separately; don't lump them together.
**Q5**: Can't find a length field (fixed-length messages? or escaping/delimiters?)?
**A5**: Change the framing hypothesis: it could be fixed-length messages (one every N bytes), delimited (separated by a specific byte sequence), or have an escaping mechanism. Verify each hypothesis one by one, or directly inspect the codec statically to see how it splits frames; don't guess blindly in the bytes.
**Q6**: Endianness / alignment mistakes cause parsing to be completely garbled?
**A6**: Calibrate byte order: try both big-endian and little-endian for length and numeric fields; whichever decodes reasonably (length equals actual content length) is correct. Both endiannesses are common in custom protocols; use "length field self-consistency" as the verification anchor.

### Account Takeover: Locating Login / Token Refresh Logic
**Q1**: You want to do account takeover or session manipulation and need to understand the login and token mechanisms—where do you start?
**A1**: Capture the entire login flow: how the username/password are encrypted and transmitted, what the server returns (token/refresh_token/session), and how subsequent requests carry the token. First draw the chain "login → get token → access with token → token expires → refresh".
**Q2**: The password is transmitted encrypted; you want to see how it processes the password?
**A2**: Hook the processing between password input and sending: it's often RSA-encrypted password + transport-layer encryption. Locate the password encryption function and understand whether it's replayable (fixed encryption) or randomized (different each time). This determines whether you can construct login packets offline.
**Q3**: You want to exploit the token refresh mechanism (e.g., refresh_token never expires)?
**A3**: Analyze the refresh endpoint: refresh_token validity period, whether it's one-time, and what is validated during refresh. Red team focus: how long a leaked token can be kept alive, and whether refresh can bypass two-factor verification. Switch to logic-vulnerability analysis of the token lifecycle.
**Q4**: Login has SMS/graphical captchas, so you can't construct a complete login?
**A4**: Pivot: account takeover doesn't necessarily require going through login. Look for passwordless logic (direct token injection, device trust, privilege-escalation rebinding of phone number), or use an existing token to perform operations. Captchas block the login entry point, not necessarily business APIs.
**Q5**: The encrypted login packet can't be reproduced (device fingerprint/risk control), so this path is dead?
**A5**: Switch to the "live + logic" dimension: use the App as a proxy to send a legitimate login and obtain a token, then study privilege escalation/rebinding/information leakage after obtaining the token. Shift the attack focus from "forging login" to "logic vulnerabilities after legitimate login", avoiding the strong encryption and risk control at login.
**Q6**: You want to verify accounts in batches (credential stuffing), but the encryption overhead per request is high?
**A6**: Evaluate necessity and methods: if batch processing is truly needed, use the recovered encryption capability to build an encryption proxy and send in batches; but more importantly, realize that batch login will definitely trigger risk control. Red team value usually lies in "deep takeover of a single account" rather than "batch", so adjust according to the objective.
### Environment Setup Deadlock (device/root/version mismatch)
**Q1**: Reverse engineering hasn't even started and the environment collapses—root isn't clean, frida version doesn't match, device architecture is wrong. How to break the deadlock?
**A1**: Stop the bleeding first; don't build and test at the same time. List the environment dependency checklist: Android version, architecture (arm64/arm), frida-server version must match the client, root solution (magisk), minimum version requirement of the target App. Align everything at once; don't try a bit here and a bit there.
**Q2**: frida attach reports version mismatch / protocol error?
**A2**: Strictly align the version numbers of frida-server and the host frida tools (they must be identical), and the architecture must match the device CPU. This is the most common pitfall—a slight version difference and it won't connect. Get this foundation solid first.
**Q3**: No suitable physical device / can't root a real phone?
**A3**: Switch to emulator/cloud real device: use an emulator that supports root and arm translation, or a cloud real-device service. Note that the App may detect the emulator, so you need accompanying emulator-detection bypass. A device isn't the only solution; a virtual environment + anti-detection is often enough.
**Q4**: The App detects the emulator and simply won't start?
**A4**: Switch to anti-emulator-detection: hook the detection points (emulator signatures in getprop, missing sensors, specific files), or use a more realistic emulator/real device. If the emulator cost is too high, go back to the physical device route. Walk on two legs—whichever works generally.
**Q5**: Environment issues repeatedly consume a lot of time and seriously drag down progress?
**A5**: Strategic shift to static/offline: if the dynamic environment is a bottomless pit, do what can be done statically first (pull the so and use unidbg, read the logic purely via decompilation) to reduce dependence on the fragile dynamic environment. The environment is a means; don't let setting up the environment become the main task.
**Q6**: Multiple target Apps to test, rebuild the environment for each one?
**A6**: Accumulate a standardized environment: solidify a reusable root+frida+packet-capture image/script, and apply it directly to new targets. Turn environment setup from "hitting pitfalls every time" into "ready in one click"—this is the foundational investment of red team engineering.

### Differential Analysis to Reverse Unknown Protocols
**Q1**: Facing a completely unknown encrypted protocol with no clue—is there a general starting method that doesn't rely on reading code?
**A1**: Differential analysis (black box). Send the same operation multiple times and compare the packets: find the invariant parts (protocol header/fixed fields) and the changing parts (sequence number/timestamp/random number/business value). Then change a single input (change one character of the username) and see where the packet changes, building an "input field ↔ packet position" mapping.
**Q2**: For encrypted packet differentials, changing one byte of plaintext changes the entire ciphertext (avalanche)—the differential can't reveal the correspondence?
**A2**: Avalanche means it's block/stream cipher whole-message encryption, and field-level differentials fail on the ciphertext. Switch to "pre-encryption" differentials: hook to get the plaintext and then diff, or simply abandon ciphertext-layer differentials and pivot to encryption recovery (once you have the plaintext, everything is easy).
**Q3**: Want to confirm whether a field is a timestamp/random number?
**A3**: Time-dimension differential: send the same request at different time intervals and see which field changes monotonically with time → timestamp; changes every time but irregularly → random number/nonce; completely unchanged → fixed configuration. Use "controlling time" as the variable for judgment.
**Q4**: The differential can mark field positions but not the field encoding (int? variable-length?)?
**A4**: Change a known value and observe: change a numeric parameter from 1 to 255 and then to 256, see how the corresponding bytes in the packet change, and deduce whether it's a fixed-length int (carries over to the next byte at 256) or a varint. Use boundary values to probe the encoding.
**Q5**: Pure black-box differential hits a bottleneck and can't infer more semantics?
**A5**: Switch to white-box supplementation: the differential gives you structural hypotheses; take these hypotheses back into decompilation/hooking to verify and complete them. Black-box differential and white-box reverse engineering are complementary—differential gets you started and locates quickly, white-box precisely confirms semantics. Combine both.
**Q6**: Want to automate the differential?
**A6**: Scripted collection + comparison: automatically send variant requests, automatically diff packets, automatically annotate changed positions. For complex protocols with many fields, automated differential is much faster than manual eyeballing and less likely to miss subtle changing fields.

### Integrity Check / Anti-Tampering (repackaging rejected)
**Q1**: After I repackage and inject code, the App errors or crashes on startup—is it an integrity check? What to do?
**A1**: First locate the check type: signature check (compares APK signature), file hash check (verifies dex/so integrity), or CRC. Look at the timing and content of the error. Countermeasure: if you can avoid modifying files, don't—prioritize runtime injection (no repackaging) to bypass all file checks.
**Q2**: Must modify files (e.g. patch some logic)—how to pass the signature check?
**A2**: Hook the signature check point: hook PackageManager.getPackageInfo / the signature returned by getPackageInfo to make it return the original signature value. Or find the self-check function and patch it to pass directly. Forge the "read signature" into a legitimate value.
**Q3**: The check is in native, and it checks the so itself?
**A3**: Switch to native patch/hook: hook the return value of the native check function, or change the comparison baseline in memory to the actual value before the check. so self-check usually reads its own file, computes a hash, and compares—just hook the hash comparison result.
**Q4**: Integrity check with server-side participation (reports the check result to the server)?
**A4**: This is a tough nut; pivot to the "don't tamper with the client" route: give up modifying the App, switch to pure hooking (runtime injection without modifying files) + packet capture analysis. When the server verifies integrity, any local tampering is exposed—so don't tamper, just observe and use existing capabilities.
**Q5**: Even runtime injection is detected (detects the hook framework)?
**A5**: Return to the anti-debugging/anti-hook hiding dimension: first hide the injection framework cleanly (hide frida/xposed signatures) before talking about injection. Detecting hooks and detecting debugging are the same class of confrontation; use the same set of hiding techniques to counter them.
**Q6**: All local means are locked down—how else to proceed?
**A6**: Switch to pure network side + live instance: don't touch the client binary at all; rely on packet capture + using a clean App as an encryption proxy to send requests, shrinking the attack surface to logic flaws in server-side interfaces. No matter how tightly the client is defended, the server interface still has to process requests—that's the final battlefield.

### National Cryptographic Algorithms (SM2/SM3/SM4) Special
**Q1**: Identified that the target uses national crypto (SM series)—what differences from regular AES/RSA handling should I note?
**A1**: The methodology is the same; the pitfalls are in the details. SM4 is analogous to AES (16-byte block, note ECB/CBC and IV). SM3 is analogous to SHA-256 for hashing/HMAC. SM2 is analogous to ECC for asymmetric. First confirm exactly which ones are used; don't lump them all together as "national crypto."
**Q2**: Reproducing SM2 encryption—the ciphertext format never matches?
**A2**: The biggest pitfall is the ciphertext arrangement order: SM2 ciphertext has C1 (elliptic curve point), C2 (ciphertext), C3 (hash); the standard is C1C3C2 but many implementations use C1C2C3, plus the difference of whether to include the 04 prefix. Try the permutations one by one and align against the App's actual ciphertext.
**Q3**: SM4 reproduction doesn't match?
**A3**: Troubleshoot the same as AES: mode (ECB/CBC), IV, padding (PKCS7), key length (16 bytes). Implementation differences between national crypto libraries also cause detail differences—use a set of real plaintext/ciphertext from the App as the gold standard and align item by item.
**Q4**: Tools/libraries have poor support for national crypto, making reproduction difficult?
**A4**: Switch to mature national crypto libraries (gmssl, bouncycastle national crypto extensions, sm-crypto for various languages); don't force-fit standard libraries that don't support national crypto. Choosing the right library saves you a lot of ciphertext-format pitfalls.
**Q5**: The national crypto algorithm is in native and modified—reproduction seems hopeless?
**A5**: Return to the general fallback—black-box RPC: regardless of whether it's national crypto or modified, hook that encryption/decryption function and use it as a black box. What the algorithm is doesn't matter for black-box invocation; this is the unified exit for all "hard to reproduce" scenarios.
**Q6**: Want to forge an SM2 signature (get the private key)?
**A6**: Same private-key-location idea: client-side signing must use the private key; hook the private key or the signing function and use it as a signing oracle. Truly breaking SM2 to get the private key via cryptanalysis is unrealistic; hooking based on the fact that "the client holds the private key" is the practical path.

### Goal Is to Hit Vulnerabilities: Construct Legitimate Encrypted Packets to Reach Them
**Q1**: Found a suspected vulnerable interface (e.g. unauthorized/injection), but it requires encrypted packets—without constructing them correctly you can't reach the vulnerability point. What to do?
**A1**: First separate the "encryption shell" from the "vulnerability payload." What you need is: the ability to encrypt any plaintext payload into a legitimate packet. Prioritize using the App as the encryptor (hook-inject your payload and let the App encrypt and send it) rather than reproducing the algorithm from scratch.
**Q2**: The vulnerability is injection-type (SQLi/command injection), the payload has special characters—can it still reach normally after encryption?
**A2**: Yes—encryption is a transparent channel; whatever special characters your payload plaintext contains, that's what the server gets after decryption. The key is to ensure the payload enters the field being encrypted. Use an encryption proxy so you can hit this field just like a plaintext interface.
**Q3**: Want to use automated tools (sqlmap/burp) to hit this encrypted interface?
**A3**: Build an encryption proxy middle layer: the tool sends plaintext → the proxy encrypts and signs → forwards → decrypts the response → returns to the tool. This "dimensionally reduces" the encrypted interface into an ordinary plaintext interface, so all Web automation tools can use it directly. This is the core engineering means for attacking encrypted-interface vulnerabilities.
**Q4**: The encryption includes a signature; once the payload changes the signature must be recomputed—how to handle it in the proxy?
**A4**: Integrate the signing logic into the proxy: before each forward, use the hooked signing capability to re-sign the current plaintext (containing the payload). That is, the proxy not only encrypts but also reproduces the complete "encrypt+sign" assembly flow, ensuring every mutated payload is a legitimate packet.
**Q5**: The encrypted packet can reach now, but exploitation fails—is the vulnerability nonexistent or is the construction wrong?
**A5**: Confirm by controlling variables: first send a known-legitimate normal request to confirm the channel works, then send an obvious probe payload (e.g. error-based injection probe). If the normal request works but the probe gets no response, the vulnerability may not exist or is filtered; if even the normal request fails, it's an encryption construction problem. Eliminate layer by layer.
**Q6**: The encrypted interface won't budge—should I change approach?
**A6**: Switch to attack surface + information dimension: if this interface is hard, switch to other interfaces; or do information gathering first (the recovered protocol may expose internal interface paths, parameters, versions), and use the results of protocol recovery to guide finding softer single points. Protocol recovery itself is a deep information-gathering exercise—don't fixate on just one hole.
