# Network Reachability · How to establish network reachability to internal network segments when you only have a one-way command channel

### First determine the directionality of the channel
**Q1**: You've got an entry point that can execute commands but only shows you the echo — how do you tell whether it's truly "one-way" or "actually bidirectional, you just haven't tested it properly"?
**A1**: Don't rush to throw a proxy at it. First test both directions separately: have Host A send outbound TCP/UDP/ICMP/DNS probes toward you, and record the combinations of successes and failures; then do inbound handshakes from your side against Host A's common ports. List the "inbound table" and "outbound table" separately — the difference between one-way / bidirectional / half-open will directly determine whether you later choose reverse, bind, or pull mode.
**Q2**: What if all the probes come back inconclusive (neither reaching you nor throwing an error)?
**A2**: That means the command echo is opaque to network behavior. Switch to the [externally observable dimension]: have Host A trigger an action that must pass through an externally observable point (e.g. resolve a controlled authoritative domain name), and check on the authoritative side whether the query arrived — sidestepping the dependency on echo.
**Q3**: If the authoritative side sees nothing either, is it a dead end?
**A3**: Not necessarily. It may be that Host A has no direct egress and must go through some proxy/gateway. At that point the question shifts from "can it get out" to "through whom does it get out" — pivot to identifying the proxy configuration (environment variables, system registry, PAC, DNS split-horizon).
**Q4**: What if you confirm it's bidirectionally reachable but with high latency and heavy jitter?
**A4**: That means "reachable" doesn't equal "able to carry interaction." Layer the channel by purpose: short commands go over the high-latency channel, bulk traffic finds a separate low-latency path — don't let one pipe swallow every scenario.

### Order of outbound protocol probing
**Q1**: To probe outbound, which protocol should you try first for the best return?
**A1**: The general heuristic is: the more it looks like normal business traffic, the higher the priority: DNS → HTTPS to popular endpoints → HTTP → TCP to a specific destination port → ICMP → arbitrary UDP. The underlying criterion is "low noise, low probability of being blocked, and inconspicuous even on failure."
**Q2**: What signals should you test for each protocol?
**A2**: Three things: whether a connection can be established (SYN-ACK), whether application-layer data can be sent, and whether the returned content is rewritten (e.g. a transparent proxy rewrites the UA, TLS interception swaps the certificate). Miss any one and you'll misjudge "it's through" when it actually isn't.
**Q3**: What if everything comes back silent?
**A3**: Switch to the [reverse observation dimension] — have Host A proactively perform an action that must traverse the outside (authoritative DNS query, public time sync), and observe externally whether it's received. With the observation point off Host A, you bypass the echo blind spot.
**Q4**: Will the probing itself trigger alerts?
**A4**: Yes. So the earlier in the order, the more "harmless" — don't open with a full-port TCP scan. The criterion is that "the worst-case consequence of a single probe" must be less than "the value of the time saved by one extra probe."

### Hypothesizing the shape of the outbound whitelist
**Q1**: If you suspect a strict outbound whitelist, how do you hypothesize its shape?
**A1**: Typical shape: the proxy allows by [domain category], not by port. First assume it's an FQDN category whitelist, then verify whether it's actually IP-range / SNI inspection.
**Q2**: How do you cheaply distinguish an FQDN whitelist from SNI inspection?
**A2**: Do TLS handshakes to the same port using a "well-known category domain" and a "newly registered domain" respectively, then run two control groups: "direct IP connection without SNI" and "with a fake SNI." The differences let you infer the granularity.
**Q3**: If you confirm it's SNI inspection and domain fronting also fails?
**A3**: [Pivot to the legitimate SaaS hosting dimension] — parasitize the tunnel traffic onto categories that "business must allow" (source code hosting, collaboration platforms, cloud storage APIs). Don't keep drilling at the same layer; switch the carrier.
**Q4**: What if even DNS is split-horizon (internal DNS only resolves the intranet)?
**A4**: That means this machine has no name resolution to the outside and must go through an internal proxy. Change your approach to identifying the proxy configuration and wrapping the tunnel inside the proxy, rather than bypassing it.

### Stop-loss when reverse connections fail
**Q1**: You tried a reverse connection to a public listener but it won't go through — should you keep mutating or switch paths?
**A1**: First classify the failure cause: is it "the TCP handshake can't even complete" (usually blocked) or "it's dropped immediately after the handshake completes" (usually application-layer detection). If the criterion is unclear, continuing to blindly try is a waste of budget.
**Q2**: If it's application-layer detection, which mutations are worth trying?
**A2**: Change the port (80/443/53), change the protocol encapsulation (HTTP CONNECT, WebSocket, TLS), change the TLS fingerprint, change the destination ASN. These mutations answer "the granularity of the detection," not "whether it can get through."
**Q3**: What if all mutations fail?
**A3**: [Pivot to pull mode] — stop having Host A actively connect out; instead have it periodically pull from a location that "must be reachable" (SaaS storage, a domain on the allowlist). The direction flips from push to pull, and the channel characteristic changes from "long connection" to "short polling."
**Q4**: What if pull mode doesn't have enough bandwidth to run a proxy?
**A4**: Pull mode only carries the "control plane" (issuing commands, fetching small results); find a separate path for the "data plane," e.g. dig a second-layer tunnel through the first hop you've already brought up.

### Upgrading from an echo command to an interactive shell
**Q1**: A web shell executes "one command at a time, output echoed back," so you can't use interactive tools like vim/ssh. Should you upgrade?
**A1**: Only upgrade when subsequent actions [must] be interactive (entering a password, pressing y/n, watching a progress bar, maintaining environment variables). If a non-interactive substitute works (a one-shot expect script, joining commands into a single line), don't upgrade — the upgrade itself introduces landed files and an extra channel.
**Q2**: How should the upgrade path be prioritized?
**A2**: From light to heavy: pipe concatenation → environment variable injection → semi-interactive pty (python/script/socat) → fully interactive reverse shell (with window-size sync). If the earlier ones suffice, don't use the later ones.
**Q3**: What if the target has no python/perl/script and the pty won't come up?
**A3**: [Pivot to the "move the interaction locally" dimension] — use a stateful wrapper (Expect script, one-shot command bundle) assembled locally, turning every step into a non-interactive command delivered over, rather than insisting on starting a pty on the remote end.
**Q4**: After bringing up the pty, what if you get stuck on window size / signal handling?
**A4**: That indicates a shell stability problem, not a reachability problem. Add "heartbeat / window sync" control frames on the same pipe, or just switch to a more stable carrier (SSH-over-tunnel).

### Trade-offs for landing a binary
**Q1**: To drop a tunneling tool onto Host A, what do you decide first?
**A1**: Decide the "linking method" and "size." Static linking saves dependencies but is large; dynamic linking is small but constrained by the target's libc version. First figure out the target distro and libc version before choosing — don't blindly drop the latest static build.
**Q2**: How do you choose the transfer method?
**A2**: Prioritize based on channel bandwidth: small tools go via base64 pasted directly → pulled via curl/wget → chunked and reassembled. The criterion is the lowest "transfer time + detection risk."
**Q3**: What if the target disk is read-only or extremely tight?
**A3**: [Pivot to the "no landing" dimension] — use in-memory execution (e.g. loading via an interpreter, exec directly from an fd, stuffing the tool into a tmpfs). Or simply switch to system-native tools (ssh, socat, nc, bash /dev/tcp) to assemble the tunnel, without dropping your own binary.
**Q4**: What if you land it but AV wipes it immediately?
**A4**: That means you're facing not just a reachability problem but also a host-security dimension layered on top. Either rename/pack/delay execution to evade static signatures, or fall back to the "use system-native" route, or handle host security first and come back to the network.

### Criteria for a writable and executable landing directory
**Q1**: To land a binary, which directory do you pick?
**A1**: Three conditions must hold simultaneously: writable by the current user, noexec not mounted, and low probability of being monitored by inspections. First run `mount` to check each partition's mount options — don't just look at permissions from `ls -la`.
**Q2**: What are the common pitfalls?
**A2**: /tmp, /var/tmp, /dev/shm are often noexec; the user home directory is writable but watched by EDR; /var/log is writable but not executable. The criterion is that "writable" and "executable" are two different things.
**Q3**: What if all writable directories are noexec?
**A3**: [Pivot to the "execution methods that bypass noexec" dimension] — execute scripts via an interpreter (bash/python/perl), load the ELF directly via ld.so, or turn the logic into a shared object for an already-running process to load. Execution doesn't have to rely on "exec'ing a file."
**Q4**: What if even the interpreters are restricted?
**A4**: Fall back to "reusing existing executables" — combine system-native legitimate tools (curl/socat/ssh/openssl) into a tunnel, no longer introducing your own binary.

### Exfiltrating information when command echo is missing
**Q1**: You execute commands but get no echo at all (blind command) — how do you build a channel?
**A1**: First solve "exfiltration" before talking about "channel." Encode the results into a side channel you can observe: DNS query names, HTTP request URIs, timing differences. The criterion is whether "the side-channel bandwidth is enough to carry the information needed for the next decision."
**Q2**: What if the side-channel bandwidth is extremely small (e.g. a few dozen bytes each time)?
