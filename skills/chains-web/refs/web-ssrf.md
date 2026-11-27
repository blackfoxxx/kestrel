# Web · SSRF Discovery and Internal Network Exploitation

### Finding Suspicious Parameters and Determining Whether They Are SSRF Entry Points
**Q1**: A parameter that consumes a URL appears on the page (image fetching, webhook, remote file import, PDF rendering, share preview). How do I determine whether it can actually initiate a server-side request?
**A1**: First establish the criterion for "whether egress is possible": point it at an out-of-band channel you control (HTTP log listener / DNS logging server) and see whether the server initiates a connection. The criteria have three tiers—DNS resolves but no HTTP (indicating only domain resolution was performed or outbound firewall blocked TCP), HTTP also arrives (full egress SSRF), nothing at all (possibly pure frontend loading or the parameter is not consumed). Do not conclude before an out-of-band hit.
**Q2**: Out-of-band received DNS but no HTTP—is it useless?
**A2**: No. DNS-only often means the server went through an internal proxy after resolution or was blocked by the egress firewall. At this point the value shifts to "blind SSRF against the internal network"—the target can resolve internal domain names and send TCP to internal IPs, but you cannot get responses. Switch to timing differences (response latency for live internal hosts vs nonexistent hosts) for boolean probing.
**Q3**: What if there isn't even DNS?
**A3**: Check whether the parameter is actually consumed by the server: switch to schemes such as file://, gopher://, dict:// and see whether error messages change; observe response time, Content-Type, and error stack. If the parameter is only concatenated on the frontend and the server never fetches it, abandon this point.
**Q4**: Once egress is confirmed, what is the core criterion for the next step?
**A4**: Determine "whether it can reach the internal network." Use it to request private-range gateways, cloud metadata addresses, and high localhost ports, and judge internal reachability via differences in response length/status code/latency. Egress ≠ internal reachability; many targets can reach the public internet from their egress but have the internal network isolated.
**Q5**: What if this SSRF is completely blocked by a WAF? Where to pivot?
**A5**: Pivot to orthogonal dimensions—do not get stuck on this one parameter. SSRF entry points in the same application usually appear in clusters (avatar URL, rich-text remote images, oembed, SSO callback, XML external entities). Retest another feature point; often one has no filtering. If that fails, pivot to primitives that can indirectly trigger outbound requests, such as XXE/CRLF injection.
**Q6**: Should the criteria distinguish "can attack TCP" from "HTTP only"?
**A6**: Yes. If only http(s) scheme is supported and ports are restricted, the attack surface is narrow; if gopher/dict is supported, you can construct arbitrary TCP payloads (attack Redis/MySQL/internal HTTP APIs). First probe the scheme whitelist boundary; this determines the subsequent weaponization path.

### In Cloud Environments, Prioritize SSRF Against Metadata Services
**Q1**: Once SSRF egress is confirmed and the target is on a public cloud, what should I do first?
**A1**: Hit the cloud metadata endpoint (each public cloud exposes a metadata HTTP API on a fixed link-local address; the address differs by provider). This is the highest-value single point for SSRF: it can yield temporary credentials, instance roles, and user data scripts. First request the metadata root path to confirm the service exists, then enumerate layer by layer.
**Q2**: What if the metadata service returns 401 or requires a token (IMDSv2)?
**A2**: IMDSv2 requires a PUT to obtain a token and then a GET with the token, and it limits the hop count by default. A pure GET SSRF cannot hit it. At this point, determine whether the SSRF can send PUT and custom headers—most SSRF cannot, so pivot: find other internal services reachable from the same host, or check whether any instance still has legacy IMDSv1 enabled.
**Q3**: How to bypass a string blacklist on the metadata link-local address?
**A3**: Use IP representation obfuscation (decimal integer, hexadecimal, octal, IPv6-mapped), DNS rebinding, a domain you control that resolves to that address, and URL parser discrepancies (userinfo@, multiple slashes, #, ? confusion). The core idea is "the host validated at the application layer differs from the host actually connected to at the lower layer."
**Q4**: After obtaining temporary credentials, how to validate and amplify?
**A4**: First use the credentials to call the identity query API to confirm identity and permission boundaries, then enumerate the storage/key/compute resources it can touch. Do not rush to touch data; first understand the role permissions to avoid noisy operations triggering alerts.
**Q5**: This cloud is not one I'm familiar with, and I'm unsure of the metadata address—what then?
**A5**: Pivot to identifying the cloud provider: look at response headers, TLS certificates, IP ownership, DNS PTR. Different clouds have different metadata addresses and path structures, but the pattern is the same (link-local address + HTTP API). After identifying the provider, apply the corresponding metadata path dictionary.
**Q6**: If metadata cannot be hit and the internal network is isolated, what else is SSRF good for?
**A6**: Pivot to information exploitation—read the service account token path of the container/orchestration platform (if SSRF can read files or reach kubelet/API server), or probe internal API gateways in the same VPC. The value of SSRF in the cloud is not limited to metadata; lateral internal microservices are equally valuable.

### Splitting Tactics Between Full-Response SSRF and Blind SSRF
**Q1**: How do I first determine whether this is full-response or blind, so I can choose my weapon?
**A1**: Make it request a page you control that returns a fixed marker string, and see whether the application response brings back the content verbatim. Brought back = full-response (can directly read internal HTTP); not brought back but out-of-band request observed = blind. This split determines all subsequent construction methods, so you must characterize it first.
**Q2**: With full-response, how to efficiently probe the internal network?
**A2**: Use SSRF as an internal HTTP proxy: request common port paths on internal hosts and read the responses directly. Prioritize "unauthenticated internal services" such as admin backends, monitoring dashboards, registries, CI, and object storage consoles. Full-response SSRF is extremely efficient against internal web services.
**Q3**: How does blind SSRF interrogate the internal network structure?
**A3**: Use a differential oracle: choose one of response status code, response body length, or response time as a boolean channel. Use connection latency differences between open vs closed ports and error differences between connectable vs refused to enumerate live hosts and open ports bit by bit. Slow but feasible.
**Q4**: When blind probing has very small differences and high noise, and the boolean channel is unstable, what then?
**A4**: Pivot to amplifying differences—choose probes that create clear timing forks (connecting to a filtered port hangs until timeout, while a refused connection returns immediately). Or switch to protocols that can call back out-of-band (make the internal service connect back to your listener), turning "blind" into "semi-blind."
**Q5**: Completely blind, no out-of-band, no timing difference—almost no channel left. Where to pivot?
**A5**: Pivot to the attack surface instead of continuing blind probing. The high-value path for blind SSRF is to directly hit internal services that "can cause side effects without a response": deliver write operations to internal message queues/Redis/webhooks, or trigger one-shot actions in internal services (reset, export to a controlled address). Change the goal from "read information" to "change state."
**Q6**: How to determine what internal service my blind hit actually is?
**A6**: Infer from protocol fingerprints: send different schemes to the same port (http vs raw gopher bytes) and see which does not error and which triggers specific behavior. Combine with common port conventions (caches, databases, registries, and search engines each have typical ports) to narrow the guess.

### Using gopher/dict to Upgrade SSRF into Arbitrary TCP Exploitation
**Q1**: I confirm SSRF supports gopher, and there is an unauthenticated key-value cache service on the internal network. How do I turn SSRF into RCE?
**A1**: gopher can send raw TCP byte streams. The idea is to encode the service's native protocol commands into a gopher URL and have the server send that payload to the internal network on your behalf. For key-value caches, typical weaponization is three paths: write a scheduled task / write a webshell / write an SSH key, depending on the service's running identity and ability to write to disk.
**Q2**: What is the most common pitfall when constructing a gopher payload?
**A2**: Newlines and URL encoding. Most service protocols are sensitive to \r\n, and in gopher you must perform precise double encoding; also note that the application layer may decode the URL once more, causing double-encoding misalignment. First stand up the same service locally and get gopher working, then send to the real target; do not construct blindly.
**Q3**: The target only allows the http scheme and gopher is banned—what then?
**A3**: Pivot to CRLF injection: if \r\n can be injected into the URL's host/path, you can insert extra lines into the HTTP request, which can also deliver commands to some line-based services that tolerate leading garbage (such as caches and mail). Or find other schemes that support sending semi-controlled bytes, such as dict/ftp.
**Q4**: Attacking internal databases (such as MySQL/PG) requires an authentication handshake—can one-shot gopher streams work?
**A4**: Hard. Protocols with authentication handshakes require multiple rounds of interaction, and one-way gopher usually cannot hit them. The criterion is "whether the protocol is server-first and whether it requires challenge-response." If it does, pivot to unauthenticated or protocol-tolerant targets (caches, search, registries), or find a cooperating SSRF (one that supports reading responses for multiple rounds).
**Q5**: The payload was sent but the service does not respond—how to troubleshoot?
**A5**: Locate by layers: first confirm TCP arrival (out-of-band or timing difference), then confirm byte integrity (local comparison), and finally confirm command semantics (permissions/path). Eliminate layer by layer; do not suspect the payload content first—most often it is encoding or the port is not reachable.
**Q6**: This TCP weaponization fails overall—where to pivot strategically?
**A6**: Fall back to using SSRF as a reconnaissance tool—even without RCE, it is still an internal network mapper. Hand the list of discovered internal services to other primitives (obtained credentials, other found vulnerabilities) to attack; SSRF is responsible for "looking," and the others for "hitting."

### How to Map the Internal Network After SSRF Reaches It
**Q1**: I have a stable full-response SSRF, and now I need to map which hosts and services exist on the internal network. Where do I start?
**A1**: First locate which subnet you are on: request the local host's multiple NIC addresses, common gateways, and DNS servers, and extract the internal IP range from metadata or error messages. After determining the subnet, scan laterally; do not waste probes on the wrong range.
**Q2**: Port scanning through SSRF is too slow—how to improve efficiency?
**A2**: Scan in layers: first scan "the few high-value ports likely open on every host" (web admin, registries, caches, DB) to quickly circle live hosts; then deep-scan the live hosts. Do not brute-force all ports across the entire range—it will be unusably slow and extremely noisy.
**Q3**: A bunch of open ports were found—which to hit first?
**A3**: Sort by "unauthenticated + high privilege": a high proportion of internal services have no authentication by default. Registries/config centers (can read full service configs and keys), CI/artifact repositories (can be poisoned), monitoring and orchestration dashboards (can execute), object storage consoles. Prioritize low-cost, high-return unauthenticated surfaces.
**Q4**: SSRF can only GET, and many internal services require POST/specific headers—what if the map cannot be completed?
**A4**: Pivot to scheme upgrades (gopher to construct a complete HTTP request including body and headers), or find a more capable SSRF entry point. If neither works, squeeze the maximum information readable via GET (version, config, service names) and hand it to the subsequent attack chain.
**Q5**: Internal DNS resolves—should I scan by hostname instead of IP?
**A5**: Yes. Having SSRF resolve internal domain names often reveals naming patterns (service names, environment identifiers), which is faster than raw IPs for locking onto high-value targets. Try common internal subdomain dictionaries. The DNS perspective and the IP perspective are orthogonal; use both.
**Q6**: Halfway through mapping, the SSRF entry point is fixed/expired and the map is incomplete—what then?
**A6**: Immediately consolidate existing intelligence and look for a persistent foothold—if you have already obtained any credentials or another reachable entry point via SSRF, prioritize using it to establish a channel that does not depend on this SSRF. A single-point SSRF can disappear at any time; the sooner you turn "temporary reachability" into a "stable channel," the better.

### Using SSRF Against Unauthenticated Redis / Cache Services on the Internal Network
**Q1**: I found an unauthenticated key-value cache service on the internal network—what can I do through SSRF?
**A1**: First confirm writability (read a key, write a test key). If writable, take one of three classic foothold paths; the criterion is the service's running identity and filesystem permissions: high privilege can write to the system scheduled task directory, writable web directory means dropping a webshell, and if SSH is open on the target, write authorized_keys. Before choosing a path, probe where it can write.
**Q2**: How to quickly determine which of the three paths is viable?
**A2**: Probe path writability and identity: whether the data persistence directory can be changed (dir/dbfilename-type config), whether the web root path is known, and whether SSH is listening and the home directory is writable. Prioritize the lowest-risk path (writing an SSH key is usually safer than overwriting system files). When information is insufficient, do read-only reconnaissance first; do not write rashly and damage the structure.
**Q3**: The gopher command was sent but did not take effect—what could be wrong?
**A3**: Common causes are protocol delimiter encoding, the service having protected mode enabled and rejecting dangerous external commands, or it being a read-only replica. Troubleshoot one by one: first send a harmless read command to confirm the channel works, then send a config query to confirm permissions, and only then send the write command.
**Q4**: This cache service actually has authentication/protected mode enabled and cannot be written to—what then?
**A4**: Pivot to read exploitation—even if you cannot write, caches often store sessions, internal tokens, and sensitive business data; reading them may directly yield a session or credentials for lateral movement. Change the goal from "landing RCE" to "stealing credentials."
**Q5**: The service is in a container, and writing files will not escape the container—is it worth attacking?
**A5**: Worth it, but adjust expectations. RCE inside a container is still an internal foothold and can be used for further SSRF/scanning/credential collection. Whether it is worth going deeper depends on the container's network position and mounts (whether a host directory is mounted, whether there is a service account token). Enumerate the container escape surface first, then decide.
**Q6**: The entire cache exploitation chain does not work—how else can this finding be used laterally?
**A6**: Treat "an unauthenticated cache exists on the internal network" as intelligence, infer that the organization's internal security baseline is generally lax, and look in parallel for similar unauthenticated services (other cache instances, registries, DBs). Finding one unauthenticated service often implies a batch; pivot to expanding the exploitation surface rather than fixating on this one instance.
### CRLF Injection Combined with SSRF to Bypass Scheme Restrictions
**Q1**: SSRF only allows http, but I found that the URL concatenation point allows injecting \r\n. What can this do?
**A1**: CRLF lets me inject extra request headers or even an entire request into the HTTP request the server sends out. Usable for: smuggling a request pointing at an internal service, injecting a Host header to bypass routing, delivering commands to line-based internal protocols (SMTP/cache). First confirm whether the injection point is in the request line or the headers, and how many bytes you can control.
**Q2**: How do I determine that CRLF is actually injected into the outbound request?
**A2**: Inject a custom header and make the request hit your own listener, then see if it appears verbatim. Seeing the injected header out-of-band = confirmed. If not, it's being normalized/filtered—try other encodings (%0d%0a, %0a, Unicode variants, double encoding).
**Q3**: Blocked: \r\n is filtered or normalized. What now?
**A3**: Pivot to other primitives that cause request smuggling/header injection: HTTP parameter pollution, URL parser discrepancies (different libraries handle @ / # / \ differently), or fall back to finding an entry point that natively supports gopher. CRLF is just one of many "control the outbound bytes" techniques.
**Q4**: Injection succeeded but I can only add headers, not change the body. Can I hit internal services that require POST?
**A4**: Limited. If you can only control headers, prioritize services where GET+headers alone triggers side effects, or use injection to construct a complete second request to the internal network (request-smuggling style). Targets that need a body—switch to the gopher route.
**Q5**: The internal service doesn't tolerate malformed prefixes, and the injected garbage causes the connection to be reset. What now?
**A5**: Pick targets with strong fault tolerance—line-based, line-by-line parsing, protocols that ignore unknown leading bytes (some caches, mail services) take this better than strict HTTP services. Change the target port rather than the payload.
**Q6**: The CRLF route is completely fruitless. Strategic pivot?
**A6**: Return to other branches of the "application-layer validation vs. underlying connection inconsistency" theme: DNS rebinding, redirect following (make the app first request my controllable 301 then jump to the internal network), IP encoding obfuscation. CRLF is just one bypass technique—if it doesn't work, switch to an orthogonal bypass.

### Bypassing SSRF Host Whitelist via 302 Redirect
**Q1**: SSRF only allows requesting whitelisted domains, but I suspect it follows redirects. How do I exploit this?
**A1**: On a whitelisted, controllable address, return a 30x redirect to an internal/metadata address. If the app only validates the host on the first hop and doesn't re-validate when following redirects, it's bypassed. First test whether it follows redirects and how many hops.
**Q2**: How do I confirm it follows and doesn't re-validate after following?
**A2**: Have the first hop redirect to "another of my out-of-band addresses" to confirm following, then point the second hop at the internal network for real probing. Verify in two steps: first prove the follow behavior, then prove the target is reachable. Don't do it all at once—it makes it easier to locate where it fails.
**Q3**: It follows redirects but also validates the host in Location. What now?
**A3**: Switch to DNS rebinding: make a whitelisted/validated domain resolve to a legitimate IP "at validation time" and to an internal IP "at actual request time" (TTL to zero + dual A record rotation). Attack the time window between validation and use.
**Q4**: The app only follows same-origin/same-domain redirects. How to break it?
**A4**: Try the boundaries of in-protocol jumps: relative Location, jumping to a malformed subpath of the whitelisted domain for a second SSRF, or combining with an open redirect—if the whitelisted domain itself has an open redirect, use it to legitimately jump to the internal network. Use the target domain's open redirect as a springboard.
**Q5**: Both redirect and rebinding are locked down. Any other way to bypass host validation?
**A5**: Turn to the orthogonal surface of URL parser discrepancies: the parsing library used for validation and the library used to send the request extract the host inconsistently for `http://allowed@internal/`, `http://internal#allowed`, `http://allowed\@internal`, etc. Fuzz obfuscated constructions one by one to find parsing divergence.
**Q6**: All bypasses fail. Is this point hopeless?
**A6**: Switch points. Other SSRF entry points on the same target may validate more weakly. Or switch attack types: SSRF with an extremely strict whitelist has low ROI—better to invest effort in other attack surfaces (deserialization, auth flaws). Cutting losses in time is red team discipline.

### DNS Rebinding Breaking "Legitimate at Validation, Internal at Use"
**Q1**: SSRF does host validation and immediately uses the same URL to send the request after validation—seems like no time window. Can DNS rebinding still work?
**A1**: The key is whether "validation resolution" and "request resolution" are the same DNS query. If the app first resolves to validate, then lets the underlying library resolve on its own to send the request, that's two queries—there's a window. Use an extremely low/zero TTL domain so the two resolutions get different IPs. First test whether it does a second resolution.
**Q2**: How do I determine it does two resolutions?
**A2**: Use an authoritative DNS that returns a different result on each query (rotating between a legitimate IP and an internal IP), and observe whether multiple requests show signs of hitting the internal network (response differences). A hit proves a second-resolution window exists.
**Q3**: The app caches DNS results or resolves only once, so rebinding fails. What now?
**A3**: Pivot to bypasses that don't depend on a time window: direct IP encoding obfuscation (make validation misjudge an internal IP as public), or find weak validation that does string whitelisting without DNS. Rebinding failure usually means validation is well-formed—switch to attacking parsing flaws in the validation logic itself.
**Q4**: The rebinding hit-window probability is too low and unstable. How to improve the success rate?
**A4**: Improve rotation hit rate: shorten TTL to 0, increase request frequency, use multiple A records so the OS rotates between two connections. Or trigger the app to request the same URL multiple times (some features retry)—more retries means more stable hits.
**Q5**: I don't have a controllable authoritative DNS at all. How to quickly set up rebinding?
**A5**: Use an existing rebinding service (public rebinding-as-a-service tools provide domains with rotating A records). When you can't build your own infrastructure, first validate feasibility with a public tool, then decide whether to self-host.
**Q6**: This whole thing completely fails. Where to turn?
**A6**: It means the target's SSRF host validation is very mature. Turn to "outbound that doesn't go through host validation"—XXE, PDF/image renderers embedding remote resources, external references in SVG, Markdown remote images. These often go through different code paths and don't have the SSRF validation stack.

### Treating XXE as a Dual Primitive for SSRF and File Read
**Q1**: The target has an XML upload/parse entry point. How do I determine it can be used as SSRF?
**A1**: First test whether external entities are parsed: define an external entity pointing at my own out-of-band address and see if the server connects. Connecting = usable as SSRF (can send HTTP/other schemes to the internal network). At the same time it can often also read local files via file://—one entry point, two primitives.
**Q2**: The parser doesn't echo entity content (blind XXE). How do I exfiltrate files?
**A2**: Go OOB exfiltration: use parameter entities + an external DTD to splice the read file content into a URL sent to my own server. Or use error-based XXE to make file content appear in a parse error message. Blind XXE relies on an out-of-band channel, not direct echo.
**Q3**: External entities are disabled (secure parser). What now?
**A3**: Turn to other XML-related surfaces: whether parameter entities are still on, whether XInclude is supported, whether there are SOAP/SAML and other XML-consuming entry points (these are often loosely configured). Or fall back to using this point as pure SSRF (if entities are disabled but DTD network loading isn't).
**Q4**: It can SSRF but only supports http, so I can't read files—conversely, can it only do SSRF?
**A4**: Yes, and XXE's SSRF is often not constrained by the app's main SSRF protections (different parse path). Treat it as a "clean SSRF entry point that bypasses host validation" to hit the internal network and metadata. Its value is no lower than file read.
**Q5**: Content contains characters like & % < that break external DTD construction. How to troubleshoot?
**A5**: This is the classic XXE pitfall—certain characters break entity nesting. Use an external DTD to separate parameter entities, double-entity-wrap the data, or switch to CDATA/error channels to avoid character restrictions. Reproduce the construction in a local parser first, then hit the target.
**Q6**: XXE completely fails (all disabled). Is this XML entry point still valuable?
**A6**: Turn to other XML-layer attacks: billion laughs (DoS, generally not used), SAML signature bypass (if it's auth XML), XPath/XSLT injection. If none work, accept that this entry point is closed and go find other features that consume remote URLs for SSRF.

### Fingerprinting and Path Selection After SSRF Hits an Internal HTTP Service
**Q1**: SSRF echo reads the homepage of an internal service. How do I quickly determine what it is and whether it's worth attacking?
**A1**: Grab fingerprints: response headers (Server/X-Powered-By/framework signature headers), title, favicon hash, existence of specific paths, error page style. Fingerprints determine which known exploit set to use. Don't guess from the homepage—probe a few high-information paths to confirm identity.
**Q2**: Fingerprint shows it's an internal platform with admin functionality. Next step?
**A2**: Prioritize probing for unauthenticated access: many internal admin platforms have no auth by default or weak credentials. First directly access its admin/API paths to see if login is required. If unauthenticated, go straight to executable features (task scheduling, script execution, config modification).
**Q3**: It requires auth but SSRF can only send anonymous GET, so I can't get in. What now?
**A3**: Turn to finding the platform's unauthenticated API endpoints (admin platforms often have individual interfaces missing auth), or find its known unauthenticated/pre-auth vulnerabilities (match by version fingerprint). The breakthrough for SSRF against internal web often lies in "some undefended sub-interface."
**Q4**: It requires POST + auth headers, and GET-type SSRF can't reach it at all. What now?
**A4**: Upgrade SSRF capability (gopher to construct a complete HTTP request with headers and body). If you can't upgrade, record this high-value target and come back when you get a stronger entry point or credentials. Don't grind hard when capability is insufficient.
**Q5**: The response read is garbled/binary and the fingerprint is unrecognizable?
**A5**: It may be a non-HTTP service or a TLS service being requested as HTTP. Switch scheme (https, raw TCP via gopher), switch port and retry. Garbled output itself is a signal—it means this port isn't running plaintext HTTP; treat it as a binary protocol service.
**Q6**: This internal service is confirmed to have no exploitation value. How do I not waste this reconnaissance?
**A6**: Use it to infer the segment's purpose (is it a database segment, admin segment, or business segment), and adjust subsequent scanning priorities accordingly. A single service has no value, but its position in the internal topology is intelligence that guides which segment to scan next.

### Determining That Egress Is Firewall-Restricted and Only Specific Internal Targets Are Reachable
**Q1**: SSRF egress works normally, but most internal IPs time out and only a few are reachable. How to understand this?
**A1**: It means the server has egress/east-west firewalls that only allow connections to specific internal targets. These "few reachable targets" are precisely the services the business actually depends on (they must be allowed), so their value is actually higher. Treat the reachable whitelisted targets as key research subjects.
**Q2**: How do I systematically find these allowed internal targets?
**A2**: Batch-probe using timing differences: firewall-dropped ones time out, allowed-but-service-closed ones refuse quickly, allowed-and-service-open ones respond normally. Distinguishing these three states lets you map out the "firewall-allowed" address space, then dig deeper.
**Q3**: The reachable targets are all healthy check ports with no vulnerabilities and no exploitation value. What now?
**A3**: Change thinking: the host where the health check port lives often has other ports open too—those ports just aren't allowed by the SSRF host's firewall, but may be allowed by "that host itself." If you can land a foothold on that host, you can use it as a springboard to hit its own other ports. The goal shifts from "direct attack" to "find a springboard."
**Q4**: This firewall also blocks the metadata address, so the cloud credential route is cut. Where to turn?
**A4**: Turn to finding credentials in the allowed internal services—business service config interfaces, registries, and log services often have hardcoded internal credentials. The firewall blocks metadata, but it can't block keys leaked by the business services themselves.
**Q5**: I suspect the firewall allows by domain name rather than IP. How to verify and exploit?
**A5**: Compare hostname requests vs. IP requests: if the domain works but direct connection to the same IP doesn't, it means it allows by SNI/Host. Then you must use the allowed domain to carry the attack (rebind that domain, or find exploitable paths under that domain).
**Q6**: Egress restrictions are too tight and there are almost no reachable high-value targets. Strategic pivot?
**A6**: Accept that this SSRF-against-internal-network has low ROI, downgrade it to a pure reconnaissance/out-of-band verification tool, and shift the main effort to other vulnerabilities in the app itself (auth, injection, logic), or to local privilege escalation and lateral movement on any foothold already obtained.

### After SSRF Obtains Credentials, Shift from "External Blind Attack" to "Credentialed Lateral Movement"
**Q1**: I obtained a set of cloud/internal credentials via SSRF (metadata/internal config). Should I keep using SSRF or change posture?
**A1**: Change. SSRF is a constrained, one-way, volatile channel; obtaining credentials means you can use them to move laterally through normal API channels—much greater capability and more stable. Criterion: can the credentials let me leave SSRF and directly access the target? If yes, switch, and keep SSRF as backup reconnaissance.
**Q2**: Credential permissions are unknown. How do I safely map the boundaries?
**A2**: First do read-only identity/permission self-checks (who am I, list accessible resources), then probe gradually. Avoid high-noise delete/modify operations right away. The principle of mapping boundaries is to start from low-privilege read-only actions and spread out, observing what gets denied.
**Q3**: The credentials are temporary and expire soon—no time for lateral movement. What now?
**A3**: Prioritize two things with them: first, obtain more persistent credentials (create new keys, add roles to yourself, read long-term secrets); second, establish a channel that doesn't depend on them (land a foothold on a reachable host). The first priority of temporary credentials is "exchange for a persistent foothold."
**Q4**: Credential permissions are extremely low, almost nothing can be done. Was it a waste?
**A4**: Not necessarily. Low-privilege credentials can often read metadata, list resources, and access some internal APIs—these are the lateral movement map. Use it as an "internal network vision expander" rather than a direct attack tool. Turn to using it to recon out more attackable targets.
**Q5**: Any operation with the credentials triggers alerts/gets banned. What now?
**A5**: It means there's behavioral monitoring. Switch to low-frequency, realistic operations: mimic normal business call patterns, stagger timing, do only necessary actions. If still banned, fall back to the SSRF channel for credential-free silent reconnaissance and re-plan a stealthier exploitation path.
**Q6**: The credentials can't be used at all (IP binding/conditional access). Where to turn?
**A6**: If the credentials restrict source IP/conditions, you must use them from a trusted location—i.e., go back to the server environment where SSRF lives and use the credentials locally after landing on that machine. Credential value depends on "where you use it from"—turn to first obtaining a trusted execution location.
### Distinguishing SSRF from "frontend CORS proxy" pseudo-SSRF
**Q1**: An endpoint that takes a URL connected back to my out-of-band listener, but I suspect it's actually a frontend/CDN proxy rather than real SSRF. How do I tell?
**A1**: Key criterion: is the request source IP the target server's internal egress? Check the IP ownership of the connection received out-of-band — target server IP / its cloud egress = real SSRF; CDN / public proxy / user browser IP = pseudo-SSRF (no internal value). Don't be fooled by "there's a callback."
**Q2**: The source IP is a CDN — is there still hope?
**A2**: Partially. If it's a CDN origin-pull proxy, try making it request the CDN's own internal management plane / metadata (CDN nodes are servers too). But in most cases this can't reach the target's internal network, so value is limited — judge and downgrade decisively.
**Q3**: How do I further confirm it can touch the target's internal network and not just reach the public internet?
**A3**: Directly make it request the target's internal reserved addresses / metadata and look for differential responses. Reaching the public internet ≠ reaching the internal network. This step is the watershed between pseudo-SSRF and real internal SSRF — you must test it.
**Q4**: It can reach the public internet but can't touch any internal network at all (fully isolated) — how do I use this kind of SSRF?
**A4**: Downgraded uses: as an out-of-band confirmation tool, as an anonymous request proxy (hide real origin when hitting third parties), as a means to probe the target's egress IP. An SSRF that can't reach the internal network still has marginal value, but shouldn't be the main line for internal attacks — move to another entry point.
**Q5**: After all that analysis it turns out to be browser-side fetch (SSRF hallucination) — how do I cut losses fast?
**A5**: Check whether the request carries browser characteristics (UA, Origin, CORS preflight) and whether the source IP is the visitor themselves. If so, immediately stop treating it as SSRF and reclassify it as a client-side issue (possibly CSRF / open redirect direction). Correct the classification in time to avoid waste.
**Q6**: Confirmed it's real SSRF but the source IP falls in an unfamiliar hosting range — how do I plan?
**A6**: First figure out whether this range is the target's self-built IDC or rented cloud. Based on that, decide whether to hit metadata (cloud) or directly scan the internal network laterally (self-built IDC). The source IP's network ownership determines the internal attack approach — do the ownership determination first, then act.

### The deadlock where SSRF reaches the internal network but every service requires auth
**Q1**: The internal network is reachable, I can scan quite a few services, but they all uniformly require auth, and SSRF can only be anonymous — stuck. How to break through?
**A1**: Change approach and find surfaces that "leak info without auth": service error pages, version endpoints, metrics/health-check endpoints, swagger/api-doc, static resource directories. These are often unauthenticated and can leak versions, internal paths, even configs and tokens.
**Q2**: Found metrics/actuator-type endpoints — what can I squeeze out?
**A2**: These ops endpoints are gold mines: may leak environment variables (including secrets), heap dumps (containing in-memory credentials), configs, internal service addresses, even provide the ability to change config / trigger operations. Prioritize enumerating which sub-endpoints it exposes and squeeze each one.
**Q3**: All services have even their unauthenticated endpoints locked down — truly hopeless?
**A3**: Pivot to attacking "the auth mechanism itself": internal services often reuse the same auth. If I get one credential from elsewhere (a cached session, an API key in config, another leak point), it may work across multiple internal services. Shift the breakthrough from "service" to "shared credential."
**Q4**: Can SSRF help me obtain something usable for authentication?
**A4**: Yes. Make SSRF read internal config services, CI variables, secret-management interfaces (if unauthenticated), or read files (if file scheme is supported) to grab app config. The advanced use of SSRF is exactly "read out the internal network's own credentials" then authenticate back.
**Q5**: Internal services use source-IP-based trust (internal = trusted) — does SSRF count as an internal IP?
**A5**: This is precisely the core dividend of SSRF against internal networks — the request source IP from SSRF is a trusted internal IP, and many services skip auth for internal sources. If a service "requires auth from external, no auth from internal," SSRF naturally satisfies it. Focus on finding this kind of network-position-based trust.
**Q6**: Absolutely no unauthenticated surface, no shared credentials — strategic pivot?
**A6**: Exit the SSRF main line, pivot to obtaining a real internal execution position (get a shell via other vulns), upgrading from "external one-way probing" to "internal two-way foothold." Auth deadlocks often can only be broken by "getting inside the internal network" rather than "poking from outside."

### Using SSRF's response length/status code as a boolean blind-injection channel
**Q1**: Blind SSRF with no out-of-band, but the app returns slightly different pages for different internal responses — how do I turn that into a reliable channel?
**A1**: Calibrate the oracle: first request a definitely-nonexistent internal address and a definitely-existing one (e.g. the gateway), record the status code/length/timing baselines of both. Find the dimension that most stably distinguishes them and use it as the "alive/open" criterion. Calibrate before enumerating.
**Q2**: All three dimensions fluctuate and single-shot judgment is unreliable — what to do?
**A2**: Sample multiple times and take statistics: run each probe N times, use median or majority vote to smooth out jitter. A blind channel's reliability comes from repetition, not a single shot. Increase sample count for high-jitter targets — slow but accurate.
**Q3**: The app shows almost no difference between internal and external responses — the channel is too weak. What to do?
**A3**: Manufacture the difference: use probes that cause obvious divergence — connecting to a filtered port hangs for the full timeout (huge timing difference), requesting an overlong/malformed URL triggers different errors. Swap a weak channel for a strong one rather than straining to read a weak signal.
**Q4**: There's a channel but it's extremely slow — enumerating the whole internal network takes days. What to do?
**A4**: Narrow the target: don't blind-scan the whole range, use a DNS name dictionary / common hostnames to first locate a few high-value hosts, and probe only a few high-value ports on them. Blind SSRF relies on "precision strikes," not "carpet bombing" — the smaller the scope, the more feasible.
**Q5**: The channel gets rate-limited/blocked midway — what to do?
**A5**: It means you triggered frequency protection. Switch to slower rate, change session/source, spread out over time. If it keeps getting blocked, admit the blind channel's cost is too high and pivot to finding an entry with echo or an out-of-band-capable entry — one exfil-capable SSRF is worth a hundred blind probes.
**Q6**: All channel methods are unstable — should I abandon this blind SSRF?
**A6**: First judge ROI. If the target environment is high-value, it's worth investing in building a strong channel; if it's just a marginal feature, pivot directly to other attack surfaces. Red teams must do the math: blind SSRF is one of the most time-consuming routes — when there's no strong channel, prioritize finding another way.

### Turning blind into semi-blind by combining SSRF with internal services' "callback"
**Q1**: Blind SSRF reaches an internal service, and I want to make it call back to me to confirm and establish a channel — what's the approach?
**A1**: Find features in that service that "actively initiate requests to a specified address" (webhook registration, callback URL, export-to-remote, mirror sync), and make it call back to my public listener. SSRF first reaches the service, then the service helps me open the channel — blind becomes semi-blind.
**Q2**: The internal service's callback needs egress, but the internal network has no egress — what to do?
**A2**: Make it call back to "an internal address I control that the SSRF host can reach" — i.e. use the SSRF host itself or another reachable point as a relay. If I have a foothold at some reachable location, make the internal service connect to it, then have it forward out. Construct a multi-hop relay.
**Q3**: Can't find an active callback feature in the internal service — what to do?
**A3**: Switch to trigger-based: many services send notifications / pull updates / validate licenses to a configurable address after specific operations. Change its config to point at me (if writable), or trigger its update check. Hijack "the service's normal outbound behavior" into my channel.
**Q4**: The callback is established but unstable, intermittent — how to harden?
**A4**: Prioritize using this temporary channel to do one thing: land a more stable foothold (bounce a persistent shell, write a persistent backdoor config). Don't expect a hijacked outbound channel to stay stable long-term — convert it to a self-controlled channel ASAP.
**Q5**: All callback attempts are blocked by the internal egress wall, absolutely no outbound — what to do?
**A5**: Then don't count on exfil; return to a pure "change state" approach: use SSRF to perform write operations on internal services that produce side effects observable by me from elsewhere (modify a shared resource I have separate permission to read), using shared storage as the "channel." A channel doesn't have to be network — it can be shared state.
**Q6**: Not even a shared-state channel — strategic pivot?
**A6**: Admit this is a highly isolated internal network, and external SSRF alone can hardly go deep. Pivot to the "first get an internal shell" route (other vulns), or deliver the intel already mapped out — don't grind on external SSRF against an isolated internal network.

### Stealth and noise control when using SSRF against internal networks
**Q1**: I want to scan the internal network via SSRF, but worry that heavy probing triggers alerts — how to balance speed and stealth?
**A1**: First assess the opponent's monitoring maturity (is there a WAF, any signs of anomalous-traffic alerting). In high-monitoring environments, probe a small range first and observe reactions; in low-monitoring, scan freely. Principle: low-noise recon first to confirm "whether they're watching," then decide scan aggressiveness.
**Q2**: Which SSRF probing actions are noisiest and should be used sparingly?
**A2**: Full-range full-port brute scans, high-frequency rebinding hit attempts, frantic metadata enumeration, malformed requests that trigger massive error logs in internal services. These alert most easily. If a few high-information probes can substitute, don't carpet-scan.
**Q3**: Already triggered an alert — how to cut losses?
**A3**: Immediately reduce frequency and stop, assess exposure. If it's just an anomalous-traffic alert (not pinned to specific exploitation), you can change source/session, cool down, and continue low-key; if already specifically blocked, pivot to the foothold already obtained for stealthy lateral movement, abandon the noisy external probing.
**Q4**: Under stealth requirements scanning is too slow and the task window is insufficient — what to do?
**A4**: Grab the big, drop the small: probe only the few most likely high-return targets (metadata, registry, unauthenticated management planes), abandon full coverage. Under stealth constraints, red teams do "precision surgery," not "full census."
**Q5**: The opponent is clearly luring me (responses too smooth, targets too ideal) — suspect a honeypot. What to do?
**A5**: Raise vigilance: honeypot traits include abnormally open high-value services, too-perfect weak passwords, suspicious credentials. Switch to conservative verification — use low-commitment actions to cross-check authenticity, don't deploy real tools/backdoors into a suspected honeypot, avoid exposing TTPs.
**Q6**: Stealth and progress completely conflict (no aggression = no progress) — how to decide?
**A6**: Return to the rules of engagement and target value. If authorized and the target is high-value, accept some noise for progress; if it's a long-term sleeper target, prefer slow. There's no universal answer — it's decided by target nature and engagement constraints, not by technical inertia.

### Exploitation directions when SSRF can only read files (file scheme)
**Q1**: SSRF supports file:// but has no egress, can only read server-local files — how to exploit?
**A1**: Prioritize reading files that "expand privileges or provide internal visibility": app configs (database/middleware credentials), cloud credential files, SSH keys, environment variable files, history files, internal service address configs. The value of file reads is reading out credentials and topology, not reading randomly.
**Q2**: I don't know where the app is installed, path unknown — what to do?
**A2**: First read generic files that leak paths: process and mount info (under /proc), startup scripts, web server configs. From these, infer the app root path and config locations, then read targeted. Map the filesystem structure first, then dig deep.
**Q3**: Can only read text, can't read binary or lack permission — what to do?
**A3**: Focus on config-type text readable at current privilege. If key files lack permission, pivot to reading "process-perspective" info (the service can read its own config and env vars), and env vars often contain injected secrets. If you can't read A, read B that achieves the same goal.
**Q4**: The credentials in the config read are encrypted / reference external keys — what to do?
**A4**: Follow the reference chain: whichever key service/file the config points to, go read that. Or read the app's runtime environment (decrypted values often live in env vars or memory dumps). Encrypted config means the real key is elsewhere — follow the vine to the melon.
**Q5**: file scheme is disabled, only http with no egress remains, file reads are gone — what to do?
**A5**: Switch to pure internal HTTP SSRF playbook (other chains in this topic). Or find other file-read primitives (path traversal, template injection file read, log endpoints). File read and network SSRF are the two capabilities of this entry — if one is gone, use the other.
**Q6**: Read a pile of files and found no useful credentials — how to not come back empty-handed?
**A6**: Structure the info read into intelligence: OS version, which services are installed, who it connects to internally, which users exist. Even without directly getting credentials, these are the base map for later privilege escalation / lateral movement. File reads rarely yield nothing — the key is knowing how to squeeze intel.

### Judging whether SSRF is worth going deep vs pivoting to other attack surfaces in time
**Q1**: I've spent a lot of time on an SSRF with slow progress — how do I judge whether to continue or pivot?
**A1**: Do the ROI math: assess three points — the value of targets it can reach (can it touch metadata / high-value internal services?), my capability ceiling (GET-only or gopher full-power?), remaining bypass difficulty (how strict the validation?). If all three are poor, pivot; if one is bright, invest more. Don't grind on sunk cost.
**Q2**: How do I quickly determine this SSRF's "capability ceiling" to make the call?
**A2**: Use a standard probe set to test quickly: which schemes are supported, can method/headers/body be changed, does it follow redirects, port whitelist range, can it touch internal/metadata. Map the capability boundary in half an hour and judge the ceiling from that, rather than guessing while attacking.
**Q3**: Capability is strong but no high-value internal target found yet — what to do?
**A3**: A strong SSRF is worth keeping. First pivot elsewhere to gather internal intel (other leaks, docs, DNS), and once the high-value target location is clear, come back and use this strong SSRF for a precision strike. Advance capability and target info separately.
**Q4**: Capability is weak (GET-only, strict validation) but target value is extremely high — what to do?
**A4**: Worth investing in bypass research. Under a high-value target, GET-only can still hit many unauthenticated web apps, and strict validation still has parser bugs to attack. When the ROI is high, slow and careful work pays off.
**Q5**: Repeatedly flip-flopping (stuck on this, switch to that, stuck on that, switch back) is inefficient — what to do?
**A5**: Set a priority queue and time-box: give each attack surface a time box, switch to the next when time's up with no breakthrough, rotate but don't loop back infinitely. Replace emotional flip-flopping with disciplined time management. Record each point's status for easy resumption.
**Q6**: The whole target's SSRF surface is assessed and ROI is low across the board — strategic pivot?
**A6**: Pivot entirely to other attack categories: auth/authz flaws, injection classes, deserialization, business logic, known component vulns. SSRF is just one of many entries, not a mandatory path. Red teams look at the overall attack surface and take whichever path has high ROI.
### SSRF Reaching Internal Database Ports — Exploitation Judgment
**Q1**: SSRF scans out an internal host with a typical database port open — can I hit it directly?
**A1**: Judge the protocol interaction model. Databases with an auth handshake, server-first, and multi-round requirements (most relational ones) are hard to hit with one-way SSRF. First determine whether the SSRF supports multi-round read/write (can read the response and continue sending). If not, you can't drive a standard DB handshake — don't force it.
**Q2**: For databases that need a handshake, is one-way gopher really hopeless?
**A2**: A few cases work: some databases' auth can be skipped under specific configs or have known auth-bypass exploits, or the protocol tolerates out-of-order data. But the general conclusion is it's hard. More practical is to pivot to "get DB credentials elsewhere and connect normally" (config files, connection strings in caches).
**Q3**: So which internal data/storage ports are suitable for direct SSRF hits?
**A3**: Those with no auth handshake or client-first, line protocols, fault-tolerant: unauthenticated key-value caches, HTTP APIs of some document/search engines, unauthenticated time-series/log stores. They either speak HTTP or take effect with one-way delivery — matching SSRF's capabilities. Prioritize these.
**Q4**: If I can't hit the DB itself, does SSRF have other uses for this DB host?
**A4**: Yes. The same host often also runs management web UIs, backup services, monitoring agents, and other HTTP surfaces — SSRF can hit those. Not being able to hit the DB port doesn't mean the box is dead; pivot to scanning its other ports.
**Q5**: I got DB credentials but can only connect from the network where the SSRF host sits — how do I use them?
**A5**: You need a position that can initiate a full DB session. If the SSRF capability can't carry a full session, first land an execution point inside the network (via other means), then connect to the DB with the credentials from there. With credentials in hand, what's missing is an execution position.
**Q6**: The database route is completely dead — where to pivot?
**A6**: Pivot to other ways of reaching the data: application-layer data interfaces (APIs are just wrapped DB access), data copies in caches/search, backup files. You want the data, not the DB port — get the same data at a different layer.

### SSRF Lateral Movement via Internal Microservices/API Gateways
**Q1**: SSRF reaches an internal API gateway or service mesh entry — why is this better than hitting a single service, and how to exploit it?
**A1**: A gateway is "one breach, eat all": it routes to a bunch of backend microservices, and internal calls are often unauthenticated or use a fixed internal token. Through it you can reach a large number of backend APIs. First map the gateway's routing rules (which path prefixes map to which services) and use it as an internal service directory.
**Q2**: How do I discover what services sit behind the gateway?
**A2**: Probe the gateway's service-discovery/documentation endpoints (many gateways expose route tables, health checks, aggregated swagger). Or probe path prefixes with a dictionary of common service names. The gateway itself often leaks the backend inventory — read its "map" first.
**Q3**: The gateway requires a specific internal auth header for internal calls, and SSRF can't add headers — what then?
**A3**: Find where that internal token comes from: often hardcoded in config, injected via env vars, or in caches. Use SSRF's file-read/config-read to get the internal token, then find a way to include it (gopher constructing a request with headers). The service mesh's "trust token" is the lateral-movement key.
**Q4**: Services use mTLS between each other, and SSRF simply can't impersonate a legitimate service — what then?
**A4**: Under mTLS, SSRF struggles to masquerade as a trusted service. Pivot to finding weak points at the "mesh edge": some legacy service that doesn't validate mTLS, some debug interface exposed to the internal network, or the gateway's own external-facing side. Go around where mTLS is strict; find the corners it doesn't cover.
**Q5**: The gateway only routes to whitelisted backends and can't reach the target service — what then?
**A5**: Pivot to hitting the whitelisted backend services themselves (they trust each other), using one as a jump host to reach the target. Or find a gateway routing bypass (path confusion, header injection to change the routing target). Gateway whitelists, like host whitelists, often have parsing bypasses.
**Q6**: The whole service mesh is tightly defended and SSRF can't move laterally — where to pivot?
**A6**: This means it's a mature zero-trust internal network. External SSRF yields limited returns; pivot to "obtaining a legitimate service identity" — i.e., compromise a backend service instance itself (its vulnerabilities, its credentials) and blend into the mesh with its legitimate identity. In a zero-trust network you rely on "becoming an insider" rather than "poking from outside."

### SSRF Hitting CI/CD and Artifact Repositories for Supply-Chain Lateral Movement
**Q1**: SSRF scans out a CI server or artifact repository internally — why prioritize it, and how to hit it?
**A1**: Because it's a supply-chain hub: controlling it lets you poison build artifacts, obtain deployment credentials, and reach many downstream targets. First probe for unauthenticated access — CI/artifact services' default configs often expose management APIs or anonymous read. First check whether you can anonymously read build configs, credential variables, artifacts.
**Q2**: What high-value info can I read anonymously from CI?
**A2**: Build logs (often print secrets), environment variables/secrets (if config leaks), deployment scripts (containing target hosts and credentials), connected code repo addresses. CI is a distribution center for secrets — reading logs and variables often directly yields multiple sets of credentials.
**Q3**: I can only read anonymously and can't trigger builds (SSRF can only GET) — how to amplify?
**A3**: Take the credentials you read and use them elsewhere (deployment credentials to connect to production, repo credentials to poison artifacts). SSRF's job is to read out the keys in CI; the real lateral movement uses those keys over other channels. Read + external exploitation combined.
**Q4**: CI requires auth and I can't read anything — what then?
**A4**: Pivot to finding its unauthenticated sub-features (webhook receivers, build-status APIs, plugin interfaces often miss auth), or find known pre-auth vulnerabilities for that CI version (via fingerprint matching). CI software has a long history of vulnerabilities — version fingerprinting is the breakthrough.
**Q5**: Hitting CI is high-risk (easily detected, big impact) — should I do it?
**A5**: Weigh authorization and noise. Poisoning builds is a high-impact, high-risk operation requiring explicit authorization. If it's just the recon phase, read without writing, only grab intel and credentials, and leave destructive actions like "poisoning" until it's confirmed necessary and authorized.
**Q6**: CI is unhittable — are there other entry points in the supply-chain direction?
**A6**: Pivot to other supply-chain nodes: code repositories (SSRF reaches internal git services), private package registries, deployment orchestration platforms, secret-management services. The supply chain is a chain, CI is just one link — any link allows lateral movement; switch links.

### SSRF Combined with Template Injection/Deserialization
**Q1**: Standalone SSRF has maxed out its returns — how do I combine it with other vulnerabilities to amplify?
**A1**: Find combinations where "SSRF provides network reachability + another vulnerability provides code execution." For example, SSRF reaches an internal service with deserialization/template injection/known RCE — SSRF is the precondition for "reaching it," and that vulnerability is the means to "break through." Assess which internal services have known RCE.
**Q2**: An internal service has a known deserialization point but needs a complex POST body, and SSRF can't deliver it — what then?
**A2**: Upgrade SSRF's delivery capability (gopher constructs a full POST including the serialized payload). Deserialization gadgets are byte streams, and gopher can naturally send them. The key is getting the application-layer validation bypass and byte-exact construction right — do local side-by-side testing first.
**Q3**: The combo chain is too long (SSRF→bypass→gopher→deserialization→gadget) — which link breaks most easily?
**A3**: Verify link by link rather than blindly firing the whole chain: first prove SSRF can reach the service, then prove it can send a full POST, then prove deserialization is triggered, finally prove the gadget works. Verify each link independently so it's obvious where it breaks. Don't throw the whole chain at once and guess what went wrong.
**Q4**: The internal service has no ready-made RCE vulnerability — what then?
**A4**: Pivot to "configuration-type" amplification: use SSRF to change the internal service's config (point to malicious resources, enable dangerous features), luring it to load something I control to form a secondary SSRF/RCE. With no direct RCE, use config changes to create RCE conditions.
**Q5**: The combo chain works in the test environment but breaks on the real target — what then?
**A5**: Differential troubleshooting: the real target's version/config/protections differ from the test environment. Compare item by item (service version, whether there's a WAF, whether paths match). Combo chains are sensitive to environment differences — don't assume the real target is like local; re-fingerprint and recalibrate each link.
**Q6**: All combos tried and none work — where to pivot?
**A6**: Use them separately: SSRF's standalone value for recon/credential reading still stands, and other vulnerabilities are hit separately at other entry points. A failed combo doesn't mean zero returns — squeeze the independent value out of each primitive, then look for new combos from other attack surfaces.

### Systematic Attempts at IP/URL Encoding Obfuscation Bypasses in SSRF
**Q1**: SSRF has string/IP validation on the target — I want to systematically try bypasses rather than blindly guessing. How to organize?
**A1**: Try by category of "which layer the validation is bypassed at": IP representation layer (decimal/hex/octal/IPv6-mapped/omitted zeros), DNS layer (rebinding/domains pointing to internal), URL parsing layer (userinfo@, #, multiple slashes, backslashes, whitespace), case and encoding layer (URL encoding/double encoding/Unicode). Try representative payloads for each of the four categories — don't go random.
**Q2**: How do I know whether the validation is a blacklist or a parsing flaw, to pick the category?
**A2**: Probe the boundary: a legitimate domain passes, a directly written internal IP is blocked = there's a check targeting internal networks. Then try various encodings of the internal IP to see which passes — if one passes, it's a string blacklist; if none pass but `a@internal`-style passes, it's a parsing discrepancy. Classify the validation type first, then target it.
**Q3**: Single encodings are all blocked — should I try combined encodings?
**A3**: Yes. There can be misalignment between validation and request decoding — double encoding, encoding+redirect, encoding+rebinding stacking often gets through. Systematically do "pairwise combinations" rather than single tricks, but record combinations to avoid repeats.
**Q4**: Tried everything and none pass — how do I tell if the validation is too strong or I missed something?
**A4**: Compare against a known parser-discrepancy test set (public SSRF bypass cheat sheets), checking item by item whether all are covered. If even the authoritative test set can't get through, you can basically judge the validation is mature — pivot to non-bypass routes (redirects, XXE, other code paths).
**Q5**: Bypasses all dead — which orthogonal dimension to pivot to?
**A5**: Pivot to "egress that doesn't go through this validation function": other SSRF entry points in the same app (validation may not be reused), going through a redirect so validation only sees the legitimate first hop, going through XXE/renderers and other independent parsing paths. If you can't bypass it, go around it — take a path that doesn't pass through it.
**Q6**: I suspect there's validation but the request library itself does extra normalization, causing my construction to be "changed back" — what then?
**A6**: Observe separately: use out-of-band to see what host the server actually connects to (it may have been changed by normalization). Understand how the three states transform — "what I send → what validation sees → what actually connects" — and construct for the actual-connection step, rather than fiddling blindly against the validation.

### Distinguishing TCP-Reachable but Unresponsive Services When SSRF Hits Internal Networks
**Q1**: SSRF probes an internal port, connects, but the service doesn't respond for ages — how do I tell if the port is open with a stuck service, or if it's being hung by an intermediary device?
**A1**: Compare behavior: a genuinely open service usually returns something or waits per protocol; a firewall tarpit/packet drop hangs until timeout. Use different schemes and probes known to respond immediately (e.g., send a valid HTTP request to an HTTP port) to distinguish. Don't treat every hang as "open."
**Q2**: I suspect my payload doesn't match the protocol, causing the service to ignore me — what then?
**A2**: Match the protocol: send proper HTTP to a suspected HTTP port, use gopher to send a binary service's protocol magic bytes. A non-responding service often means "you're speaking the wrong language." Try the most likely matching protocol first, then judge whether it's truly unresponsive.
**Q3**: Confirmed the port is open but it just doesn't return as expected — what could it be?
**A3**: Could be a server-first protocol (waiting for you to speak by its rules), or needing TLS (plaintext requests dropped), or needing auth. Rule them out one by one: add TLS (https scheme), switch protocol, check whether a handshake is needed first. An abnormal response is itself a fingerprint clue.
**Q4**: SSRF's timeout is too long and a bunch of hangs drags down scanning efficiency — what then?
**A4**: If the SSRF parameter can't control the timeout, prioritize "fast-fail" probes (pick ports that immediately refuse or immediately respond to scan first), and demote easily-hanging targets to last or skip them. Grade targets by response speed.
**Q5**: This port's state is completely unclear — is it worth obsessing over?
**A5**: Depends on its importance in the internal network. If it's a high-value port, it's worth switching means to confirm (out-of-band, cross-verification via other entry points); if it's an ordinary port, mark "state unknown" and skip — don't let a single ambiguous target stall overall progress.
**Q6**: A large number of ports show this ambiguous hang state — what does it mean, and where to pivot?
**A6**: Possibly the other side has uniform east-west protection (default drop + tarpit). Pivot strategy: abandon blind full-port scanning, precisely hit only the few permitted ports that the business actually depends on (the "restricted egress" chain idea from earlier). Ambiguous states everywhere = protection is at work; switch to precision strikes.

### SSRF to Bypass Front-End Proxy/WAF and Hit the Backend Directly
**Q1**: The target has a WAF/reverse proxy in front, but via SSRF I can reach the backend origin from the internal side — what's the use?
**A1**: Huge value: the backend on the internal side often trusts requests from inside, doesn't pass through WAF filtering, and may even be unauthenticated. Using SSRF to send requests from the backend's internal IP is equivalent to bypassing all perimeter defenses and connecting directly to the origin — attacks previously blocked by the WAF may now work directly.
**Q2**: How do I confirm I've reached the real origin rather than another proxy layer?
**A2**: Compare responses: the origin usually exposes more internal headers, more detailed errors, and no WAF signatures. Send a payload normally blocked by the WAF — if it gets through this way, you've bypassed the perimeter. Use "does the WAF block it" as litmus paper to judge whether you've reached the origin.
**Q3**: The origin also validates Host/internal token — what then?
**A3**: Use SSRF's header-control capability (gopher/CRLF) to supply the Host and internal trust headers it wants. These internal header values can often be obtained from config/other leaks. The origin's "internal trust" is precisely what SSRF can impersonate.
**Q4**: The backend does mutual validation and can tell it's not forwarded by the real front-end proxy — what then?
**A4**: Pivot to finding features that only exist when the front-end proxy forwards (specific headers, client cert). If you can't complete them, switch targets: the same backend may have other internal entry points with less strict validation. Or fall back to finding vulnerabilities in the trusted front-end component itself.
**Q5**: This WAF-bypass-to-backend route is dead — where to pivot?
**A5**: Pivot to using SSRF on other high-value surfaces (internal lateral movement, metadata) — WAF bypass is just one of SSRF's many uses. Or switch to other WAF-bypass means (encoding/chunking/protocol-layer bypass) that don't rely on SSRF.
**Q6**: How do I avoid being more easily caught by backend logs when hitting the origin via WAF bypass?
**A6**: Backend logs record the internal source IP (i.e., the SSRF host), and tracing points to that application. Note: bypassing the WAF doesn't mean bypassing logs. Keep it low-frequency and action-minimal, and understand which machine the traces point to, planning the follow-up.
### SSRF Reaching Container Orchestration Platforms (kubelet/API server)
**Q1**: SSRF reaches an internal-network port suspected to be a container orchestration component—why is it high value, and what should be done first?
**A1**: The orchestration platform is the cluster's central control: taking it means controlling a large number of containers and nodes. First fingerprint which component it is (API server, kubelet, etcd—each has typical ports), then probe for unauthenticated access—historically these components often have anonymous/unauthenticated access configurations. First confirm the component type and whether authentication is required.
**Q2**: If you find a kubelet-like node agent unauthenticated, what can you do?
**A2**: An unauthenticated node agent often allows listing pods, executing commands in pods, and reading logs. That amounts to RCE in any container in the cluster. First list pods to find high-value containers (with sensitive mounts/privileges), then execute in them. This is a direct path from SSRF to cluster RCE.
**Q3**: The API server requires a token, and anonymous SSRF can't get in—what then?
**A3**: Find token sources: the service account token file inside a container (if SSRF can read files), kubeconfig in configuration, cluster credentials in CI. Any service account token you obtain can be used to attack the API server. A token is the cluster's pass—follow it.
**Q4**: If an etcd-like store is reachable unauthenticated, how do you exploit it?
**A4**: Orchestration storage holds the cluster's entire state and secrets (often plaintext or weakly encrypted). Unauthenticated etcd reads can directly export all secrets (including each service account token), equivalent to obtaining the cluster keychain. Priority is extremely high; once read, sweep the whole cluster.
**Q5**: What if all orchestration components require authentication and no token can be obtained?
**A5**: Pivot to a single container: first compromise a business container (via its application vulnerability), obtain its own service account token from inside the container, then attack the API server from the inside. If you can't get into central control, get into one container first, from the inside out.
**Q6**: If the orchestration platform is well defended and can't be moved as a whole, where do you pivot?
**A6**: Return to the node/host layer: orchestration may be immovable, but the underlying node hosts may have other exposed surfaces (SSH, node management agents, cloud metadata). Or pivot to the data plane (the business services running in containers themselves). Beyond central control, the data plane and node plane are two orthogonal paths.

### SSRF Reading Internal Service Discovery/Registry Centers to Collect Intelligence at Scale
**Q1**: SSRF reaches an internal service registry/configuration center—why is this an intelligence goldmine, and how do you squeeze it?
**A1**: A registry stores the addresses, ports, health status, and even configuration and credentials of all internal services. One read gets the entire internal service map, saving blind scanning. First probe for unauthenticated read (this middleware is often anonymously readable by default), and pull the full service list.
**Q2**: After getting the service list, how do you prioritize exploitation?
**A2**: Filter by the high-value principles from the previous chains: look for registry entries for management, data, CI, and orchestration services, and use their exposed metadata (version, environment tags) to locate soft targets. The registry turns "scanning" into "reading a directory"—order directly from the menu.
**Q3**: The registry also stores configuration—can you read credentials?
**A3**: Often yes. In configuration centers, database connection strings, API keys, and internal tokens are frequently stored in plaintext or weakly encrypted. Prioritize reading configuration items rather than just the service list—the list gives topology, configuration gives keys, and keys are more valuable.
**Q4**: What if the registry requires authentication and can't be read?
**A4**: Pivot to its read-only/health endpoints (often exposed separately and unauthenticated), or look for its known unauthenticated vulnerabilities (match version fingerprints). Or fall back to traditional SSRF port scanning to draw your own map. The registry is a shortcut, not the only path; if blocked, take the original route.
**Q5**: If you can read the registry, can you also write, and what use is writing?
**A5**: If writable, you can register malicious service instances/tamper with routing to hijack traffic to an endpoint you control (man-in-the-middle internal calls, phish internal tokens). But writing is a high-impact operation and requires authorization and caution. First only read intelligence; leave write operations until clearly necessary.
**Q6**: If this registry shortcut is gone, where does intelligence collection pivot?
**A6**: Pivot to other "internal-network self-description" sources: internal DNS (zone transfers/dictionary enumeration for hostnames), monitoring systems (topology and host inventories), internal wiki/documentation services, CMDB. There are several systems in an internal network that "record what it looks like"—check another one.

### Trade-offs in Establishing a Stable Internal Channel After SSRF Breakthrough
**Q1**: SSRF lets me intermittently reach the internal network, but relying on it every time is too fragile—when should I switch to building a stable channel?
**A1**: Once you obtain any "executable position" through SSRF (an unauthenticated RCE, a set of credentials that can log in), shift focus from "repeatedly using SSRF" to "landing a stable foothold in the internal network." SSRF is a door-knocker, not a long-term residence. Criterion: have you obtained a point from which you can actively execute?
**Q2**: The internal network has no outbound access, and building a reverse channel is difficult—what then?
**A2**: Use multi-stage relay: build a relay on an edge host that is SSRF-reachable and can host a landing point; deep internal hosts connect to it, and it connects outward (or it is itself reachable from the SSRF host). With no outbound access, use "the one that can go out" as the exit and forward in a chain.
**Q3**: You have only one unstable SSRF channel and haven't even obtained a stable foothold—what do you do first?
**A3**: Prioritize using the limited window for "one-shot key-grab" actions: read a configuration containing credentials, grab a metadata token once, hit an unauthenticated RCE to land a persistent backdoor. Don't use the precious window for low-value full scans; concentrate fire on gaining one asset that doesn't depend on it.
**Q4**: You built a relay, but internal monitoring detects anomalous connections—what then?
**A4**: Reduce channel signature: reuse the business's existing legitimate outbound ports/protocols (disguise as normal traffic), stagger timing, control concurrency. Or change long connections to low-frequency polling. The channel should "look like normal business"; avoid conspicuous ports and high-frequency connections.
**Q5**: A stable channel can never be built (full isolation + strict monitoring)—what then?
**A5**: Accept "asynchronous operations": each time SSRF is available, make only atomic advances (grab a bit of intelligence/land a small change), and split long tasks into multiple short windows. Without a stable channel, accumulate results through a series of discrete actions rather than relying on persistent connections.
**Q6**: When exactly should you stop going deeper and deliver existing results?
**A6**: When the marginal benefit of further investment is lower than the risk (exposure, damage). If you already have key assets that prove impact (credentials, evidence of reachable high-value systems), solidify and deliver in time; don't risk exposing the entire chain just to compromise one more machine. The red team's goal is to prove risk, not to annihilate everything.

### Using SSRF Against Mail/Internal Notification Services for Delivery
**Q1**: SSRF reaches internal SMTP or internal notification services—besides sending spam, what else can it do?
**A1**: The value is "delivery as a trusted internal identity": emails/notifications sent from the internal network are often trusted by downstream systems and employees, and can be used for internal phishing, forged alerts to induce actions, or triggering email-dependent automated workflows. First determine whether it is an open relay and whether it is unauthenticated.
**Q2**: How do you use SSRF to deliver to these line-protocol services?
**A2**: Use gopher/CRLF to construct multi-line commands (line-based protocols are friendly to one-way delivery). First confirm the channel works (send a harmless command and observe the response or side effect), then construct the full session. Line protocols are ideal targets for one-way SSRF delivery.
**Q3**: The service requires authentication and open relay is disabled—what then?
**A3**: Pivot to reading rather than delivery: the queues, logs, and configuration of internal mail/notification systems may contain sensitive content and credentials. If delivery fails, use it as an information source. Or pivot to other line-protocol internal services (message queues, log receivers).
**Q4**: You want to use it for internal phishing but aren't sure about recipients and context—what then?
**A4**: Recon first: use previously obtained internal intelligence (address book services, directory services, CI notification configuration) to figure out who trusts messages from this system and what normal messages look like. Phishing success depends on realism; first understand the normal state.
**Q5**: If this delivery route is completely blocked, where do you pivot?
**A5**: Pivot to other "trusted internal trigger" surfaces: internal webhooks, automation orchestration callbacks, chatbot interfaces. Any "message channel trusted between internal systems" is an orthogonal alternative to this idea. Switch to another trusted channel.
**Q6**: How do you avoid excessive impact from this kind of delivery action?
**A6**: Strictly limit to validation delivery (prove it can send, send to yourself or authorized test accounts), and don't actually mass-send to employees. The red team must prove the capability boundary without creating real business disruption and panic; delivery-type operations should be especially restrained.

### Adjusting SSRF Tactics in a Cloud-Free, Purely Traditional Internal Network
**Q1**: The target is not in the cloud (self-built IDC), there is no metadata to attack—how should the focus of SSRF against the internal network be adjusted?
**A1**: The metadata shortcut is gone, so shift focus to "internal service census + unauthenticated surfaces": traditional internal networks often have looser security baselines and a higher proportion of internal services without authentication. Put all effort into scanning live hosts and unauthenticated high-value services; the return on investment is similarly high.
**Q2**: Which targets should be prioritized in a traditional internal network?
**A2**: Domain-related infrastructure (directory/authentication services), file shares, operations jump hosts/bastions, backup systems, and old unpatched internal web apps. The "sweet spots" of traditional internal networks are legacy unattended services and domain infrastructure.
**Q3**: SSRF reaches a service suspected to be in a domain environment—can you directly advance to attacking the domain?
**A3**: SSRF's one-way capability is limited, making it hard to directly run the domain attack toolchain (most require interactive protocols). More realistically, use SSRF to obtain an internal foothold or a set of domain credentials, then advance from the foothold using standard domain attack techniques (Kerberos-based attacks, ADCS abuse, etc.). SSRF is responsible for "getting in the door"; attacking the domain relies on the foothold.
**Q4**: Many services in traditional internal networks use old protocols (non-HTTP), and SSRF can't reach them—what then?
**A4**: Use gopher to attack old line-protocol services, or acknowledge that SSRF is powerless against certain old binary protocols and instead focus on the HTTP/line-protocol surfaces it can attack, leaving old-protocol services for "after obtaining an internal foothold" with native tools. Division of labor: SSRF attacks network services; the foothold attacks old protocols.
**Q5**: A self-built internal network has no metadata and no obvious unauthenticated surface—if you're stuck, what then?
**A5**: Pivot to digging deeper into information leakage: credentials are often scattered in traditional internal-network configuration, shared directories, internal documents, and code repositories. Use SSRF's file-read/HTTP-read capabilities to scan these "keys left by people." Breakthroughs in traditional environments often come from "human negligence" rather than "service vulnerabilities."
**Q6**: If the overall ROI of pure-internal-network SSRF is assessed as low, where do you pivot?
**A6**: Pivot to other vulnerabilities in the application itself to get a direct shell (stronger than external one-way SSRF), or pivot to other initial access methods for entering the internal network, such as phishing/credential spraying. SSRF is only one way into the internal network; in self-built environments it may not be optimal—switch initial access paths based on ROI.

### SSRF Against Internal Object Storage and Internal Key Services
**Q1**: SSRF reaches an internal object storage console or key management service—why prioritize it, and how do you determine whether it can be harvested?
**A1**: These two are "central repositories of data and credentials"; once unauthenticated read is possible, it's a total takeover. First probe for unauthenticated access: many self-built internal object storage and key services exempt internal-network sources from authentication or use weak authorization. Use SSRF to request their management/API root paths and see whether buckets/keys are listed directly.
**Q2**: Object storage allows anonymous bucket listing—what do you look at first?
**A2**: Look for buckets and objects named like "config/backup/log/credential": backups often contain full database exports, config buckets contain connection strings, and log buckets contain printed keys. Quickly locate high-value files by object name and size rather than downloading one by one.
**Q3**: The key service requires authentication and anonymous SSRF can't read it—what then?
**A3**: Pivot to finding its token source (what identity the application uses to access the key service); that identity's credentials are in configuration/environment variables/orchestration secrets. Obtain the identity that can access the key service, then read with it. The key service's ticket is usually scattered on the application side that calls it.
**Q4**: Object storage uses source-based access policies, and SSRF's internal IP happens to be trusted—how do you exploit that?
**A4**: This is exactly SSRF's dividend—sending requests as a trusted internal-network/service identity. If the storage policy trusts a certain internal subnet or service role, and the SSRF host happens to be in it, you can read objects that are not externally exposed. Focus on buckets with "network-location/role-based trust."
**Q5**: Both storage and key services enforce strict authentication and can't be harvested—what then?
**A5**: Pivot to their "periphery": access log services (which record who stored what), object copies in CDN/cache, and credentials cached on the application side. If you can't get into the main repository, look for copies and caches of data and credentials. Or fall back to obtaining identity from the calling application.
**Q6**: You've read a large amount of data but aren't sure which is the key data that "proves impact"—how do you choose?
**A6**: Rank by evidentiary value: a configuration containing plaintext credentials, a sample of customer/business-sensitive data, and a key that enables lateral movement are enough to prove risk. Take the minimum necessary sample as evidence; don't download in bulk (high noise, high risk). The red team needs to "prove it can be obtained," not "move everything out."

### Overall SSRF Internal-Network Retrospective: When to Judge This Path Dead
**Q1**: I've walked all SSRF-related paths on a target—how do I systematically judge whether to abandon this main line entirely?
**A1**: Do a four-question self-check: entry capability (has it hit the ceiling?), reachability (are the internal network/metadata completely isolated?), bypass (is validation mature enough to be unsolvable?), and payoff (do achieved goals suffice to prove risk?). If all four are negative, judge the path dead, pivot to other attack surfaces, and don't get bogged down.
**Q2**: How do you distinguish "truly dead" from "my methods aren't exhausted"?
**A2**: Verify coverage against a standard checklist: all schemes tried, all four encoding-bypass classes tried, redirect/rebinding/XXE independent paths tried, and all three channel types—in-band, blind, and out-of-band—assessed. Only if the checklist is fully covered and still fruitless is it truly dead; otherwise, methods aren't exhausted.
**Q3**: If judged "temporarily dead" but the target is high value, how do you handle it?
**A3**: Suspend rather than abandon: record the current SSRF capabilities and discovered intelligence, and come back to reuse it after obtaining something new from other attack surfaces (credentials, another entry point, new version information). SSRF on a high-value target is worth keeping as a "standby weapon to be activated."
**Q4**: After pivoting to other attack surfaces, you remember an untried SSRF angle—how do you manage this kind of return?
**A4**: Manage all attack points with a time-boxed to-do queue, including "return and retry" items. Return with discipline (record, time-limit, verify) rather than jumping around emotionally. Every return should carry new information or new techniques; otherwise, don't return.
**Q5**: The team/agent needs a clear "pivot signal"—what should be used?
**A5**: Use quantifiable triggers: single-point investment exceeds the time box with no new progress, N consecutive bypass attempts all fail, or ROI assessment is lower than other available surfaces. Trigger means pivot. Rule-ify pivot decisions to avoid subjective procrastination and the sunk-cost trap.
**Q6**: When finally abandoning the SSRF main line, how do you avoid wasting existing results?
**A6**: Assetize all outputs from the SSRF phase: internal network map, service inventory and version fingerprints, any credentials obtained, and confirmed reachable paths. These are the shared intelligence foundation for all subsequent attack surfaces. Even if SSRF didn't break through, the internal-network visibility it mapped is useful for the entire engagement in the long term.
