# Privilege Escalation Foothold · Container/Cloud Escape and Privilege Escalation Triage

### First step after getting a shell: am I even in a container?
**Q1**: I just broke into a Linux environment and got a low-priv shell. Should I spend effort on kernel privilege escalation first, or first determine whether this is a container?
**A1**: Determine the environment shape first; if the direction is wrong, everything after is wasted effort. Signals from weak to strong: the strings docker/kubepods/lxc appear in `cat /proc/1/cgroup`; `ls -la /.dockerenv` or `/run/.containerenv` exists; `hostname` is random hex; overlay appears as the root filesystem in `mount`; `cat /proc/1/comm` is an application process rather than systemd/init. Any one hit basically means container.
**Q2**: What if cgroup has been unified under cgroup v2 hierarchy and no obvious strings are visible?
**A2**: Switch to orthogonal signals: very few processes (`ps aux` shows only a handful), no common system services, `/proc/1/root` points somewhere abnormal, `capsh --print` shows capabilities are trimmed, `nsenter` unavailable. This "environment is very clean and small" smell is itself a container fingerprint.
**Q3**: After determining it's a container, how should the privilege escalation objective be redefined?
**A3**: The objective upgrades from "root in this box" to two layers: first, root inside the container (to prepare for escape); second, host root (the real foothold). Many containers land you as root already, so don't waste time on in-container privilege escalation—go straight to the escape surface.
**Q4**: If I find I'm in a container and already root, what do I check next?
**A4**: Immediately enumerate the four escape elements: capabilities (`capsh --print`), mounts (`mount`, `cat /proc/mounts` looking for hostPath/docker.sock), devices (`ls /dev` looking for block devices like /dev/sda), and whether privileged. If any of these four is loose, there's an escape path.
**Q5**: What if it's confirmed to be a bare-metal host (not a container)?
**A5**: Then take the traditional Linux privilege escalation chain: SUID→sudo→cron→capability→kernel. Stop obsessing over escape concepts; focus on misconfigurations first, kernel exploits as fallback.
**Q6**: This path is completely stuck—neither a standard container nor able to escalate. Where do I turn?
**A6**: Turn lateral rather than vertical: under current privileges, enumerate other reachable services on the host, credential files (`~/.aws`, `~/.kube/config`, history, env), and reachable internal hosts. Privilege escalation isn't the only way out; a high-value credential is often a faster foothold than grinding for local root.

### Identifying the container runtime type determines the escape technique
**Q1**: Confirmed I'm in a container, but docker/containerd/CRI-O/k8s pod techniques differ greatly. How do I quickly pin down the type?
**A1**: Look at processes and sockets. `/var/run/secrets/kubernetes.io` in `/proc/mounts` → this is a k8s pod; able to access `/var/run/docker.sock` → docker; `KUBERNETES_SERVICE_HOST` in env vars → k8s. Only after pinning it down do you know whether to look for an SA token or the docker API.
**Q2**: It's both a k8s pod and I want to escape—how do I prioritize?
**A2**: In k8s scenarios, prioritize checking the serviceaccount token (`/var/run/secrets/.../token`) + RBAC permissions, because control-plane paths are often more stable and stealthier than kernel escapes. Kernel/mount escape is the fallback when token permissions are insufficient.
**Q3**: What if it turns out to be a rootless container (userns remapping)?
**A3**: Under rootless, container root is actually an ordinary host uid, and many escapes fail. Signal: `cat /proc/self/uid_map` is not `0 0 4294967295`. At this point abandon the illusion that "container root = host root" and pivot to mount points, sockets, or host-side vulnerabilities.
**Q4**: Can't determine the runtime and no sockets are mounted—is it a dead end?
**A4**: No. Pivot to capabilities and the kernel dimension—even with no mount exposure, as long as CAP_SYS_ADMIN/CAP_SYS_MODULE is present, or the host kernel has an exploitable CVE, you can still escape. Run `capsh --print` first, then `uname -r` to compare against known escape CVEs.
**Q5**: How do I avoid wasting time on the wrong runtime technique?
**A5**: Set a 10-minute enumeration window: flatten and review the five items—token, mounts, caps, sockets, kernel version—then decide the main direction, instead of latching onto one technique and going all in.

### Determining and exploiting privileged containers
**Q1**: I suspect the current container is privileged—how do I confirm?
**A1**: A privileged container is almost "all capabilities + can see host devices." Signals: `capsh --print` shows near-full caps; `ls /dev` shows host block devices like sda/nvme; CapEff in `cat /proc/1/status` is a full value like `0000003fffffffff`. A hit means privileged.
**Q2**: After confirming privileged, what's the most direct escape path?
**A2**: The cleanest one: directly mount the host root disk. `mkdir /mnt/host && mount /dev/sda1 /mnt/host`, then write into the host's cron, authorized_keys, SUID binaries, or just chroot. When block devices are visible this is more reliable than cgroup tricks.
**Q3**: Block devices aren't visible but it's privileged—any other path?
**A3**: Yes, go the cgroup release_agent escape (requires CAP_SYS_ADMIN, which privileged satisfies by default): mount a cgroup controller inside the container, write release_agent pointing to a script that executes on the host, and trigger a process exit to execute it as host root.
**Q4**: I'm not sure of the disk partition name (sda1? vda?). Will blind mounting break something?
**A4**: First confirm the partition with `cat /proc/partitions` or `lsblk` (if available), then mount read-only with `mount -o ro` for reconnaissance, and only read-write after confirming it's the host root. Never write directly to an unknown device, to avoid damaging the target.
**Q5**: The privileged escape command ran but nothing happened / it was blocked. Where do I turn?
**A5**: Pivot to AppArmor/seccomp triage—even when privileged, the host may layer LSM restrictions. Check `cat /proc/self/attr/current`. If blocked by LSM, pivot to docker.sock (if mounted) or control-plane paths like SA tokens, bypassing kernel-space actions.

### Choosing how to exploit dangerous capabilities like CAP_SYS_ADMIN
**Q1**: Not privileged, but `capsh --print` shows CAP_SYS_ADMIN—what can I do?
**A1**: CAP_SYS_ADMIN is "half root"; the classics are cgroup release_agent escape and mount operations. First confirm whether cgroup can be mounted (v1 is easier to exploit), then go the release_agent chain. This is a reliable escape that doesn't depend on a kernel CVE.
**Q2**: What about CAP_SYS_MODULE?
**A2**: That's a direct escape: you can `insmod` a malicious kernel module to execute arbitrary code in host kernel space. Build a minimal LKM whose init runs a reverse shell or writes host files. The prerequisite is matching host kernel version/build environment—align with `uname -r` first.
**Q3**: CAP_DAC_READ_SEARCH or CAP_DAC_OVERRIDE but no SYS_ADMIN?
**A3**: DAC_READ_SEARCH can be combined with open_by_handle_at for arbitrary host file reads (shocker-style techniques) to steal host sensitive files/credentials; DAC_OVERRIDE can read/write ignoring file permission bits. These aren't direct execution, but enough to grab credentials and go lateral.
**Q4**: CAP_NET_ADMIN/CAP_NET_RAW—useful for privilege escalation?
**A4**: Limited help for local privilege escalation, but extremely useful for lateral movement: sniffing, ARP spoofing, route modification for MITM. When vertical escape is stuck, this is the entry point to pivot into "hijack host/neighbor traffic for credentials."
**Q5**: A bunch of caps are present but every exploit fails—how do I tell whether seccomp is blocking?
**A5**: Capability allowed ≠ syscall allowed. seccomp blocks key syscalls like mount, init_module, open_by_handle_at. Write a small program to call the target syscall alone and see whether it returns EPERM/-1; once confirmed it's seccomp blocking, pivot to other unrestricted caps or mount paths.

### Exploiting docker.sock mounted into the container
**Q1**: I see `/var/run/docker.sock` mounted into the container in `mount`—what does this mean?
**A1**: Basically equals host root. docker.sock is the control entry to the Docker daemon; through it you can create arbitrary containers. First test `curl --unix-socket /var/run/docker.sock http://localhost/version`, or if a docker client exists, `docker -H unix://... ps`.
**Q2**: What if no docker client is installed in the container?
**A2**: Use curl straight over the HTTP API: POST /containers/create to build a new privileged container that mounts host root `/` to /host, then start and exec. All REST, no client needed. The API endpoint is a stable public interface.
**Q3**: Concretely, how do I land host root?
**A3**: In the new container's HostConfig set Binds to `["/:/host"]`; after starting, chroot /host inside it for a host-root view, then write to cron/authorized_keys/passwd or just reverse shell. The core is using docker's legitimate capability to mount the host disk to yourself.
**Q4**: docker.sock requests return 403/permission denied—is it hopeless?
**A4**: There may be an authz plugin or socket permission restriction. Pivot to enumerating similar sockets: containerd.sock, crio.sock, podman.sock, or kubelet in k8s scenarios. One being locked doesn't mean all are; laterally enumerate every runtime socket.
**Q5**: Nothing is mounted but I know the host runs docker—where do I turn?
**A5**: Pivot to the network dimension: probe whether the Docker remote API port (2375/2376) is reachable on the internal network. Unencrypted 2375 exposure = remote unauthenticated control. This turns "no local socket" into "internal service exposure."

### Exploiting hostPath / host directory mounts
**Q1**: `mount` shows some host directory mounted into the container (e.g. /data, /var/log)—how do I assess the value?
**A1**: Check whether the mount point touches "paths that can change behavior." Mounting `/` or `/etc`, `/root`, `/var/spool/cron` is fatal; even `/var/log` can be indirectly exploited by writing logs/configs the host process will read. First review all mount sources with `mount | grep -v overlay`.
**Q2**: The whole host `/` or `/host` is mounted—how do I use it directly?
**A2**: Write directly to host privilege escalation points: root's authorized_keys, drop a scheduled task in `/etc/cron.d/`, add SUID to some host binary (chmod u+s), or modify `/etc/passwd` to add a root user. Pick whichever is stealthiest.
**Q3**: Only a business directory, a non-sensitive path, is mounted—still any play?
**A3**: Yes—check whether host processes load files from that directory: configs, scripts, things referenced by cron, web roots. Inject into files the host will actively read/execute, leveraging the host process's hand. A non-sensitive mount point isn't necessarily unexploitable; look at the data flow.
**Q4**: The mount is read-only (ro) and I can't write—what now?
**A4**: Read-only means pivot to the value of "reading": are there host credentials, keys, tokens, passwords in configs? ro mounts often expose secrets. After reading credentials, pivot to lateral/control-plane escalation; don't grind on writing.
**Q5**: hostPath in a k8s scenario, but the current pod has no sensitive path mounted—where do I turn?
**A5**: Pivot to RBAC: if the SA has pod-create permission, build your own pod that mounts hostPath `/` and schedule it to the target node. Turn "my pod has nothing mounted" into "I have the right to create a pod that does." Control-plane permissions > current pod config.
### /proc, /sys Exposure and core_pattern / release_agent
**Q1**: In a container, `/proc` or `/sys` is the host's and writable — how do I exploit that?
**A1**: A writable `/proc/sys/kernel/core_pattern` is the classic: write `|/path/to/evil` so the host executes your program as root when a process crashes, then deliberately trigger a core dump. The prerequisite is that /proc hasn't been masked by a container remount.
**Q2**: The core_pattern trick needs a crash — how do I trigger one reliably?
**A2**: Run a small program inside the container that is guaranteed to crash (e.g. a deliberate segfault). The core_pattern pipe handler executes in the host's init namespace, so your handler gets host root. Confirm the handler path is visible on the host (in conjunction with mounts).
**Q3**: What about a writable `/sys/fs/cgroup`?
**A3**: Go the release_agent route: the notify_on_release + release_agent combination makes the host execute a specified script when a process exits. Same origin as the CAP_SYS_ADMIN route; the difference is that here it's exposed via the /sys mount rather than a cap. The two criteria are independent — satisfying either one is enough.
**Q4**: core_pattern won't write (EACCES) — is it hopeless?
**A4**: That means /proc is protected by a read-only or remount. Switch to release_agent (via /sys), or conversely check uevent_helper (`/sys/kernel/uevent_helper`) — same family of "kernel callback executes on host", just a different unprotected entry point.
**Q5**: /proc and /sys are both masked by container security mounts, so the whole family is dead — where do I turn?
**A5**: Turn to capability + kernel CVE combinations: masking /proc/sys blocks "configuration-type escapes" but can't stop kernel memory-corruption exploits. Check `uname -r` against host kernel CVEs like dirtypipe/dirtycow/OverlayFS.

### Kernel CVE Escapes vs. runc/containerd CVE Trade-offs
**Q1**: No escape at the configuration level — about to go with a kernel CVE. What first?
**A1**: First get the exact kernel version `uname -r` and the distro, then compare against known escape-class CVEs (e.g. DirtyPipe, DirtyCOW, OverlayFS privilege escalation, and runc's CVE-2019-5736 overwriting runc). Don't blindly fire exploits — first confirm the version falls in the affected range.
**Q2**: Kernel exploits carry crash risk (panic) — should I run them?
**A2**: Trade-off: memory-corruption exploits have a chance of crashing the box, so for red teams prioritizing stealth, rank them after configuration-type escapes. If there's no other way and authorization permits, pick a mature, stable PoC and validate it in a same-version environment before hitting the target.
**Q3**: What are the conditions for "overwrite runc" techniques like CVE-2019-5736?
**A3**: You need to be able to induce a `docker exec`/attach from inside the container, and use the timing to overwrite the host runc binary. Criteria: target ops staff will enter the container to operate, and the runc version is in the affected range. For a silent container with no human interaction, that timing doesn't exist — switch routes.
**Q4**: The exploit won't compile (no gcc / no network in the container) — what then?
**A4**: Switch to "compile outside, run inside": statically compile the binary in a same-version environment and transfer it in via an existing channel. Or pick a pure-script / no-compile PoC. A missing build environment shouldn't be a reason to abandon the exploit — it's a transfer problem.
**Q5**: Ran the exploit — no privilege escalation and no crash. How do I diagnose the failure?
**A5**: Rule things out one by one: is the kernel patched (even if the version number is in range, it may have been backported)? Is seccomp blocking the syscall the exploit uses? Are KASLR/protections in effect? If mitigations are confirmed to be blocking it, switch to configuration-type or control-plane paths — don't retry the same exploit over and over.

### Linux SUID Privilege Escalation Enumeration and Interpretation
**Q1**: Low-priv shell on bare metal, starting to look for SUID — what's the command and the interpretation approach?
**A1**: `find / -perm -4000 -type f 2>/dev/null`. Check each one: is it a known GTFOBins escalator (find/vim/old nmap/env etc. with shell escapes), or a custom SUID binary (more likely to have injection/path issues)? Ignore normal system SUID binaries.
**Q2**: The list is all standard system binaries with no obvious GTFOBins entries — what now?
**A2**: Two directions: first, check versions (some standard binaries in old versions have known SUID escalation CVEs); second, focus on SUID in non-standard paths (/opt, /usr/local, home directories) — those are added by ops, so audit the external commands they call, relative paths, and argument injection.
**Q3**: Found a custom SUID program — how do I find its exploitation point?
**A3**: See what it calls. Use `strings`/`ltrace` to check whether it uses system()/popen() to call external commands with relative paths or controllable arguments → PATH hijacking or argument injection; whether it reads a controllable config file; whether it has buffer issues. The core question is "what controllable thing does it trust as root".
**Q4**: The SUID program calls an external command but uses an absolute path and the arguments aren't controllable — stuck. Where do I turn?
**A4**: Turn to file capabilities (`getcap -r / 2>/dev/null`) — some escalation points aren't the SUID bit but file capabilities (e.g. a binary with cap_setuid). If the SUID line is dead, capability is a parallel, independent line.
**Q5**: SUID and capabilities are both clean — what other "runs as root" entry points are there?
**A5**: Turn to root-owned running processes and services: cron, systemd units, local services listening as root (databases, message queues). Escalation is fundamentally "borrowing a root context" — SUID is just one class of carrier.

### sudo Misconfiguration Privilege Escalation
**Q1**: `sudo -l` works and lists commands I can run without a password — how do I interpret it?
**A1**: Look for "commands that can spawn a shell or read/write arbitrary files": if sudo allows vi/less/awk/find/env/tcpdump etc. → GTFOBins gives a direct root shell escape; if it allows a script → check whether I can modify the script or whether it calls controllable content.
**Q2**: sudo allows a specific binary with restricted arguments — how do I bypass that?
**A2**: See whether wildcards/relative paths can be squeezed in: `*` in rules can often be exploited by appending arguments; if the command supports loading configs/plugins/preload, inject there. Also watch the sudo version itself (there have been heap overflow CVEs like sudoedit, Baron Samedit) — compare with `sudo --version`.
**Q3**: The sudo version is in the Baron Samedit (CVE-2021-3156) range, but I'm not sure whether it's patched?
**A3**: Verify non-destructively whether the vuln exists (a trigger path that doesn't crash), then run the full exploit. Don't fire the full PoC first and risk crashing the box.
**Q4**: `sudo -l` requires a password and I don't have one — what now?
**A4**: Turn to paths that don't need a known password: sudo version CVEs (Baron Samedit needs no password), or abandon the sudo line entirely and go back to SUID/cron/capability/kernel. `sudo -l` needing a password doesn't kill the whole sudo dimension — only the passwordless-list line.
**Q5**: env_keep retains LD_PRELOAD/LD_LIBRARY_PATH — how do I use that?
**A5**: That's a direct escalation: build a malicious .so exporting the called function (e.g. geteuid); when sudo runs any allowed command, LD_PRELOAD loads it and it runs as root. The prerequisite is that sudoers has env_keep+=LD_PRELOAD or Defaults hasn't cleaned it, visible in `sudo -l` output.

### cron / Scheduled Task Privilege Escalation
**Q1**: Want to check cron escalation — where do I look first?
**A1**: `cat /etc/crontab`, `ls -la /etc/cron.*`, `/var/spool/cron/` — focus on root-run tasks that "reference a file/directory/script I can write", or use wildcards or relative paths. Ignore default system tasks.
**Q2**: Found a script run by root cron, but I can't modify the script — what now?
**A2**: Look inside the script: does it cd into a directory and then use wildcards (`tar *`, `chown *` wildcard injection), does it source a config I can write, does it call a command in PATH I can hijack. Root not writable ≠ every link in the chain is not writable.
**Q3**: Can't see crontab contents (insufficient permissions) but suspect cron — how do I confirm?
**A3**: Switch to side-channel observation: use a permissionless process monitor like pspy to watch processes periodically started as root, and infer the cron tasks and the file paths they call. If you can't see the config, watch the behavior.
**Q4**: cron tasks are all clean with no writable references — where next?
**A4**: Turn to other "periodic root execution" carriers: systemd timers, anacron, and application-built-in scheduled logic. cron is just one form of scheduled escalation; timers are often overlooked.
**Q5**: I wrote a cron payload but it never triggers — how do I troubleshoot?
**A5**: Check whether you misread the time fields, whether the cron service is running (`systemctl status cron`), and whether the payload has a syntax error that fails the whole task. If triggering really isn't controllable, switch to a more immediate path (writable service restarted immediately, SUID) — don't just wait.

### Writable systemd unit / service Privilege Escalation
**Q1**: Suspect a writable service file can escalate — how do I locate it?
**A1**: Find loosely permissioned units: `find /etc/systemd/ /lib/systemd/ -writable 2>/dev/null`, and check whether the binary/script that root services' ExecStart points to is writable by me. A hit is "something a root service loads that I can modify".
**Q2**: The unit file itself is writable — how do I land it?
**A2**: Change ExecStart to your payload, then trigger a restart of that service (`systemctl restart`; if you lack permission, wait for a host reboot or find a way to restart it). The key is whether you can trigger a reload — otherwise the change won't take effect.
**Q3**: The unit isn't writable but the script in its ExecStart is?
**A3**: That's even more direct — just modify the script contents and it runs as root on the next service start. The criterion is always "who can write the file that the root context ultimately executes" — follow ExecStart→script→references inside the script downward, layer by layer, to find a writable point.
**Q4**: I can't restart the service and the host won't reboot soon — stuck. What now?
**A4**: Turn to immediately triggerable escalation surfaces: SUID, sudo, socket services you can trigger right away. Service escalation is constrained by "when it restarts"; when triggering isn't controllable, its priority drops — switch to a carrier I can actively trigger.
**Q5**: I can create new units but not modify existing ones — is that useful?
**A5**: Yes, if I can `systemctl link`/enable and start a new unit, that's effectively executing as root directly. The prerequisite is that the current user has the corresponding authorization for systemctl (often paired with sudo/polkit misconfigurations) — first test whether you can start it.

### NFS no_root_squash Privilege Escalation
**Q1**: Found an NFS export on the local host or intranet — how do I judge whether it's usable for escalation?
**A1**: The key is whether the export options include `no_root_squash`. `cat /etc/exports` (local) or `showmount -e <server>` (remote). no_root_squash means files written by client root remain root-owned on the server, so you can plant SUID.
**Q2**: After confirming no_root_squash, how do I escalate?
**A2**: On a machine where I have root, mount the export, place a SUID shell binary (chown root, chmod 4755), then execute it on the target to get root. The core is using NFS to project "my root ownership" onto the target.
**Q3**: I don't have root on the target and can't create SUID elsewhere — what now?
**A3**: Go chained: first use another means to get low-cost root on any machine that can mount the client (or use a container/local VM), then go the NFS route. If there's no controllable root endpoint at all, this no_root_squash is unusable — fall back to other escalation surfaces.
**Q4**: showmount is blocked by a firewall and I can't see the export list — is it hopeless?
**A4**: Not necessarily. Switch to direct probing: are the mountd/nfs ports open, try blind-mounting known export paths. showmount being blocked only limits enumeration — the service itself may still be mountable.
**Q5**: The export has root_squash (squashed) — is it completely useless?
**A5**: Its escalation use is limited, but switch to data value: you can still read/write normal files, and if the export contains credentials, keys, or backups readable by other users, you can still use them for lateral movement. Failed escalation doesn't mean the NFS is worthless.
### Discovery and Usage of Kubernetes ServiceAccount Tokens
**Q1**: Confirmed we're in a k8s pod — how do we get the SA token first?
**A1**: `cat /var/run/secrets/kubernetes.io/serviceaccount/token`; the same directory holds ca.crt and namespace. This is the identity mounted into the pod by default. Once you have it, use it to authenticate to the API server; what you can do depends on the bound RBAC.
**Q2**: With the token in hand, how do I quickly probe this SA's permission boundary?
**A2**: `kubectl auth can-i --list` (with the token) or just curl the API server's SelfSubjectRulesReview. Focus on whether high-risk verbs like create pods, pods/exec, get secrets, create clusterrolebinding are present.
**Q3**: The token's permissions are tiny (can-i says no to everything) — is it useless?
**A3**: Don't discard it yet. Pivot to two things: first, enumerate whether other namespaces/pods mount a higher-privilege SA (get another pod and you swap identity); second, check whether this small permission set includes get secrets — even if you can't create pods, reading a secret may yield stronger credentials.
**Q4**: The SA has create pod permission — how do I escalate to node/host?
**A4**: Create a privileged pod or one mounting hostPath `/`, set nodeName to the target node, then chroot into the host disk from inside to get node root. Having create pod permission basically equals root on the whole node — the highest value-for-effort privilege escalation in k8s.
**Q5**: API server requests with the token return 401/403 — how do I troubleshoot?
**A5**: 401 means the token is invalid (expired/deleted/mounted as a projected short-lived token needing refresh) → re-read the file; 403 means authenticated but RBAC disallows → go back to enumerating permissions and switch SA. Distinguishing 401/403 decides whether you "swap the token" or "swap the permission path".
**Q6**: What if the API server is unreachable on the network?
**A6**: Pivot to kubelet (see dedicated entry) or local escape. When the control plane is out of reach, pod→node local escape (hostPath/privileged/kernel) is the alternative route. Don't burn time on an unreachable API.

### Reasoning from k8s RBAC Enumeration to Privilege Escalation Paths
**Q1**: Given a medium-privilege SA, how do I systematically find an escalation chain instead of guessing?
**A1**: Treat RBAC as a graph to walk. List the resources I can create/update, and for each ask: "Can this get me a higher identity or code execution?" Typical high-risk edges: create pods (mount any SA), create rolebinding/clusterrolebinding (bind myself to admin), update some controller (take over its SA), escalate/bind verbs.
**Q2**: I have create rolebinding but no escalate permission — can I self-escalate?
**A2**: Limited. RBAC has anti-escalation design: you can't bind a role exceeding your own permissions unless escalate/bind is explicitly granted. Criterion: first look for a gap to bind an existing high-privilege ClusterRole. If blocked by the escalate check, pivot to the create pods + mount high-privilege SA bypass.
**Q3**: I can create a pod but can't specify an arbitrary SA — what then?
**A3**: Pivot to "find an existing high-privilege SA in the namespace" and set the pod's serviceAccountName to it — as long as I can create a pod in that ns and that SA exists, I can usually borrow its identity. The premise is that I need no extra use restriction on that SA (check for admission restrictions).
**Q4**: None of the direct escalation verbs exist, only a pile of get/list — where do I pivot?
**A4**: Pivot to intelligence: list secrets/configmaps for hardcoded credentials, list pods to see what other pods mount, get nodes to compare versions against CVEs. The value of read-only permission is "finding the next attackable target" — turn the RBAC dead end into reconnaissance results.
**Q5**: How do I tell whether I've already hit the top (cluster-admin)?
**A5**: `can-i '*' '*' --all-namespaces` returning yes means top. After that, the goal shifts from escalation to foothold consolidation and lateral movement (grab etcd, grab each node, grab cloud credentials) — stop obsessing over RBAC.

### kubelet API (10250) Unauthenticated Exploitation
**Q1**: The pod can't reach the API server but can connect to the node's 10250 — how do I use it?
**A1**: If kubelet's read-only/read-write API has anonymous-auth or loose authorization configured, you can directly list pods and exec. First `curl -sk https://<node>:10250/pods` to see whether pods can be listed without auth. If listing works, exec very likely works too.
**Q2**: After listing pods, how do I get code execution/credentials?
**A2**: Use kubelet's exec interface to run commands in the target pod (pick one with a high-privilege SA), read its token and hit the API server back, or operate directly inside a sensitive pod. This amounts to using kubelet as a jump host to obtain a stronger identity.
**Q3**: 10250 returns 401/Unauthorized — what now?
**A3**: That means Webhook authorization is on. Pivot to 10255 (read-only kubelet, often unauthenticated) to see whether it leaks the pod list/credentials in env vars; or go back to local escape. 10250 being locked doesn't mean the whole node's panel is locked.
**Q4**: 10255 is closed too and 10250 needs auth — is this whole path dead?
**A4**: Yes, the kubelet route is dead. Pivot to orthogonal dimensions: local escape from this pod (hostPath/privileged/caps/kernel), or the cloud metadata service to get the node's cloud identity. A node's attack surface is more than just the kubelet port.
**Q5**: How do I judge whether kubelet is worth the time?
**A5**: One curl to /pods settles it: unauthenticated listing = high value, must hit; auth required = casually try 10255 then pivot, don't linger.

### Cloud Metadata Service (169.254.169.254) Exploitation
**Q1**: I've landed on a cloud host/container — should I hit the metadata service first thing?
**A1**: Yes — it's the number one entry point for privilege escalation in cloud environments. `curl http://169.254.169.254/latest/meta-data/` (AWS) or the vendor-specific path. If it returns, you can enumerate the instance role and temporary credentials. It's often the bridge from "host permission" to "cloud identity".
**Q2**: Once I have the temporary credentials from metadata, how do I use them?
**A2**: On AWS, fetch `iam/security-credentials/<role>` to get AccessKey/SecretKey/Token, configure them into local aws cli or call the API directly. Your permissions now equal that instance role's IAM permissions; next step is enumerating what that role can do.
**Q3**: Target is AWS and metadata returns 401, looks like IMDSv2 — what now?
**A3**: IMDSv2 requires a PUT to get a token first, then a GET with the token: first `curl -X PUT .../latest/api/token -H "X-aws-ec2-metadata-token-ttl-seconds: 21600"`, then request with the returned token as a header. A 401 is often just a missing v2 handshake, not true unreachability.
**Q4**: Metadata is completely unreachable (blocked by iptables/hop-limit or a proxy) — where do I pivot?
**A4**: Pivot to other cloud identity sources: `~/.aws/credentials` on the host, cloud credentials in env vars, k8s IRSA/workload identity projected tokens, secret files injected by CI/CD. Metadata is just one entry point to cloud identity; credentials often also land on disk and in the environment.
**Q5**: This is a container — does metadata give me the node's role or the pod's?
**A5**: By default it's the node's instance role (usually more privileged), unless the cluster uses IRSA/Workload Identity to give the pod its own identity. Test: is there a projected web identity token? Getting the node role is usually more valuable than the pod role — prioritize it.

### Cloud IAM Permission Enumeration and Privilege Escalation
**Q1**: Given a set of cloud credentials, how do I judge whether it can escalate and where it can move laterally?
**A1**: First `aws sts get-caller-identity` to confirm identity, then enumerate permissions. Don't call blindly — first check for introspection permissions like iam:ListAttachedRolePolicies; if absent, infer boundaries via "tentative calls + error messages". The goal is to find IAM escalation primitives.
**Q2**: Which common IAM escalation primitives should I focus on finding?
**A2**: iam:CreatePolicyVersion (modify your own policy), iam:PassRole + related services (pass a high-privilege role to lambda/ec2/glue to execute for you), iam:AttachUserPolicy (self-attach AdminAccess), update lambda code, UpdateAssumeRolePolicy (change the trust policy so you can assume a high-privilege role). Hitting any one gives vertical escalation.
**Q3**: I have PassRole but I'm unsure which service to pass it to — how do I try?
**A3**: Enumerate the high-privilege roles you can pass, then find a service you have create/invoke permission on (lambda/ec2/ecs) to receive it. PassRole alone is useless; it must be paired with a service "willing to execute for me and controllable by me" to land.
**Q4**: Enumeration throws AccessDenied constantly and permissions are too small — where do I pivot?
**A4**: Pivot to the data plane rather than the control plane: can this small permission set read S3 buckets, Secrets Manager, SSM Parameter Store, DynamoDB — those often hold higher-privilege credentials/passwords. If IAM won't escalate, go rummage the secret stores and chain to a stronger identity.
**Q5**: How do I avoid enumeration actions triggering GuardDuty/CloudTrail alerts?
**A5**: When red teaming for stealth, reduce high-noise actions (massive List and failed calls leave AccessDenied records), prefer passive info (metadata, on-disk credentials, known services), and use the fewest API calls to lock onto one escalation chain before striking precisely, rather than brute-forcing all permissions.

### Lateral Movement and Persistence Decisions After Leaking Cloud Credentials
**Q1**: I have a long-term AccessKey (not temporary) — how does handling differ from temporary credentials?
**A1**: Long-term keys don't expire and suit persistence better, but are also more monitored. First determine whether it's a user or a role: user keys (starting AKIA) are long-term usable; role temporary credentials (ASIA) expire and need refresh. After classifying, decide whether to "hold persistent access" or "act fast within the TTL".
**Q2**: I want to build a persistence backdoor in the cloud — which actions are high value-for-effort and relatively stealthy?
**A2**: Prefer low noise: add an access key to an existing user, create an inconspicuous IAM user, or modify some role's trust policy so an external account can assume it. Avoid creating an obvious AdministratorAccess user. The key is blending into normal resource naming.
**Q3**: This credential set got disabled/rotated and access suddenly all 403s — what now?
**A3**: Pivot to other already-collected identities: other keys dumped earlier, temporary credentials re-fetchable from metadata, credential files on other hosts. When a single point is revoked, the "redundant sources" of credentials are your resilience — so collect from multiple points early.
**Q4**: How do I decide which cloud service to move laterally to?
**A4**: Follow the resources this identity "can read and modify": can read S3/Secrets → grab data and secondary credentials; can modify Lambda/EC2 userdata → code execution; can operate IAM → escalation. Rank by "closest to target data/higher privilege", not by hammering one service.
**Q5**: Multi-cloud or hybrid (cloud credentials + landed host) — which side first?
**A5**: Look at target value density. Once you have high-privilege IAM on the cloud control plane, it often sweeps a large amount of resources, so usually prioritize it; but if the target data is on a specific host/internal network, use the cloud identity as a jump host to strike back into the internal network. The two are levers for each other — don't stare at only one side.

### Windows Privilege Escalation: Tokens and Service Permissions
**Q1**: I have a low-privilege shell on Windows (e.g. IIS/service account) — what do I enumerate first?
**A1**: First check the current identity and privileges: `whoami /priv`, `whoami /groups`. Service accounts often carry SeImpersonatePrivilege/SeAssignPrimaryToken — this points directly to the Potato family of token escalation (executing as SYSTEM). With this privilege, escalation is basically assured.
**Q2**: I have SeImpersonatePrivilege — how do I land it?
**A2**: Go the Potato family route (RoguePotato/PrintSpoofer/GodPotato etc., depending on Windows version and whether DCOM/Spooler is available), luring a SYSTEM token to impersonate. Which one to pick depends on the target version and available trigger surface — probe which component is usable first.
**Q3**: The privileges in whoami /priv are all Disabled — can they still be used?
**A3**: Yes. Disabled just means not currently enabled; escalation tools will enable it themselves. Only truly absent (Not listed) means absent. Don't be misled by Disabled into abandoning the golden SeImpersonate path.
**Q4**: No token-type privileges at all — where do I pivot?
**A4**: Pivot to the configuration surface: service permissions (modifiable services, unquoted service paths), AlwaysInstallElevated, scheduled tasks, writable autorun directories, DLL hijacking, unpatched kernel CVEs. When the token route is dead, walk the other classic Windows escalation lines.
**Q5**: How do I quickly get the full picture of Windows escalation without missing anything?
**A5**: Run enumeration scripts like WinPEAS/PrivescCheck as a baseline, then manually verify high-value items. Automated enumeration gives the surface, manual judgment pinpoints — avoid checking items one by one by hand and missing things.
### Windows Unquoted Service Path / Modifiable Service Privilege Escalation
**Q1**: Want to check Windows service-based privilege escalation, what to look at first?
**A1**: Three categories: unquoted service path (Unquoted Service Path and path contains spaces), service binary/directory writable, service config modifiable (can change binPath). `sc qc <svc>` to see path and account, use accesschk to check permissions. Goal is to find services "running as SYSTEM where some part is controllable by me".
**Q2**: Found an unquoted path and I can write to an intermediate directory, how to use it?
**A2**: Place a same-named exe at the space truncation point (e.g. `C:\Program.exe`); the service will try to execute it first on startup, running as the service account (often SYSTEM). Prerequisite is that I have write access to that parent directory and can trigger a service restart.
**Q3**: Can change service binPath but can't restart the service, what to do?
**A3**: Check service start type: if Auto, wait for reboot or find a way to trigger it; if I have SERVICE_START permission, just `sc start`. If binPath changed but can't trigger, pivot to an item I can trigger immediately (writable autostart, scheduled task).
**Q4**: accesschk shows services are all locked down tightly, where to pivot?
**A4**: Pivot to DLL hijacking: find DLLs loaded by SYSTEM processes/services that are in writable directories or can be preempted by me via search order. The service config itself is locked, but the DLL paths it loads may not be.
**Q5**: How to judge whether this machine is worth digging into service privilege escalation?
**A5**: First auto-enumerate and list all "SYSTEM services with writable paths" and unquoted paths; if there are none, quickly pivot to token/kernel/credential surface. Service privilege escalation highly depends on config oversights; if there's no oversight, don't force it.

### Windows AlwaysInstallElevated / Scheduled Task Privilege Escalation
**Q1**: How to determine AlwaysInstallElevated is usable?
**A1**: Check both registry keys (HKCU and HKLM `SOFTWARE\Policies\Microsoft\Windows\Installer\AlwaysInstallElevated`) are 1 to take effect. If hit, you can use a malicious MSI to install/execute as SYSTEM, a very convenient privilege escalation.
**Q2**: Both keys are 1, how to execute?
**A2**: Generate an MSI that executes a payload, `msiexec /quiet /i evil.msi` runs as SYSTEM. Key point is actions in the MSI are executed elevated. When generating, choose a low-detection payload method to bypass AV.
**Q3**: Only one key is 1 (the other 0 or missing), can it be used?
**A3**: No, both must be 1 simultaneously. Pivot to scheduled tasks: `schtasks /query /fo LIST /v` to find tasks running with high privilege whose executed script/program is writable by me or whose path can be hijacked. This is another independent line.
**Q4**: Scheduled tasks all point to locked-down system paths, where to pivot?
**A4**: Pivot to writable autostart locations (Startup folder, Run keys), and credential collection: on Windows, look through unattend.xml, Group Policy Preferences (cpassword), autologon passwords in registry, DPAPI/Credential Manager. If privilege escalation is blocked, pivot to "find existing high-privilege credentials".
**Q5**: If all these config-based privilege escalations are empty, what's the final fallback?
**A5**: Pivot to kernel exploit: `systeminfo` to get patch level, use Watson/WES-NG to match missing patches to corresponding local privilege escalation CVEs. When the config surface is all clean, unpatched kernel vulnerabilities are the final fallback for Windows privilege escalation.

### Host Foothold Persistence After Successful Container Escape
**Q1**: Just escaped from container to host root, first thing should be privilege consolidation or lateral movement?
**A1**: Solidify foothold first, then expand; otherwise once the container restarts/is cleaned up, you lose entry. Establish persistent access on the host (not inside container): a stealthy persistence, and confirm it doesn't depend on that volatile container.
**Q2**: Doing persistence on host, how to choose to be stealthy and stable?
**A2**: Prefer "blend into normal operations" methods: config of existing services, existing scheduled tasks/systemd, SSH authorization. Avoid leaving things in the container filesystem (will be lost when container is destroyed); land on host persistent volume/host root.
**Q3**: Escape used a "temporarily created privileged container", will it leave obvious traces after done?
**A3**: Yes. Privileged containers, anomalous pods, docker API calls will all be logged. After persistence, clean up these temporary artifacts (delete temporary container/pod), move persistence to low-profile carriers, reduce the surface for tracing.
**Q4**: If host is a k8s node, how is persistence different from standalone?
**A4**: Things on node may be managed by the cluster (taints, auto-recreation, GitOps overwrite); directly modifying files may be reverted. Pivot to cluster-level persistence (high-privilege SA, malicious admission webhook, DaemonSet) or paths on node not managed by orchestration.
**Q5**: Persistence action triggered EDR alert, what to do?
**A5**: Stop immediately and assess, pivot to lowest-noise survival means (pure credential access, existing legitimate channels), abandon high-risk persistence techniques. Better to fall back to "low-profile entry/exit using stolen credentials" than expose the entire foothold for persistence.

### Identifying and Dealing with seccomp / AppArmor / SELinux Restrictions
**Q1**: Escape technique works elsewhere but here gives various EPERM, suspect LSM/seccomp, how to confirm?
**A1**: Check `cat /proc/self/status | grep Seccomp` (2=filter active), `cat /proc/self/attr/current` (AppArmor profile; anything other than unconfined means restricted), `getenforce` (SELinux). First locate which layer is blocking, then you know which layer to bypass.
**Q2**: Confirmed seccomp blocks mount/init_module etc., how to bypass?
**A2**: seccomp is a syscall allow/deny list; if you can't bypass it, switch to paths not depending on blocked syscalls: use userland control plane escapes like docker.sock/SA token, completely avoiding blocked kernel syscalls. Use higher-level capabilities instead of low-level syscalls.
**Q3**: AppArmor profile restricts file access and mounting, how to deal?
**A3**: See what the profile specifically denies (better if you can read the profile). It often only targets expected paths, and there are entries it doesn't cover. Pivot to capabilities/network it doesn't manage, or directly find a gap to load a new profile/complain mode.
**Q4**: All three layers (seccomp+AppArmor+SELinux) enabled, escape surface compressed very tight, worth forcing a bypass?
**A4**: Usually not worth it, cost is extremely high. Pivot orthogonally: abandon local escape, pivot to credential lateral movement (read token/keys to attack control plane), or use application-layer vulnerabilities to land in adjacent higher-privilege services. In a hardened sandbox, changing battlegrounds beats bypassing the kernel.
**Q5**: How to judge whether a restriction is "default config" and thus may have oversights?
**A5**: Default profiles (Docker default seccomp/AppArmor) are publicly known; you can look up what they allow. Only custom profiles require on-site probing. First assume default and compare against public allowlists to find allowed dangerous syscalls/caps; more efficient than blind testing.

### Impact of User Namespaces (userns) on Privilege Escalation Assessment
**Q1**: Why check user namespace before escape?
**A1**: Because userns determines "whether container root is real root". `cat /proc/self/uid_map`: if `0 0 4294967295`, it's the same userns (container root=host root, easy escape); if mapped to high uid (e.g. `0 100000 65536`), container root is just an ordinary user on host, and many escapes fail.
**Q2**: In a remapped userns, which escapes still work?
**A2**: Paths relying on mount exposure (docker.sock, hostPath) or host-side vulnerabilities may still work, because they don't rely on the premise "container root=host root". Conversely, cgroup release_agent etc. requiring real CAP_SYS_ADMIN over host will fail. The criterion is "whether this path assumes host-level root".
**Q3**: Can I create a new userns myself to gain capabilities?
**A3**: In a new userns you have full caps over that ns, but these caps are ineffective against host resources. It helps escape only limitedly; mainly used for certain local kernel vulnerabilities that require caps to trigger (gain CAP_SYS_ADMIN in userns to hit vulnerable syscalls).
**Q4**: userns makes conventional escapes fail, which dimension to pivot to?
**A4**: Pivot to kernel CVEs (especially historically many privilege escalation CVEs are triggered via unprivileged userns), and credential/control-plane paths. userns blocks "identity-based" escapes, but not "memory corruption" vulnerabilities.
**Q5**: How to tell at a glance whether target uses userns hardening?
**A5**: If uid_map is not `0 0 ...` and process CapEff is full but ineffective against host, it's hardened. Seeing this, immediately lower expectations of "root inside container" and shift main attack to mount exposure and kernel vulnerabilities.

### Pivoting When Privilege Escalation Actions Are Blocked by EDR / Auditing
**Q1**: Privilege escalation exploit gets killed/alerted as soon as it lands, how to determine whether blocked by static detection or behavioral detection?
**A1**: Try changing a signature: same exploit with different encoding/packing still killed = behavioral detection (watching actions); if changing signature lets it land = static detection. The determination decides the countermeasure—static detection means improve AV evasion; behavioral detection means switch to a technique that "doesn't trigger that behavior".
**Q2**: It's behavioral detection (e.g. injection, token operations watched by EDR), how to bypass?
**A2**: Pivot to "legitimate-looking" privilege escalation: use built-in tools/normal admin actions to achieve the same effect (living-off-the-land), avoid calling high-risk APIs/injection. Or pivot to config-based privilege escalation (modify config files and leverage service restart), which is much stealthier than memory injection.
**Q3**: Every attempt gives blue team samples, worried about exposure, should I continue trying?
**A3**: Stop. Privilege escalation is a noisy action; repeated failures = continuous alerts = may trigger lockdown and tracing. Step back, first solidify current privileges, assess whether escalation is absolutely necessary. Many targets can be achieved with current privileges + lateral credentials; no need to force local root.
**Q4**: Must escalate but environment is heavily monitored, how to reduce exposure per attempt?
**A4**: First stabilize the exploit and prepare AV evasion in an offline same-version environment, then only fire one successful shot on target; avoid repeated trial and error on target. Sufficient reconnaissance and one-shot success are the core rhythm against EDR.
**Q5**: EDR too strong, abandon local privilege escalation entirely, where to pivot?
**A5**: Pivot to lateral movement and credentials: use current privileges to grab credentials (memory, config, tickets) to attack adjacent hosts or control planes with looser monitoring, and circle back from elsewhere. Privilege escalation doesn't have to be completed on this machine; changing battlegrounds is often more cost-effective than clashing head-on with EDR.

### PATH Hijacking and Relative Path Injection
**Q1**: There is a program/script running with high privilege that calls a command without an absolute path, how to exploit?
**A1**: This is a PATH hijacking point: place a same-named malicious program in a directory I control and that precedes in PATH; when the high-privilege process calls it, it hits mine first. Criterion is "high-privilege context + relative command name + I can influence its PATH or working directory".
**Q2**: I can't change the target process's PATH environment variable, what to do?
**A2**: Pivot to working-directory relative path: if the program uses `./cmd` or relies on the current directory, and it runs in a cwd writable by me (common when cron switches to a directory), just place a same-named file. Not being able to change PATH doesn't mean relative path injection is impossible.
**Q3**: How to discover such high-privilege programs that "call relative commands"?
**A3**: For suspicious SUID/service binaries, use strings/ltrace to see what it calls via system()/execvp(); use pspy to observe command lines actually executed by root processes. Seeing a command name without a path is a candidate.
**Q4**: Found it but I happen to lack write permission to that directory, stuck, what to do?
**A4**: Pivot to other writable links in its call chain: config files, sourced scripts, dependent libraries. PATH hijacking is just one form of "injecting controllable content"; follow the data flow to find any input point I can write.
**Q5**: Entire chain locked down, PATH dimension is dead, where to pivot?
**A5**: Return to parallel privilege escalation surfaces: SUID GTFOBins, sudo, capabilities, cron, kernel. PATH hijacking depends on specific coding oversights; if it doesn't work, switch quickly, don't burn time on a single point.

### File Capability (getcap) Privilege Escalation
**Q1**: SUID is all clean, why still run getcap separately?
**A1**: Because privilege escalation points may hide in file capabilities rather than SUID bits. `getcap -r / 2>/dev/null` finds binaries with caps. cap_setuid, cap_dac_override, cap_dac_read_search etc. attached to a program can bypass normal permissions to achieve privilege escalation/arbitrary read.
**Q2**: Found a binary with cap_setuid+ep, how to use?
**A2**: If the program itself can execute code/scripts (e.g. python/perl/node with caps), directly use it to set uid 0 and spawn a shell. Criterion is "whether the behavior of the program with dangerous caps is controllable". An interpreter with caps is basically root.
**Q3**: What if the one with caps is a single-function binary with uncontrollable behavior?
**A3**: Look at cap type and change usage: cap_dac_read_search→arbitrary file read (read shadow/keys); cap_net_raw→sniffing; cap_dac_override→modify arbitrary files. Even if it can't directly spawn a shell, you can get the read/write primitives needed for privilege escalation.
**Q4**: getcap is all empty, no cap files at all, where to pivot?
**A4**: Pivot to SUID/sudo/cron/kernel. File capability privilege escalation is a parallel independent line; if empty, return to mainstream privilege escalation surfaces, don't treat it as the only hope.
**Q5**: Are caps found by getcap in a container related to escape?
**A5**: Yes, in container scenarios process/file caps are directly related to whether escape is possible (see CAP_SYS_ADMIN entry). In a container, run getcap together with capsh --print; the former looks at file dimension, the latter at process dimension; check both.
### Database/Service Account to System Privilege Escalation (UDF, Redis, etc.)
**Q1**: I've got high-privilege access to a database/middleware (e.g. DB root, unauthenticated Redis) — how do I turn it into a system shell?
**A1**: Ask "what system account does this service run as, and can it write files or execute?" MySQL can escalate via UDF or write a webshell/cron via INTO OUTFILE; unauthenticated Redis can write files (authorized_keys/cron/webshell). The core is wiring the service's file-write capability into a system execution point.
**Q2**: I want to go the MySQL UDF route — what are the prerequisites?
**A2**: You need FILE privilege, the ability to write to the plugin directory, and the service account must have write access to that directory. Verify each: `SELECT @@plugin_dir`, `@@secure_file_priv`. A non-empty secure_file_priv restricts the write path — this is the most common blocker.
**Q3**: secure_file_priv restricts the write path, so both UDF and OUTFILE are blocked — what now?
**A3**: Pivot to paths that don't depend on file writes: dump credentials/hashes straight out of the database for lateral movement, other account passwords in connection strings, or reuse of that DB account elsewhere. When service escalation is constrained, the "data" inside the service is often faster lateral fuel.
**Q4**: Redis is unauthenticated but it's not running as root and the writable directory is restricted — what now?
**A4**: See what user it runs as and write to that user's writable points (that user's crontab, authorized_keys). Getting the service account rather than root still counts as a foothold — then go from the service account to local privilege escalation. Don't give up just because you can't hit root in one step.
**Q5**: The service is in a container, so writing files only affects the container — what now?
**A5**: Pivot to escape assessment: first establish a foothold inside the container (service account → container root), then go through the four elements of container escape. Service escalation gets you "execution inside the container"; reaching the host still requires stacking the escape step — don't treat two steps as one.

### Upgrading a Low-Privilege Web Shell to a Stable Interactive Shell, Then Escalating
**Q1**: I only have a feature-limited web shell (command echo, no interactivity) — should I escalate first or upgrade the shell first?
**A1**: Upgrade first. Under a half-broken shell even enumeration for escalation is hard (no tty, sudo can't take a password, interactive exploits won't run). First pop a stable reverse shell, upgrade to a full tty (python pty / script / stty), then talk escalation. Sharpening the axe first.
**Q2**: Reverse connections keep failing, suspecting egress is restricted — how do I tell?
**A2**: Test outbound one by one: TCP on different ports, DNS, ICMP, HTTP proxy. See which direction gets out. The criterion is "which egress channel isn't blocked by a firewall ACL." If all fail, pivot to a foothold approach that doesn't need egress.
**Q3**: The target can't egress at all (blocked in all directions) — how do I still upgrade the shell?
**A3**: Pivot to forward/tunnel: have the target listen on a port and I connect (if inbound is reachable), or use the existing web channel as an HTTP tunnel (wrap interactivity inside HTTP requests). If egress is walled off, multiplex the data channel onto an already-allowed protocol.
**Q4**: Once I have a full tty, what's the most efficient order for escalation enumeration?
**A4**: Run automated enumeration (linpeas/winpeas) first for the big picture, while manually prioritizing "low-cost, high-yield" items: sudo -l, SUID, writable sensitive files, credential files, kernel version. Automated coverage + manual sharp-shooting avoids the time sink of checking item by item.
**Q5**: The web shell's account is so low-privileged that even enumeration is restricted (restricted shell rbash) — what now?
**A5**: Break the restricted shell first: find an allowed command that can escape (vi/awk/programs that let you specify a shell), or use `bash --noprofile`, SSH ForceCommand bypass. Breaking out of rbash is a prerequisite step for escalation — in a restricted environment this takes priority over enumeration.

### Privilege Escalation and Lateral Movement in Cloud Functions / Serverless / CI Environments
**Q1**: I've broken into a Serverless/function-compute or CI runner environment — how does the escalation mindset differ from a normal host?
**A1**: These environments have no concept of a "traditional host root"; the escalation goal is "get the cloud identity/keys it's bound to." Immediately read environment variables, metadata, injected credential files — the execution role of a function/pipeline often has significant permissions, and that's the real escalation target.
**Q2**: What high-value credentials can I get from a CI runner?
**A2**: Deployment keys injected by the pipeline, cloud credentials, artifact/image registry tokens, code repo write access. Getting CI's deployment identity often equals being able to modify production artifacts (supply chain). Prioritize enumerating env and mounted secrets.
**Q3**: I've got CI's permission to write the repo/modify the pipeline — how do I expand the gains?
**A3**: Inject malicious steps into the pipeline and use its higher deployment privileges to execute in production — this is the classic chain of "escalating to production using the CI identity." The key point is that the pipeline itself runs in a higher trust domain. Carefully assess authorization boundaries before acting.
**Q4**: The function environment is short-lived, so the foothold vanishes in a moment — what now?
**A4**: Don't count on persisting inside the function instance. Focus on "using the persistent credentials/identity obtained from this execution" to establish a foothold elsewhere. The value of an ephemeral environment is its identity, not itself — harvest credentials and move immediately.
**Q5**: Environment variables and metadata are all cleaned up/isolated — where do I pivot?
**A5**: Pivot to the downstream services it can access: functions often have permission to reach some database/queue/storage — move laterally along its network reachability and configured connection strings. The execution environment isolates the identity, but business connections often still hold usable credentials.

### Battlefield Assessment Before Escalation: When to Stop Going Vertical and Pivot to Lateral
**Q1**: I've been stuck escalating on one machine for a long time — how do I judge whether to keep grinding?
**A1**: Set a time box and ask three questions: Is escalation necessary for the current objective? Can the current privileges already satisfy the task (grab data/lateral)? Is this machine the only path to the objective? If "not necessary / already sufficient / there's a bypass," stop and pivot to lateral — don't root for root's sake.
**Q2**: How do I judge that current privileges are actually sufficient?
**A2**: Align with the task objective: if the goal is specific data, specific credentials, or acting as a jump box, and current privileges can already read/connect, then root is just icing. Red teams look at "whether the objective is achieved," not "whether the highest privilege is obtained."
**Q3**: Decided to pivot to lateral — what can I harvest from current low privileges to move laterally?
**A3**: Harvest things that don't need root: the current user's history, ssh keys, `~/.aws`/`~/.kube`, passwords in browsers/configs, reachable intranet services, neighbors exposed by ARP/connection tables. These are often enough to move laterally to the next machine, bypassing local escalation.
**Q4**: Lateral is also temporarily stuck — should I go back to escalating?
**A4**: Supplement reconnaissance before deciding; don't blindly swing back. Re-enumerate overlooked surfaces (other user directories, scheduled tasks, newly discovered intranet services). When both vertical and lateral are stuck, the problem is usually "not enough information" rather than "not enough technique" — prioritize gathering intel.
**Q5**: Under what circumstances is escalation truly the necessary priority?
**A5**: When the target data/action explicitly requires root (reading shadow/memory dump, installing persistence, grabbing other users' tickets), or escalation is the key that opens lateral (getting the local domain account hash to attack the domain). Then escalation is path-dependent and worth the investment; otherwise it's just optional.

### Exploiting hostPID / hostNetwork / hostIPC Shared Namespaces
**Q1**: In a k8s pod I find that `ps aux` can see all host processes — what does that mean?
**A1**: It means the pod has hostPID enabled (sharing the host PID namespace). This is itself an escape surface: being able to see host processes means you can read their `/proc/<pid>/environ` (steal credentials), `/proc/<pid>/root` (access other containers/host files), and with the right caps you can nsenter into the host namespace.
**Q2**: I have hostPID and am currently privileged/have CAP_SYS_ADMIN — how do I go straight into the host?
**A2**: `nsenter --target 1 --mount --uts --ipc --net --pid -- /bin/bash` — entering all namespaces of PID 1 (the host init) gives a host root shell. hostPID lets you locate the host process; nsenter completes the entry. The prerequisite is having the caps needed to enter the namespaces.
**Q3**: I only have hostPID but not the caps needed for nsenter — what else can I squeeze out?
**A3**: Pivot to the value of "reading": traverse `/proc/*/environ` and `/proc/*/cmdline` to steal passwords/tokens/connection strings from host processes, traverse `/proc/*/root/` to browse other containers' files. Even if you can't get in, the information leak from the shared PID namespace is enough to grab credentials for lateral movement.
**Q4**: What about hostNetwork (sharing the host network) — how do I use it?
**A4**: You're directly on the host's network plane: you can reach services on the host's localhost that only listen on 127.0.0.1 (kubelet, etcd, cloud metadata, local unauthenticated management ports), and you can sniff/bind host ports. Pivot to "attacking those services that think they're only open to the local machine."
**Q5**: None of these shared namespaces are enabled and the escape is stuck — where do I pivot?
**A5**: Go back to the other elements of the four escape elements: mounts (hostPath/socket), capabilities, kernel CVEs. Shared namespaces are just one escape surface; if not enabled, check the other three — don't linger on this one.

### polkit / pkexec / D-Bus Local Privilege Escalation (PwnKit Class)
**Q1**: The usual Linux escalation surfaces are all clean — what other "built-in high-privilege system components" are worth checking?
**A1**: Check local IPC/privilege-broker components: pkexec (polkit), D-Bus services, and setuid system management tools. These run as root and accept local low-privilege calls, and historically have produced many universal local privilege escalations (e.g. pkexec's PwnKit CVE-2021-4034). If present, it's worth comparing versions.
**Q2**: The system has pkexec and it's SUID — how do I judge whether PwnKit is usable?
**A2**: PwnKit is a logic/memory-corruption vulnerability that barely discriminates by distro; the main criterion is whether the polkit version is patched. First check whether pkexec is SUID (`ls -l $(which pkexec)`), then confirm the package version falls in the affected range; mature PoCs are stable with low crash risk — a very worthwhile one.
**Q3**: pkexec is removed or already patched — is there anything else on the polkit line?
**A3**: Pivot to polkit's authorization-logic vulnerabilities (e.g. CVE-2021-3560's D-Bus race, triggering user creation as root via rapid disconnection), or enumerate other D-Bus services that allow low-privilege triggering of high-privilege actions. In the same polkit/D-Bus ecosystem there's more than just pkexec as an entry point.
**Q4**: Why might this kind of exploit not work in restricted/container environments?
**A4**: Because they depend on the polkit/D-Bus daemons running and existing as root in the current namespace. Containers often don't have these services installed or running. First confirm the services are running (`ps` to find polkitd/dbus-daemon); if not running, rule it out directly — don't waste the exploit.
**Q5**: polkit/pkexec are all dead — which fallback do I pivot to?
**A5**: Go back to the kernel exploit fallback (uname comparison against local escalation CVEs) and credential-based lateral movement. System-component escalation is the "config/version oversight" type, orthogonal to the kernel memory-corruption type and the credential type — when one is sealed off, switch to the next.
