# Reverse Engineering PWN · Deobfuscation and Anti-Anti-Debugging

### You've got an unfamiliar binary — where do you make the first cut?
**Q1**: You have an ELF/PE of unknown origin, and you don't know whether it's packed or obfuscated. What do you do first so you don't waste time?
**A1**: Start with the three-step "triage": `file` to see architecture/bitness/whether it's static/whether it's stripped; `checksec` to see protections (NX/PIE/Canary/RELRO); `strings`/`rabin2 -z` to scan readable strings. These three steps determine every route that follows, and they cost nothing in any situation, so do them first. Criteria: stripped + high entropy + no plaintext strings → most likely packed or obfuscated; a pile of plaintext strings (printf format strings, error messages, algorithm magic numbers) → go straight to static analysis.
**Q2**: There are almost no readable strings in `strings`, not even "usage" — what does that mean?
**A2**: Either the whole .text is encrypted (packer/SMC), or the strings are decrypted at runtime. Don't rush to IDA; first look at section entropy (`ent`/IDA's segment entropy). A large region with entropy > 7.2 = packed/encrypted data.
**Q3**: Then how do I quickly tell whether it's a "standard packer" or "custom/obfuscation"? The investment for the two is worlds apart.
**A3**: Look at the entry point: a standard packer (UPX etc.) has its entry in a small stub, and section names carry signatures (UPX0/UPX1); custom obfuscation has an entry that is normal code but full of junk instructions/flattening. The former can be unpacked in seconds; the latter is a long campaign.
**Q4**: If `file` shows static and stripped, and IDA is all `sub_xxxx` with no symbols, how do I quickly recover semantics?
**A4**: Use FLIRT/signatures (IDA lumina, bindiff against the same libc version) to recover libc functions; for static binaries, first identify `__libc_start_main` to find the real main, then work backward from I/O functions (read/write/printf) via cross-references to pin down the core logic.
**Q5**: Triage is done but I still don't know where to start — I'm drowning in information. Where do I turn?
**A5**: Switch to the orthogonal dimension of "dynamic first": just run it under `ltrace`/`strace` and watch the syscall and library-call sequence. Behavior will tell you what files it reads, what ports it connects to, what it compares. When static analysis is stuck, behavioral observation often reveals the intent in one sentence.
**Q6**: Can you sum up the criteria in one reusable line?
**A6**: Three signals — entropy/symbols/plaintext strings — decide the four main routes: "unpack vs deobfuscate vs reverse directly vs dynamic observation." Always spend 5 minutes on triage before committing.

### Determining packing and choosing an unpacking strategy
**Q1**: Entropy is high and section names look suspicious — I suspect packing. How do I confirm it and determine the packer type?
**A1**: Use DIE (Detect It Easy)/PEiD-type tools to identify the packer; check whether the import table has only LoadLibrary/GetProcAddress left (typical of a packer's IAT); check whether sections are writable and executable (self-extracting segment). Determining the type is a prerequisite for choosing an unpacking method.
**Q2**: You confirm it's a standard packer like UPX, but `upx -d` errors out. What now?
**A2**: The error is usually because the packer's magic marker/section names were modified (anti-automatic-unpacking). Fix: change the section names/UPX version header fields back to standard values and run `-d` again; or just abandon the unpacker and use the generic "memory dump" method.
**Q3**: For an unknown custom packer, what's the generic unpacking approach?
**A3**: ESP law / memory breakpoint method: after the packer finishes decompressing it must jmp to the OEP. Set a breakpoint at the execution point of the target segment written by the decompression loop (hardware execution breakpoint); when it hits, you're at the OEP — then dump memory + fix the IAT (Scylla/importrec).
**Q4**: The dump runs, but in IDA the IAT is full of wrong addresses. How do I fix it?
**A4**: Use ImpRec/Scylla to rebuild the import table while the process is running: locate the IAT start, let the tool resolve call targets, and write the fixes back. Without a fixed IAT, static analysis is nearly impossible.
**Q5**: The packer has anti-debugging — it exits or takes a fake branch as soon as a debugger is attached, and unpacking is blocked. Where do I turn?
**A5**: Switch to the orthogonal dimension of "debuggerless unpacking": use frida/DBI (Pin/QBDI) to hook memory allocation and mprotect without any ptrace traces (the moment executable permission is set is the moment decryption completes), or use an emulator (unicorn/qiling) to execute to the OEP outside a real debugging environment.
**Q6**: What if even emulation fails due to environment checks?
**A6**: The last resort is to tough it out: locate every anti-debugging point and patch them one by one (see the anti-anti-debugging chain), downgrading unpacking to an ordinary dynamic-analysis problem.

### The decompilation is full of junk code and unreadable
**Q1**: IDA F5 fails or disassembly is garbled, with piles of meaningless push/pop/jmp+1 — is this junk code?
**A1**: Typical junk-code features: jumping into the middle of an instruction (jmp to some byte offset to misalign disassembly), always-true/always-false jumps (xor eax,eax; jz), invalid prefixes. Once confirmed, the goal is to NOP out the "garbage" and restore a normal CFG.
**Q2**: Patching by hand one at a time is too slow — what if there's a lot of it?
**A2**: Write a script (IDApython/idc) to batch-patch by pattern: recognize common junk-code templates (byte sequences like `EB FF C0 48` that jump into the middle), fill them uniformly with NOP, and `MakeCode` to re-analyze.
**Q3**: Junk code is an always-true jump wrapping real code — will blindly NOPing it break the logic?
**A3**: Yes. You must distinguish "opaque predicates" (constant value but complex form) from real conditional jumps. Criterion: does the predicate depend on external input? If not, and it can be statically evaluated = opaque predicate, safe to simplify.
**Q4**: The disassembler keeps treating data as code and code as data, fighting back and forth. How do I stabilize it?
**A4**: Manually `Undefine` the erroneous region, `MakeCode` at the correct instruction boundaries, and `MakeData` for the mixed-in constant data. Once the CFG is aligned, subsequent patterns can be cleaned in batches.
**Q5**: Junk code is removed but F5 still fails, and I'm completely stuck here. Where do I turn?
**A5**: Switch to the dimension of "dynamic trace to recover the real path": use DBI to record the actual executed instruction address sequence (execution trace), and analyze only the basic blocks that actually run, bypassing all the static junk-code interference in never-executed paths — dynamic execution naturally filters out dead code.
**Q6**: One line of reusable experience?
**A6**: The essence of junk code is "deceiving the disassembler's linear/recursive descent"; the countermeasure is always "trust the real execution flow": simplify statically when you can, and when you can't, use a trace to get the true path directly.

### How to recover control-flow flattening (OLLVM CFF)
**Q1**: A function is flattened into a big while(switch(state)) dispatcher, with all basic blocks hanging under the dispatcher. How do I recover the real control flow?
**A1**: First identify the structure: the main dispatch variable (state var), the dispatcher block, the real blocks, the preprocessing blocks. The goal is to recover "what value state is assigned after each real block executes" → rebuild the original successor relationships.
**Q2**: The state transition values are computed at runtime, so you can't see the next block statically. What now?
**A2**: Use symbolic execution (angr/miasm) or taint tracking: for each real block, set the state variable as a symbolic value, solve for the value of state at the end of the block → get that block's real successor, and stitch the CFG back together.
**Q3**: Symbolic execution path explosion/timeouts prevent recovery. What's the fallback?
**A3**: Hybrid method: concrete values + symbols (concolic). Drive execution of dispatcher branches with concrete inputs, record the actual state sequence traversed, and recover incrementally; don't aim for completeness, only cover paths relevant to the target logic.
**Q4**: The flattening is also wrapped in bogus control flow and opaque predicates — stacked buffs. How do I peel them apart?
**A4**: Remove in layers: first kill the opaque predicates (simplify constant branches), then dismantle the flattening. Reversing the order lets fake predicates mislead the state analysis. There are ready-made deflat scripts (based on angr/miasm) you can run first and then finish by hand.
**Q5**: Automated deflat tools completely fail on this modified OLLVM, and I'm blocked. Which orthogonal dimension do I switch to?
**A5**: Give up "fully recovering the CFG" and switch to "goal-oriented dynamic observation": you don't actually need to recover the whole function, you only need to know "when given input X, what transformation does it apply to which buffer." Use hook/trace to instrument the dispatcher's entry and exit, record (input→output) pairs, model the obfuscated function as a black box, or even directly use symbolic execution to solve for the constraint you want.
**Q6**: When should I stop recovering and go straight to black-box?
**A6**: Criterion: when your goal is "find an input satisfying some condition" (e.g. a check/serial) rather than "understand all the logic," black-box + constraint solving (angr find/avoid) is usually an order of magnitude faster than block-by-block recovery.

### Strings/constants are encrypted, so key information is invisible statically
**Q1**: Key strings (paths, keys, prompts) are only decrypted at runtime, and statically it's all gibberish. How do I get them?
**A1**: First locate the decryption function: cross-reference that ciphertext data and see who reads it → most likely a decrypt(buf, len, key) loop. Once found, there are two paths: statically reproduce the algorithm, or run it dynamically and read the plaintext directly.
**Q2**: The decryption algorithm is simple (single-byte xor/add-subtract) — is it worth reproducing statically?
**A2**: Yes. Write a script to batch-decrypt all ciphertext strings at once and write them back as comments; IDA becomes instantly readable, with huge payoff for subsequent analysis. Use IDApython to iterate over all call sites referencing that decrypt and extract the arguments.
**Q3**: The algorithm is complex or the key is generated at runtime, making static reproduction costly. What now?
**A3**: Go dynamic: set a breakpoint/hook at the decrypt function's return and dump all plaintext strings directly from memory. Or run to main and then scan process memory once for readable strings (by then everything is decrypted).
**Q4**: It "decrypts only when needed and wipes immediately after use," so you can't capture the full set from memory. What now?
**A4**: Hook the decryption function itself and record each output (frida Interceptor.attach reading the return buffer in onLeave), rather than scanning memory afterward. Lazy decryption defeats post-hoc dumps but is useless against hooks.
**Q5**: The decryption function itself is flattened/anti-debug protected and can't be hooked, and I'm blocked. Where do I turn?
**A5**: Switch to "don't execute it, just compute it": extract the decryption logic (ciphertext data segment + algorithm), emulate just that small function in unicorn, feed in ciphertext to get plaintext, completely bypassing the original program's anti-debugging and protection shell.
**Q6**: One line of experience?
**A6**: String decryption is always one of three choices — "reproduce the algorithm vs capture runtime output vs extract and emulate separately" — chosen progressively by algorithm complexity and protection strength.

### Locating and bypassing ptrace-based anti-debugging
**Q1**: The program exits or behaves abnormally as soon as it enters a debugger. I suspect ptrace anti-debugging — what do I check first?
**A1**: On Linux, check two places first: `ptrace(PTRACE_TRACEME)` (tracing itself so others can't trace it) and reading the TracerPid field of `/proc/self/status` (non-zero means being debugged). Running strace reveals these calls immediately.
**Q2**: Confirmed it's PTRACE_TRACEME self-protection — how do I bypass it?
**A2**: Pick one of three: (a) LD_PRELOAD a fake ptrace that always returns 0; (b) break in the debugger after the ptrace call and change the return value to 0; (c) statically patch out the call (change to xor eax,eax or NOP).
**Q3**: It reads /proc/self/status to check TracerPid, so LD_PRELOAD ptrace doesn't help. What now?
**A3**: Change the target: hook open/read to intercept the read of status and tamper with TracerPid to 0; or in the debugger change the TracerPid value in the read buffer; or just patch out the comparison logic. Anti-debugging detection points are "multi-source," so break them one by one.
**Q4**: There are too many scattered detection points, and finding them one by one is exhausting. Is there a systematic method?
**A4**: Yes. Use DBI/frida to hook all known anti-debugging APIs (ptrace/getppid/sysctl/isDebuggerPresent etc.) at once and neutralize them; or use anti-anti-debugging plugins (relevant settings in gef/pwndbg, ScyllaHide/linux versions) to handle common detections in bulk.
**Q5**: It doesn't use standard APIs but makes its own syscalls or uses signal/exception detection, so plugins fail and I'm blocked. Where do I turn?
**A5**: Switch to "observation without ptrace": ptrace detection presupposes that someone is ptracing, so use non-ptrace DBI (Pin/QBDI/frida gum) or emulated execution (qiling/unicorn), which never triggers TracerPid in the first place. Detect what it can't detect.
**Q6**: One reusable line?
**A6**: Anti-debugging is "detecting traces of being observed"; the orthogonal upgrade of anti-anti-debugging is "switch to an observation method that leaves no such trace," rather than fighting it point by point in the same dimension.

### Timing-based anti-debugging (rdtsc / time checks)
**Q1**: After single-stepping or setting a breakpoint, the program takes an abnormal branch. I suspect a time check (measuring elapsed time between two points to detect whether single-stepping/breakpoints slowed it down). How do I confirm?
**A1**: Look for `rdtsc`/`clock_gettime`/`GetTickCount` calls, especially the pattern "take two timestamps, subtract, compare against a threshold." Breakpoints/single-stepping make the time difference explode and give you away.
**Q2**: Once confirmed, how do I break it?
**A2**: Make the time difference always small: hook the time source function so each call's return value increases by only a tiny fixed amount; or patch out that difference comparison (invert the jg/ja or NOP it). The goal is to make it think it's running fast.
**Q3**: rdtsc is a bare instruction and can't be hooked as a library function. What now?
**A3**: Two paths: intercept at the CPU/VMM level (some debuggers support rdtsc breakpoints/replacement), or statically patch: change the subtraction/comparison after rdtsc to always satisfy; or use an emulator to replace rdtsc semantics with a controlled counter.
**Q4**: There are many time-check points scattered along critical paths, and patching each one affects normal logic. How do I stay stable?
**A4**: Don't patch the time source; patch the "decision": uniformly identify comparisons of the form "if time difference > threshold, take the bad branch," and only invert/remove the decision jump, keeping the time reads intact so other normal logic depending on time isn't broken.
**Q5**: It mixes the time difference into subsequent computation (not a simple jump, but participating in the decryption key), so patching the decision doesn't help and I'm blocked. Where do I turn?
**A5**: Switch to "full-speed execution without breakpoints + post-hoc analysis": since being slow gives it away, don't single-step and don't set software breakpoints — use hardware breakpoints or pure trace (DBI recording) at full speed, or run in a controlled emulator with constant time, eliminating the "slow" signal at the root.
**Q6**: One line?
**A6**: Timing anti-debugging attacks "you got slower"; the countermeasure is "either make it think you didn't slow down, or simply don't slow down" — patch the decision / constant time source / full-speed trace, three tiers in progression.
### Software/Hardware Breakpoint Detection (0xCC scanning, DR registers)
**Q1**: After setting a software breakpoint the program crashes or jumps away; suspect it's scanning its own code for 0xCC. How do I confirm?
**A1**: Look for a loop where the program does a CRC/checksum over its own .text section, or byte-by-byte compares against 0xCC. A software breakpoint overwrites the target byte with 0xCC, so the checksum changes.
**Q2**: Confirmed self-checksum (code checksum) — how do I get around it?
**A2**: Don't use software breakpoints; switch to hardware breakpoints (they don't modify memory bytes, so the checksum can't see them); or let it finish computing the checksum and patch the result to always pass; or hook the checksum function to return a fixed correct value.
**Q3**: But then it also detects hardware breakpoints (reading DR0-DR7 debug registers), so hardware breakpoints get caught too. What now?
**A3**: Hardware breakpoint detection usually relies on reading DR registers inside GetThreadContext/exception handling. Countermeasure: hook the context-retrieval call and return the DR fields zeroed out; or switch to memory breakpoints (page protection) / DBI instrumentation, which don't occupy DR.
**Q4**: Software and hardware breakpoints are both detected, and memory breakpoints are too slow — surrounded on three sides. What now?
**A4**: Fall back to observation with "no real breakpoints at all": pure trace (record the execution flow and inspect it afterwards) or emulation. Breakpoint detection presupposes breakpoints; if there are none, there's nothing to detect.
**Q5**: It can even identify emulated environments (see the anti-VM chain) — completely walled off. Which orthogonal dimension do I switch to?
**A5**: Switch to a hybrid of "static + a small amount of precise dynamic": use static analysis to understand the logic to 80%, and only at one or two points that must be verified use the most covert means (e.g. memory-write monitoring / a hardware breakpoint with extremely strict conditions) to grab that one value, shrinking the dynamic intervention surface to a minimum so as to evade detection.
**Q6**: Reusable takeaways?
**A6**: The way to break breakpoint detection is "switch to an observation method that doesn't modify memory and doesn't occupy DR"; when multiple detections stack, reducing the "surface area" of dynamic intervention is more effective than brute-forcing head-on.

### Anti-anti-debugging: dynamic patch or static patch
**Q1**: Found a pile of anti-debug points — should I change them dynamically in the debugger, or just patch the binary to remove them permanently?
**A1**: Depends on the purpose: for one-off analysis use dynamic patching (debugger scripts/conditional breakpoints that auto-change return values) — fast and doesn't damage the original file; for repeated runs, writing an exploit, or distributing a patched sample, use static patching to disk.
**Q2**: After statically patching one anti-debug check the program crashes immediately. Why?
**A2**: Most likely a self-checksum (code/file checksum) noticed the modification. Either patch the checksum along with it, or switch to a non-disk dynamic approach, or recompute and fix the checksum value after patching.
**Q3**: What's the least-effort way to do dynamic patching?
**A3**: In the debugger startup script, set a conditional breakpoint at every anti-debug call site that "on hit, change the return value / flip the flag, then auto-continue" — configure once and it's automated throughout, no manual intervention.
**Q4**: The anti-debug points are spread across multiple dynamically loaded modules / lazily decrypted code, and don't exist at startup, so they can't be patched. What now?
**A4**: Hook onto the "code ready moment": hook mprotect/dlopen/decryption functions, and patch at the instant the target code is mapped/decrypted as executable — only with aligned timing does it work.
**Q5**: Patch one and another pops up, like whack-a-mole that never ends, getting worn down. Where to turn?
**A5**: Switch to the orthogonal dimension of "environment-level neutralization": rather than patching point by point, swap out the entire execution substrate — LD_PRELOAD to uniformly fake a batch of detection functions, or qiling/frida to provide a controlled runtime environment for batch interception, turning "point-by-point warfare" into "one-shot environment warfare".
**Q6**: One-line decision rule?
**A6**: Few static points → patch to disk; many and dynamically generated → timing-aligned hooks; never-ending → escalate to environment-level unified neutralization.

### Cryptographic algorithm identification (standard vs modified)
**Q1**: Reversed into a loop that's obviously cryptography — how do I quickly recognize what algorithm it is?
**A1**: Recognize "fingerprint constants": AES's S-box/T-table, SHA's initial H constants, MD5's sine table, TEA's 0x9E3779B9 (golden ratio delta), CRC's polynomial table. Plugins like findcrypt/signsrch identify it with a single scan.
**Q2**: The constants are all there, but the flow has been changed (modified AES) and the standard library can't decrypt it. What now?
**A2**: The modifications are usually: changed S-box, changed rounds, changed key schedule, added XOR offsets. Compare item by item against the standard, locate the changes, and rewrite the decryption yourself according to the modified version. Don't trust "it looks like AES so decrypt with standard AES".
**Q3**: Not a single characteristic constant, completely unrecognizable — is it custom crypto?
**A3**: Could be custom or a swapped table. Don't obsess over identification; treat it as an "unknown reversible transform": confirm whether it's reversible (is there a corresponding decryption path), whether you can solve the structure using known plaintext/ciphertext pairs, or just extract the encryption function and use it as a black box in emulation.
**Q4**: I only need "given ciphertext, get plaintext" — no need to recognize the algorithm. Fastest path?
**A4**: If the encryption is reversible and the decryption function is right there in the program, just call it (run that function standalone with unicorn/qiling, or use LD_PRELOAD to let the program decrypt for you). Identifying the algorithm is a means, not the goal.
**Q5**: Algorithm identified but the key is unobtainable (generated on hardware/server side), stuck on the key, walled off. Where to turn?
**A5**: Switch to the "key origin side": if the key isn't local, chase where it's produced — network capture (protocol reversing), reversing the key derivation function (KDF), or hooking memory at the instant the key enters the encryption function to read the plaintext key directly. Attack the key's "birthplace" rather than the encryption itself.
**Q6**: Reusable?
**A6**: Crypto reversing priority: identify standard constants → find modification differences → obtain the key or hook intermediate states → extract the function as a black box. Never assume it's a pure standard implementation.

### How to approach VM-based obfuscation (VM protection)
**Q1**: Key logic has been converted into custom bytecode + an interpreter (VMProtect/custom VM style), with no native instructions to read. How do I start?
**A1**: First, don't think about restoring everything. The goal splits into three steps: locate the VM dispatcher (the loop that fetches opcode → jumps to handler), enumerate the handler set, and understand the VM context (where the virtual registers/stack live in memory). This is the foundation of devirtualization.
**Q2**: There are dozens to hundreds of handlers — how do I efficiently figure out what each does?
**A2**: For each handler, use symbolic execution/small-sample traces to build an "opcode → semantics (equivalent native operation)" mapping table. Many handlers are simple arithmetic/memory access; annotate them one by one and the VM ISA emerges.
**Q3**: Building the handler table by hand is too slow. Is there a faster way?
**A3**: Switch to trace-driven: feed a known input, record the opcode sequence the VM actually executes (bytecode trace), and restore only the bytecode path actually taken rather than the whole ISA. Goal-oriented is far faster than full devirt.
**Q4**: I don't want to restore the VM at all — I just want to know what validation it does on my input. What now?
**A4**: Black-box modeling: treat the entire VM-protected function as f(input)→output, use DBI to instrument the VM entry/exit and collect lots of (input, output) pairs, or directly run symbolic execution on f and let the solver find inputs satisfying the conditions. You can solve the goal without understanding the VM.
**Q5**: The VM also nests anti-debugging, and the opcode encoding changes every run (polymorphism) — utterly impenetrable, walled off. Where to turn?
**A5**: Switch to "observation at a higher abstraction layer": the answer you want is usually outside the VM — after computing, the VM must interact with the outside world (compare results, read/write files, send network traffic, call system APIs). Hook the VM's "boundary APIs", observe inputs/outputs and the final syscalls, and bypass the VM internals entirely without touching them. Polymorphic obfuscation can't protect its external behavior.
**Q6**: One-line strategy?
**A6**: For VM protection: if you can avoid restoring it, do so; prioritize "goal-oriented trace" and "boundary black-box"; do full devirt only when you must understand instruction by instruction — the cost is extremely high.

### Self-modifying code (SMC) causing static distortion
**Q1**: In IDA a chunk of code looks meaningless / the checksum never passes; suspect it's rewritten at runtime (SMC). How do I confirm?
**A1**: Signs: the program writes to its own code section, calls mprotect/VirtualProtect to make .text writable, or has a "decrypt a chunk → jump in and execute" pattern. What you see statically is the "pre-rewrite" illusion.
**Q2**: Confirmed SMC — what's the correct approach for static analysis?
**A2**: Don't trust the static bytes. Dump the real code at the moment "rewrite complete, before execution": set a breakpoint at the mprotect call that restores executable permission, or re-disassemble from memory when that section is about to execute (reanalyze in IDA's debugger).
**Q3**: It's "use a chunk, modify a chunk, changing as it runs", with no unified "decryption complete point". What now?
**A3**: Follow it chunk by chunk: dump the current version before each jump into a rewritten region, or trace the whole run and record the actually executed instruction stream (execution trace), replacing the static view with the real execution sequence.
**Q4**: SMC is also linked with anti-debugging (if debugging is detected it won't decrypt the real code). How to break it?
**A4**: First solve the anti-debugging so decryption happens normally (see the anti-anti-debugging chain), then grab the decrypted code. Order: anti-anti-debugging → trigger real decryption → dump real code.
**Q5**: The decryption logic depends on inputs only the target environment has (hardware/time/network), so the real code can never be decrypted locally — walled off. Where to turn?
**A5**: Switch to "complete the environment or grab the finished product": either run in the target environment and dump the decrypted code to bring back for local analysis, or fake those dependent inputs (mock hardware/time/network returns in qiling) so decryption completes in a controlled environment. If you can't attack the logic, complete the environment.
**Q6**: Reusable?
**A6**: SMC iron rule: "the bytes about to execute in memory are authoritative; don't trust disk/initial static views"; the core action is dumping the real code at the right moment.

### Deciding static-first vs dynamic-first
**Q1**: For a moderately complex target, should I chew through static first or run dynamic first? How to decide?
**A1**: Look at three factors: presence of anti-debugging (yes → static first, avoid stepping on mines dynamically), obfuscation strength (strong → dynamic to get the real path), and whether the goal is "understand everything" or "obtain some value/input" (obtaining a value → dynamic/symbolic execution is faster). There's no absolute; triage and choose by signal.
**Q2**: I chose static, but the obfuscation is so heavy I can't read it. Should I switch to dynamic?
**A2**: Yes. When static is stuck at "can't understand the control flow / drowned by junk-instruction flattening", dynamic trace gives you the real execution path directly — a natural complement to static. Don't grind in static beyond a reasonable time.
**Q3**: Conversely, running dynamic but can't trigger the target branch (needs specific input to take it). What now?
**A3**: Switch back to static to find "the condition for entering that branch", or use symbolic execution to reverse-solve the triggering input (angr find the target address from the entry). Paths that can't be triggered dynamically are covered by static/symbolic execution.
**Q4**: Switching back and forth feels like going in circles, time is draining. How do I stop the loss?
**A4**: Define a single goal per round: each round answers only one concrete question (e.g. "where does this buffer come from", "what's the other operand of this comparison"), answer it with the cheapest means and move on, avoiding the greed of "wanting to understand it all" that leads to spinning wheels.
**Q5**: Static and dynamic are both deadlocked, completely walled off. Which third dimension do I turn to?
**A5**: Switch to the orthogonal dimension of "symbolic/constraint solving": when you actually only need "an input satisfying some constraint", angr/concolic turns the reversing problem into solving equations, often producing the answer directly while skipping full understanding of the logic. This third leg is often overlooked.
**Q6**: Decision mnemonic?
**A6**: Anti-debugging / need to persist to disk → start static; heavy obfuscation / need the real path → dynamic; need to solve for input → symbolic execution. The three aren't teams to pick sides with but tools to rotate by current sub-goal.

### PWN: determining the vulnerability type
**Q1**: Given an interactive service-type binary, how do I first locate the vulnerability type?
**A1**: Reverse all input points (read/scanf/recv/gets) and check the bounds: fixed-length buffer receiving oversized data = stack overflow; printf(user) = format string; abnormal malloc/free pairing logic = heap vulnerability; array index from input without validation = OOB. Classify the vulnerability first, then talk exploitation.
**Q2**: Multiple input points are suspicious — which to hit first?
**A2**: Sort by "controllability × destructive power": stack overflow that can directly overwrite the return address/function pointer first; then format string/heap that allows arbitrary read/write; for OOB see where it can read/write. Hit the most directly rewarding one first.
**Q3**: Looks like a stack overflow but there's a Canary, the overflow is blocked immediately. What now?
**A3**: First think about whether you can leak/bypass the canary (see the corresponding chain), or turn to primitives that don't go through the canary (format string arbitrary write, heap vulnerability). A determined vulnerability type doesn't mean a single path — switch the exploitation surface.
**Q4**: Static shows no obvious vulnerability and the program doesn't crash; suspect the logic is more subtle. How to find it?
**A4**: Bring up fuzzing (AFL++/libfuzzer harness) and feed malformed input to find crash points, or run symbolic execution on input-handling functions to find out-of-bounds/exceptions. Boundary vulnerabilities the human eye can't see are often hit immediately by fuzzing.
**Q5**: Fuzzing doesn't crash either and static has no holes — this target looks vulnerability-free, walled off. Where to turn?
**A5**: Switch to the "non-memory-corruption" dimension: re-read the problem — it may be a logic vulnerability (privilege bypass, integer overflow causing logic confusion, race/UAF timing, command concatenation injection) rather than classic stack/heap overflow. Shift the perspective from "memory corruption" to "logic and state-machine flaws".
**Q6**: One line?
**A6**: Vulnerability location = enumerate input points × check every boundary and trust assumption; if classic memory holes can't be found, escalate to logic/race/integer flaws.

### Protection mechanisms determine exploitation technique
**Q1**: checksec spits out a pile of NX/PIE/Canary/RELRO — how do I set the exploitation route accordingly?
**A1**: Translate each into a constraint: NX → can't execute shellcode on the stack, need ROP/ret2libc; PIE → addresses randomized, need to leak the base first; Canary → stack overflow needs to leak/bypass the canary first; Full RELRO → can't modify the GOT, need another write target. The protection table is your roadmap.
**Q2**: All enabled (NX+PIE+Canary+Full RELRO), looks impenetrable — which to attack first?
**A2**: First solve "information leak" and obtain some address (stack/libc/PIE base). Without a leak everything else is empty talk. Find any primitive that echoes memory (format string, OOB read, uninitialized print).
**Q3**: No PIE (fixed program base) but other protections — what does that buy me?
**A3**: The program's own code/GOT/BSS addresses are fixed and can be used directly as a ROP gadget source, write target, or stable region for data. No PIE is a major breakthrough — prioritize fixed-address resources.
**Q4**: Partial RELRO, GOT writable — how to use it?
**A4**: GOT hijack: with an arbitrary write, change the GOT entry of a function about to be called to point at system/one_gadget. Partial RELRO is the classic precondition for GOT overwrite — prioritize it.
**Q5**: All protections on and no leak primitive found, completely deadlocked. Which orthogonal dimension do I turn to?
**A5**: Switch to "exploitation techniques that themselves bypass the need for a leak": e.g. ret2csu/ret2dlresolve (resolve symbols directly without a libc leak), stack migration to a known fixed region, or partial overwrite (change only the low bytes of an address to bypass randomized high bits). With no leak, partial overwrite and dlresolve are the classic breakouts.
**Q6**: Reusable?
**A6**: Treat each checksec item as a "prohibition rule"; exploitation is "finding a legal path under all the rules"; when all are on, seize a leak first, and if you can't, use leak-free techniques (dlresolve/partial overwrite).
### Leaking an address to defeat ASLR/PIE
**Q1**: There's PIE/ASLR, and I need an address — where do I find a leak?
**A1**: Common leak sources: format string bugs (%p directly dumps leftover libc/stack/PIE addresses on the stack), out-of-bounds read echo, UAF reading pointers inside freed chunks, printing uninitialized variables. First scan for any input that can "echo memory back".
**Q2**: The format string can leak, but I don't know which base the dumped address belongs to — how do I map it?
**A2**: Use the offset method: within the same run, subtract the known symbol offset corresponding to a given %p value from that value = base. Judge which kind of address it is by range (stack addresses are high, libc is in the mmap region, PIE is near the program base), and run it several times to see which bits are random and which are fixed in order to classify.
**Q3**: What leaks out is some function address inside libc — how do I compute the libc base and then get system?
**A3**: libc base = leaked value − the offset of that symbol in this libc version. The prerequisite is knowing the libc version (see the libc identification chain), then add the relative offsets of each symbol to derive system/bin_sh.
**Q4**: One interaction only lets me leak once and then the program exits — not enough, what do I do?
**A4**: Find a structure that "loops/allows multiple interactions" (a menu loop) and put the leak and the subsequent exploitation in different rounds; or leak as many %p as possible in one shot. If there's no loop, find a way to keep the program from exiting (partially overwrite the return address back to main and start over).
**Q5**: There's simply no leak primitive at all — a hard ASLR wall — where do I turn?
**A5**: Turn to "leak-free ASLR bypass": partial overwrite (overwrite only the low 1-2 bytes of an address, the high random bits stay unchanged, brute-force the low random part, probability is acceptable), ret2dlresolve (needs no libc address), or brute force (fork-type services have unchanged ASLR, so you can guess). A fork server is a natural weakness of ASLR.
**Q6**: Key criterion?
**A6**: Fork server with identical ASLR every time → brute force/partial; non-fork and no leak → dlresolve or partial overwrite; with a leak → classify the address first, then compute the base.

### Not enough ROP gadgets
**Q1**: I need to build a ROP chain but the snippets ROPgadget finds can't assemble the primitive I want (e.g. no pop rdx) — what do I do?
**A1**: First widen the search surface: search the static binary/the whole libc, not just the main program; loosen the matching (if pop rdx; ret isn't found, look for pop rdx; pop rcx; ret or similar with acceptable side effects). Gadgets are usually plentiful in libc.
**Q2**: The target is NX + statically compiled, gadgets can only come from the program itself and it genuinely lacks the key snippet — what do I do?
**A2**: Use gadget composition: if there's nothing direct, use something like ret2csu, a "generic register loader" (the pop rbx/rbp/r12/r13/r14/r15 + call sequence in __libc_csu_init) to control multiple argument registers. csu is an oasis in a gadget desert.
**Q3**: I want to call system("/bin/sh") directly but can't find the "/bin/sh" string and can't write one — what do I do?
**A3**: Change the target: use read/gets to write "/bin/sh" into a writable segment (bss) and then reference its address; or use ret2libc with the ready-made "/bin/sh" in libc; or switch to an execve syscall and set up the arguments yourself. If the string isn't there, make one.
**Q4**: Gadgets are enough but there isn't enough stack space to hold the whole ROP chain — what do I do?
**A4**: Stack pivot: use a leave;ret / xchg rsp-type gadget to move rsp to a controllable region you can write to in bulk (bss) and unfold the full chain there. If space is short, move house.
**Q5**: No matter how I combine things I can't assemble a usable chain, the ROP path is walled off — which orthogonal dimension do I switch to?
**A5**: Switch to "non-ROP control-flow hijacking": ret2dlresolve (let the loader resolve system for you), GOT/hook overwrite, __malloc_hook/__free_hook (old libc), IO_FILE forgery (FSOP) to trigger a function pointer call, or SROP (use sigreturn to set all registers in one go). In a ROP desert, SROP/dlresolve are the classic dimension switches.
**Q6**: One sentence?
**A6**: The escalation ladder when gadgets are insufficient: widen the source → ret2csu composition → stack pivot for space → switch to non-ROP primitives like SROP/dlresolve/IO.

### Choosing a heap exploitation technique
**Q1**: Confirmed it's a heap bug (UAF/overflow/double free), and facing a pile of techniques (tcache/fastbin/unlink/...) — how do I choose?
**A1**: Look at three things first: the glibc version (determines whether tcache/security checks exist), the primitives you have (can you overflow a chunk header? can you UAF read/write? can you double free?), and the goal (arbitrary write? leak?). The technique is a function of "primitive × version", not a memorized routine.
**Q2**: Newer glibc (with tcache + safe-linking), the classic fastbin attack fails — what do I do?
**A2**: Prefer tcache: tcache poisoning (change next to point at the target) is simpler; safe-linking requires leaking the heap base first to compute the XOR mask. Get a heap leak first, then poison. The version determines whether you need to deal with safe-linking.
**Q3**: All I can do is double free — what can that get me?
**A3**: tcache double free (old versions with no key check form a cycle directly) → allocate to an arbitrary address; newer versions have a tcache key check that must be bypassed first (misaligned free / overwrite the key). The value of double free = one arbitrary-address allocation.
**Q4**: I need a libc leak — how do I get one from the heap?
**A4**: Get a chunk into the unsorted bin (large enough not to go into tcache); its fd/bk will point into main_arena (inside libc), and UAF/OOB reading it = libc leak. The unsorted bin is the classic wellspring for leaking libc from the heap.
**Q5**: Tried all the techniques, allocated to the target, but various glibc checks (size mismatch, bin integrity) block it — walled off, where do I turn?
**A5**: Turn to "targets not protected by these checks": e.g. tcache (fewest checks), __free_hook/__malloc_hook (old libc, writing a function pointer is a one-shot kill), or FSOP/IO_FILE exploitation (direct an arbitrary write into a forged _IO_FILE to trigger a vtable call). When bin integrity checks block the way, switch to hook/IO-type targets where "write one pointer and get a shell".
**Q6**: Key points for reuse?
**A6**: For heap exploitation, first pin down "glibc version + primitives in hand", and choose tcache/unsorted/fastbin accordingly; if security checks block you, turn to targets with weaker checks (tcache/hook/IO).

### libc version identification
**Q1**: The remote challenge doesn't give a libc, and I've leaked a few function addresses — how do I determine the libc version?
**A1**: Use the low 12 bits of the address (the in-page offset, unchanged by ASLR) to match against a libc database (libc.rip / libc-database): input 2-3 symbol names + leaked low bits, and the database reverse-looks-up the exact version. The low 12 bits are libc's "fingerprint".
**Q2**: Only one address leaked, and the match returns multiple candidate libcs — how do I narrow it down?
**A2**: Leak another different function to get a second constraint, or use the known relative offset difference (the distance between two symbols differs across versions) to eliminate. If one isn't enough, take one more for cross-validation.
**Q3**: Matched a version — how do I get the exact system/bin_sh offsets?
**A3**: Download the corresponding libc.so version, use it to compute the base and each symbol offset; get it working locally with the same libc before going remote. Be sure to reproduce locally "with the same libc as remote" — an offset off by a little means a crash.
**Q4**: The database can't find this libc (modified/distro-specific) — what do I do?
**A4**: Switch to "using what's on hand": many exploits don't need an exact version — use ret2dlresolve (no libc offsets needed), or leak more addresses and back-derive from linear relations, or find a way to obtain that libc from the challenge environment side (sometimes another interface can read files).
**Q5**: Can't get the libc at all and dlresolve doesn't apply either — walled off, where do I turn?
**A5**: Switch to "libc-independent exploitation": pure ROP using the program's own gadgets, direct syscalls (execve), SROP. Remove libc from the exploit chain entirely and eliminate the version dependency.
**Q6**: One sentence?
**A6**: libc identification relies on "leaking the low 12 bits and querying the database"; if it can't be found, take the libc-free route (dlresolve/pure syscall/SROP) to bypass the version dependency.

### seccomp sandbox bypass (execve banned, ORW only)
**Q1**: After getshell I find execve is banned (seccomp) — how do I first scope out the rules?
**A1**: Run it once with seccomp-tools dump to see which syscalls it allows/denies. Typically it bans execve/execveat and only allows open/read/write → the intent is to force you to ORW the flag instead of popping a shell. See the whitelist clearly before deciding strategy.
**Q2**: Confirmed ORW only — how do I change the exploit chain?
**A2**: Change the goal from "getshell" to "open(flag) + read into memory + write to stdout". Lay out the arguments for these three syscalls in the ROP/shellcode and call them in order. The technique is unchanged, just swap the syscall for the orw trio.
**Q3**: open is banned too, only openat or even less is given — what do I do?
**A3**: Use equivalent syscalls: openat for open, sendfile/pread for read+write, or even mmap the file and read it directly. Any combination in the whitelist that "gets the file contents out" works — don't fixate on the open/read/write trio.
**Q4**: Even file-reading syscalls are almost all banned, ORW won't work — where do I turn?
**A4**: Switch to "exfiltration without file reads": if write/socket is allowed, you may use a side channel (leak the flag byte by byte via whether it crashes/delays), or use allowed syscalls to do brute-force comparison. If ORW is dead, go to a side channel and brute-force byte by byte.
**Q5**: seccomp is the "ban a certain architecture's syscalls" type (e.g. only bans x86_64 but not the x32 ABI) — does that count as a bug?
**A5**: Yes, and it's a classic bypass point: if the filter doesn't check arch or misses the x32 ABI (syscall number +0x40000000), you can use the other ABI to call the banned execve. Checking whether the seccomp rules are arch-complete is a standard breakthrough.
**Q6**: Reuse?
**A6**: seccomp bypass ladder: dump the rules → ORW trio → swap in equivalent syscalls → side-channel byte by byte → find arch/ABI filter flaws and use another ABI to call the banned call.

### Works locally but not remotely
**Q1**: The exploit getshells reliably locally, but crashes/hangs remotely — what do I suspect first?
**A1**: Prime suspect: libc mismatch (remote isn't using your local copy). Next: environment variable/stack alignment differences, buffers behaving differently due to tty differences, address space layout differences. First pin down libc consistency.
**Q2**: How do I verify whether it's a libc difference?
**A2**: Use the remotely leaked address to reverse-look-up the version (libc identification chain) and compare with what you're using locally; if different, switch to the same libc as remote and recompute all offsets. An offset off by a little crashes the whole chain.
**Q3**: libc is consistent but it still doesn't work — what do I check next?
**A3**: Stack alignment: some libc's system/movaps require 16-byte alignment, and remote crashes at movaps. Countermeasure: add a ret before the return chain for alignment. This is a high-frequency cause of "passes locally, crashes remotely".
**Q4**: Interaction timing issues (remote recv doesn't get everything, sends too fast) — how do I troubleshoot?
**A4**: Synchronize pwntools' recvuntil/sendlineafter with strict anchors, don't gamble on sleep timing; confirm each step receives the expected echo before sending the next. Remote latency is high, so timing must rely on anchors rather than fixed waits.
**Q5**: All known differences are ruled out and it still won't work — completely stuck, where do I turn?
**A5**: Switch to restructuring the exploit to "reduce environment sensitivity": use more robust techniques — libc-free (dlresolve/syscall) to reduce version dependency, replace one_gadget with a hand-rolled execve, add leak redundancy. Refactoring the exploit from "precisely environment-dependent" to "environment-agnostic" is the fundamental fix for remote failures.
**Q6**: One sentence?
**A6**: Works locally but not remotely — troubleshooting order: libc version → stack alignment → interaction timing → environment sensitivity; the root cure is to refactor the exploit to be environment-agnostic.
### one_gadget constraints not satisfied
**Q1**: Want to one-shot it with one_gadget, but execution reaches there and doesn't get a shell — why?
**A1**: one_gadget has preconditions (e.g. [rsp+0x30]==NULL or some register being 0). If the current context doesn't satisfy the constraints, it crashes instead of getting a shell. First use one_gadget to look at each candidate's constraints.
**Q2**: There are multiple one_gadgets — how do I pick one that can be satisfied?
**A2**: At the trigger point, use a debugger to inspect the current register/stack state, and against each gadget's constraints pick one that is exactly satisfied. Different trigger paths satisfy different gadgets; switching the call site may make the constraints favorable.
**Q3**: None of the one_gadget constraints can be satisfied — what now?
**A3**: Find a way to "manufacture a scene where the constraints are satisfied": if a constraint requires some register to be 0 / some stack slot to be NULL, first use ROP to set up that register/stack, then jump to the one_gadget. If the constraints aren't satisfied, satisfy them yourself first.
**Q4**: Setting up constraints is too troublesome or there isn't enough space — give up on one_gadget and switch to what?
**A4**: Switch to the "honest ret2system": pop rdi = "/bin/sh" yourself; ret; system. A few more gadgets but no hidden constraints — stable. one_gadget is a shortcut, not the only path; when constraints are hard to satisfy, take the stable three-step system.
**Q5**: The target has system/execve disabled (seccomp), so both one_gadget and system are meaningless — switch to which orthogonal dimension?
**A5**: Switch to an ORW/syscall chain (see the seccomp chain): since you can't spawn a shell, change the goal to directly syscall-read the flag. "Spawn a shell" primitives like one_gadget entirely lose meaning — switch to setting up syscall arguments.
**Q6**: Reuse?
**A6**: one_gadget fails → first check constraints → switch candidates → actively set up to satisfy constraints → fall back to ret2system → if exec is disabled, switch entirely to ORW. When the shortcut doesn't work, take the stable path.

### Pivoting to IO_FILE / FSOP exploitation
**Q1**: Heap exploitation reached arbitrary write, but __malloc_hook/__free_hook are gone in the new libc — what now?
**A1**: Pivot to IO_FILE exploitation: the new glibc removed the hooks, and the mainstream pivots to forging an _IO_FILE structure + vtable. The goal is to hijack the vtable function pointer call to your address when it's triggered at exit/fflush/fread etc. The hooks are gone — FSOP takes over.
**Q2**: What is the core attack surface of FSOP?
**A2**: The FILE structures on the _IO_list_all chain + their vtables. Forge a fake FILE, make its vtable point to controllable memory, and on IO flush trigger a virtual call like _IO_overflow to your target (system or a chain). One arbitrary pointer write leverages the entire IO call.
**Q3**: The new libc has a vtable check (_IO_vtable_check restricts the vtable to a legal range), and the forged vtable crashes — what now?
**A3**: Use a "leverageable vtable" within the legal range: e.g. entries in the _IO_str_jumps / _IO_wstr family that can indirectly call a controllable function pointer (House-of-series ideas like apple/emma), bypassing the vtable range check. The check only restricts the range, not the specifics — pick something within the range you can leverage.
**Q4**: I don't even have a moment to trigger an IO flush (the program doesn't exit normally / doesn't fflush) — what now?
**A4**: Trigger it actively: many exploits rely on hijacking exit → __run_exit_handlers → fflush walking the FILE chain; or overwrite the stdout structure to trigger on the next printf/puts. Find any mandatory IO/exit path as the trigger.
**Q5**: The whole IO exploitation path is too complex with too many checks and I can't pull it off — fall back to what?
**A5**: Fall back to assessing "is there a simpler primitive being ignored": e.g. can you directly overwrite the GOT (if not Full RELRO), can you stack-pivot to ROP, can you overwrite a function pointer in __exit_funcs (involves pointer guard, needs handling). IO is an advanced technique — confirm there's no cheaper path before going there.
**Q6**: One sentence?
**A6**: New libc has no hooks → pivot to FSOP; hit a vtable check → use leverageable jumps within the legal range; missing a trigger moment → hijack exit/stdout. If it gets too complex and you're stuck, first go back and look for a simpler primitive.

### Locating the format string offset
**Q1**: Confirmed a printf(user) format string bug — what's the first step to determine "which argument position my input is at"?
**A1**: Send `AAAA%p%p%p...` or `%1$p%2$p...`, and see which %N$p prints back 0x41414141 ('AAAA') — that N is the offset of your controllable input. This is the coordinate origin for all format string exploitation.
**Q2**: After finding the offset, how do I get a leak first?
**A2**: Use %N$p to hit different positions: the stack often retains libc return addresses, __libc_start_main, canary, stack addresses. Scan position by position and classify libc/stack/PIE/canary, and leak all the addresses you need first.
**Q3**: I want an arbitrary write (%n), but can only format once — how do I plan it?
**A3**: Leaking and writing in one shot isn't realistic; usually you rely on the program looping back into printf multiple times. If there's only one shot: prioritize using it for the most critical hit (e.g. overwrite the low bytes of a return address / overwrite a GOT entry); with multiple shots, leak on the first and write afterwards.
**Q4**: Using %n to write a large value requires outputting a huge number of characters, too slow or truncated — what now?
**A4**: Write byte by byte: use %hhn (single byte)/%hn (double byte) to split the target value by bytes, each time only outputting up to the needed low digits, using $ to address different byte addresses. Split a large number into several small writes.
**Q5**: The target environment disables %n (FORTIFY / _FORTIFY_SOURCE blocks %n) so you can't write — pivot to what?
**A5**: Pivot to "read-only exploitation + a different write primitive": the format string can still go all-in on leaking (%p/%s arbitrary read), and hand the "write" job to another bug (stack overflow/heap); or feed the leaked info into another exploit chain. If %n is disabled, it degrades to a powerful arbitrary read, with the write coming from elsewhere.
**Q6**: Reuse?
**A6**: Format string: first determine the offset (%N$p prints AAAA) → scan the stack for leaks → %hhn byte-wise arbitrary write → if %n is disabled, treat it as a pure arbitrary reader to pair with other bugs.

### Using hook/frida instrumentation to locate key functions
**Q1**: In a large binary I can't find "the function that processes my input", and static cross-references are too many — how do I locate it quickly with dynamic analysis?
**A1**: Input a unique magic value (e.g. "ZZZZ1234"), use frida/DBI to hook common processing functions (strcmp/memcmp/read callbacks) or full trace, and see whose arguments contain your magic. The data flow will lead you to the key function.
**Q2**: I don't know which function to hook, and can't hook everything — how do I narrow the scope?
**A2**: First hook the boundary (the moment read/recv gets the input), and trace down the call stack from there; or use frida-trace to batch-instrument a set of candidate functions and see what hits. Following the flow downstream from the "input entry" is the most economical.
**Q3**: The key comparison uses a custom function, not strcmp, and hooking the standard library doesn't hit — what now?
**A3**: Change strategy: memory breakpoints/write monitoring — your input lands in some buffer, so monitor who reads that buffer; or trace all instructions to find those "referencing your input address". When a custom function can't be hooked by name, watch the data address rather than the function name.
**Q4**: The target has anti-frida/anti-hook detection (detecting gum traces/inline hook trampolines), and instrumentation crashes — what now?
**A4**: Switch to a stealthier DBI (QBDI/Pin, which don't inline-patch the target's memory) or ptrace-level hardware breakpoint observation; or first defeat the anti-hook detection (see the anti-hook chain). The counter to frida detection is to switch to instrumentation that leaves no frida traces.
**Q5**: All instrumentation is detected/blocked and the dynamic-location path is dead — pivot to what?
**A5**: Pivot to "static data flow + symbolic execution": statically track from the input buffer's address which functions it's passed to (taint analysis), or use angr to start symbolic exploration from the input and let the solver lead you to the processing logic. When dynamic is blocked, use static taint/symbolic to compensate.
**Q6**: One sentence?
**A6**: Locating key functions: magic value + boundary hook following the flow downstream is the fastest path; for custom comparisons watch the data address; if anti-hook blocks you, switch to stealthy DBI or pivot to static taint/symbolic execution.

### Anti-hook / integrity self-check detection
**Q1**: I inline-hooked a target function, but the program detects it and crashes/takes fake logic — how did it find out?
**A1**: Inline hooking changes the function's leading bytes to a jmp; common target checks: verifying the first few bytes of key functions, or checking whether the function address points to the expected module. It's looking for traces of "code being modified". First confirm whether it checks byte integrity or address origin.
**Q2**: Confirmed it's a "function header byte check" — how do I bypass it?
**A2**: Switch to a hook that doesn't change bytes: hardware breakpoints (no memory modification), or DBI (QBDI/Pin instruments on a copy, leaving the original memory untouched), so the code bytes stay intact and pass the check. If byte modification is checked, use byte-preserving observation.
**Q3**: It detects "the call comes from an illegal module / frida-agent is present" — what now?
**A3**: Hide injection traces: change frida's default characteristics (port/module name/thread name), or use a scheme with no separate agent module (inject into the target's existing memory). If it detects the injection source, erase the identifiable traces of injection.
**Q4**: It periodically CRC self-checks the whole code segment, so any patch is found — what now?
**A4**: Two paths: locate and neutralize the check function itself (make it always return correct) — but that's also a patch, possibly a self-check nesting doll; or don't patch at all, use emulation/hardware breakpoints for pure observation. With nested checks, prefer "zero-modification observation".
**Q5**: Anti-hook + self-check + anti-debug are all combined, walls everywhere, blocked overall — pivot to which orthogonal dimension?
**A5**: Pivot to the "fully offline static/emulation" dimension: move the target into a full unicorn/qiling emulation environment where you control the entire CPU and memory view. All its "detect being observed" means (checks/anti-debug/anti-hook) fail before you, the omniscient host — because you're not instrumenting inside it, you're playing its world from outside.
**Q6**: One strategic sentence?
**A6**: All "anti-observation" techniques assume "the observer leaves traces inside the observed's process/machine"; escalating to full emulation (you are its CPU) is the root-and-branch general solution, at the cost of building the emulation environment.

### Anti-VM / anti-sandbox detection
**Q1**: The sample does nothing in my analysis VM and just exits — suspecting anti-VM, what do I check first?
**A1**: Check common VM fingerprint detection: CPUID hypervisor bit, VMware/VBox strings in the registry/devices, MAC prefixes, specific driver/process names, small disk size/memory, rdtsc timing anomalies. Use strace/API monitor to see what it reads to judge the environment.
**Q2**: Confirmed it checks CPUID/registry fingerprints — how do I make it think it's a real machine?
**A2**: Disguise each item: patch out the CPUID hypervisor detection branch, change the VM-characteristic registry keys/device names, change the MAC, enlarge disk and memory. Or just patch out the "exit if VM detected" decision jump — one cut.
**Q3**: Too many detection points and I don't want to disguise each — the most economical approach?
**A3**: Don't disguise the environment, disguise the "conclusion": locate the single boolean decision/final jump that all detections converge to ("is it in a VM") and patch only that point to always judge "real machine". Grabbing the master switch beats turning every faucet.
**Q4**: It detects "sandbox behavioral traits" (e.g. no user interaction, mouse not moving, runtime too short) — what now?
**A4**: Supply human traces: simulate mouse movement/clicks, give the machine history files/browsing records, extend runtime past the detection window (patch out sleep or fast-forward time). Behavioral detection needs behavioral supplementation, not fingerprints.
**Q5**: The anti-VM means are unknown, the disguise is incomplete, and the sample just won't trigger real logic — blocked, pivot to what?
**A5**: Pivot to "physical machine/bare-metal analysis" or "full emulation": either run on a physical machine (with restore card/snapshot) to eliminate VM fingerprints; or conversely use qiling/unicorn full emulation — you control every return value of CPUID/registry/time, so it sees whatever you want. If the disguise isn't clean, switch to a base where you fully control the return values.
**Q6**: One sentence?
**A6**: Anti-VM break: disguise fingerprints / patch the master decision / supply behavioral traces — pick one of three; if none work, go to a physical machine or full emulation, a base where "environment return values are fully controllable".

### Indirect jump / dispatcher recovery (non-flattening)
**Q1**: Lots of jmp rax / call [rax] indirect jumps in the disassembly, IDA can't follow the targets, and the CFG breaks into fragments — what now?
**A1**: Indirect jump targets are computed at runtime. First look at the register's source: is it a jump table (switch), a function pointer array, or a virtual call? For statically solvable ones (jump table base + index range), complete the CFG by hand/script.
**Q2**: It's a jump table but IDA didn't recognize the bounds — how do I fill it in?
**A2**: Find the table base (the lea/mov before the indirect jump) and the index upper bound (the preceding cmp/jae bounds check), compute the number of entries from that, manually define it as an offset array and have IDA establish references to each case. The CFG is then connected.
**Q3**: It's a C++ virtual call and I can't follow the concrete implementation — what now?
**A3**: Find the object's vtable: locate the object construction (where the vtable pointer is assigned); the vtable holds the addresses of the virtual functions. Or dynamically break at call [rax] and see which concrete function rax points to. Virtual calls recover the type via the vtable.
**Q4**: The indirect target depends on runtime data (e.g. an address loaded from a file/network), purely static is unsolvable — what now?
**A4**: Go dynamic: break at the indirect jump and record each actual jump target (trace indirect branches), then backfill the observed runtime edge relations into the static CFG. For indirect edges static can't solve, use trace to observe the actual values.
**A5**: The indirect jumps are deliberately obfuscated (each target goes through complex computation), hard to recover both dynamically and statically — blocked, pivot to what?
**A5**: Pivot to "goal-oriented, not full CFG": you probably only care about one specific path. Use concolic to concretely execute along the input you want, recording only that one actually-taken indirect jump sequence, yielding "the real control flow of this run" without recovering the whole graph.
**Q6**: Reuse?
**A6**: Indirect jumps: first classify (jump table/function pointer/virtual call) and fill in statically where possible → if it depends on runtime data, trace the actual targets → if deliberately obfuscated, use concolic to take only the target path.
### Deobfuscation Tool Selection: Symbolic Execution vs Manual vs Compiler Optimization
**Q1**: For a chunk of obfuscated code, should I throw angr symbolic execution at it, analyze it manually, or simplify it with a compiler/optimizer? How do I decide?
**A1**: Look at scale and goal: small chunk + solve for input → symbolic execution is fastest; structural obfuscation (flattening/junk instructions) with mature scripts → use deobf tools (miasm/binary lifter + optimization passes); need to fully understand the logic and the volume isn't large → manual. Don't use a cannon to kill a mosquito, and don't hand-pick through a mountain of code.
**Q2**: I'm using angr but hit path explosion / ran out of memory, how do I save it?
**A2**: Constrain exploration: set precise find/avoid targets, use concolic (concrete-input-guided) instead of full symbolic, hook out complex library functions with SimProcedure stubs, narrow the range of symbolic variables. Symbolic execution is useless without controlling explosion — prune first.
**Q3**: The obfuscation is "expression bloat" (MBA, writing a+b as a pile of bit operations), which tool do I pick?
**A3**: Use a dedicated MBA simplifier (SMT-based expression simplification, arybo/msynth-style) or IR optimization (lift the code to IR and run constant folding/arithmetic simplification). MBA is mathematical-identity bloat, so use algebraic simplification rather than brute reading.
**Q4**: Off-the-shelf tools don't fit this heavily modified obfuscation, and modifying the tools is costly, what do I do?
**A4**: Fall back to "trace + differential": don't restore the code, feed lots of inputs and collect input-output pairs, use program synthesis/regression fitting to guess the equivalent function; or do taint tracking on key variables to understand only the part you care about. When tools don't fit, retreat to black-box behavioral modeling.
**Q5**: All automation fails, manual is too big, the project is dragging to death, which orthogonal dimension do I switch to?
**A5**: Switch to "redefining the problem's scale": step back and ask "what do I actually need" — often you don't need to deobfuscate the whole function, just a certain check result / a certain key / a certain path. Cut the big problem into "solve only this one concrete sub-problem" and get it with the minimal means (single-point hook to read one value), bypassing whole-function deobfuscation.
**Q6**: One sentence?
**A6**: Tool selection = scale × goal: small solving use symbolic execution, structural obfuscation use deobf passes, MBA use algebraic simplification; if none work, shrink the problem to a single-point black box.

### Communication Binaries: Protocol / Encrypted Traffic Reversing
**Q1**: The target is a client, I need to reverse its private protocol with the server, where do I start?
**A1**: Capture packets first to see the shape (plaintext? TLV? encrypted?). If plaintext, directly compare the captures against the packing functions in the code; if encrypted, focus on finding the plaintext touchpoints "before encryption / after decryption" — the layer above the network functions (send/recv) is often the plaintext. Captures determine the shape, code determines the structure.
**Q2**: The traffic is TLS-encrypted, captures are all ciphertext, how do I get the plaintext?
**A2**: Bypass at the TLS layer: hook SSL_write/SSL_read (the moment plaintext enters/exits the TLS library), or use SSLKEYLOGFILE/frida hook to grab the session key and feed it to Wireshark for decryption. Don't reverse TLS — intercept the plaintext before it enters the TLS library.
**Q3**: It implements its own application-layer encryption (a private encryption layer nested inside TLS), and the SSL hook still yields ciphertext, what now?
**A3**: Go up one more layer: locate the application-layer encrypt/decrypt functions (usually adjacent to the business logic) and hook their plaintext side. Peel the "encryption onion" layer by layer, setting a breakpoint at "the plaintext end of the encryption function" each time.
**Q4**: It has certificate pinning, so MITM can't capture packets, what do I do?
**A4**: Bypass pinning: hook the certificate-verification function to always pass (common frida unpinning scripts), or directly hook SSL_read/write to read plaintext without capturing packets. Pinning blocks MITM; hooking the application-layer plaintext is unaffected by it.
**Q5**: The encryption function is heavily obfuscated / inside VM protection, can't hook it and can't reverse it, walled off, where do I turn?
**A5**: Turn to "extracting the function as an oracle": run the encrypt/decrypt function together with its initialization standalone using unicorn/qiling — you feed plaintext and it spits ciphertext, feed ciphertext and it spits plaintext; you can craft/decode arbitrary messages without understanding the algorithm at all. Obfuscation can't protect a reversible function you can call standalone.
**Q6**: One sentence?
**A6**: Protocol reversing: captures determine shape → hook layer by layer at "the plaintext side of the encryption function" → for pinning, unpin or read the plaintext side directly → if you can't reverse it, extract the encrypt/decrypt functions and call them as an oracle.

### Quickly Locating Key Logic in Large Binaries
**Q1**: Facing a tens-of-MB program and caring about only one specific feature, how do I avoid getting lost and locate it fast?
**A1**: Reverse-lookup from "anchor strings/behavior": error strings, menu text, logs, API calls related to that feature (e.g. check open if it involves files, connect if it involves network), cross-reference the anchors straight to the relevant code. Don't read sequentially from main — reverse-lookup from the target's characteristics.
**Q2**: No usable string anchors (encrypted / no prompts), how do I find the entry point?
**A2**: From behavioral differential: run once with the feature and once without, use trace diffing (coverage diff, e.g. lighthouse/drcov) to highlight the code blocks "executed only when doing that feature", directly circling the relevant functions. Differential coverage is the magic tool for anchorless locating.
**Q3**: I located a function but it calls hundreds of sub-functions, how do I judge which are worth digging into?
**A3**: Sort by "proximity to target data/syscalls": sub-functions that directly operate on the buffer you care about or directly issue the target syscall come first; pure utility functions (memcpy/logging) skip for now. Follow the data flow, not the call count.
**Q4**: Cross-references/diffing done but still can't untangle the huge call relationships, what now?
**A4**: Bring in visualization + dynamic call graphs: proximity view / call graph to focus on the target function's upstream and downstream; or frida-trace to record the real call sequence at runtime and see how it actually walks step by step to the target. When the static graph is too big, prune with the real runtime path.
**Q5**: The target feature's trigger conditions are strict (only reached with specific input/state), dynamic runs can't reach that segment at all, walled off, where do I turn?
**A5**: Turn to "symbolic execution reverse reachability": set the target code address as find, use angr from the entry to reverse-solve "what input gets here", which both locates the trigger condition and finds the path; or manually backtrack predecessor conditions along the CFG from the target block. If you can't run to it, let the solver compute how to reach it.
**Q6**: One sentence?
**A6**: Locating in large binaries: anchor-string reverse-lookup → no anchors use coverage diffing → filter sub-functions along the data flow → if unreachable, symbolic execution reverse-solves the reachability condition.

### Stop-Loss Decision: "Keep Digging vs Switch Target/Technique"
**Q1**: I've invested a long time at one point (a function/a vuln/a bypass) with no progress, how do I judge whether to stop-loss?
**A1**: Set "progress signal" checkpoints: every so often ask "what concrete fact do I know now that I didn't before?" If several rounds in a row are just "ruled out another hypothesis" with no positive information gain, that's the stop-loss signal. Feeling like you're going in circles = time to switch.
**Q2**: If switching, switch technique first (same target) or switch target (same task)?
**A2**: Prefer "same target, orthogonal technique" (stuck on static switch to dynamic, stuck on dynamic switch to symbolic execution) — low cost and reusable experience; only after exhausting techniques consider switching target/attack surface. Switch dimensions horizontally first, then switch the target vertically.
**Q3**: How do I avoid the other extreme of "switching back and forth, dabbling shallowly in each"?
**A3**: Give each technique a "minimum verification goal" (one clear decidable question) and a time box; if not answered within the box, switch, if answered, keep digging. Bounded persistence — not mindless grinding nor running at the first touch.
**Q4**: Switched through several dimensions and all stuck, suspecting the direction is fundamentally wrong, how do I recalibrate?
**A4**: Go back and re-read "the prompt/intel": re-examine all the clues the target gives (filename, hints, exposed interfaces, protection config) — often you're dead-stuck because you ignored an explicitly stated direction. When you're stuck to the point of doubting life, the answer is often in the problem statement you didn't fully read.
**Q5**: Confirmed the direction is right but all known techniques are walled off, where do I turn last?
**A5**: Turn to "lowering the target granularity + combining primitives": break "take it in one step" into "first get a half-finished capability" (one arbitrary read, one leak, one incomplete write), and combine multiple weak primitives into a strong exploit. When everything is walled off, stitching weak primitives is often the only way out — red team's job is to weld the fragments into a chain.
**Q6**: Stop-loss mantra?
**A6**: Use "positive information gain" as the progress criterion; first switch orthogonal techniques horizontally (with time boxes) → then re-read the problem statement to recalibrate direction → finally break the big goal into a combination of weak primitives. If no progress, switch; switch with bounds.
