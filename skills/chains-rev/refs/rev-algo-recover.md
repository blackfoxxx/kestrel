# Reverse Engineering PWN · Approaches to Algorithm/Crypto Recovery

### First step with a binary: measure entropy, check the loader, don't rush into decompilation
**Q1**: You have an unfamiliar ELF/PE and don't know whether it's plaintext logic or packed/encrypted — what's the first decision?
**A1**: Don't throw it into a decompiler yet. Do zero-cost reconnaissance first: `file`/`strings`/`binwalk`, then measure entropy separately for the whole file and for `.text`. Entropy close to 8 with a tiny entry section = packed or self-extracting; medium entropy with lots of readable strings = plaintext logic, go straight to static analysis. The criterion is the "entropy gradient": a packer's signature is "small unpacking stub + high-entropy large blob".
**Q2**: Entropy is very high, but `strings` still shows plenty of library function names — contradiction?
**A2**: It means only the data section/resources are encrypted, and the code section isn't packed. For this kind of target the algorithm logic is usually in the plaintext code, and only constant tables are encrypted (S-box, keys, flag ciphertext). Prioritize decompiling the code, mark the high-entropy blob as "data to be decrypted", and don't waste time unpacking.
**Q3**: Confirmed it's packed — unpack it yourself or grind through it?
**A3**: First check for known packers (UPX/themida/vmprotect signature section names, try `upx -d`). If a known packer has ready-made tools, don't do it by hand. Criterion: time spent unpacking shouldn't exceed 20% of the total budget.
**Q4**: The unpacking path is blocked (anti-debug + polymorphic packer, can't get a clean dump) — what then?
**A4**: Switch to an orthogonal dimension — don't unpack, grab it at runtime instead. The packer ultimately has to decrypt the plaintext code into memory to execute it; use an OEP breakpoint / memory breakpoint to dump at the instant decompression finishes, or directly hook key APIs (crypto/compare functions) to grab plaintext intermediate values, bypassing the dead end of statically recovering the algorithm.
**Q5**: Even dynamic analysis is stuck on anti-debugging?
**A5**: Switch another layer: use a traceless dynamic approach — use QEMU/Unicorn for full-system or function-level emulation, or use DBI (Frida/Pin) to hook at the ring3 layer, avoiding debugger-targeted detection. Anti-debugging usually detects `ptrace`/debug ports, and emulation doesn't trigger those.

### Identifying crypto algorithms: recognize "magic constants" first, then structure
**Q1**: You reverse into a loop that looks like encryption — how do you quickly tell which standard algorithm it is?
**A1**: Scan for magic constants first. Seeing `0x67452301`/`0xefcdab89` = MD5/SHA1 initialization vector; `0x6a09e667` = SHA256; `0x9e3779b9` = TEA/XXTEA delta; AES has fixed S-box/T-box. Use findcrypt/yara rules to blast through it — constants are an algorithm's ID card.
**Q2**: No obvious constants, but the structure looks like a block cipher?
**A2**: Look at the round structure. 16 rounds + left/right half swap each round = Feistel (DES/TEA family); 10/12/14 rounds + byte substitution + row shift + column mixing = AES; lots of modular addition, rotate, XOR mixing = ARX structure (ChaCha/Salsa/RC5). Counting rounds and watching half-block swaps is the fastest criterion.
**Q3**: The constants were changed (modified algorithm) — what then?
**A3**: Focus on the invariant skeleton: modifications usually only change the S-box, IV, round count, delta, but the overall data flow stays the same. First annotate according to the standard algorithm framework, then diff out the changes point by point. The criterion is "structural conservation": changing constants is easy, changing the data-flow structure is costly, so attackers generally don't touch it.
**Q4**: The algorithm-identification path is completely dead (purely custom obfuscated algorithm, doesn't correspond to any standard) — what then?
**A4**: Give up "identification" and switch to "black-box modeling". Never mind what algorithm it is — treat the encryption function as a black box: fix the key, vary the plaintext, observe the ciphertext relationship, test avalanche effect, whether it's a stream cipher (byte-independent), whether it's commutative. If you find "ciphertext byte i depends only on plaintext byte i" = byte-wise mapping, just build a mapping table and brute-force it, no need to understand the algorithm at all.
**Q5**: Black-box testing reveals diffusion (changing one byte changes everything)?
**A5**: Move to algebraic/symbolic analysis: use angr/symbolic execution to symbolize the encryption function, or for reversible algorithms directly find the inverse function. For custom algorithms that have diffusion but are reversible, symbolic execution can often invert them automatically.

### CTF reversing: finding the check function is the real starting point
**Q1**: A crackme takes a flag and judges right/wrong, decompiles to thousands of lines — where do you cut in?
**A1**: Don't read `main` sequentially. Reverse by finding anchors: cross-reference strings like "Correct"/"Wrong"/"success", or find where `puts`/`printf` outputs the success message, and trace back to the decision branch. Upstream of the decision branch is the check logic. Criterion: reasoning backward from the "result" is an order of magnitude faster than forward from the "entry".
**Q2**: The strings are encrypted and you can't find "Correct"?
**A2**: Switch anchors: look for `strcmp`/`memcmp`/custom compare functions, or find the program's exit-code fork (`exit(0)` vs `exit(1)`). One of the compare function's two arguments is the transformed user input, the other is the target value — the target value is often the key to solving it.
**Q3**: You found the check but it's a big pile of constraints (each bit tied to the others)?
**A3**: Don't compute by hand. This is a classic SMT scenario: use z3/angr to translate each constraint into an equation and let the solver solve it. Criterion: constraints are "deterministic reversible operations + final equality comparison" → definitely symbolically solvable.
**Q4**: angr symbolic execution state explosion / won't finish?
**A4**: Switch to a "reduce the load" strategy: ① use `hook` to skip expensive library functions (like printf, sleep); ② manually extract the pure check function and feed it to z3 alone, don't let angr run the whole program; ③ add bounds to constraints (flag printable chars 0x20-0x7e) for pruning. If still no good, switch to dynamic patch brute-forcing.
**Q5**: The symbolic execution path is completely blocked (the check contains hashing/irreversible operations)?
**A5**: Change dimension — irreversible means no solving, only brute force or bypass. If each byte is hashed independently then compared, brute-force byte by byte (256 tries/byte); if the whole thing is hashed irreversibly, look for information leaks (length, partial plaintext hints), or switch to attacking implementation flaws (see "give up on the algorithm, attack the implementation").

### Combining static and dynamic: when static gets stuck, go dynamic to confirm
**Q1**: Statically looking at a transform function, the logic is so convoluted you can't tell what it actually computes — what then?
**A1**: Don't grind on static. Go dynamic to verify: set a breakpoint, feed known input, directly read registers/memory to see the input-output relationship. When a function won't reverse cleanly, "feed known values and observe results" is far faster than reading assembly instruction by instruction. Criterion: a pure transform function is about the I/O mapping, not the process.
**Q2**: The function has global state/side effects, and a single breakpoint doesn't show the whole picture?
**A2**: Use tracing: Frida/DBI records each call's arguments and return values, or use `ltrace`/custom hooks to print. The I/O sequence across multiple calls can expose state-machine behavior (like a stream cipher's keystream progression).
**Q3**: The target is anti-debugging and exits as soon as you set a breakpoint?
**A3**: Switch to countermeasures: first locate the anti-debug points (`ptrace(PTRACE_TRACEME)`, reading TracerPid from `/proc/self/status`, timing-difference detection), patch them out or hide with plugins (ScyllaHide-like). Criterion: anti-debugging is mostly "one-shot checks", patching the check's return value is the least effort.
**Q4**: Too much anti-debugging, can't patch it all (multiple sites + self-checksumming)?
**A4**: Change the execution environment: use Unicorn/QEMU to emulate the target function, just initialize the needed memory segments and registers, and run that algorithm snippet alone. An emulator isn't a real debugger, doesn't trigger ptrace detection, and lets you read intermediate state freely.
**Q5**: The function depends on too much external environment to extract and emulate alone?
**A5**: Switch again: use full-system emulation (run the whole process in QEMU user mode) + hook at the emulation layer — you get the complete environment and traceless observation, the fallback when you can't extract the function.

### PWN: check protections first, then define the attack surface
**Q1**: You get a PWN challenge binary — what's the first decision?
**A1**: `checksec` to check protections: the NX/Canary/PIE/RELRO quartet. The protection combination directly determines the approach: no NX → shellcode; NX but no PIE → ret2libc/ROP with fixed addresses; all on → need a leak + fine-grained ROP. Criterion: protections determine the attack "budget", calculate it before acting.
**Q2**: All protections on — where do you look for a breakthrough?
**A2**: Look for vulnerability primitives, not "addresses". First locate controllable points: stack overflow? heap UAF/overflow? format string? Format string is the all-protections-on panacea — it can both leak (bypass PIE/Canary) and arbitrary write. Criterion: with all protections on, prioritize vulnerabilities with the dual primitives of "info leak + arbitrary write".
**Q3**: Only one overflow, no leak means, PIE on and you don't know the base?
**A3**: Look for partial overwrite: under PIE the low 12 bits are fixed, so you can overwrite only the low byte of the return address for a local jump (one gadget / key branch). Or find the program's own puts/write to do one leak, then a second round. Criterion: with no leak, use the invariant "in-page offset is unchanged".
**Q4**: Can't find all the gadgets the ROP chain needs?
**A4**: Switch to libc: the program itself has few gadgets, but libc has everything. After leaking a libc address to compute the base, use libc's gadgets, `system`, one_gadget. Criterion: if static gadgets aren't enough, "bring in the full libc set".
**Q5**: The sandbox (seccomp) bans execve, and the ret2libc-get-a-shell path is blocked?
**A5**: Switch to the syscall dimension: seccomp usually only bans some calls. Switch to an `open/read/write` ORW chain to read the flag file directly, or use the allowed `mmap`+shellcode, `openat`. First use seccomp-tools dump to see the rules and which numbers are allowed, then rebuild the attack chain along the allowed calls.

### Heap exploitation: determine the glibc version first, then choose the technique
**Q1**: For a heap challenge, what must you confirm before deciding which heap exploitation technique to use?
**A1**: Confirm the glibc version first. The version determines which techniques are available: tcache was introduced in 2.26, 2.29+ has the tcache key against double free, 2.32+ has safe-linking (pointer encryption). Criterion: heap techniques have "version windows", using the wrong version is guaranteed to fail — first `strings libc | grep GLIBC` or check the libc given with the challenge.
**Q2**: The target glibc is very new, and old techniques (unsorted bin attack, fastbin dup) are all banned?
**A2**: Switch to new-version general techniques: the house of series (botcake, apple2, etc.), tcache stashing, and after `__free_hook`/`__malloc_hook` were removed, switch to attacking IO_FILE (FSOP, `_IO_2_1_stdout_` house of series). Criterion: under new glibc the hooks are gone, the attack surface shifts to IO_FILE and largebin.
**Q3**: safe-linking makes my forged fd pointer wrong?
**A3**: You need to first leak the heap address to compute the encryption key (`pos >> 12`), then write the target address encrypted as `ptr ^ (pos>>12)`. Criterion: safe-linking isn't unbypassable, it's "you need to know the page address where the chunk resides first", so you must first get a heap address leak.
**Q4**: No leak primitive at all, neither heap address nor libc known?
**A4**: Switch to a "leakless" approach: use partial overwrite (low-byte partial overwrite), or exploit the determinism of the heap layout (the main_arena pointer left over in largebin/unsorted bin for a relative write). Criterion: with no leak, rely on "residual pointers + partial overwrite" to create the first leak.
**Q5**: The challenge limits allocation count/size, so techniques can't be applied?
**A5**: Change approach: use chunk overlapping / off-by-one (null byte) to create overlaps, amplify one hole into multiple primitives, breaking through the allocation-count limit. If the size is limited, find an unsorted bin split to construct the needed size.

### VM reversing: recover the instruction set first, then translate the bytecode
**Q1**: You reverse into a giant switch/loop that fetches bytes and executes them, and judge it's VM protection — how do you start?
**A1**: Confirm the VM structure: find ① the bytecode array (operation data) ② the dispatcher (fetch-decode-execute loop) ③ the virtual registers/stack (VM context). Don't read instruction by instruction — first reverse each handler in the handler table into "what this opcode does", and build a VM instruction-set document. Criterion: VM reversing is essentially "writing a disassembler", build the ISA first before talking about logic.
**Q2**: There are dozens of handlers, reversing is slow?
**A2**: Prioritize high-frequency opcodes. First trace one pass of bytecode execution, count which handlers get called, reverse the core arithmetic/compare/jump first, fill in the rare ones as you go. Criterion: 80% of the logic is carried by 20% of the opcodes.
**Q3**: Each handler has extra obfuscation (junk instructions, indirect jumps)?
**A3**: Go dynamic: rather than reading statically obfuscated handlers, trace the VM context changes (registers/stack) before and after each opcode executes, and infer semantics from behavior. Criterion: what's obfuscated is the form, I/O behavior can't lie.
**Q4**: VM nested in VM (multi-layer virtual machine), can't reverse it anymore?
**A4**: Change dimension — don't recover the VM, trace the data flow directly. Given input, record what actual arithmetic operations the VM performs on the user input, treat the VM as a black box and extract the equivalent "input→output" computation, then symbolically solve the equivalent computation. Multi-layer VMs just amplify a constant factor; the equivalent computation is often very simple.
**Q5**: Even tracing won't run due to anti-debugging/self-modification?
**A5**: Switch to Unicorn emulation again: emulate only the dispatcher + bytecode memory, run the VM in a pure emulation environment, instrument to record each opcode. The emulation layer is fully controllable and can bypass self-modification and anti-debugging.
### Obfuscation Countermeasures: Identify the Obfuscation Type, Then Deobfuscate Accordingly
**Q1**: The decompiled output is all meaningless jumps, always-true conditions, and junk computations — how do I systematically deobfuscate?
**A1**: First classify the obfuscation type: control-flow flattening (one main dispatcher block + lots of states), bogus control flow (opaque predicates), instruction substitution (simple operations replaced with complex equivalents), junk instructions. Different types map to different tools: use deflat/symbolic execution to recover the CFG for flattening; for opaque predicates, use taint/solving to prove they're always true, then delete them. Criterion: classify first, don't just stare at it all mixed together.
**Q2**: Control-flow flattening scatters the logic into a state machine, so the original flow can't be read?
**A2**: Recover the real successors: identify the state dispatch variable, use symbolic execution to determine the next state value after each real block executes, and rebuild the original CFG. Toolchains (e.g. D-810, miasm, angr scripts) can automate this. Criterion: flattening only hides CFG edges; the value of the state variable determines the real edges, so solving for it restores them.
**Q3**: There are too many opaque predicates, and automated tools either delete too much or miss some?
**A3**: Switch to local dynamic verification: for suspicious branches, run multiple input sets dynamically and observe whether it always takes one side — if constant, it's a bogus branch. Criterion: for uncertain static judgments, dynamic samples are the most reliable way to falsify.
**Q4**: The obfuscation is commercial protection (e.g. VMP/Themida variants), and automated deobfuscation all fails?
**A4**: Abandon "deobfuscation" and switch to "bypassing restoration" — just trace the actual computation trajectory of the target algorithm on specific inputs (dynamic taint tracking of user input), and extract semantics from the trajectory without restoring the full obfuscated code. Criterion: deobfuscation is "restore everything," but solving the challenge only needs "restore the key data flow" — the latter costs an order of magnitude less.
**Q5**: Even the dynamic trajectory is obscured by self-modification/polymorphism?
**A5**: Reduce dimensionality further: narrow the focus to the propagation of "user input bytes," using symbolic/taint analysis to track only the operations those few bytes participate in, ignoring all irrelevant obfuscated code. Polymorphic obfuscation modifies irrelevant code, and taint slicing can filter it out.

### Cryptographic Misuse: Find Implementation Weaknesses First Rather Than Brute-Forcing the Algorithm
**Q1**: The target uses a standard strong algorithm (AES/RSA), brute force is impossible — is there still a chance?
**A1**: Yes. Don't break the algorithm, break the "usage." Go through a checklist: ECB mode? Fixed/predictable IV? Nonce reuse? Weak keys/hardcoded keys? Padding oracle? Criterion: in practice, cryptography almost always dies from "misuse" rather than "the algorithm itself" — audit the usage first.
**Q2**: Found it's AES-ECB?
**A2**: Exploit ECB's lack of diffusion: identical plaintext blocks → identical ciphertext blocks. You can do byte-level brute forcing (byte-at-a-time ECB leakage), or identify repeated blocks to infer structure. Criterion: ECB leaks plaintext patterns, and that itself is the vulnerability.
**Q3**: It's CBC and the server tells you whether the padding is correct?
**A3**: Padding oracle: exploit the differential feedback of padding validation to decrypt/forge ciphertext byte by byte, with no key needed at all. Criterion: any "ciphertext manipulation + observable feedback on validity" is potentially an oracle.
**Q4**: The algorithm usage looks fine, standard AES with the correct mode — is this path blocked?
**A4**: Pivot to attacking the key source: where does the key come from? Hardcoded? Derived from a weak PRNG (rand() without seeding, time seed)? KDF from predictable data? No matter how strong the algorithm, a predictable key means total defeat. Shift the attack surface from "ciphertext" to "key generation."
**Q5**: RSA with no obvious classic weaknesses like small exponent/common modulus?
**A5**: Pivot to parameter analysis: is n factorable (small bit length, Fermat-close primes, known factor databases like factordb)? Relationship between e and φ? Known partial private key bits? Is the padding raw/no padding (allowing homomorphic manipulation)? Criterion: RSA's attack surface is in "parameter selection" — check the preconditions of known attacks one by one.

### Reversing Custom Hashes/Checksums: The Trade-off Between Collision and Preimage
**Q1**: The input is processed by a custom hash and compared against a constant; the hash is irreversible — what now?
**A1**: First determine whether you need a "preimage" or a "collision." If you must restore the exact input → find a preimage; if you only need to pass validation → any collision will do, and the latter may be far easier. Criterion: first ask "do I actually need the real input?" — many validations only need a collision.
**Q2**: The hash output space is small (e.g. only 32 bits retained)?
**A2**: Brute force directly / build a rainbow table. Within a 2^32 output space, GPU/multithreaded brute forcing is feasible. Criterion: custom hashes often truncate output for convenience, and truncation means weakening — check the output bit width first.
**Q3**: Per-byte independent hashing (each character hashed separately then concatenated)?
**A3**: Divide and conquer: each byte independent means a mapping over a 256 space — build a table per position and reverse-lookup, solved in seconds. Criterion: independence = decomposability; always test the avalanche effect first to see whether bytes are coupled.
**Q4**: The hash has strong diffusion, wide output, and you must have a preimage — brute force is hopeless, is this path dead?
**A4**: Pivot to structural attacks: custom hashes often have algebraic weaknesses. If it's a linear/affine structure (pure XOR/shift) → build a linear system and solve with Gaussian elimination; if there are periods/fixed points → exploit them. Criterion: irreversible ≠ structureless; authors of custom algorithms rarely achieve cryptographic strength — look for linear components.
**Q5**: Even structural attacks have no starting point (nonlinear logic and wide output)?
**A5**: Change the source of constraints: go back to the challenge context for side channels — is there length leakage, partially known plaintext (format prefix), multiple related ciphertexts for differential analysis? Turn the hash-solving problem into a "search with known constraints," using constraints to drastically prune the brute-force space.

### Extracting Keys/Constants: Dynamic Dump First, Then Static Localization
**Q1**: I understand the algorithm logic, but the key/ciphertext is only decrypted at runtime and looks like garbage statically — how do I get it?
**A1**: Dynamic dump. Set a breakpoint at the moment the key is used (e.g. before it's passed into the encryption function) and read memory directly to get the plaintext key. Criterion: no matter how strong the constant encryption, at the moment of use it must be plaintext — lie in wait at the "point of use."
**Q2**: I don't know which address in memory the key is at?
**A2**: Reverse localization: first find the encryption function (via algorithm identification); its key parameter points to the key. Or set a memory access breakpoint on the suspected key memory region — whoever reads it is the encryption logic. Criterion: work backward from "the algorithm uses the key" to the key's location.
**Q3**: The key is wiped immediately after use (anti-dump), so a late breakpoint misses it?
**A3**: Hook earlier: break at the return of the key-decryption function, or at the instant the key is written to memory. Use a memory write breakpoint to catch "the key just appeared" rather than "the key being used." Criterion: wiping happens after use — catch it at generation time.
**Q4**: Anti-debugging throughout + wiping — is the dynamic dump path blocked?
**A4**: Pivot to emulation: use Unicorn to run the "key decryption function" in isolation — feed its static ciphertext constant at the input, and the output is the plaintext key, with no debugger and no wiping interference. Criterion: key decryption is a pure function; extracting it for emulation is the cleanest.
**Q5**: The key depends on hardware/environment (machine code, time, external input) and can't be reproduced offline?
**A5**: Change the target: don't extract the key, extract "the result after the key is used." Since the environment-dependent key can't be obtained, hook in the target environment to grab the final decrypted product (plaintext data), bypassing the key itself. Criterion: when what you want is the data, not the key, grab the data directly.

### White-Box Cryptography: Attack the Lookup Tables, Not the Key
**Q1**: Encountering white-box AES (the key is fused into lookup tables, with no bare key in memory at all) — what now?
**A1**: Don't look for the key; it's encoded into the T-boxes. Pivot to attacking the implementation: prioritize DCA (Differential Computation Analysis) — collect lookup-table access traces like a side channel and statistically recover the key without understanding the table structure. Criterion: the white-box key is hidden in the tables, but "the computation process still leaks information."
**Q2**: DCA didn't work?
**A2**: Pivot to DFA (Differential Fault Analysis): inject faults in the last few rounds (patch intermediate values) and use correct/faulty ciphertext pairs to differentially localize the key. Criterion: white-box implementations struggle to defend against fault injection; DFA is a classic white-box cracking technique.
**Q3**: I don't want to do side channels — can I just use this white-box as an oracle?
**A3**: Yes — the pragmatic route: if the goal is just "use this key to encrypt/decrypt some data," you don't need to extract the key at all; just call/emulate this white-box function as a black-box crypto machine. Criterion: often you don't need the key, only its functionality.
**Q4**: The white-box also has external encodings layered on (input/output additionally obfuscated), and both DCA/DFA fail?
**A4**: Pivot to structural analysis to strip the encodings: first invert the input/output encoding transforms (usually byte-level bijections), strip them, then run DCA on the inner standard white-box. Criterion: external encodings are a "wrapper layer" — unwrap first, then attack the core.
**Q5**: Analysis cost is too high and time is short — what if I abandon all of the above?
**A5**: Downgrade to "functionality reuse": move the entire white-box module along with its context into your environment and call it as a black-box crypto machine, completely abandoning restoration and trading engineering effort for analysis time. This is the fallback pivot when you're stuck.

### Side-Channel Thinking: It Works at the Software Level Too
**Q1**: A password verification function compares character by character and returns early on mismatch (short-circuit comparison) — can this be exploited?
**A1**: Yes, this is a timing side channel. The longer the correct prefix, the longer the function runs. Use response-time differences to brute-force the password character by character. Criterion: any comparison with "early exit + measurable time/count" leaks information.
**Q2**: The time difference is too small to measure accurately?
**A2**: Amplify the signal: use instruction counting locally (instrument to count executed instructions), cache hits, or patch to make each comparison slower to amplify the difference. Criterion: side channels often fail due to signal-to-noise ratio — find a way to amplify or switch to a more stable observable (instruction count is more stable than wall-clock time).
**Q3**: The target is a remote service, and you only have network latency?
**A3**: Multiple sampling + statistics: take many repetitions and use quantiles to filter network jitter, or find non-timing side channels (error code differences, response packet length, memory/resource consumption differences). Criterion: remote timing channels are noisy — prioritize "deterministic" side channels (status codes/lengths).
**Q4**: The comparison is a constant-time implementation (memcmp_const), and the timing side channel is blocked?
**A4**: Pivot to other side-channel dimensions: constant-time only defends against timing, not necessarily power/cache/fault. In software scenarios, pivot to DFA (fault injection patching intermediate values) or attack upstream (how the password is generated, whether there are other leak points). Criterion: when one side channel is blocked, switch to an orthogonal physical/logical side channel.
**Q5**: All side channels are sealed off?
**A5**: Return to the main channel: side channels are a "detour when there's no direct vulnerability." If the target's side-channel defenses are solid, it means you should look for logic vulnerabilities — re-audit the authentication flow itself (logic bypass, type confusion, state machine flaws), and stop banging your head against side channels.

### Abandon the Algorithm, Attack the Implementation
**Q1**: Restoring the algorithm itself is extremely costly (strong obfuscation + strong algorithm), and the ROI is poor — should I keep going?
**A1**: Stop and reassess. The red team goal is "achieve the effect," not "perfect reversing." Ask yourself: do I want to understand the algorithm, or obtain a certain result? If the latter, pivot to attacking the implementation — find logic vulnerabilities, bypass points, reusable functional modules. Criterion: when reversing cost > target value, pivot immediately.
**Q2**: How do I find bypass points at the implementation layer?
**A2**: Audit the boundaries: state before/after authentication/validation, error-handling branches, uninitialized paths, integer overflows that change control flow, TOCTOU. Strong algorithms are often surrounded by weak calling logic; the vulnerability is in the "glue code outside the algorithm." Criterion: the stronger the algorithm, the more likely the author neglected the surrounding engineering quality.
**Q3**: The implementation is also quite rigorous, with no obvious logic holes?
**A3**: Pivot to reuse: directly call the target's encryption/decryption/validation module as a component (dynamically load its functions, or run the whole thing and feed it input), letting it do the work for you without needing to understand it. Criterion: if you can call it, you don't need to restore it.
**Q4**: The module has too many dependencies to call standalone, and reuse is also blocked?
**A4**: Pivot to minimal data-flow slicing: perform dynamic taint tracking only on "the few input bytes I care about," extract the equivalent operations they go through (often far simpler than the whole algorithm), and solve for this small slice. Criterion: the whole being unsolvable ≠ the sub-problem you care about being unsolvable.
**Q5**: Even the slice can't be obtained due to anti-analysis?
**A5**: Finally pivot to the intelligence/supply-chain dimension: is this algorithm/protection a third-party commercial/open-source library? Search versions, find public analyses, find writeups of the same thing or known weaknesses. Don't hard-reverse in a vacuum something someone else already cracked. Criterion: when stuck, first confirm "is this a known wheel?"

### Differential Analysis: Construct Inputs, Observe Outputs
**Q1**: The encryption function is a black box but can be called arbitrarily, and I want to quickly characterize it — what inputs should I send?
**A1**: Systematic differential testing: ① all-zero plaintext → see the ciphertext baseline; ② single-bit flips → see the avalanche range (which ciphertext bits change); ③ same plaintext twice → check determinism (whether there's a random IV/nonce); ④ incrementing plaintext → check for linear/counter structure. Criterion: a small number of carefully constructed inputs can reveal the algorithm family's properties.
**Q2**: Found that a single-byte change only affects a local part of the ciphertext?
**A2**: Locate the block boundaries: the diffusion range reveals block size and structure. Local effect = weak diffusion = block-wise attack / build a mapping table. Criterion: the avalanche range directly tells you the attack granularity.
**Q3**: Found that the same plaintext produces different ciphertext each time?
**A3**: Find the randomness source: there's an IV/nonce/salt. Check whether it's given alongside the ciphertext (controllable), whether it's reused (nonce reuse is a fatal weakness), whether it's predictable. Criterion: randomization ≠ security — focus on the quality of the randomness source.
**Q4**: The differentials are all random with no exploitable pattern — is this path blocked?
**A4**: It means it's a strong algorithm correctly implemented. Pivot to attacking the key/implementation (see the earlier chain): black-box differentials failing against strong algorithms is normal — stop testing and pivot to orthogonal surfaces like key source, mode misuse, side channels. Criterion: black-box differentials screen for "weak algorithms"; if it doesn't screen one out, switch battlefields.
**Q5**: Can't call it arbitrarily (only a limited number of known plaintext/ciphertext pairs)?
**A5**: Pivot to the known-plaintext attack framework: with limited plaintext/ciphertext pairs, apply the corresponding known attacks to the suspected algorithm family (known preconditions of linear/differential cryptanalysis, stream cipher keystream recovery). Criterion: when samples are limited, switch from "active probing" to "passive analysis of existing samples."

### Bitwise Reversing: Invert Step by Step
**Q1**: A chain of bitwise transforms (XOR, shifts, add/sub, multiplication) is applied to the input, and I need to invert it — where do I start?
**A1**: Invert step by step in reverse order. Every invertible operation has an inverse: XOR is self-inverse, add ↔ subtract, left shift ↔ right shift (watch for lost bits), multiply by a constant ↔ multiply by its modular inverse. Cancel them out one by one from the last step backward. Criterion: an invertible bitwise chain = apply inverse functions from back to front, mechanically solvable.
**Q2**: Encountering non-invertible operations (e.g. right shift losing low bits, AND with a constant losing information)?
**A2**: Brute-force that bit branch: the lost information is small (a few bits) — enumerate all possibilities and verify. Criterion: for local non-invertibility, use small-range brute force to recover the lost bits; don't abandon the whole chain.
**Q3**: There's multiplication but the constant isn't coprime with the modulus, so there's no modular inverse?
**A3**: Pivot to solving rather than inverting: set up congruence equations, use extended Euclidean/CRT, or enumerate the bits with no solution. Criterion: no modular inverse ≠ no solution — switch to a number-theoretic equation perspective.
**Q4**: The operation chain interleaves lookup tables and state, isn't pure bitwise, and step-by-step inversion breaks the chain?
**A4**: Pivot to symbolic execution: feed the whole transform chain to z3/angr and let the solver handle the mixed operations without manual decomposition. Criterion: when manual inversion breaks the chain, hand it to SMT — it doesn't care how messy the operations are, only about satisfiability.
**Q5**: Symbolic execution also times out due to nonlinearity (hashes, multiplication blowup)?
**A5**: Pivot to segmentation: cut the long chain into segments, manually invert the invertible segments, and hand only the short non-invertible/nonlinear segments to brute force or SMT — defeat each segment individually. Criterion: when the whole chain is hard to solve, find the seams between "invertible segments/hard segments" and divide and conquer.
### State Machine / Protocol Reverse Engineering
**Q1**: The target is a custom protocol/serialization format, and you need to recover its encoding/decoding. Where do you start?
**A1**: Capture samples and diff them first. Collect multiple "input-output" pairs or sniff several packets, then do field alignment: look for a fixed header (magic), length fields, type tags (TLV), and a checksum trailer. Criterion: protocol reverse engineering starts by locating field boundaries via multi-sample diffing, then reversing the encoding of individual fields.
**Q2**: The fields look compressed/encrypted?
**A2**: Peel it off layer by layer: first determine whether there is compression (entropy, gzip/zlib magic `78 9c`) and whether there is encryption (entropy near maximum). Decompress first, then decrypt, then parse. Criterion: the protocol stack is layered, so reverse engineering must peel it layer by layer too.
**Q3**: There is a length or checksum field but the algorithm is unknown?
**A3**: Reverse the checksum function: find the code that computes the checksum before sending, or infer it from multiple samples (flip one byte and see how the checksum changes → is it CRC/addition/XOR?). Criterion: the checksum field is a small black box mapping "controllable input → observable output"; a few differential samples identify it.
**Q4**: The protocol has a handshake/encryption negotiation (TLS-like, in-house), and statically reversing the negotiation logic is too complex — blocked?
**A4**: Switch to hooking the plaintext layer: don't reverse the encryption negotiation; hook on the plaintext side of the encrypt/decrypt functions (the equivalent of SSL_read/write), and grab the plaintext being sent and received directly. Criterion: an encrypted protocol must have a plaintext entry/exit point at the application layer; hooking there bypasses the entire negotiation reverse engineering.
**Q5**: You can't even locate a plaintext hook point (fully in-house stack)?
**A5**: Switch to data-flow tracing: start forward taint tracking from the socket recv buffer, see which functions the data passes through and gets transformed by; the end of the transformation (where it enters business logic) is the plaintext. Criterion: data from the network to the business logic must be decrypted; follow the taint to the point where "the business starts consuming it."

### Locating Key Algorithms: Cross-References and Data Anchors
**Q1**: In a large program, how do you quickly locate the algorithm that "processes a specific file/field"?
**A1**: Use data anchors for cross-referencing. Search the binary for known magic values, strings, constants, file extensions, and see who references them. The code around the reference points is the relevant algorithm. Criterion: code is organized around data; known data is the fastest navigation anchor.
**Q2**: The data you care about is generated at runtime and can't be found statically?
**A2**: Dynamic memory search: once the program is running, search memory for the data's characteristics and set a memory access breakpoint — whoever touches it is relevant. Criterion: if you can't find it statically, dynamically "guard the data."
**Q3**: You want to locate logic related to a certain API (e.g. network/file/crypto calls)?
**A3**: Import table + API breakpoints: break on `send`/`CreateFile`/`CryptEncrypt`, etc., and walk the stack back to the caller. Criterion: system APIs are natural anchors; infer business logic backwards from the API.
**Q4**: The target is statically linked + stripped, even API boundaries are fuzzy, and locating is blocked?
**A4**: Switch to FLIRT/signature identification: use library function signatures (IDA FLIRT, rizin sig) to first identify and restore symbols for standard library functions, narrowing the scope of in-house code. Criterion: most of a statically linked binary is library code; use signatures to "subtract the background" before hunting for business logic.
**Q5**: Signatures can't identify everything either (modified libc / uncommon libraries)?
**A5**: Switch to behavioral clustering: dynamically trace all calls, group functions by call frequency and data flow, and locate "the cluster that processes the target data." Criterion: if you can't name the functions, lock on by "what it does to the data I care about."

### Choosing the Toolchain: Trade-offs of Static Decompilers
**Q1**: For one target, IDA / Ghidra / Binja give different decompilation results — which do you trust?
**A1**: Cross-validate; don't trust just one. Decompilation is lossy reconstruction, and different engines are stronger or weaker at type recovery and optimization reversal. Compare key functions across two engines and go back to the assembly to adjudicate disagreements. Criterion: decompiler output is a "reference translation," not the truth; assembly is the ground truth.
**Q2**: The decompiled types/structs are all wrong (a pile of `int` and offsets)?
**A2**: Manually recover the structs: rebuild the struct from the access offset patterns and assign types to variables; decompilation improves dramatically. Criterion: struct recovery is the foundation for reversing C++/complex logic and is worth the upfront investment.
**Q3**: The optimization is too aggressive (inlining, vectorization, tail calls) and the decompilation is unrecognizable?
**A3**: Drop precision and read assembly + understand in blocks: for highly optimized code, give up on "reading pseudo-C" and read the assembly block by block, or dynamically trace the data flow. Criterion: under O2/O3 pseudo-C is unreliable; switch to assembly or dynamic analysis.
**Q4**: The architecture is obscure (MIPS/RISC-V/MCU/DSP), mainstream decompilers support it poorly — blocked?
**A4**: Switch to dynamic/emulation: if static support is poor, run it under QEMU emulation and trace, or use a tool that supports the architecture (Ghidra has the broadest architecture coverage, or write a Unicorn script). Criterion: if static analysis is weak for an obscure architecture, compensate with dynamic execution; execution doesn't care about an architecture's popularity.
**Q5**: Even the emulator doesn't support the architecture/peripherals?
**A5**: Switch to a hardware/firmware perspective: debug on real hardware (JTAG/SWD), or do peripheral modeling (stub out MMIO register behavior) so the firmware runs in the emulator. Criterion: if pure software emulation can't do it, bring in real hardware or fill in peripheral models; don't grind away at embedded purely statically.

### Time Budget and Pivot Decisions
**Q1**: When reversing a challenge/target, how do you judge "time to pivot" instead of mindlessly grinding?
**A1**: Set time boxes + milestones. Give each route a hard time limit (e.g. stop a single path after 30-45 minutes with no progress), and define "progress" as a verifiable intermediate result (got the key / identified the algorithm / passed a check once). Criterion: no milestone advancement = pivot signal; don't fool yourself with "just a bit more and I'll get it."
**Q2**: You feel close to a breakthrough but are already over time — continue or pivot?
**A2**: Look at "certainty." If what remains is mechanical labor (you know how, it's just time-consuming), continue; if you're still in the "guessing phase" (unsure whether the path is right), pivot. Criterion: distinguish "execution cost" from "exploratory uncertainty"; the former can continue, the latter must pivot.
**Q3**: You have several possible routes — which do you hit first?
**A3**: Sort by "information gain/cost": first do cheap probes that can falsify/confirm a hypothesis (checksec, findcrypt, strings, one dynamic trace), and use small costs to cut off impossible branches before going deeper. Criterion: do the actions that can quickly change your judgment first.
**Q4**: You've tried every route you can think of and all are blocked — completely stuck, what now?
**A4**: Change the abstraction layer. Stuck at the algorithm layer → go up to the implementation/logic layer; stuck in static → switch to dynamic/emulation; stuck in software → switch to the intelligence layer (is this a known protection/known challenge type?). Criterion: being stuck is often essentially "wrong layer chosen"; systematically changing layers is more effective than changing tactics.
**Q5**: Changing layers also fails — is the direction fundamentally wrong?
**A5**: Go back to the goal definition and re-ask: what output do I actually need? Is there a completely different path to achieve it (e.g. bypass instead of crack, reuse instead of recover, side-channel information instead of the core algorithm)? Criterion: being stuck for a long time often means "solving the wrong problem"; re-decompose from the requirement itself — there are often orthogonal shortcuts.

### Format Strings: Rhythm of Leaking and Writing
**Q1**: You've confirmed a format string vulnerability — what do you do first?
**A1**: Use it for reconnaissance first rather than attacking directly. Dump the stack with a `%p` sequence and locate: the canary on the stack, libc addresses, PIE addresses, and the argument offset where your controllable input sits. Criterion: fmt is a "recon first, strike later" primitive; one leak solves the three unknowns PIE/Canary/libc at once.
**Q2**: You've found the controllable offset — how do you get a stable arbitrary write?
**A2**: Use the `%n` family: `%hhn` for single-byte writes, `%hn` for two-byte writes, with precise width control to set the written value, writing the target address byte by byte to avoid stalling on one huge value. Criterion: writing large values is only practical with byte-splitting + `%hhn`.
**Q3**: The target has FORTIFY enabled (`%n` is banned) — the write path is blocked?
**A3**: Switch to pure leak exploitation: when `%n` is unavailable, fmt is still a super-strong arbitrary read. Use it to read the flag/key data straight out of memory, or leak enough information to combine with another vulnerability (stack overflow, etc.) to complete the exploit. Criterion: writes are banned but reads remain; many targets can be solved with arbitrary read alone.
**Q4**: There's only one trigger opportunity — leaking and writing can't be split into two rounds?
**A4**: Single-shot construction: leak and write in one payload, or target something that doesn't depend on a leak (overwrite GOT with a known address inside PLT, partial return overwrite). Criterion: in one-shot scenarios, prefer attack targets that "don't need a prior leak."
**Q5**: The input filters `%`/`$` and fmt is completely unusable?
**A5**: Switch vulnerabilities: if fmt is sealed off, fall back to other primitives (overflow, logic bugs). Criterion: when an input filter kills a primitive, re-enumerate the program's other input points; don't force it at the filtered point.

### Integers and Types: Overflow Changing Control Flow
**Q1**: There's no obvious memory corruption bug, but the code has lots of size/length calculations — what should you suspect?
**A1**: Suspect integer issues. Focus on: signed↔unsigned comparisons, multiplication/addition overflow in `size` calculations, negative lengths bypassing bounds checks, truncation (int→short). Criterion: integer bugs are "logically correct but boundary-wrong"; zero in on paths where a computed size is used for allocation/copying.
**Q2**: You've found a size overflow — how do you turn it into an exploit?
**A2**: Follow the data flow to see where it goes: to malloc → small allocation, large write (heap overflow); to a memcpy length → out-of-bounds read/write; to an array index → arbitrary read/write. Criterion: the integer bug itself isn't dangerous; the danger is "the overflowed value being used as the size/offset of a memory operation."
**Q3**: The overflow happens but a secondary check blocks it downstream?
**A3**: Look for TOCTOU / check bypass: is the value used for the check the same one used later, is it modified after the check, can you race it under multithreading? Criterion: the window between check and use is a common breakthrough point for integer exploitation.
**Q4**: You've analyzed for ages with no exploitable integer path — blocked?
**A4**: Switch to another primitive category: integer bugs are often hard to exploit (too many constraints). Go back and re-scan memory corruption (UAF/overflow), logic bugs, type confusion. Criterion: if one vulnerability class doesn't work, change the class; don't tunnel on a single bug type.
**Q5**: The target is a scripted/managed language (GC, no raw pointers) and the integer overflow idea fails?
**A5**: Switch to semantic vulnerabilities: in a managed environment, attack deserialization, prototype pollution, type confusion, sandbox escape, misuse of built-in functions. Criterion: changing the runtime changes the vulnerability model; memory-style thinking gives way to language-semantics vulnerabilities.

### Layered Breakdown of Anti-Debug/Anti-VM Countermeasures
**Q1**: The target exits/behaves abnormally as soon as it enters a debugger — how do you systematically dismantle the anti-debugging?
**A1**: First classify the detection methods: ① API-based (IsDebuggerPresent, ptrace, NtQueryInformationProcess); ② time-based (rdtsc/GetTickCount deltas); ③ self-checking (detecting 0xCC breakpoints, verifying code hashes); ④ environment-based (detecting VM traits, single-step traps). Criterion: anti-debugging is layered; first enumerate which layers it uses, then deal with them layer by layer.
**Q2**: What's the fastest way to handle API-based detection?
**A2**: Hook/patch the return values: make the detection functions always return "not being debugged." Use debugger scripts or Frida to hook in bulk. Criterion: API-based detection is "asking the system for state"; tampering with the answer is enough, and it's the lowest-cost thing to do first.
**Q3**: There's self-checking (detecting the software breakpoints you set)?
**A3**: Switch to hardware breakpoints/memory breakpoints: software breakpoints modify bytes and get caught by hash checks; hardware breakpoints (DR registers) don't modify code bytes and bypass code self-checks. Criterion: self-checking defends against "code being modified"; switch to a breakpoint method that doesn't modify code.
**Q4**: The anti-debugging is too stubborn (multiple layers + dynamically generated detection code), you can't patch it all — blocked?
**A4**: Switch to emulated execution and leave the real debugger entirely: in Unicorn/QEMU there's no real debugger process or ptrace, and you can fake rdtsc; extract the functions you care about and run them in the emulated environment. Criterion: anti-debugging targets the "real debugging environment"; the radical fix is to move to an emulated environment.
**Q5**: It detects the VM/sandbox itself (refuses to run in a virtual machine)?
**A5**: Switch to bare metal/disguise: either analyze on bare metal/bare metal, or disguise VM traits (change MAC, CPUID, registry/device traits, hide the hypervisor bit). Criterion: anti-VM and anti-debugging are orthogonal categories; deal with them separately, don't conflate them.

### Predictable Randomness: Attack the PRNG, Not the Ciphertext
**Q1**: The target's keys/tokens/nonces are generated from random numbers — how do you judge whether they're predictable?
**A1**: First identify the type of random source. Is it a non-cryptographic PRNG like `rand()`/`Math.random()`/`mt19937`, or `/dev/urandom`/a CSPRNG? If a non-cryptographic PRNG's state can be recovered, all its output is predictable. Criterion: first check whether it's a CSPRNG; if not, the entire random chain is attackable.
**Q2**: You've confirmed it's mt19937 / LCG — how do you predict it?
**A2**: Collect consecutive outputs to recover the internal state: for mt19937, 624 consecutive 32-bit outputs let you invert the state and predict the rest; for LCG, a few outputs let you solve the congruences. Criterion: once a non-cryptographic PRNG has produced enough output, its state is determined and everything after is computable.
**Q3**: The seed is weak (timestamp/PID)?
**A3**: Brute-force the seed directly: if it uses something like `srand(time(0))`, the seed space is tiny (known approximate time ± a few seconds); enumerate seeds and replay the entire random sequence. Criterion: a weak seed is easier than recovering state; check the seed entropy first.
**Q4**: The random numbers use a CSPRNG — the prediction path is blocked?
**A4**: Switch from "generation" to the "usage" of random numbers: is the same nonce/IV reused (fatal)? Does truncation/modulo of random numbers introduce bias? Do random values leak with the output in a way that allows correlation? Criterion: the CSPRNG itself is unpredictable, but "how random numbers are used" often has flaws; move the attack surface from the generator to the usage.
**Q5**: Both generation and usage are fine?
**A5**: Give up on attacking randomness and switch to other surfaces (key sources, implementation bugs, logic bypass). Criterion: randomness is the hardest link to attack in a cryptosystem; once you've confirmed it's strong, you should bail early — don't burn time on the CSPRNG.
### From Crash to Exploit: Classify the Crash First
**Q1**: Fuzzing or manual testing triggered a crash — how do I tell whether it's worth exploiting?
**A1**: Classify the crash first. Look at where it crashed: PC controlled (direct control-flow hijack, high value), write address controllable (arbitrary write), read address controllable (info leak/DoS), or a plain null-pointer dereference (mostly just DoS). Criterion: a crash's exploitability depends on "which thing is controllable + how controllable it is" — classify first, then decide how much to invest.
**Q2**: Is the PC or some register controlled by input bytes?
**A2**: High value — dig in immediately: confirm the control width (how many bytes), the offset (which part of the input), and the constraints (which bytes can't be used). Criterion: control-flow hijack sits at the top of the exploitation pyramid; make it solid first.
**Q3**: It's only a controllable write but I can't reach the PC?
**A3**: Find the "write primitive → control flow" conversion: write to GOT/vtable/return address/function pointer/heap metadata. An arbitrary write is only useful if it lands in "memory that can change the execution flow." Criterion: the value of a controllable write = which critical structure you can write to.
**Q4**: The crash looks uncontrollable (crashes at an unrelated address, can't reproduce reliably) and I'm stuck?
**A4**: Switch to root-cause analysis rather than the symptom: use ASAN/valgrind to locate the real out-of-bounds/UAF source, which is often more controllable than the crash point. Or change the input so the bug triggers in a more controllable context. Criterion: crash point ≠ vulnerability point — walking back to the root cause often yields a controllable version.
**Q5**: Confirmed it's purely a DoS class with no memory corruption, and exploitation is hopeless?
**A5**: Switch to another input surface/vuln class: honestly admit this crash has no exploitation value and go back to attack-surface enumeration to find a new entry point. Criterion: promptly declaring an unexploitable crash dead saves more time than repeatedly picking at it.

### Encrypted Traffic/Storage: Find the Moment of Decryption
**Q1**: The target encrypts data before writing it to disk/sending it over the network, and I want the plaintext; statically reversing the algorithm is too slow — is there a shortcut?
**A1**: Yes. Don't reverse the algorithm — intercept the "decryption instant." The program itself will always decrypt to use the data; hook after it calls the decryption function and before it consumes the plaintext, and grab the plaintext directly. Criterion: any data that is "encrypted at rest/in transit" must be restored to plaintext at runtime — guarding the restoration point is the least effort.
**Q2**: I don't know where the decryption function is?
**A2**: Work backwards from the data: set a memory breakpoint on the storage buffer/receive buffer — whoever reads it → follow it down and you reach the decryption; or set an access breakpoint on a known ciphertext constant. Criterion: ciphertext is the anchor — follow "who consumes the ciphertext" to find the decryption logic.
**Q3**: I want to decrypt lots of samples in bulk and reproducibly?
**A3**: Extract the decryption function into an offline tool: after locating the key + algorithm, emulate that function with Unicorn or rewrite it in Python/C and run it in bulk. Criterion: one-off hooking suits sampling; bulk processing is worth solidifying the decryption logic into a standalone tool.
**Q4**: Decryption depends on a server/key negotiation, and offline reproduction is stuck?
**A4**: Switch to an online MITM: since you can't decrypt offline, act as a MITM inside the target's runtime environment — hook the plaintext interface, or run a local proxy to obtain the negotiated session key and then decrypt. Criterion: when the key lives server-side, give up on offline and switch to "extract plaintext/session key inside the live target environment."
**Q5**: Even the environment is unavailable (only a ciphertext and a binary)?
**A5**: Go back to hard reversing or find weaknesses: at this point you can only honestly restore the algorithm + extract hardcoded keys, or audit the algorithm/key-management weaknesses (weak KDF, hardcoding, predictable derivation). Criterion: only when every "clever plaintext grab" path is closed do you return to the most expensive full restoration.

### Multi-Stage Decryption Chains: Layer After Layer
**Q1**: I decrypt the first layer and find more ciphertext/a new binary inside — how do I organize multiple stages?
**A1**: Treat it as peeling an onion and build a "stage list." Record for each layer: input, algorithm/key used, output. Don't get lost inside one layer — always know which layer you're on and how many remain. Criterion: the biggest pitfall of multi-stage decryption is "getting lost between layers" — use a list to maintain the global view.
**Q2**: Each layer uses a different algorithm, and doing it layer by layer by hand is too slow?
**A2**: Automate the chaining as much as possible: write a script that feeds layer N's output straight into layer N+1, forming a pipeline; change one layer's parameters and rerun the whole chain. Criterion: multi-stage must be pipelined — manually shuttling data is guaranteed to be error-prone and slow.
**Q3**: One layer's key depends on the previous layer's output (chained derivation)?
**A3**: Strictly preserve order + record intermediate states: with chained key derivation you can't skip steps, and each layer's output must be retained for the next layer's derivation. Criterion: under chained dependencies, saving all intermediate artifacts is the prerequisite for backtracking and debugging.
**Q4**: One middle layer is stuck and won't decrypt, breaking the whole chain — what then?
**A4**: Switch to dynamically skipping that layer: since the program can decrypt it itself, let it run to the layer after the stuck one and dump that layer's decryption output directly, skipping the middle layer you can't solve by hand. Criterion: for a middle layer you can't solve statically, bypass it with "let the target decrypt it itself and I take the result downstream" — you don't have to restore every layer by hand.
**Q5**: The target has anti-dump / burns each layer right after decrypting, so dynamic skipping is also stuck?
**A5**: Switch to emulating the whole chain: emulate the entire multi-stage loader with Unicorn and dump any layer freely in emulated memory, unaffected by anti-dump. Criterion: anti-dump defends against real process memory; the emulated environment's memory is entirely under your control.

### Locating the "Comparison Point" to Determine the Attack Target Value
**Q1**: Whether it's a crackme or a check, it ultimately comes down to some comparison — how do I make sure I find the right "decisive comparison"?
**A1**: Trace back from the verdict to the unique comparison. Track how the "success/failure" boolean is computed, all the way back to the comparison instruction that produces it (cmp/test/custom equal). Criterion: all transformations serve the final comparison — locking onto it locks onto the target value.
**Q2**: I found the comparison; one side is my transformed input and the other is the target — where does the target come from?
**A2**: Classify the target's origin: ① hardcoded constant (read it directly); ② computed at runtime (read the value at a dynamic breakpoint); ③ derived from another input path. Criterion: first determine whether the target value is static or dynamic, which decides whether to read a constant or set a breakpoint.
**Q3**: The target value is computed dynamically — if I can just read it, does that bypass the whole reversing effort?
**A3**: Correct — if the comparison is "my transform(input) == target" and target is independent of input, just read target dynamically, then reverse only my half of the transform, saving you from understanding how target is computed. Criterion: when the two sides of the comparison are independent, you only need to reverse "the side containing the input."
**Q4**: Both sides of the comparison depend on the input (interleaved check), so I can't read an independent target — stuck?
**A4**: Switch to solving the whole constraint system: both sides containing the input = a set of equations over the input — hand it to z3/angr instead of reading values side by side. Criterion: when the two sides are coupled, stop trying to "read the answer" and upgrade to solving an equation system.
**Q5**: The comparison is a hash on both sides (hash(input)==hash(const))?
**A5**: Switch to brute force/collision or attack upstream: hash comparisons can't be solved, so you can only brute-force the input segment by segment, or find constraints on the hash input space (format, length) to narrow the brute force, or simply patch out the comparison to skip the check (if the goal is just "make it pass" rather than "find the input"). Criterion: hash comparisons distinguish "want the input" from "want it to pass" — for the latter, patch the branch directly.

### Patch Bypass vs. Real Solving: The Trade-off
**Q1**: The goal is just "make the program think verification passed" (no real password needed) — should I reverse or patch?
**A1**: Evaluate patching first. If the goal is behavior (unlock a feature, skip a check), patching the decision branch (change the jump, change the return value) is fastest and requires no understanding of the algorithm at all. Criterion: when you "want the result, not the process," patching is the shortest path — first ask yourself "do I actually need that real value?"
**Q2**: How do I minimize the patch?
**A2**: Find the single-point switch: usually one `jz→jnz`/`je→jmp`, or making the check function simply `return 1`, is enough. Criterion: minimal patch = the fewest changes, the one byte/jump closest to the decision.
**Q3**: I patched the local check but the program has self-verification (detects modified code)?
**A3**: Switch to memory patching / runtime hooking: don't modify the on-disk file — modify memory at runtime after the self-check, or hook the check function's return. Criterion: when a static patch triggers self-verification, patch "the memory executed after the self-check."
**Q4**: The check is server-side / patching the client is useless — stuck?
**A4**: Switch to real solving: a server-side check can't be patched, so you must obtain the real value/forge a legitimate request. Only then do you go back and honestly reverse the algorithm, solve for the real password, or forge the signature. Criterion: under authoritative server-side verification, patching fails and you're forced from "bypass" to "real solve."
**Q5**: Server-side check with a strong algorithm, so real solving is also hard?
**A5**: Switch to protocol/logic bypass: attack the authentication logic itself (replay, session fixation, privilege escalation, parameter tampering) rather than cracking the verification algorithm. Criterion: for a server with a strong algorithm, the attack surface is "logic flaws in the authentication flow," not the cryptography itself.

### Shellcode Writing and Constrained Environments
**Q1**: I have execution control and want to deploy shellcode — what do I confirm before writing it?
**A1**: Confirm the constraints first: architecture (x86/x64/ARM), bad characters (which bytes get truncated/filtered, e.g. `\x00`\`\x0a`), space size (how big the buffer is), execution environment (NX present, can mprotect be called). Criterion: shellcode is "dancing in shackles" — measure the shackles before writing.
**Q2**: The space is too small to fit full shellcode?
**A2**: Use a stager: first place a small bootstrap that "reads more data into executable memory and jumps to it," with the main body delivered as a second stage. Criterion: when space is insufficient, deliver in stages — don't force it in.
**Q3**: There are bad characters, and the shellcode happens to contain them?
**A3**: Encoder + self-decoder: use an encoder (e.g. xor encoding) to avoid bad characters, and add a self-decoding header to restore at runtime. Criterion: bypass bad characters with encoding, but ensure the decoding header itself contains no bad characters.
**Q4**: NX is on, so shellcode is non-executable wherever it's placed — stuck?
**A4**: Switch to ROP instead of injecting code: under NX you can't execute data, so use a ROP chain to reuse existing executable code, or first ROP-call `mprotect`/`VirtualProtect` to make the shellcode region executable and then jump. Criterion: NX blocks "executing data" — use ROP to reuse code or change memory permissions first.
**Q5**: Even the stack pivot/gadgets ROP needs are constrained (space/bad characters doubly blocking)?
**A5**: Switch to SROP / ret2csu / ret2dlresolve: these techniques accomplish complex calls with very few gadgets, suiting gadget-poor constrained environments. Criterion: when conventional ROP is constrained, switch to advanced techniques with "low gadget requirements."

### Special Considerations for Kernel/Driver Reversing
**Q1**: The target is a kernel module/driver rather than a userland program — how should the reversing approach be adjusted?
**A1**: Establish a kernel perspective first: focus on the ioctl/syscall entry points (how userland interacts with it), privileged operations (memory mapping, arbitrary read/write primitives), and which userland-supplied data it trusts. Criterion: a kernel vuln's value is in privilege escalation, and the attack surface is "the boundary where the kernel trusts userland input" — find the interaction entry points first.
**Q2**: How do I locate exploitable kernel primitives?
**A2**: Look for "user-controllable → kernel memory operation": unvalidated pointers/lengths in ioctl handlers, double fetch, reference-count bugs (UAF). Criterion: kernel exploitation first assembles the "arbitrary read + arbitrary write + leak" primitives — watch for missing parameter validation.
**Q3**: I have the primitives — how do I escalate privileges?
**A3**: Classic paths: modify the cred structure to escalate, overwrite a function pointer to hijack kernel control flow, or modify page tables. Criterion: once you have an arbitrary write, the goal is to modify "the kernel structure that determines privileges."
**Q4**: The kernel has the full mitigation suite — SMEP/SMAP/KASLR/CFI — and privilege escalation is stuck?
**A4**: Switch one by one: KASLR→find a kernel address leak; SMEP→don't jump to userland code, use in-kernel ROP; SMAP→don't dereference userland data, put the data in the kernel too; CFI→find data-only attacks (modify data without hijacking control flow, e.g. directly modify cred). Criterion: each mitigation has a corresponding orthogonal bypass, and data-only is the general pivot in the CFI era.
**Q5**: The mitigations are too complete and memory exploitation is extremely hard — stuck?
**A5**: Switch to logic bugs: logic flaws in the kernel (missing permission checks, race conditions, type confusion) are unaffected by memory mitigations. Criterion: when memory exploitation is buried by mitigations, logic bugs are the orthogonal path around all memory mitigations.

### Managing Path Explosion in Symbolic Execution
**Q1**: I've decided to use symbolic execution to solve a piece of logic — how do I avoid path explosion right from the start?
**A1**: Narrow the scope first. Don't symbolically execute the whole program — run only the target function, the small stretch from "input enters" to "comparison happens." Use hooks to concretize irrelevant library calls, IO, and loop-external parts. Criterion: the first principle of symbolic execution is "minimize the symbolic scope" — the smaller the scope, the more solvable.
**Q2**: Loops cause exponential state growth?
**A2**: Handle loops: limit loop unrolling, summarize the loop body into constraints, or concretize the bounds for fixed-count loops. Criterion: loops are the main cause of path explosion — prioritize bounding or abstracting them.
**Q3**: Some expensive functions (hashes, crypto libraries) bog down the solver?
**A3**: Hook them into SimProcedures / concrete values: whatever can be concretized, don't symbolize — compute the hash of a known input directly and feed it in. Criterion: in symbolic execution, "concretize everything that can be concretized," leaving only the truly unknown symbolic variables.
**Q4**: States still explode and the solver can't finish — stuck?
**A4**: Switch to concolic execution or change strategy: use concrete input guidance (driller-style), switch to directed search (prune toward the target address, discard irrelevant branches), or simply fall back to manual analysis + local z3. Criterion: when pure symbolic execution explodes, switch to concolic or directed search to prune with concrete information.
**Q5**: Even concolic doesn't work (the constraints are inherently hard, e.g. involving hashes/large brute force)?
**A5**: Admit symbolic execution doesn't apply and switch to brute force/side channels/logic bypass. Criterion: symbolic execution excels at "solvable reversible constraints"; when facing inherently irreversible ones (hashes, strong nonlinearity), change paradigms — don't wait endlessly on the solver.
### Data-focused: find out "which bytes actually determine the result"
**Q1**: The input is long but you don't know which part actually participates in the check — how do you narrow the analysis surface?
**A1**: Do input sensitivity testing: modify the input byte by byte / segment by segment, and see whether the output/verdict changes. Bytes that don't affect the result can be ignored; the ones that do are the key. Criterion: first use differential testing to find the "live bytes", then focus the analysis on the few bytes that actually participate in the logic.
**Q2**: You find that only one middle segment affects the result?
**A2**: Focus on that segment: only reverse the code path that handles this segment (use taint to trace forward from these bytes), and ignore the rest. Criterion: live bytes + taint propagation = precisely lock down the subset of code that needs reversing.
**Q3**: You want to know which operations a certain key byte flows into?
**A3**: Forward taint tracking: mark that byte and record every instruction it participates in. The resulting taint slice is "the minimal logic you must understand". Criterion: a taint slice naturally excludes irrelevant code — a sharp tool against large/obfuscated programs.
**Q4**: Taint tracking breaks or blows up because of implicit flows / obfuscated propagation — you're stuck?
**A4**: Switch to black-box differential modeling: when taint is unreliable, fall back to pure I/O differential — modify these few bytes en masse and observe the output, statistically building an "input bytes → output" relationship model without relying on internal tracking. Criterion: when taint (white-box) breaks, fall back to black-box differential, replacing internal tracking with external observation.
**Q5**: Black-box differential also shows no pattern (strong diffusion)?
**A5**: That means the key bytes are swept into a strong algorithm — switch to the aforementioned "identify algorithm / attack implementation / attack key" chain. Criterion: no pattern at the byte level of differential = you've entered the cryptographic-strength zone, leave the "narrow the analysis surface" stage and switch to the cryptographic attack paradigm.

### Wrapping up reversing: verify the recovered result
**Q1**: You think you've recovered the algorithm / solved the flag / written the exp — how do you confirm it's really correct before delivery?
**A1**: End-to-end verification; don't trust "it looks right". If you recovered the algorithm, use it to re-encrypt known plaintext and compare against the original ciphertext; if you solved the flag, run the full target verification; if you wrote an exp, reproduce it multiple times in a clean environment. Criterion: red-team deliverables must be "reproducibly verifiable" — a reversing conclusion that hasn't passed end-to-end verification is as good as unfinished.
**Q2**: It works locally, but the target environment may not be the same?
**A2**: Verify in an environment close to the target: same libc version, same architecture, same input constraints. Criterion: environment differences (libc, alignment, endianness) are the number-one cause of "works locally, fails remotely" — verification must align the environment.
**Q3**: The exp works sometimes and not others — insufficient stability?
**A3**: Investigate nondeterministic factors: ASLR/heap layout randomization, race windows, residual state. Add retries, add synchronization, add heap feng shui to improve stability. Criterion: an unstable exp = undelivered; find the source of randomness and tame it.
**Q4**: Verification reveals the result is actually wrong (your earlier judgment was mistaken) — what do you do?
**A4**: Backtrack and locate the wrong assumption: from the point of verification failure, trace back which step's assumption was wrong (misidentified algorithm? endianness? wrong key? wrong offset?), don't start over from scratch. Criterion: verification failure is a valuable signal — precisely locating the wrong assumption is far more efficient than reversing everything again.
**Q5**: Repeated verification keeps failing, some step never matches up, and you're completely stuck?
**A5**: Switch to "let the target prove itself": stop deriving it yourself, directly run the target dynamically, dump its real intermediate values at key points, and compare them step by step against your reconstruction — the first point of mismatch is where your error lies. Criterion: when your own calculation won't come out right, use the target's real execution as the "standard answer" to calibrate point by point — the ultimate pivot in the wrap-up stage.
