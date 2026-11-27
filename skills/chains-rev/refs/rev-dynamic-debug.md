# Reverse Engineering PWN · Dynamic Debugging and Breakpoint Strategy

### Getting Started with a Binary: Static First or Run It Dynamically First
**Q1**: You get an unfamiliar ELF/PE and have limited time — should you read it statically in IDA first, or just throw it into a debugger and run it?
**A1**: Do 30 seconds of "cheap reconnaissance" first: `file` to check architecture / whether it's stripped / whether it's PIE, `checksec` to check NX/Canary/RELRO/PIE, `strings` to grab key strings. This determines your entire breakpoint strategy later — with symbols you can break by name, stripped means you have to locate things via strings/import table. Don't rush into reading assembly.
**Q2**: Recon done — act first or analyze first?
**A2**: The criterion is "how long the path from input to the dangerous point is." If the program's interaction is simple (read input once and process it), just run it dynamically once and observe I/O behavior — that's fastest; if the control flow is complex (state machines, multi-level menus), first statically draw the key function call graph, then go verify with hypotheses dynamically, avoiding random clicking around in the debugger.
**Q3**: What should you look at on the first dynamic run?
**A3**: Without setting breakpoints, first use `ltrace`/`strace` or procmon to see which library functions/system calls it invokes — where read/recv reads input, whether there's malloc/free (hinting at a heap challenge), whether it opens config files. The behavioral outline has far higher information density than reading assembly line by line.
**Q4**: You've touched both dynamic and static but still can't figure out the core logic — what then?
**A4**: Switch to "data-driven" — don't chase control flow, chase data. Set a watchpoint/hardware read-write breakpoint on the input buffer and let the program tell you "who touched my input"; work backward from the access point to the processing function — far more efficient than tracing down from main.
**Q5**: What if this conventional static+dynamic path is completely stuck (heavy obfuscation, anti-debugging blocking you)?
**A5**: Orthogonal pivot — give up on "understanding the code" and switch to "black-box differential." Run with different inputs, diff outputs/covered basic blocks (record coverage with QEMU/DynamoRIO/Pin instrumentation), observe which branches are triggered by which kinds of input, downgrading the reverse-engineering problem into a fuzzing + coverage-feedback problem.

### Where to Set Breakpoints: Entry Point or Key Functions
**Q1**: The program is too big to single-step all the way — where do breakpoints save the most effort?
**A1**: Don't blindly break at the entry point and single-step until the end of time. Prioritize "data boundaries": where input functions return (after read/recv/scanf), where output functions are called (before printf/send), and suspicious dangerous functions (strcpy/memcpy/sprintf/system). These are the points with the highest information density.
**Q2**: With symbols you break by name — how do you locate these points when stripped?
**A2**: Rely on the PLT/IAT — library function calls remain in the import table even when stripped. gdb `b read`, `b system` breaks directly on libc symbols; on Windows use `bp kernel32!ReadFile`. If the program's own functions are stripped, use string cross-references: find the address of a key prompt string, search/xref to locate the code referencing it, then break there.
**Q3**: You want to break on "the core function that processes input" but don't know which one it is?
**A3**: Use "backward deduction": break at the output/decision point (e.g. where it prints "Wrong"/"Correct"), and after it hits, look at the call stack (`bt`) — walking up the stack frames gives you the call chain of the decision logic, and the core validation function is usually in the middle-upper layers of the stack.
**Q4**: Breaking on library functions hits too frequently (malloc called thousands of times)?
**A4**: Use conditional breakpoints. gdb `b malloc if $rdi > 0x400` (filter by size), or break at a specific caller's return address. Frequent hits mean the chosen point is too low-level — move up one layer to the business function.
**Q5**: You just can't find the key function and all breakpoints miss — what then?
**A5**: Pivot to the orthogonal dimension of "memory modification tracking." Since you can't find "who processes it," monitor "what gets modified" — set hardware write breakpoints on the target global variable/flag buffer, or record with rr and reverse-execute (reverse-continue) to trace from the result back to the cause.

### Anti-Debugging Triggered: The Program Exits Upon Detecting a Debugger
**Q1**: The program kills itself or behaves abnormally as soon as it enters the debugger — you conclude it's anti-debugging; how do you first locate the detection point?
**A1**: Classify first. On Linux the most common is `ptrace(PTRACE_TRACEME)` — `catch syscall ptrace` or `b ptrace`, and after it hits, directly change the return value to 0. On Windows the most common are `IsDebuggerPresent`/`CheckRemoteDebuggerPresent`/PEB.BeingDebugged — break on these APIs or directly patch the PEB flag.
**Q2**: After patching one check it crashes elsewhere — looks like multiple checks?
**A2**: Multi-layer anti-debugging is the norm. Don't hand-patch them one by one; go straight for generic bypasses: on Linux use `LD_PRELOAD` to hook ptrace and return 0; on Windows use ScyllaHide/TitanHide plugins to hide PEB/timing/exception checks etc. in one click. Save your energy for the logic; don't get dragged into an anti-debugging war of attrition.
**Q3**: You suspect timing-based anti-debugging (it exits if single-stepping is slow)?
**A3**: Look for calls to `rdtsc`/`QueryPerformanceCounter`/`GetTickCount` — it measures elapsed time between two points, and breakpoint single-stepping makes the delta explode and triggers detection. Countermeasure: don't single-step inside the measured interval; use hardware breakpoints to jump straight to the end of the interval; or patch out the time-comparison branch.
**Q4**: The check scans its own code with int3 (detecting software breakpoints) — what then?
**A4**: This is exactly the scenario where software breakpoints (0xCC) get caught by self-checksumming. Switch to hardware breakpoints (gdb `hbreak`, x64dbg hardware breakpoints) — they don't modify memory bytes, evading CRC self-checks.
**Q5**: All static patches/hooks are seen through by more covert checks — the anti-debugging is too stubborn?
**A5**: Orthogonal pivot — completely leave in-process debugging. Switch to "external observation": emulate the key snippet with QEMU/Unicorn (most anti-debugging relies on real OS behavior and fails in an emulator), or use hardware-assisted Intel PT/eBPF-based tracing to get the execution trace from the CPU/kernel layer without entering its process.

### PIE Enabled: Addresses Change Every Run, Breakpoint Addresses Are Inaccurate
**Q1**: The program is PIE, what you see in IDA is an offset address, and `b 0x1234` in gdb doesn't hit — what do you do?
**A1**: Under PIE the static address is an offset relative to 0, and a load base is added at runtime. Don't hardcode. First `starti` to stop at the entry, use `vmmap`/`info proc mappings` to get the image base, then `b *(base+offset)`; or simply break by symbol/function name and let gdb handle relocation itself.
**Q2**: Manually computing the base every debugging session is annoying?
**A2**: In pwndbg/gef just use `b *$rebase(0x1234)` to add the base automatically; when writing an exploit, use `$rebase` in the gdbscript. To leak the runtime base for an exploit, you need an address-leak primitive (format string / out-of-bounds read) to leak some known code/data address and subtract its static offset.
**Q3**: Breakpoints are set correctly but computing libc/PIE base in the exploit keeps being wrong?
**A3**: Verify "which address was leaked." The leaked value must have subtracted its own static offset within the corresponding module, not some other symbol's offset. Use `vmmap` to confirm the segment start, `leaked address - that symbol's static offset = base`, then verify the base's low three bits are 0 (page-aligned); if not aligned, you computed the wrong object.
**Q4**: It computes correctly locally, but the remote environment has a different base pattern?
**A4**: Remote ASLR entropy/load order may differ, but "intra-module offsets are fixed" holds. Ensure the exploit uses "leaked base + offset" throughout and never hardcodes any absolute address. Mismatched libc versions also make all offsets wrong — first confirm the remote libc version (see the libc identification item later).
**Q5**: You just can't get any leak and have no way to compute the PIE base — dead end?
**A5**: Orthogonal pivot — bypass the need for absolute addresses. Switch to techniques that don't depend on the PIE base: partial overwrite (only change the low bytes of the address; the in-page offset is fixed and unaffected by ASLR), ret2csu/ret2dlresolve (no libc address needed), or stack pivot to a known controllable region. Turn "need an exact address" into "only need in-page relative."

### Locating the Crash Point: The Program Crashed but You Don't Know Which Line Died
**Q1**: You feed malformed input and the program segfaults — how do you quickly locate the crashing instruction?
**A1**: Just run to the crash in the debugger; gdb stops at the faulting instruction, and `info registers` shows rip/pc and the faulting address. If rip is already a controllable value like 0x41414141, congratulations — control flow is hijacked, go straight to the offset calculation stage.
**Q2**: rip isn't controllable and it dies on some mov/access instruction — how do you judge the nature?
**A2**: Look at the crash type: reading an invalid address (SEGV on read) is mostly a corrupted pointer/UAF; writing an invalid address is a buffer overflow writing out of bounds; executing an invalid address means control flow is hijacked but the address is miscalculated. Combine with `bt` to see whether the stack has been smashed (bt failing to print normal frames = typical sign of stack overflow).
**Q3**: You want to know more precisely "which byte caused the crash"?
**A3**: Use sanitizers — recompile with ASAN (if you have source) or QASAN/Valgrind (no source); it directly reports the exact address and size of the out-of-bounds read/write, plus the allocation/free stack. An order of magnitude faster than locating step by step with bare gdb.
**Q4**: The crash is intermittent, not every time?
**A4**: Intermittent crashes are often caused by heap layout/uninitialized data/races. Use `rr` to record one crashing execution, then reverse-debug to reproduce it stably; or fix the heap environment (disable ASLR, zero out tcache state) to make the crash deterministic.
**Q5**: It crashes but is completely uncontrollable and shows no obvious exploitability — is this crash path useless?
**A5**: Not necessarily useless, but first pivot to finding "a better primitive." An uncontrollable crash means the current input point's primitive is weak. Go audit other input surfaces (other menu items, other fields), or switch bug types: this overflow is uncontrollable, so check whether there's a UAF/double free/integer overflow etc. that offers stronger control. Don't get stuck on one weak primitive.

### Finding the Overflow Offset: You Know You Can Overwrite the Return Address but Not the Offset
**Q1**: A stack overflow can control rip — how do you quickly find the exact offset from input to the return address?
**A1**: Use a cyclic pattern. pwntools `cyclic(200)` generates a non-repeating sequence to feed in; after the crash, take the value in rip/pc and `cyclic_find(value)` computes the offset directly. Don't manually binary-search the number of A's.
**Q2**: On 64-bit the rip value is truncated (canary/non-printable address means only half gets overwritten)?
**A2**: The high bits of a 64-bit address are often 0, so at crash time rip may only capture the first few bytes of the pattern. When using `cyclic_find`, match by the actual number of bytes captured; or look at the pattern pointed to by rsp (`x/gx $rsp`) and work backward — the pattern on the stack is more complete than in the register.
**Q3**: The offset is found but after overwriting it doesn't reach the expected return address?
**A3**: Check whether there's a canary in between. If the offset lands exactly at the canary position, overwriting it triggers __stack_chk_fail instead of return hijacking. Verify in gdb with `b __stack_chk_fail`; if it hits, you need to leak/bypass the canary first, and the offset must be computed to the return address after the canary.
**Q4**: The buffer has a length check/character filter and the pattern can't fill it?
**A4**: Change strategy — don't rely on a one-shot overflow. Check whether there's a loop write (byte by byte), or a scenario allowing multiple writes; if there are bad characters (\x00\n etc.), cyclic gets truncated, so use `cyclic(n, alphabet=...)` to avoid the bad-character set.
**Q5**: You repeatedly fail to get a stable offset and the stack layout keeps changing?
**A5**: Orthogonal pivot — abandon the fixed-offset approach. When the stack layout shifts with environment variables/argv length, switch to relative positioning: leak a stack address and write by relative offset, or use stack pivot to migrate the stack to a heap/bss region you fully control, eliminating dependence on unstable stack offsets.

### Heap Challenge Kickoff: Where to Set Breakpoints to Observe Heap Layout
**Q1**: You determine it's a heap exploitation challenge (lots of malloc/free) — where's the first breakpoint in dynamic debugging?
**A1**: Break on the wrapper functions around heap operation primitives, not bare malloc/free — business code usually has an add/delete/edit/show menu wrapping them. Set breakpoints at each menu handler's entry, and after each operation use pwndbg `heap`/`bins`/`vis_heap_chunks` to watch chunk layout changes, building a mapping of "operation → heap state."
**Q2**: You want to watch the lifecycle of a specific chunk?
**A2**: After getting its address, set a hardware write breakpoint (`watch *addr` / `hbreak`); any write to it (including writing the fd pointer after free) will stop — a sharp tool for catching UAF/double free trigger points.
**Q3**: How do you confirm which bin a freed chunk went into (tcache/fastbin/unsorted)?
**A3**: Run `bins` once before and once after the free and compare. See which range the size falls into to determine the destination — tcache (by default <0x410 and the corresponding tcache isn't full), fastbin, unsorted. This directly determines the exploitation technique: tcache poisoning vs fastbin dup vs unsorted bin leak.
**Q4**: You need to leak libc — how do breakpoints cooperate?
**A4**: The fd/bk of a chunk in the unsorted bin points to main_arena (inside libc). Construct a chunk into the unsorted bin, show it without clearing, and subtract the main_arena-related offset from the leaked value to get the libc base. Break at the show's read point to verify the leak is exactly the arena pointer.
**Q5**: The heap technique works locally but the exploit fails under a different libc version?
**A5**: It's strongly glibc-version-dependent (tcache key/safe-linking/pointer encryption introduced in 2.32). First precisely identify the target libc version and re-debug under that version. If the technique is mitigated by a newer version (e.g. safe-linking encrypts fd), pivot orthogonally: switch to techniques that don't rely on raw fd overwrite — variants in the House of series adapted to that version, or largebin attack, tcache stashing, etc.
### Breaking at comparison functions: want plaintext / bypass validation
**Q1**: The program validates input (password/serial/flag comparison) and you want to dynamically grab the correct value—where to break?
**A1**: Break at the comparison primitive. `b strcmp`/`b memcmp`/`b strncmp`, and on hit inspect both arguments (the memory pointed to by rdi/rsi)—one is your input, the other is usually the expected value—just `x/s` it out. This is the easiest "dynamically get the answer" trick.
**Q2**: It doesn't use the standard library comparison, but a self-written byte-by-byte loop?
**A2**: Then find that loop. Its signature: an index increments, each byte of input is compared against some constant/array, and it jumps away on mismatch. Break at the comparison instruction in the loop body, single-step to observe which value each of your bytes is compared against, and record "which" byte by byte—that's the target string.
**Q3**: Validation transforms the input before comparing (hash/encrypt/XOR), so breaking at the comparison only shows ciphertext?
**A3**: Move the breakpoint earlier to "before the transform happens" or capture the inverse of the transform. If it's a symmetric transform (XOR, simple add), read the constant and algorithm and reverse it; if it's a hash you can't reverse, so switch to analyzing the algorithm at the transform function, or just brute-force (if the space is small). Key point: the comparison point shows the post-transform value—don't waste time here trying to invert a hash.
**Q4**: Byte-by-byte comparison but "only judges correct after the whole thing checks out", so you can't try byte by byte?
**A4**: If it's a whole-buffer comparison that "only passes when all correct", just dynamically read the expected value (A1/A2 above). If it's "per-character immediate feedback" (each character takes a path), use a side channel: timing/coverage-feedback byte-by-byte brute force, or angr constraint solving for each character.
**Q5**: The validation logic is VM-protected/obfuscated, so the breakpoint can't see a plaintext comparison?
**A5**: Orthogonal pivot—give up "reading the comparison" and switch to "symbolic execution solving". Use angr/Triton to set "output = correct" as a constraint and let the solver reverse the input, bypassing manual understanding of the obfuscated comparison logic. Or black-box fuzz + coverage to let the tool find an input that passes validation.

### In-place patch: skip validation / anti-debug and let it through
**Q1**: A validation branch is in the way and you want to directly modify the instruction so it always passes—what's the most reliable way?
**A1**: Locate that conditional jump (je/jne/jz), and dynamically `set $eflags` to temporarily flip the flag and verify "changing it lets it pass"; once confirmed, decide on persistence: changing EIP/eflags during debugging is temporary, so for the long term patch the bytes (je→jmp or nop out the jump, or change the test result). Verify temporarily first, then persist—don't just start hacking away.
**Q2**: After patching, the program crashes elsewhere, like there's integrity self-checking?
**A2**: When the code section is CRC/hash self-checked, changing bytes gets noticed. Countermeasures: switch to a debug-time dynamic patch (not written to disk—the self-check reads the original bytes but execution uses your modified ones), hardware breakpoint + register modification to bypass, or first patch the self-check function itself to always return "intact".
**Q3**: Want to patch but unsure which jump is the right one to change?
**A3**: Don't guess. Set breakpoints at the targets of both branches, run once with correct input to see which side is hit, run once with wrong input to see which side is hit, determine the branch corresponding to "pass", then work backward to figure out which jump needs to go where. Distinguish by behavior, not by reading assembly and guessing.
**Q4**: The patch is to advance debugging, but the final exploit targets remote, and you can't change bytes remotely?
**A4**: Key reminder—patching is only a means of local understanding/debugging; remotely you don't get binary modification rights. Remotely you rely on legitimate input to make it walk to the target branch itself, or on a memory-write primitive to modify the remote process memory at runtime. Don't mistake "patched it locally" for "solved the challenge".
**Q5**: Protection is too strong, and any patch gets defeated by self-check/anti-tamper?
**A5**: Orthogonal pivot—don't change code, change data/environment. Make the "data" the validation reads satisfy the condition rather than changing the "code": craft input that satisfies the condition, hook the external data source it depends on, or use LD_PRELOAD to replace the library functions it calls (change behavior without changing its own bytes), avoiding integrity checks aimed at the code section.

### Multithreading/subprocess: breakpoint hits but stops the wrong thread
**Q1**: The target forks a child process to handle requests, my breakpoint is in the parent, and I can't trace the child's logic—what to do?
**A1**: gdb follows the parent by default. `set follow-fork-mode child` makes it follow the child, or `set detach-on-fork off` keeps both parent and child. For network-service PWN (fork per connection) you must set the follow mode correctly first, otherwise the breakpoint just spins forever in the parent's accept loop.
**Q2**: Multithreaded program—once the breakpoint hits, all threads go haywire and variable values are sometimes right, sometimes wrong?
**A2**: First confirm the scheduling mode. `set scheduler-locking on` makes only the current thread run during single-stepping, preventing other threads from changing shared state in the gaps between your steps. Turn it off again when analyzing races. Use `info threads`/`thread N` to be clear about which thread you're looking at.
**Q3**: Want to break in "the child process/thread handling my connection", but there are many concurrent ones?
**A3**: Narrow it with conditions. Add a condition to the breakpoint matching your connection's characteristics (e.g. a certain fd, a certain request id, the buffer contents corresponding to a certain source port); or simply run the service single-process/single-threaded (many services have -d/debug/single-worker options) to simplify the debugging environment, get the logic working, then return to concurrency.
**Q4**: After fork the child immediately execs a new program, and all breakpoints are lost?
**A4**: exec replaces the image, so old breakpoints become invalid. `catch exec` to stop after exec, then set breakpoints on the new image; or use `set follow-exec-mode new`. If it's a setuid privilege-escalation chain, watch the permission/environment change points before and after exec.
**Q5**: Concurrent debugging is really unclear and races are hard to reproduce?
**A5**: Orthogonal pivot—switch from "online debugging" to "offline record and replay". rr supports recording multithreaded/subprocess execution and then deterministic replay, turning an unreproducible concurrency bug into a fixed trace you can study repeatedly; or use strace -f to fully record parent/child system calls and analyze the interaction sequence offline.

### Remote debugging: target on another machine/architecture
**Q1**: The target runs on an ARM/MIPS router or another machine, and you can't gdb directly locally—how to debug?
**A1**: Use gdbserver for remote debugging. On the target `gdbserver :port ./prog` (or attach with `--attach pid`), and locally the matching-architecture gdb-multiarch `target remote ip:port`. First confirm the target architecture (`file` output) and use the matching cross gdb, otherwise symbols/registers are all wrong.
**Q2**: The target is an embedded device, and you can't fit gdbserver in or lack permission?
**A2**: Switch to QEMU user-mode emulation: `qemu-arm -g port ./prog` directly starts a gdbstub, and you connect remotely from local. No real hardware, no gdbserver, and it also conveniently bypasses some anti-debugging that depends on real hardware. For system-level, use `qemu-system-*` full-system emulation + gdb attached to the kernel.
**Q3**: Remote connected but breakpoint behavior is weird and addresses don't match?
**A3**: Check whether the binaries on both ends are exactly identical (same file, same load base). Different library paths cause libc symbol/offset misalignment—locally you need `set sysroot`/`set solib-search-path` pointing to the target's library copies, ensuring the symbols gdb resolves match the target's runtime.
**Q4**: Remote debugging has high network latency and single-stepping is extremely slow?
**A4**: Single-step less, use breakpoints to jump straight there. Set conditional breakpoints to jump to the key point in one go, reducing round trips; or use local QEMU emulation instead of real-hardware remote to eliminate network round trips. Timing-sensitive anti-debugging is more easily triggered under slow remote, so emulate when you can.
**Q5**: The target device is completely closed off, and neither gdbserver nor QEMU can get on?
**A5**: Orthogonal pivot—switch from dynamic debugging to pure static + emulated fragment execution. Use Ghidra/IDA to statically reverse the core algorithm, and use Unicorn to separately emulate execution of the function fragment you care about (feed register/memory initial values, get the output), without running the whole real device. Downgrade "debugging the whole system" to "emulating one function".

### Stripped, no symbols: no idea where to set breakpoints
**Q1**: The binary is stripped, has no function names, and you want to set a breakpoint but don't know the function address—how to crack it?
**A1**: Library functions are unaffected—PLT/dynamic symbols are still there, so `b malloc`/`b system` still work. For its own functions, rely on three tricks: string cross-references (find the prompt string→xref), imported-function call sites (break at printf/read and then look at the call stack), and locating main at the entry (_start passes main as the first argument to __libc_start_main).
**Q2**: Want to bulk-recover symbols so subsequent breakpoints are easier to set?
**A2**: Use signature matching. IDA's FLIRT/Lumina and Ghidra's Function ID can identify statically linked libc functions (memcpy/strlen etc.) and auto-name them. Once the libc version is identified, load the corresponding symbols and a large batch of library function names comes back, so you can set breakpoints directly by name.
**Q3**: Statically linked and stripped, not even PLT, and library functions have no names either?
**A3**: Statically linked library functions must be identified by signature (FLIRT), or recognized by behavioral characteristics (e.g. memcpy's loop rep movs, malloc's arena operations). If you really can't recognize them, break by behavior: read/write ultimately go through syscalls anyway, so use `catch syscall read/write` to intercept at the syscall layer, independent of any symbols.
**Q4**: Only want to break "the function that handles the input", with no symbols at all?
**A4**: Fall back to the syscall layer. After `catch syscall read` (or recvfrom) hits, `finish` to return to the caller—that's the business function that reads the input; note the address and set a breakpoint there. Use syscalls as an "anchor" to work backward to the business function; strip can't stop that.
**Q5**: Too many functions, strings also obfuscated, and conventional location all fails?
**A5**: Orthogonal pivot—coverage-guided location. Use Pin/DynamoRIO/QEMU to record the set of addresses executed under different inputs, and diff out "the code blocks only triggered by a specific input"—that's the key function handling that input. Use runtime behavior diffing instead of static symbol location.

### watchpoint: want to know when a variable/memory is modified
**Q1**: Some global variable/flag changes mysteriously, and you want to catch the culprit modifying it—how?
**A1**: Hardware write breakpoint. gdb `watch *0xADDR` (or `watch varname`) stops when the memory is written, and `bt` directly gives the modifier's call stack. This is the most direct means to locate "who polluted my data", far more efficient than setting breakpoints function by function.
**Q2**: Set `watch` but it reports "software watchpoint" and runs extremely slowly?
**A2**: Software watchpoints rely on single-stepping checks, slow to the point of being unusable. Make sure to use hardware watchpoints—on most platforms gdb picks them automatically; if not, check whether you've exceeded the number of hardware debug registers (x86 has only 4 DRs), or whether the address is unaligned. On ARM/embedded, confirm the target supports hardware breakpoints.
**Q3**: Want to monitor a whole buffer being read or written, not just one byte?
**A3**: Hardware breakpoints have length limits (usually 1/2/4/8 bytes). When monitoring a large region, pick "sentinel bytes" (region start/end or key fields) to watch; or use `rwatch` (read)/`awatch` (read/write) as needed. To monitor an entire segment, use page-level protection (mprotect set non-writable, on write trigger SIGSEGV then look at the stack)—more flexible.
**Q4**: watch hits too many times, the variable is legitimately written many times, and you can't find the "abnormal" one?
**A4**: Add conditions. `watch var if var == 0xdeadbeef` (stop only when written to a specific value), or `if $rip == some region` to only care about writes in a certain code region. Use abnormal values/abnormal writers as filter conditions to skip the massive number of normal writes.
**Q5**: watchpoint hardware resources are insufficient, or the target doesn't support it, so you can't monitor?
**A5**: Orthogonal pivot—use page protection or record-replay instead. mprotect/VirtualProtect sets the target page non-writable, and a SEGV handler catches the writer (can monitor a large range); or after rr recording, do a reverse watch on the memory address (in reverse execution, find the last write), consuming no hardware debug registers.

### Verifying a ROP chain: built but won't work
**Q1**: The ROP chain is written but won't work locally—how to use the debugger to locate which gadget is the problem?
**A1**: Break at the return right before ret to the first gadget (i.e. the stack-overflow return point), then single-step `si` through the ROP chain, comparing each ret against your expected address to see which hop deviates. Check whether rsp points to the next item in your chain and whether registers like rdi/rsi are set correctly.
**Q2**: The chain crashes at some gadget midway?
**A2**: Look at the crashing instruction. Common pitfalls: the gadget has other side-effect instructions besides the pop you want (popping extra values causing stack misalignment), or the gadget address is miscalculated (PIE/libc base not added correctly). Check that gadget's disassembly and confirm the number of padding items you prepared on the stack matches the number it actually pops.
**Q3**: Stack alignment issue (movaps crashes at the system call)?
**A3**: On 64-bit, rsp must be 16-byte aligned before calling system/libc functions, otherwise movaps triggers SIGSEGV. Before entering system, check `p $rsp & 0xf`; if not 0, add a ret gadget to the chain for alignment compensation. This is the classic reason it works locally but fails remotely/in a specific environment.
**Q4**: Correct during single-step verification, but crashes when run continuously (continue)?
**A4**: This means the problem is in "the real execution environment without breakpoints"—possibly buffering/bad characters causing the chain to be truncated/rewritten during transmission. Check whether bad characters (\x00\x0a etc.) appear in the chain's addresses, and whether the read function received the whole chain at the expected length.
**Q5**: The chain logic is all correct but it just won't work, and repeated verification is futile?
**A5**: Orthogonal pivot—switch exploitation techniques to reduce dependence on long chains. The longer the ROP chain, the more fragile; switch to a shorter, more stable path: ret2libc single call to system, ret2dlresolve (leak-free), SROP (one sigreturn sets all registers at once), or hijack to one_gadget (getshell once a constraint is satisfied). Replace fragile long chains with "short chains/single points".
### one_gadget: constraints not satisfied, can't get a shell
**Q1**: You have the libc base and want to get a shell in one step with one_gadget, but jumping there doesn't spawn a shell — how do you investigate?
**A1**: Every one_gadget candidate comes with constraints (e.g. `[rsp+0x40]==NULL`, or rdx/rsi must be 0). `one_gadget libc.so` lists all candidates and their constraints. Set a breakpoint at the instant of the jump to the gadget, check one by one whether the current registers/stack satisfy some candidate's constraints, and pick the one that does.
**Q2**: None of the one_gadget constraints are satisfied right now?
**A2**: Don't give up — first see how far off you are. If the only thing missing is some register being 0, can you zero it with a gadget before jumping to the gadget? Or switch the hijack point — different trigger points (malloc hook/free hook/exit handler/return address) have different register contexts when execution reaches the gadget, so a different point may satisfy the constraints.
**Q3**: In newer glibc, __malloc_hook/__free_hook are gone — fewer hijack points?
**A3**: 2.34+ removed these hooks. Move to new hijack points: __exit_funcs (the destructor chain at exit, which with the pointer guard needs leaking/bypassing), the vtable of _IO_FILE structures (FSOP/House of ... series), or tls_dtor_list. The vehicle for jumping to one_gadget changed, but the idea is the same — find a "function pointer you can modify + the program will call".
**Q4**: Constraints are satisfied but the shell from execve("/bin/sh") exits immediately?
**A4**: Usually a stdin/stdout environment issue (especially remote). In the exp, confirm you haven't closed the streams before `p.interactive()`; if execve's third argument (envp) is invalid it may cause an exception — switch to a gadget with a cleaner rdx, or use ret2system with explicitly controlled arguments.
**Q5**: The one_gadget path is completely dead (constraints just won't be satisfied, or the version has no hooks)?
**A5**: Orthogonal pivot — give up "one step" and go back to controllable multi-step. Use ROP to explicitly set up arguments and call execve/system (controlling rdi/rsi/rdx yourself frees you from one_gadget constraints), or go orw (open-read-write) to read the flag file directly (suitable for sandboxes that ban execve). If you can't beat the constraints, build the context yourself.

### libc version identification: the root cause of all-wrong offsets
**Q1**: You leaked an address inside libc and want to compute the base, but you don't know which libc version the remote uses, so you can't determine offsets — what now?
**A1**: Use the low 12 bits of the leaked value (the page offset, unchanged by ASLR) to look up matching versions in libc-database/blukat.me. Leak the low three nibbles of one or two known symbols (e.g. the GOT values of puts/read), reverse-look-up candidate libcs in the database, download the corresponding .so and get all offsets.
**Q2**: The lookup returns multiple candidate libcs?
**A2**: Leak one more symbol to narrow it down — the low-bit combination of two symbols almost uniquely determines the version. Or look at environment clues from the challenge (Ubuntu version maps to a specific glibc). Once you have candidates, run your exploit locally against that libc; if it works, that's the one.
**Q3**: The challenge directly gives you the libc.so.6 file — do you still need to identify the version?
**A3**: If given, just use it to compute offsets, but still confirm "what's given is what the remote actually uses". Use `strings libc.so.6 | grep "GNU C Library"` to see the version, and pair it with the loader (`ld.so`) to run local tests with the correct version (`patchelf --set-interpreter`/LD_PRELOAD), avoiding false failures from a local loader mismatched with the challenge libc.
**Q4**: The version is right but the heap technique still fails?
**A4**: Minor version differences are also fatal — tcache (2.26+), safe-linking (2.32+), hook removal (2.34+), the various House of mitigations all hinge on specific versions. Pin it down to the minor version number and choose techniques according to that version's mitigation state; don't just match the major version.
**Q5**: You just can't find a matching libc, or it's a modified libc?
**A5**: Orthogonal pivot — an exploit that doesn't depend on libc offsets. Use ret2dlresolve (no libc address needed; abuse the dynamic linker to resolve system itself), or pure ROP finding gadgets in the program's own .text to do orw and read the flag. With a modified/unknown libc, shrink the attack surface to the parts you have certain information about: the program itself and the loader.

### Single-stepping is too slow: big loops/initialization eat time
**Q1**: Before the key logic there's a loop running millions of times or a big initialization; single-stepping there takes forever — how do you skip past it quickly?
**A1**: Don't single-step. Set a breakpoint on the first instruction after the loop and just `continue`; or `finish` the current function to jump to its return; `until` to exit the loop; `advance address` to go straight to a location. Use single-stepping only for the last few key instructions.
**Q2**: Inside the loop there's a particular iteration you care about (the problem only appears on the Nth iteration)?
**A2**: Pin that iteration with a conditional breakpoint. `b loop_body if $rcx==N`, or match on the data being processed (`if *($rdi)==target_value`). Let the debugger count the loop for you and stop right at the iteration you care about.
**Q3**: You want to count how many times the loop ran / how many times it hit, without stopping?
**A3**: Use `ignore breakpoint_number count` to skip the first N hits; or dprintf/command lists to print on hit without stopping (`commands`+`continue`), using the breakpoint as a log and observing in bulk rather than manually one at a time.
**Q4**: The initialization phase has lots of malloc/encryption, slowing down the whole debugging session?
**A4**: Skip the phases you don't care about — set the breakpoint directly at the business entry (e.g. after reading input in main), `starti` then one `continue` to get there, letting initialization run at full speed. Do fine-grained debugging only in the window you actually want to observe.
**Q5**: The loop has anti-debug timing that triggers as soon as you're slow, and fast-forwarding doesn't work either?
**A5**: Orthogonal pivot — skip it with emulation. Use Unicorn/Qiling to emulate this loop at full speed and get the resulting state, then move the state back to the real machine to debug the rest; or just patch out the timing check. Replace "running the loop on the real machine" with "emulating to compute the result" — fast and it dodges timing anti-debug.

### Self-modifying code/packing: breakpoint set before the code is decrypted
**Q1**: The statically seen code is junk instructions/encrypted and only decrypted at runtime; a breakpoint at the static address is garbage — what now?
**A1**: Let it self-decrypt first, then set the breakpoint. Set the breakpoint after the decryption loop and before the actually-decrypted code executes (usually after decrypting it jumps into the decrypted region — break at that jmp/call target); or set a hardware write breakpoint on the code page that will be written, stopping as soon as the write completes, when memory already holds the real instructions.
**Q2**: A packed program — you want to break at the original entry point (OEP)?
**A2**: Classic ways to find the OEP: the ESP law (the packer balances the stack after unpacking; set a hardware breakpoint on esp after the entry pushad, and when it pops back you're near the OEP), or mark the code section non-executable so it faults and stops when the packer jumps into the decrypted code. Once at the OEP you can dump + fix the IAT to get an unpacked sample.
**Q3**: The code modifies itself while executing (SMC), and the breakpoint byte gets overwritten by decryption?
**A3**: Software breakpoints (0xCC) get overwritten by self-modification or interfere with checksums. Switch to hardware execution breakpoints (which don't modify memory), set at an address where "the code is stable". If the whole region repeatedly self-modifies, set a write breakpoint on writes to that region and trace what it changes to each time.
**Q4**: Decryption depends on a runtime key/environment, so static unpacking won't work?
**A4**: Then do a pure dynamic dump. Run to the moment the code finishes decrypting and dump that region straight from memory (gdb `dump memory`) for static analysis. Don't aim for a complete unpack — just get the plaintext instructions of the region you care about.
**Q5**: The packer is too strong (virtualization protection/multiple layers), making both unpacking and dynamic analysis a struggle?
**A5**: Orthogonal pivot — don't unpack, just observe I/O semantics. Reversing VMP/Themida-style virtualization packers is extremely costly; go black-box instead: hook the key APIs it calls (network/file/encryption) and watch inputs and outputs, or trace the syscalls it ultimately makes, inferring functionality from "what it does externally" and bypassing "how it does it internally".

### Format string: locating the controllable fmt argument position
**Q1**: You suspect a format string vulnerability (printf directly consuming user input) — how do you confirm it dynamically and locate the argument offset?
**A1**: First confirm — input `%p %p %p`: if it echoes back verbatim it's an ordinary string; if it prints values from the stack (addresses/garbage) the vulnerability is confirmed. Then input a string of `AAAA%p.%p.%p...` or `%1$p %2$p ...`, and count which %p prints 0x41414141 — that index is the argument offset where your input sits.
**Q2**: You want to verify whether arbitrary write (%n) can hit the target address?
**A2**: Break inside printf, and after constructing the fmt, single-step to the %n handling and check the address it's about to write (pwndbg shows it), confirming it equals your target address and the written value equals the number of characters printed so far. Generating with pwntools `fmtstr_payload` and then dynamically verifying is the most reliable.
**Q3**: You can't find the offset of your input on the stack (the input is in another buffer)?
**A3**: When the input isn't on the stack, %n writing to a target relies on "an existing pointer chain on the stack" — find a pointer on the stack that points to the stack, use it to locate first, then do multi-level %n indirect writes. Or change approach: many fmt exploits don't need the input on the stack; overwriting the GOT/return address only requires being able to use some existing stack pointer.
**Q4**: %n is disabled (FORTIFY's %n check) or output length is limited?
**A4**: `_FORTIFY_SOURCE` forbids %n in writable memory. Switch to read-only primitives: pure leak (%p/%s leaking canary/libc/stack addresses) combined with another write primitive; or if it's only a length limit, use `%hn`/`%hhn` for small writes in stages, writing the target byte by byte, bypassing a one-shot large-number write.
**Q5**: The fmt path can't be exploited (checks too strict/offset uncontrollable)?
**A5**: Orthogonal pivot — demote fmt to a pure info-leak engine and combine it with other vulnerabilities. Even if it can't arbitrary-write, fmt's ability to leak canary/libc base/PIE base is very strong; feed these leaks into a stack overflow/heap vulnerability to complete the exploit. When one vulnerability won't land, use it as an intelligence source and combine it with other primitives.

### canary: stack overflow blocked by canary
**Q1**: The stack overflow triggers, but on return __stack_chk_fail reports a canary crash — how do you proceed?
**A1**: First locate the canary's position and value on the stack in gdb (pwndbg `canary`), and see whether your overflow must cross it. If you can achieve the goal without overwriting the canary (e.g. only changing some local pointer), that's best; otherwise you must first leak the canary value and write the original value back when overflowing.
**Q2**: How do you leak the canary?
**A2**: Find an info-leak primitive: format string %p printing the stack (the canary's signature is a lowest byte of 00 and random remaining bytes), out-of-bounds read, or combining a "byte-by-byte write without truncation" input function (read without adding 00) with byte-by-byte brute force (write one more byte each time; no crash means that byte is correct — suitable for services without ASLR or with fork keeping the canary unchanged).
**Q3**: You want to brute-force the canary byte by byte in a fork service?
**A3**: Child processes forked inherit the parent's canary (not re-randomized), so you can brute-force byte by byte: for each position try 0~255, if the child crashes try the next, if not it's a hit — at most 8*256 tries for 8 bytes. The premise is that a crash doesn't stop the parent from continuing to fork. Confirm the service is a fork model before using this trick.
**Q4**: You leaked the canary but it still crashes after writing it back?
**A4**: Check whether you only leaked/overwrote part of the bytes, or computed the canary position wrong. Between the canary and the return address there's also the saved rbp, so the layout must be precise. Compare against the actual stack frame in gdb: input→buf→canary→rbp→retaddr, verifying each offset item by item.
**Q5**: There's no leak primitive at all, and it's not a fork model — the canary can't be bypassed?
**A5**: Orthogonal pivot — bypass the "return address" path that the canary protects. The canary only protects function returns, not: the GOT/function pointers (modifying these doesn't go through the canary check), pointers in local structs (before the canary, overwritable), and targets on the heap. Switch to a write target that doesn't trigger the stack canary, or switch to an input point/function without canary enabled.

### Environment mismatch: works locally, fails remotely
**Q1**: The exp reliably gets a shell locally, but the exact same input fails remotely — where do you start investigating?
**A1**: In "most likely" order: ① different libc version (all offsets wrong) ② different initial stack environment (argv/envp/number of environment variables changes the stack layout → affects stack addresses/alignment) ③ buffering/interaction timing (remote recv is split into packets, local receives it all at once). Lock down the libc version as the number-one suspect first.
**Q2**: You suspect an interaction timing/send-receive issue?
**A2**: Locally use `p = remote` against a service you started yourself to reproduce remote behavior; check whether each `recvuntil` actually received the expected delimiter (the remote may not have the prompt string you assumed locally). Replace fragile fixed-length recv with `p.recvrepeat`/precise `recvuntil` to eliminate packet-splitting differences.
**Q3**: You suspect a stack address/alignment difference?
**A3**: A remote envp/argv different from local shifts the stack, invalidating hardcoded stack addresses, or the 16-byte alignment state differs (system movaps crash). Avoid hardcoded stack addresses in the exp (use leaks + relative), and reserve a ret gadget in the ROP chain as an alignment fallback.
**Q4**: You want to reproduce locally in an environment close to remote?
**A4**: Build a consistent environment with the challenge's Dockerfile/libc/ld: `patchelf --set-interpreter ./ld --set-rpath . ./prog` to make local run with the challenge's loader+libc, or debug directly in a container of the same version. Align the environment before debugging; don't fake-test with your machine's system libc.
**Q5**: Everything is aligned with remote and it still fails — out of options?
**A5**: Orthogonal pivot — improve exploit robustness rather than pursuing exact reproduction. Remote has variables you can't see (ASLR entropy, concurrency, timeouts). Switch to more jitter-resistant techniques: heap spray/large nop sled for fault tolerance, multi-attempt scripts (brute-force low entropy for remote ASLR, reconnect to keep addresses under fork), and replace "needs precision" steps with "probabilistic hit" strategies.
### seccomp sandbox: getshell won't start
**Q1**: I've got the execution flow but `execve("/bin/sh")` does nothing—suspect seccomp. How do I confirm?
**A1**: Inspect the filter statically/dynamically: `seccomp-tools dump ./prog` lists the banned syscalls directly. If execve/execveat are banned, spawning a shell is a dead end—check which ones are allowed (usually open/read/write remain → go the orw route to read the flag). Get the whitelist first, then decide the exploitation direction.
**Q2**: Confirmed execve is banned, but open/read/write are allowed?
**A2**: Switch to orw: build a ROP chain `open("flag",0)` → `read(fd,buf,n)` → `write(1,buf,n)` to read the flag file out and print it directly, no shell needed. Use a debugger to verify each syscall's register arguments are correct and the fd return value is as expected.
**Q3**: Even open is banned, only openat/other variants allowed?
**A3**: Look for equivalent syscalls in the whitelist—openat for open, readv/preadv for read, sendfile to send the file straight to fd 1 (one step to the flag, no buf needed). seccomp often only bans specific numbers; bypass with functionally equivalent syscall numbers.
**Q4**: The filter also restricts architecture (bans x32/bans specific registers)?
**A4**: Some filters check arch to prevent x32 syscall mixing. The old trick is switching to x86-32 compatibility mode to use a different syscall table, but if the filter already validates arch==x86_64 it's blocked. Go back to finding a viable combination within the whitelist; don't keep banging on a specifically blocked path.
**Q5**: The whitelist is extremely narrow, can't even assemble orw?
**A5**: Orthogonal pivot—don't read the flag file, switch the information exit or the privilege-escalation surface. If network syscalls are allowed (socket/connect/sendto), exfiltrate the flag out-of-band; if this is one link in a privilege-escalation chain, the goal may not be reading a file but changing some state. Re-read the problem: with a sandbox this strict, the intended solution may not go through execve/orw at all, but a logic bug or side channel.

### catch syscall: anchoring behavior from the syscall layer
**Q1**: I have no idea what this program does and there are no symbols—want to quickly grasp its behavior from the syscall layer. How to start?
**A1**: `catch syscall` breaks on all syscalls (or specify `catch syscall open read write connect`); on each hit, inspect the syscall number and arguments in registers. This is the lowest-level truth of "what the program does to the OS"—more reliable than chasing any userland code, and anti-debugging struggles to fake real syscalls.
**Q2**: Want to focus on a certain class of behavior (file/network)?
**A2**: Only catch the relevant syscalls: file class open/openat/read/write/unlink, network class socket/connect/bind/sendto/recvfrom, process class execve/fork/ptrace. Pick by suspected functionality to avoid drowning in irrelevant syscalls. Catch ptrace especially—it's a hallmark of anti-debugging.
**Q3**: After a syscall hit, want to know which piece of business code issued it?
**A3**: On hit, `bt` to see the stack, or `finish` to return to the call site—that's the function that initiated the operation. Use the syscall as an anchor, `finish` up to the business layer, back out the key function address, then set finer breakpoints.
**Q4**: The program uses the syscall instruction directly (not via libc wrapper), so `b read` doesn't break?
**A4**: Static compilation or hand-written syscalls bypass libc symbols, so `b read` naturally won't break—but `catch syscall read` still does, because it intercepts the kernel boundary regardless of how you enter the kernel. This is exactly catch syscall's core advantage over function breakpoints.
**Q5**: The syscall layer shows nothing either (logic is all userland computation, almost no syscalls)?
**A5**: Orthogonal pivot—pure-computation programs (crackme/algorithm challenges) don't syscall; go back to userland with coverage/taint analysis. Use Pin/Triton for taint tracking to trace how input bytes flow through the computation to affect the verdict, or angr symbolic execution to solve. Syscall anchoring suits I/O-heavy programs; pure algorithms need data-flow analysis tools.

### Dynamic key extraction: grab plaintext/keys of crypto functions
**Q1**: The program encrypts data before sending/storing; want the plaintext or key—where to break?
**A1**: Break on the input side of the crypto function (before plaintext enters) and at the key-loading point. If using standard libraries (OpenSSL EVP_*, CryptEncrypt), break directly on those APIs—the first argument area is often the plaintext/key; for self-implemented ones, watch the data flow and break at "the last transformation before network send/file write"—before that, memory holds the plaintext.
**Q2**: Want to grab the symmetric key?
**A2**: The key is either hardcoded (statically search high-entropy constants/S-box signatures to identify the algorithm) or derived at runtime. Break at the entry of the crypto core function—the key is usually a parameter or just set up into some struct; set a read breakpoint on the memory storing the key to see who wrote it during initialization.
**Q3**: Just want to decrypt the ciphertext it receives (don't care about algorithm details)?
**A3**: Reuse the program's own decryption function—control it with a debugger, put your ciphertext into its decryption input buffer, manually call its decryption function (gdb `call`), and let the program decrypt it for you. Much faster than reimplementing the algorithm yourself.
**Q4**: The key is negotiated per session (TLS/DH)?
**A4**: Grab the negotiated session key, not the long-term key. Break at the moment symmetric encryption is enabled (key already negotiated), dump the session key from memory; or hook the crypto function to record the plaintext on the side. Don't reverse the key-exchange math—just grab the landed session key.
**Q5**: Crypto is in a protected/obfuscated region, breakpoints can't get in?
**A5**: Orthogonal pivot—don't touch the algorithm, do an end-to-end bypass. Instrument at the clean boundaries "before data enters encryption" and "after it exits decryption" (usually business-layer buffers), or LD_PRELOAD-hook the crypto library functions it calls to record in/out arguments. Turn "reverse the algorithm" into "grab data at the plaintext boundary."

### Breakpoints won't hit: troubleshooting non-hits
**Q1**: Set a breakpoint, `continue`, but it runs to completion/crashes—the breakpoint never hit. What to check first?
**A1**: First confirm the breakpoint is actually set at an address that will execute. `info breakpoints` to see if it's resolved (pending means the module isn't loaded); with PIE/shared libraries not yet loaded, the address is wrong. `starti` to stop at the earliest point, wait for the target module to load (`catch load`) then set the breakpoint, or use symbol names to let gdb bind lazily.
**Q2**: The breakpoint shows as set and the address is right, still no hit?
**A2**: That code may simply never execute (took another branch)—first confirm control flow really reaches here: set a breakpoint at an earlier mandatory point to verify. Or the process forked and you're breaking on the one that doesn't run this code (see follow-fork). It could also have been detached early by anti-debugging.
**Q3**: Break on a library function but the program uses static linking/inlining, so the symbol name points to the wrong place?
**A3**: Inlining/LTO makes "functions" disappear or duplicate. Check `info line`/disassembly to confirm the address you broke on is really that logic. With static linking, `b read` may break inside libc rather than the business call site—break on the specific address or the syscall layer instead.
**Q4**: Hardware breakpoint set but not responding?
**A4**: The hardware debug registers may be occupied by the target itself (anti-debugging writes DR registers to clear your breakpoints), or you've exceeded the count limit (x86 has only 4). Check DR register state, reduce the number of simultaneous hardware breakpoints, or switch to software breakpoints for cross-validation.
**Q5**: No breakpoint of any kind hits, as if systematically interfered with?
**A5**: Orthogonal pivot—change the observation mechanism. When in-process breakpoints are killed by anti-debugging, observe out-of-process/kernel-level: ftrace/eBPF/uprobe kernel probes, Intel PT to record full control-flow traces, or QEMU emulation instrumentation. Shift from "set breakpoints inside its process" to "record traces outside it."

### Reverse debugging: know the result, not the cause
**Q1**: A variable ends up with a bad value, but the process that corrupted it ran long ago and rerunning is hard to reproduce—how to trace backward?
**A1**: Use time-travel debugging. `rr record ./prog` to record once, in `rr replay` run to where the bad value appears, `watch` that memory then `reverse-continue`—reverse-execute to "the last write to it" and pinpoint the pollution source directly. Forward debugging requires repeated reruns and guessing; reverse debugging gets it in one step.
**Q2**: Under rr the program behaves differently than bare-metal (doesn't reproduce under rr)?
**A2**: rr serializes multithreading, which may mask races. If the bug depends on real concurrency, rr may fail to reproduce it—then switch to non-deterministic recording or just grab a crash core dump for post-mortem analysis. Decide whether to use rr based on whether the bug depends on concurrency.
**Q3**: Want to reverse-find "who changed this function pointer to an illegal value"?
**A3**: In replay, `rwatch`/`watch` that pointer, `reverse-continue` to stop at the last write point, `bt` gives the call stack that changed it. For bugs like UAF/type confusion/overflow overwriting a function pointer where "the culprit is far away," reverse watch is the fastest way to locate.
**Q4**: rr doesn't support the target architecture (ARM/embedded)?
**A4**: rr mainly supports x86. When the target is ARM/MIPS, fall back to QEMU full-system emulation record/replay, or gdb's built-in `record` (process record, slow but can reverse), or add dense logging (dprintf printing state each step) to reconstruct the timeline offline.
**Q5**: Reverse debugging also can't locate the root cause (state pollution too scattered across processes/modules)?
**A5**: Orthogonal pivot—bring in taint analysis to trace data origin. Reverse execution excels at "who wrote last," but when pollution spans multiple hops, use Triton/Pin taint tracking to mark "which input byte the bad value flowed from," finding the root cause from the data-propagation chain rather than the time dimension.

### Choosing a debugger: gdb family or something else
**Q1**: Starting a new task, which debugging toolset should I use? What's the criterion?
**A1**: Decide by platform + target. Linux ELF/PWN → gdb+pwndbg/gef (heap visualization, ROP, one-click leak); Windows → x64dbg (userland)/WinDbg (kernel & complex); cross-arch/embedded → gdb-multiarch+gdbserver/QEMU; macro analysis paired with IDA/Ghidra static. Don't use one hammer for every nail.
**Q2**: Native gdb is too hard to use—pwndbg/gef/peda, which to pick?
**A2**: For PWN scenarios pwndbg is the most complete (heap/bins/vis, telescope, auto leak), gef has a friendly UI and many plugins, peda is older. Install one that's enough, don't install all (command conflicts). The core requirements: heap visualization, automatic register/stack context display, and pattern/rop helpers.
**Q3**: Facing a Windows kernel driver/BSOD-level target?
**A3**: x64dbg is userland; for kernel you need WinDbg + two-machine debugging (VM+serial/network) or local kernel debugging. Drivers, rootkits, kernel privilege-escalation vulnerabilities must use the WinDbg family—don't expect a userland debugger to do it.
**Q4**: The target has strong anti-debugging, mainstream debuggers are detected on entry?
**A4**: Switch to a stealthier combination: x64dbg+ScyllaHide, gdb with LD_PRELOAD anti-anti-debugging, or directly use emulators (QEMU/Qiling)/DBI frameworks (Frida/Pin)—they don't attach via traditional ptrace/debug port, so the anti-debugging detection surface differs.
**Q5**: All interactive debuggers are shut out by the target environment (no GUI, no permissions, strict detection)?
**A5**: Orthogonal pivot—use DBI/instrumentation instead of interactive debugging. Frida scripted hooks (no GUI, can inject into production processes), Pin/DynamoRIO instrumentation recording, or pure static + Unicorn emulation. Shift from "a human single-stepping in front of a debugger" to "script-automated instrumentation collection," suited to unattended/restricted environments.

### Taint/coverage: too much input, don't know which byte matters
**Q1**: A large input (hundreds of bytes), only a few bytes affect the verdict—how to quickly find the key bytes?
**A1**: Taint analysis. Use Triton/libdft/Pin to mark the input as a taint source, run once and see which bytes' taint propagates to the comparison operands of the verdict branch—those are the key bytes. Far more precise than byte-by-byte diff probing.
**Q2**: No taint tools—how to find them with a crude method?
**A2**: Coverage differential: mutate the input byte-by-byte (or in blocks), record the basic-block coverage each time (using QEMU/DynamoRIO bbtrace); bytes whose coverage changes are the key bytes affecting control flow. The manual version is "change one byte and see if behavior changes."
**Q3**: After finding the key bytes, want to solve for their correct values?
**A3**: Hand it to constraint solving. angr/Triton builds symbolic variables for the key bytes, sets "reach the passing branch" as the goal, and the solver solves for satisfying values. Or when the space is small, just brute-force those bytes. Don't manually reverse the transformation logic.
**Q4**: Taint propagation breaks (data passes through some opaque transformation/lookup table)?
**A4**: Table-driven/bitwise operations often make taint analysis "blurry" (over-tainting or losing taint). Dump data before and after the transformation point and bridge manually, or use Unicorn emulation separately for that transformation to build an input-output mapping, then splice it back into the overall analysis.
**Q5**: Taint+coverage+symbolic execution all fail on this target (path explosion/obfuscation)?
**A5**: Orthogonal pivot—fall back to black-box fuzzing + manual. When obfuscation defeats all automated tools, use coverage-guided fuzzing (AFL++ qemu mode) to brute-force luck for a passing input, while manually reversing only the most critical small piece of verdict logic. Give up "fully understanding," pursue "finding an input that passes."
### Attaching to a Running Process: Timing and Pitfalls of attach
**Q1**: The target is already running (daemon / already-triggered state) — should I attach or restart under the debugger?
**A1**: If the state is hard to rebuild (established connections, already-loaded runtime data), attach: `gdb -p PID`. If you need to watch initialization from the start, restart under the debugger. attach pauses the process, so be careful not to attach to the wrong worker (for multi-process services, use `pstree`/`ps` first to find the PID actually handling your request).
**Q2**: attach reports insufficient ptrace permission?
**A2**: That's the `ptrace_scope` restriction (Yama). With root, `echo 0 > /proc/sys/kernel/yama/ptrace_scope`; without root you can only trace child processes you started yourself (parent-child exemption), so switch to launch-under-debugger instead of attach, or use a method with CAP_SYS_PTRACE.
**Q3**: Attached successfully, but the process is stuck in some unrelated wait (blocked in accept/read)?
**A3**: Normal — it's waiting for input. Set your breakpoints first, then `continue`, then trigger it to work from outside (send a request / provide input) so it runs to your breakpoint. Don't blindly single-step at the blocking point right after attach.
**Q4**: Can attach be detected by the target?
**A4**: Yes. attach is also ptrace; if the program checks for a tracer (reading TracerPid from /proc/self/status, or having already claimed the slot via TRACEME) it will notice. If you need stealth, use anti-anti-debugging to hide TracerPid, or switch to non-ptrace observation (eBPF/uprobe).
**Q5**: The target is a short-lived process (fork-exec, gone in a flash) — attach can't make it in time?
**A5**: Orthogonal pivot — don't attach; instead "suspend on launch" or record externally. Use `LD_PRELOAD` injection to `raise(SIGSTOP)` before main and wait for you to attach, or have gdbserver take over from the start; for batch analysis of short-lived processes, use strace -f/eBPF to record the whole run and analyze afterward rather than attaching in real time.

### Memory Search: Knowing the Value but Not the Address
**Q1**: You know some value (plaintext password, HP, some flag) is in memory but not its address — how do you locate it?
**A1**: Memory search. In gdb pwndbg, `search value` (supports strings/bytes/dword), or the `find` command to scan all memory; the game-trainer approach (Cheat Engine) does progressive "changed/unchanged" searches on an unknown initial value. Once you locate the address, set a watch to see who reads/writes it.
**Q2**: The search returns a pile of matching addresses?
**A2**: Narrow it down: change program state so the value changes, then search for the new value and intersect (progressive filtering); or filter by memory region (after `vmmap`, search only heap/bss/stack matches, excluding irrelevant mappings). Filter over multiple rounds down to a unique hit.
**Q3**: The value is stored encoded/encrypted, so plaintext search fails?
**A3**: Not finding plaintext means it's stored in transformed form. Work backwards — break in the function that processes the value, look at the raw form in memory at the moment it's loaded/decoded, note that storage format and search for it; or locate it directly at the clean decoded copy.
**Q4**: You want to locate a pointer/struct rather than a scalar value?
**A4**: Search for pointers to a known address (find who references the target) — `search -p known_address` finds pointers to it in stack/heap, and you walk up layer by layer to the root object. This is the common technique for rebuilding object relationship graphs and locating a struct's base address.
**Q5**: Memory search comes up completely empty (value is computed dynamically and never lands, or lives in registers/encrypted heap)?
**A5**: Orthogonal pivot — go from "searching data" to "tracing code." When the value doesn't reliably land in memory, break at the operation point where it's used (comparison/display/network send) and grab it straight from the registers at the use site, rather than fishing for a needle in static memory. Follow "who uses it."

### Conditional Breakpoint Expressions: Writing Complex Hit Conditions
**Q1**: You want to stop only when a "specific object/specific request" enters a function — how do you design the conditional breakpoint expression?
**A1**: Use argument contents as the condition. `b handler if $rdi->id == N` (by struct field), `if strcmp((char*)$rdi, "target")==0` (by string, gdb can call strcmp), `if $rsi==specific_fd`. Make the condition precisely match the one call you care about, skipping hundreds or thousands of irrelevant hits.
**Q2**: The condition needs to dereference multi-level pointers / read struct fields?
**A2**: With symbols, just `p->field->sub`; when stripped, use offsets `*(long*)($rdi+0x18)==value`. First, on one hit, manually `x` out the struct layout to confirm the offset, then put the offset into the condition. If the conditional breakpoint runs slowly, the expression is too heavy — simplify it.
**Q3**: The conditional breakpoint slows the program to unusable (evaluated on every hit)?
**A3**: A software conditional breakpoint returns to gdb to evaluate on every hit, which crushes high-frequency points. Fixes: use a hardware breakpoint + condition, push the condition down (add the condition at a higher-level function with fewer hits), or use dprintf to only log without stopping + grep afterward. Use heavy conditions sparingly on hot paths.
**Q4**: You want to "automatically do a series of actions after the first condition is met"?
**A4**: Use `commands` to attach a command list to the breakpoint (on hit, dump registers/memory, modify values, then continue), automating interactive debugging. Combined with gdb scripts you can implement complex logic like "only really stop after N hits."
**Q5**: The condition logic is too complex to write as a gdb expression?
**A5**: Orthogonal pivot — use scripted DBI instead of expressions. In Frida/gdb-python, write the hit test in a full programming language (arbitrary complex logic, cross-call state, regex matching), far more powerful than a one-line gdb conditional expression. When conditions get complex, upgrade to programmable hooks.

### Validating Exploit Primitives: Did the Write Land, Did the Read Come Back Right
**Q1**: I think I have an arbitrary write primitive and want to confirm in the debugger that it really writes to the target address — how?
**A1**: Break right before the write fires, single-step to the actual store instruction (mov [dst], val), `p $dst_address` to confirm it equals the target, `p value` to confirm it equals the expected value, and after execution `x` the target address to verify the write succeeded. Don't assume "logically it can write" means it really can — alignment, bounds checks, and type truncation can all make it miss or write wrong.
**Q2**: The primitive is "arbitrary read" — how do you confirm the range and content read?
**A2**: Break at the read point, check whether the source address and length are really under your control, and whether they get clamped (length checks truncate). Does the read content include the target you want to leak (canary/pointer)? Many "arbitrary reads" actually have hidden bounds; a dynamic check reveals it.
**Q3**: The write primitive can only write restricted values (can't write 0, only small numbers, byte-alignment limits)?
**A3**: Know the limits to plan the exploit. Probe dynamically: which values can be written, how many bytes, address granularity. With 00 truncation, use byte-by-byte/partial overwrite; if it can only add and not write arbitrarily, use relative modification. Precisely measure the primitive's "capability boundary" and design the exploit to hug that boundary.
**Q4**: The primitive can only be used once (process state is corrupted after triggering)?
**A4**: A one-shot primitive must be a one-hit kill — prioritize writing a target that "cascades into a stronger capability" (change a length field to get OOB, change a pointer to get arbitrary read/write). In the debugger, confirm whether this one write lets you continue to the next step, and plan the priority of write targets.
**Q5**: Repeated validation shows the primitive is really too weak (too restricted, uncontrollable)?
**A5**: Orthogonal pivot — find a stronger primitive or combine primitives. A weak write + a weak read often combine into arbitrary read/write (read to leak an address → write to change a pointer → read/write again). Or switch vuln points and re-search: audit other input surfaces for a cleaner OOB/UAF. Don't force a full exploit chain out of one crippled primitive.

### Inlining/Optimization: Source-Level Breakpoint Misalignment
**Q1**: You have source with debug info, but a breakpoint on some line stops elsewhere or doesn't stop at all — what's going on?
**A1**: Compiler optimization (-O2) inlines, reorders, and eliminates code, so source lines and machine instructions no longer correspond one-to-one. Use `disassemble /s` to see the actual instructions for a source line, and break by instruction address rather than source line; or debug the logic with an unoptimized (-O0) rebuild and take the conclusions back to the optimized version to verify.
**Q2**: After optimization, `p var` shows "optimized out"?
**A2**: The variable was put in a register or eliminated. Check which register it's currently in (`info scope`/look at the disassembly to see which register carries it) and read the register value directly; or observe at a point where the variable must reside in memory (address-taken, passed across functions). Don't believe "optimized out" means you can't get it.
**Q3**: You want to break at the entry of an inlined function, but it no longer has its own address?
**A3**: After inlining, that "function" is scattered throughout the caller's body. Find the inlined-expanded instruction sequence in the caller (identify by source line or pattern) and break there; if inlined in multiple places, each call site has a copy, so break at all of them or pick the call site you care about.
**Q4**: Optimization merges your breakpoint location with adjacent code, and single-stepping jumps around out of order?
**A4**: Instruction reordering/software pipelining makes single-stepping bounce back and forth across source lines — that's a normal optimization artifact. Don't be fooled by line numbers; follow the data flow at the disassembly level (which register holds what) rather than source-line order to understand execution.
**Q5**: Optimization + LTO makes the whole function structure unrecognizable, and source-level debugging completely fails?
**A5**: Orthogonal pivot — abandon source level and go back to pure assembly-level dynamic analysis. Treat it as a source-less binary: break at data boundaries (input/output/syscall), watch actual register and memory values, and be behavior-driven rather than source-driven. Under heavy optimization, source is only a reference; trust the runtime truth.

### Picking a Hook Point: Which Function Pointer Is Most Worth Changing
**Q1**: With an arbitrary write, you want to hijack a function pointer "the program will definitely call" to gain control flow — which one?
**A1**: The criteria are "writable + definitely called + call timing controllable." Classic candidates: GOT entries (writable when RELRO is off; after changing, the next call to that library function is hijacked), __free_hook/__malloc_hook (older glibc), exit handlers, _IO_FILE vtable, C++ vtable. In the debugger, confirm the target pointer is writable (check permissions with vmmap) and that you can trigger it being called.
**Q2**: Full RELRO is on, so the GOT is read-only and can't be changed?
**A2**: If the GOT isn't writable, switch targets: function pointers on the heap (vtable, callback structs), function pointers in the writable data segment, or indirect call sites that don't go through the GOT. Full RELRO only locks the GOT; the program's own writable function pointers can still be changed.
**Q3**: Newer glibc removed the malloc/free hooks?
**A3**: 2.34+ has no such hooks; pivot to FSOP (forge an _IO_FILE chain, hijack the vtable, triggered on program exit/fflush), __exit_funcs (need to handle pointer guard encryption — first leak the guard at fs:0x30 or use an unencrypted path), or find the program's own callback mechanism.
**Q4**: You changed the pointer but it crashes when called (wrong arguments/context not satisfied)?
**A4**: The hijack point determines the register context at call time; jumping straight to system requires rdi to point at "/bin/sh". If rdi in that context isn't what you want, jump to a one_gadget (find one matching the context) or first go through a gadget to adjust registers before entering the target. In the debugger, check the registers at the moment of hijack.
**Q5**: All the conventional hook points are unwritable/unreachable?
**A5**: Orthogonal pivot — don't hijack a pointer; hijack a "data decision." Change a length/size/index field to gain a stronger OOB capability, or change a pointer to data to achieve arbitrary read/write (rather than direct control flow), using data-plane capability to indirectly construct a control-flow hijack instead of stubbornly hammering some function pointer.

### TLS/Early Anti-Debugging: Problems Before main
**Q1**: The program detects the debugger/decrypts before main (during initialization), and breaking at main is already too late — what now?
**A1**: Break earlier. TLS callbacks (Windows — callbacks in the PE's TLS directory run before the entry point) and .init_array/constructors (Linux — constructors before main) are common early detection/decryption points. In x64dbg set a "TLS callback" breakpoint; in gdb use `starti` to start from the first instruction — don't default to stopping at main.
**Q2**: You suspect there's anti-debugging in .init_array?
**A2**: Use `info functions`/look at the function pointers in the .init_array section and break at each one's entry. These run before main, and anti-debugging/self-decryption loves to hide here. After `starti`, `b *(init_array entry)` and step through each.
**Q3**: A Windows TLS callback checks PEB.BeingDebugged?
**A3**: TLS callbacks run before the process's main thread entry, even before your attach completes. Use "suspend on launch" debugging (launching the process directly in x64dbg stops at the system breakpoint, earlier than TLS) + ScyllaHide to pre-hide the PEB; or break at the TLS callback address to ensure you stop before it executes.
**Q4**: Early detection somehow changes the subsequent decryption key (detects debugging and decrypts wrong)?
**A4**: This is "anti-debugging coupled with decryption" — after detection the program doesn't crash but decrypts wrong code and keeps running, very stealthy. You must bypass at the early detection point (make it think it's not being debugged) rather than reacting only after it crashes. Break at the detection branch and force the "not debugged" path.
**Q5**: Early anti-debugging is too stubborn, and the process is polluted the moment it starts?
**A5**: Orthogonal pivot — statically eliminate or emulate the early code. Statically patch out the checks in the TLS callback/init (change them to just return), or use Qiling/Unicorn to emulate the init phase (PEB/ptrace detection naturally fails in an emulator), get the decrypted state, then switch to the real machine to debug the rest.
### GOT/PLT Observation: Lazy Binding and Hijack Verification
**Q1**: I want to understand how a call to some library function goes through PLT/GOT, and whether it can be hijacked — how do I watch it dynamically?
**A1**: Set a breakpoint at the first call to that function, single-step into the PLT stub, and watch it jump to the GOT: on the first call the GOT points to PLT+6 (back to the resolver), and after `_dl_runtime_resolve` resolves it the GOT is filled with the real libc address, after which it jumps directly. Only by seeing this lazy binding process clearly do you know the timing and effect of modifying the GOT.
**Q2**: I want to confirm whether a given GOT entry can be hijacked by my write primitive?
**A2**: Use `vmmap` to check the GOT segment permissions (under Partial RELRO, .got.plt is writable; under Full RELRO it's read-only). If writable, use the write primitive to change that entry to the target address, and the next time the program calls the corresponding function it executes your target. Before modifying, use `x` to record the original value, and verify after modifying.
**Q3**: I want to use _dl_runtime_resolve for ret2dlresolve?
**A3**: This trick avoids leaking libc — forge Elf_Sym/Elf_Rel structures to fool the resolver into resolving system. Dynamic verification: set a breakpoint at the call to _dl_runtime_resolve in PLT[0], and check whether the reloc offset you constructed and the forged structures are read correctly. The structure layout is error-prone, so you must verify field by field dynamically.
**Q4**: Does Full RELRO make both ret2dlresolve and GOT overwriting fail?
**A4**: Under Full RELRO the GOT is read-only and fully resolved at startup, so these two tricks are basically dead. Pivot to paths that don't depend on the GOT: direct ret2libc (requires a leak), stack ROP, or the program's own function pointers/vtable. RELRO only protects the GOT, not anything else.
**Q5**: Is this entire PLT/GOT exploitation dimension sealed off by mitigations?
**A5**: Pivot orthogonally — leave the "linker mechanism" dimension. Switch to data-structure hijacking (_IO_FILE/FSOP, function pointers in the heap), or pure stack ROP/SROP. GOT/PLT is just one vehicle for control-flow hijacking; when mitigations seal it off, switch to another vehicle — the exploitation goal (gaining control flow / reading the flag) stays the same.
