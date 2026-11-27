# Reverse PWN · Static Reverse-Engineering Entry and Target Function Location

### How to Get Started in the First Minute with an Unfamiliar Binary
**Q1**: You have an unknown ELF/PE in hand and haven't opened a disassembler yet — what's the first decision to make?
**A1**: Do "zero-cost intelligence gathering" before talking about reversing. Order: `file` (architecture/bitness/whether stripped/static or dynamic linking) → `checksec` (RELRO/Canary/NX/PIE) → `strings -a` rough scan (URLs, paths, format strings, error messages, compiler banner) → `nm`/`readelf -s` to see whether symbols are retained. Criterion: these few commands decide within 30 seconds what posture you'll use later — dynamic linking + symbols = charge straight at main; static + stripped = you need to do symbol recovery first.
**Q2**: `file` shows statically linked, stripped — symbols are gone all at once. Panic?
**A2**: Don't panic; this is the norm, not an anomaly. Static + stripped means libc is compiled in too, so you actually have plenty of resources for finding gadgets later; stripped only means no function names, not no functions. Switch to "inferring from the entry point and constants" rather than "finding by name."
**Q3**: strings dumps a pile of output — how do you extract valuable clues from it?
**A3**: Prioritize: `/bin/sh`, `system`, `flag`, format strings like `%s/%d/%n`, `Segmentation fault`, menu text ("1. Add / 2. Delete"), GCC/Clang version strings, libc paths. Menu text is especially valuable — it maps directly to the command dispatch function, and one cross-reference lands you in the core logic.
**Q4**: What if this step yields no useful strings at all (encrypted/packed)?
**A4**: This "static string scan" path is blocked; switch to an orthogonal dimension — **entropy detection and packer identification**. Use `detect-it-easy`/`entropy` to check section entropy; high entropy (>7.5) + odd section names (UPX0/UPX1) = packed, unpack first then return to this flow; if entropy is normal but there are no strings, it may be runtime decryption — go dynamic and dump memory after decryption.
**Q5**: How do you decide whether to go "pure static reading" or "static location + dynamic verification"?
**A5**: The criterion is logic complexity and debuggability. If the binary runs locally (has an interactive menu) → static only does location, spend time on dynamic debugging for empirical proof; if it's a pure algorithm check / crackme with no output → hard static reading is more cost-effective. Don't start by grinding through decompiled pseudocode.
**Q6**: After intelligence gathering, how do you settle the main direction in one sentence?
**A6**: Combined criteria: NX on + system/backdoor present → ret2text/ret2libc; NX on + no ready-made gadget source → find a controllable pointer to change flow or ROP; Canary on → first find a canary leak primitive; PIE on → first find an address leak. Translate the "protection matrix" into "which primitive am I missing," then go locate functions with that gap in mind.

### How to Locate the Real main in a Stripped Binary
**Q1**: The disassembler lands on `_start`, a mess of library init code — where's main?
**A1**: Follow the standard libc startup chain: `_start` passes main's address as an argument to `__libc_start_main` (on x86-64 usually `mov rdi, offset main` immediately followed by `call __libc_start_main`). Locate the call site of `__libc_start_main`; its first argument (rdi) is main. This is the first iron rule for finding main in stripped binaries.
**Q2**: Static linking strips `__libc_start_main` too, so you can't recognize it — what then?
**A2**: Switch to "structural pattern matching." The structure of `_start` is highly fixed under the same compiler: clear rbp, fetch argc/argv, pass three function pointers (main/init/fini). Even without symbols, the first code-segment address passed as an argument in `_start` is main. Just follow that address.
**Q3**: After jumping there you find a huge function — not sure if it's main?
**A3**: Confirm by behavioral traits: main usually immediately calls setvbuf/alarm/init, then enters a while(1) menu loop or one-shot logic. If you see setbuf on stdin/stdout, calls to scanf/read, and a switch with many branches, it's basically confirmed.
**Q4**: What if this libc startup convention doesn't hold (e.g. custom runtime / no libc)?
**A4**: Switch to an orthogonal dimension — **work backward from "user input functions."** A program always reads input; cross-reference read/recv/scanf/fgets, and whichever large function calls them and is closest to them is the business core. Skip finding main and directly find the "processing logic."
**Q5**: How do you locate business logic in Go/Rust with non-standard entry points?
**A5**: Identify the runtime, then follow language traits. Go: find `main.main` (even if stripped, pclntab can often recover function names — use `go_parser`/Ghidra scripts); Rust: symbols contain mangled `crate::module::func`; demangle and look at business module names. Don't waste time in the runtime scheduler.
**Q6**: You can't locate anything and time is draining — what's the fallback?
**A6**: Fallback strategy — **the function with the highest entry entropy / densest xrefs is the suspect core.** Sort the disassembler's function list by reference count and by size; you can usually eyeball 2-3 candidates and quickly read each for 5 minutes to eliminate. Don't chase "precisely finding main," chase "finding the function with the vulnerability."

### Locating Key Logic by Cross-Referencing Strings/Constants
**Q1**: I see a suspicious string (e.g. error text or flag path) — how do I use it to locate code?
**A1**: The core technique is xref (cross-reference). Select the string in the disassembler and check "who references me" (IDA's x / Ghidra's References). The function referencing it is often the relevant business logic. Strings are the most reliable "naming anchors" in stripped binaries.
**Q2**: A string is referenced in many places — how do you filter?
**A2**: Pair by semantics. For "Wrong password"-type strings, see which branch's else prints it; that branch's if condition is the validation logic; where "Correct/Success" appears corresponds to the success path. Working backward from success/failure branches to the decision expression is much faster than reading the whole function.
**Q3**: What if the key constant isn't a string but a magic number?
**A3**: Search immediates the same way. Suspicious hex magic numbers (0xdeadbeef, checksum initial values, key constants) — search immediate references globally in the disassembler. Especially crypto algorithm constants (AES S-box, SHA init values, CRC polynomials) — one search identifies the algorithm type.
**Q4**: What if the string is concatenated/dynamically constructed in the data segment and can't be found whole statically?
**A4**: This path is blocked; switch to **dynamic string breakpoints**. Set breakpoints on strcpy/sprintf/memcpy or string comparison functions (strcmp/strncmp), run once, and the constructed string appears in registers/stack; then go back and annotate statically.
**Q5**: The binary deliberately XORs/encodes key strings, so xref has no anchor — what then?
**A5**: Switch dimension to find the "decoding function." Observe high-entropy byte blocks in .data/.rodata, find the small function that references it and contains a loop + XOR/addition — that's the runtime decoder. Run the decoding logic offline with a script (idapython/Ghidra script) to recover plaintext, and the anchor is back.
**Q6**: Fallback when there are no usable string anchors at all (pure computation challenge)?
**A6**: Switch to control-flow shape location: find the function with "deepest branches, tightest loops, lots of bit operations" — that's usually the validation/crypto core. Sort by function complexity (cyclomatic complexity) and go straight at the most complex one.

### Locating Dangerous Function Call Sites from the Import Table/PLT
**Q1**: For a dynamically linked challenge, I want to quickly find all dangerous operations — where do I start?
**A1**: Start from the PLT/import table. List which libc functions the program calls and build a checklist of dangerous ones: gets/strcpy/strcat/sprintf (overflow), scanf("%s"), read (check the length argument), system/execve (command execution), printf family (format string), malloc/free/realloc (heap). Set xrefs on each and follow the vine to the call site.
**Q2**: A dangerous function has many call sites — how do you locate "the vulnerable one"?
**A2**: Look at argument controllability and bounds. In read(fd, buf, n), is n greater than buf's actual size? Is strcpy's source user input? Is printf's first argument directly a user string (format string vulnerability)? Statically watch the difference between "buffer size vs copy length"; difference > 0 and controllable = entry point.
**Q3**: The program doesn't directly call system, but I suspect command execution — how do I find it?
**A3**: Look for indirect primitives. Search execve/execl/popen/`__libc_system`, or search for "/bin/sh", "sh", "/bin/cat" constants; in statically linked challenges system may be inlined or renamed, so instead search for the `do_system` signature it uses internally, or directly search for the "/bin/sh" byte sequence's location in the libc segment (keep it for ret2libc).
**Q4**: The import table is obfuscated (dynamic resolution via dlsym / manual GOT filling) and you can't find call sites — what then?
**A4**: This static path is blocked; switch to **dynamic GOT/PLT observation**. Break on dlopen/dlsym, or dump the GOT after running to see which functions are actually resolved; you can also use ltrace to directly see which library functions are called at runtime and confirm in reverse.
**Q5**: What if the target is a custom protocol / has no standard dangerous functions?
**A5**: Change perspective to find "custom dangerous wrappers." Many programs wrap read+parse into one function, with the danger hidden inside. Find small-to-medium functions that are called heavily and check whether they contain a stack buffer + loop writes; the custom memcpy is the real culprit.
**Q6**: How do you prioritize among multiple candidates without wasting time?
**A6**: Criterion: controllable-length stack write > format string > heap operations > logic bugs. Stack overflow is fast to locate and stable to exploit — verify first; only if all stack paths are dead do you move to heap and logic.

### How checksec Results Reverse-Guide Location Focus
**Q1**: checksec is out — how do these protection flags directly tell me "what function to look for"?
**A1**: Translate protections into "needed primitives," then search in a targeted way. No Canary + NX + No PIE = find a stack overflow point and go straight ret2text/ROP (location focus: stack buffer writes); Canary on = you must first find an info leak (location focus: functions that can print stack contents / out-of-bounds read). Protections determine which key you lack, so go find the function that forges that key.
**Q2**: PIE is on; I know I need an address leak, but which kind of function do I look for?
**A2**: Find points that "output uninitialized/out-of-bounds memory": printf %s printing stack residue, puts after read without zeroing, array out-of-bounds read. Anywhere that can echo a .text/libc pointer back to you is a candidate. Location strategy is xref around "output functions (puts/write/printf) + their argument sources."
**Q3**: Full RELRO prevents me from modifying the GOT — how do I adjust the location approach?
**A3**: Abandon GOT overwrite and switch to other writable control points: return address on the stack (ROP), function pointers/vtables, `__malloc_hook` (old libc), `exit`-related structures, `_IO_FILE` structures (FSOP). Location focus moves from "GOT" to "the program's own function pointers and FILE structures."
**Q4**: All protections maxed out (Canary+PIE+Full RELRO+NX) and it feels impossible — what then?
**A4**: This is a "protection wall," not unsolvable; switch to the **logic and primitive-chain dimension**: first find an arbitrary read (leak everything) + an arbitrary write (change everything), splitting exploitation into "two primitives" to locate separately, rather than finding one universal overflow. Full-protection challenges almost all rely on UAF/OOB combined primitives; static location focus shifts from "overflow point" to "lifetime errors (use after free)."
**Q5**: How do I statically determine whether there's a seccomp sandbox, and how does it affect what I look for?
**A5**: Search for prctl/seccomp/`__NR_`-related calls and BPF filter structures. If there's a sandbox, `system`/`execve` may be banned, and the location target changes from "getshell function" to the gadgets and file-reading logic needed for an "orw (open/read/write) chain." Confirm the sandbox before deciding the exploitation form, to avoid wasted effort.
**Q6**: I'm not sure checksec is accurate for statically linked challenges — what then?
**A6**: Under static linking, checksec's judgment of "whether libc gadgets exist" doesn't apply; evaluate yourself: `ROPgadget --binary` directly counts gadgets — statically linked challenges have extremely abundant gadgets, so location focus returns to the single variable "controllable overflow point"; gadgets are not scarce.

### Advancement Decisions When Decompiled Pseudocode Is Garbled/Unreadable
**Q1**: The pseudocode decompiled by Ghidra/IDA is a mess (wrong types, variables everywhere) — keep reading or switch tactics?
**A1**: Don't hard-read the garbage first; do a "two-minute type fix" then judge: fix function signatures, retype key variables (change undefined to int/char[]), rename known variables. Most "mess" is type inference failure; after fixing types the pseudocode becomes much clearer. If it's still a mess after fixing, then consider switching tools.
**Q2**: The decompiler misidentified the stack structure (wrong buffer size), affecting my overflow judgment — what then?
**A2**: Don't trust the pseudocode's stack layout; go back to assembly to see the real offset. Look at `sub rsp, N` to determine stack frame size, look at the target [rbp-X] written by read/gets, and compute the real overflow distance as N-X. The pseudocode's local_XX naming is unreliable; assembly offsets are ground truth.
**Q3**: A function decompiles into thousands of lines and is impossible to finish reading — what then?
**A3**: Don't read it all; do "goal-guided reading." You only care about a specific primitive, so only follow that data flow: start from the user input variable and follow which functions use it (taint-tracking mindset), folding and skipping irrelevant branches. Use the decompiler's "highlight all uses of variable" feature to lock onto the data flow.
**Q4**: What if you can't understand the results from both IDA and Ghidra decompilers?
**A4**: The static reading path is blocked; switch to **dynamic empirical proof**. Stop guessing at logic and just run it: break at the function entry in gdb, feed a known input, single-step to see what it does to the input and how the stack changes. One dynamic run beats half an hour of static reading. This is the most important orthogonal switch when static analysis is stuck.
**Q5**: The pseudocode has lots of weird instructions from SIMD/compiler optimization that you can't read — what then?
**A5**: That's mostly vectorized loops (memcpy/checksum/encryption). Don't read instruction by instruction; identify its "overall semantics": what goes in, what comes out, what length — treat it as a black box. Or lower the optimization perspective — fit its function with dynamic input-output pairs; you don't need to understand every pxor.
**Q6**: You suspect the decompiler itself missed a function (didn't recognize it as a function) — what then?
**A6**: Manually correct function boundaries. In the disassembler, "Create Function" on that byte range (IDA: P key / Ghidra: F), common with indirect jumps and junk instructions causing recognition breaks. Fix it then decompile again. If it keeps failing due to junk instructions, move to the "anti-disassembly" handling flow.
### Packing/Obfuscation: Decisions for Identification and Unpacking
**Q1**: The binary's section entropy is very high, there are only a handful of functions, and no strings at all—I suspect packing. How do I confirm and handle it?
**A1**: First confirm the packer type: `detect-it-easy`/PEiD/section name signatures (UPX0/UPX1, .vmp, .themida). For known packers (UPX), prefer the official `upx -d` one-shot unpack; if it can't unpack or the packer is unknown, switch to "dynamic unpacking": dump memory at the instant the original entry point (OEP) is decrypted and executed.
**Q2**: UPX changed the magic number so `upx -d` errors out—what now?
**A2**: Manually repair the magic number or go with generic unpacking. UPX's structure is fixed; restoring the tampered "UPX!" marker often rescues it. If that fails, use the ESP law for dynamic unpacking: after the packer finishes decompressing there's a big jump to the OEP—break at the stack-balance point, and once at the OEP use Scylla/dump tools to dump and rebuild the import table.
**Q3**: Facing a virtualization packer like VMP/Themida that can't be unpacked—what then?
**A3**: Don't force the unpack—switch strategy: **don't unpack, just instrument at key points**. Virtualization packers protect specific functions; most of the program's logic still runs natively. Locate the input/output boundary you care about (comparison functions, IO), set breakpoints there for dynamic observation, and bypass reversing the VM handlers.
**Q4**: It's runtime self-decryption (not a standard packer)—how do I locate the real code?
**A4**: Find the decryption loop (XOR/bit ops + write-back to the code section) and break after it. Or use page-protection tracking: mark the code section non-executable, trigger on first execution, and dump the memory at that moment. Switching to dynamic is the inevitable choice here.
**Q5**: Junk instructions (junk/opaque predicate) cause disassembly misalignment—what now?
**A5**: Recognize the junk instruction patterns (e.g. `jz+jnz` to the same address, `call $+5;add [esp]` to skip garbage bytes), patch them to nop or fix the jumps with a script, then re-analyze. IDA can batch-patch via idapython. Once control flow returns to normal, continue locating.
**Q6**: Too many junk instructions to patch by hand—what then?
**A6**: Switch to the automated deobfuscation dimension: use D810/Ghidra deobfuscation plugins, or symbolic execution/taint analysis tools (angr/Triton) for control flow flattening removal; if that fails, abandon static and use dynamic trace (Pin/DynamoRIO) to record the real execution path, analyzing only the instructions actually executed.

### Static Auditing to Identify Stack Overflow Candidate Functions
**Q1**: I'm looking for stack overflows—how do I quickly narrow down candidate functions statically?
**A1**: Look for the combination of "fixed-size stack buffer + uncontrolled write". Signals: a function with `char buf[N]` (in assembly, look at sub rsp) paired with gets/scanf("%s")/strcpy/read(fd,buf,>N). Focus on the difference between read's length argument and buf's declared size: read(0, buf, 0x100) but buf is only 0x40—overflow confirmed.
**Q2**: The read length is a variable, not an immediate—how do I judge if it's controllable?
**A2**: Trace back the source of that length variable. If it comes from another user input (a protocol that reads length then data) with no upper-bound check, it's a controllable overflow; if it comes from sizeof(buf) or is clamped by min(), it's safe. Data-flow backtracking of the length argument is key.
**Q3**: Found the overflow point—how do I statically estimate whether it can reach the return address?
**A3**: Compute the distance: stack frame `sub rsp, N`, buf at [rbp-X], return address at [rbp+8]. The overflow amount must be ≥ X+8 (+8 for canary if present). Statically compute the padding length first, then calibrate dynamically with a cyclic pattern—static gives the estimate, dynamic gives the precise value.
**Q4**: There's a big buffer but Canary protection is present, so a direct overflow crashes—what now?
**A4**: The "overwrite return address" path is walled off by canary—switch to the **leak canary first** dimension. Locate a point that can over-read or partially overwrite then print (e.g. read without zeroing then printf, or %s reading past the canary), leak the canary value, then include the correct canary in the same input to overwrite the return address. The locating focus expands from "overflow point" to the "leak point + overflow point" pairing.
**Q5**: The stack buffer write has a length check and looks safe—is there still a chance?
**A5**: Audit boundary conditions for off-by-one/off-by-few. Checks using `<=` instead of `<`, loops with `i<=n`, writing an extra byte for null termination—these can reach the lowest byte of saved rbp or even the low byte of the canary/return address. Statically watch comparison operators and loop bounds; a single byte can be an entry point.
**Q6**: All stack functions are clean with no overflow—what now?
**A6**: The stack overflow dimension is exhausted—pivot orthogonally: to format strings (printf with user-controlled input), to the heap (malloc/free misuse), to global/BSS buffer overflows (not protected by canary), to array index out-of-bounds (negative index or out-of-bounds write). Clean stack doesn't mean no bugs—switch the write-primitive type and continue.

### Static Locating of Format String Vulnerabilities
**Q1**: I suspect a format string vulnerability—how do I pinpoint it statically?
**A1**: Xref printf/fprintf/sprintf/snprintf/syslog etc., and check each one for "is the format string argument user-controllable and lacking a fixed format specifier". Criterion: `printf(user_buf)` rather than `printf("%s", user_buf)`—if the first argument is directly user data, it's a vulnerability.
**Q2**: How do I quickly distinguish safe from unsafe among a pile of printf calls?
**A2**: Look at the source of the first argument (rdi). If it's a constant string address in .rodata = safe; if it's a user buffer on the stack/heap = dangerous. In disassembly, `lea rdi, [rodata_str]` (safe) vs `mov rdi, [rbp-buf]` (dangerous) is obvious at a glance.
**Q3**: Located the format string vulnerability—what else can static analysis determine to speed up exploitation?
**A3**: Determine the offset and capability. Statically compute the offset of the user input string on the stack from the start of printf's argument fetching (which %p echoes back to your own input), and whether %n writing is possible (NX doesn't affect %n). Static gives the "candidate range of argument offsets", dynamic uses `AAAA.%p.%p...` to pinpoint.
**Q4**: The format string is in sprintf to another buffer, not directly output—is it still useful?
**A4**: Yes, but the nature changes—this may be a "format-string-induced secondary overflow" (%100d blowing up the target buffer). The locating focus shifts to the relationship between the target buffer size and the format string's expansion length, treating it as a stack overflow trigger.
**Q5**: The program filters %n (or FORTIFY disables %n)—what now?
**A5**: The %n write path is walled off—switch to **format string read-only uses**: use %p/%s for info leaks (leaking canary, libc, stack address, PIE base), downgrading the format string to a "leak primitive" combined with a write primitive elsewhere. The locating need shifts from "can the format string itself write" to "where is a pairable write point".
**Q6**: The whole program has no user-controllable format string—what now?
**A6**: The format string dimension doesn't exist—don't dwell on it, return to the overflow/heap/logic dimensions. Don't force a format string just for the playbook; admitting this path is dead is a time-saving decision.

### Heap Challenges: Identifying malloc/free Wrappers and Lifecycle Errors
**Q1**: Seeing a menu like add/edit/delete/show, I judge it's a heap challenge—what do I do statically first?
**A1**: First reverse the "data structure and management arrays". Locate the global pointer array (storing chunk pointers), the size array, and the flags recording in-use state. Locate each of the four operations—add (malloc + store pointer), delete (free), edit (write), show (print)—and draw out the object lifecycle.
**Q2**: How do I statically find UAF (use-after-free)?
**A2**: Watch whether the pointer is zeroed after free. Locate the delete function: if after `free(ptr)` there's no `ptr=NULL` (the corresponding global array entry isn't cleared), and edit/show can still access that index → UAF. The criterion is "freed but the pointer is still in the management array and reusable".
**Q3**: How do I statically find double free or out-of-bounds?
**A3**: Check whether delete validates: does it check before free whether that index was already freed (flag bit), whether the index is out of bounds (is index < upper limit, are negatives allowed). Missing checks mean double free / array out-of-bounds pointer write. Also check whether add's size is user-controllable with no upper limit (heap overflow).
**Q4**: I can't clearly see the chunk layout and heap behavior statically and can't keep reading—what now?
**A4**: Heap logic is hard to reason about statically—switch to **dynamic heap visualization**. Use pwndbg/gef's `heap`/`bins` commands, actually add/free a few times to see how chunks flow through bins and how fd/bk pointers change. Heap challenges almost always require dynamic verification; static only locates the operation functions and finds logic gaps.
**Q5**: Confirmed UAF, but I don't know what can be modified (the libc version determines the technique)—how do I locate?
**A5**: First determine the libc version (dynamic linking: look at the libc file; static: look at compile features/tcache structure). The version determines the exploit: with tcache (2.26+) use tcache poisoning to modify fd; older versions use fastbin dup / unsorted bin leak. The locating focus shifts to "which hook/structure is writable under this version" (__free_hook/__malloc_hook/IO_FILE/tcache struct).
**Q6**: Protections are too strong (full checks, key validation) and conventional heap techniques are all walled off—what now?
**A6**: Switch to the house-of-XXX series of advanced primitives or FSOP. When hooks are removed (higher glibc versions) and tcache has validation, the locating target shifts to the FILE structures of `_IO_2_1_stdout_`/stderr, `__exit_funcs`, tls-storage. Admit that "modify hook to getshell" is dead; attacking file streams/exit flow is the main pivot in contemporary heap challenges.

### Locating Backdoor/Reserved win Functions
**Q1**: I suspect the challenge left a backdoor function (directly getshell/gives flag)—how do I find it quickly?
**A1**: Three in parallel: search strings "/bin/sh", "cat flag", "flag.txt" and xref them; list functions to see if any names contain win/backdoor/getshell/system_call (even stripped, some may slip through); scan all functions calling system/execve/open("flag"). A hit is a candidate target.
**Q2**: Found a suspected win function—how do I confirm it's the target and how do I enter it?
**A2**: Look at its call situation: if it has no xref at all (an "orphan function" that the normal program flow never calls)—this almost confirms it's the backdoor left for your ret2. Note its address; when exploiting, directly change the return address to its entry (or skip the push rbp gadget to align the stack).
**Q3**: The win function needs specific arguments (e.g. system needs rdi=/bin/sh)—how do I locate the matching pieces?
**A3**: Statically inventory your means of controlling registers: find a `pop rdi; ret` gadget, find an existing "/bin/sh" address, or check whether the backdoor function already prepares the argument internally (some backdoors have lea rdi,'/bin/sh' built in). The locating need expands from "find function" to "find function + assemble argument gadgets".
**Q4**: The backdoor function has a check (a global variable must equal a magic number to getshell), so jumping straight in is useless—what now?
**A4**: This isn't a wall but a signpost—switch to **satisfying the precondition first**. Locate that magic number comparison, see whether another write primitive (overflow to modify the global, format string write) can first set that global variable to the required value, then trigger the backdoor. Split the "one-step ret2win" into two steps: "modify condition + trigger".
**Q5**: The whole program has no backdoor function at all—what now?
**A5**: Stop looking—admit this is a "self-reliance" challenge and switch to the standard exploit chain: ret2libc (leak libc then call system), ret2syscall (when no libc, use int 0x80/syscall gadget + execve), ROP orw. The locating focus shifts from "ready-made backdoor" to "leak primitive + gadget chain".
**Q6**: Found multiple suspected backdoors and don't know which to pick—what now?
**A6**: Pick by "fewest constraints". Prefer ones that execute directly with no arguments (e.g. /bin/sh already prepared internally), with no precondition checks, and with no stack alignment pitfalls. Among multiple candidates, pick the one with the fewest exploitation steps to reduce debugging variables.

### Static Locating Adjustments for Non-x86 Architectures (ARM/MIPS)
**Q1**: `file` shows ARM/MIPS/aarch64—what locating differences from x86 reversing should I note?
**A1**: Calling conventions and gadget forms change. ARM: arguments go in r0-r3, return address in lr (not on the stack unless pushed); MIPS: arguments a0-a3, with branch delay slots—the instruction after a jump still executes. When locating overflow points you must understand "when the return address actually lands on the stack", usually after the prologue that pushes lr.
**Q2**: In ARM, why does overwriting the return address on the stack sometimes not work?
**A2**: Because leaf functions don't push lr to the stack and return directly via the lr register. When locating, judge whether the target function is a leaf: only non-leaf functions do `push {..., lr}`, so only then is there an overwritable return address on the stack. Choose functions that push lr as overflow targets.
**Q3**: MIPS delay slots make my gadget/flow computation wrong—what now?
**A3**: Remember the iron rule "the instruction after a jump always executes" when reading control flow. When building ROP, each gadget must account for delay slot side effects; choose gadgets whose delay slot is harmless or exploitable. When reading statically, treat the jump and its next instruction as a whole.
**Q4**: Tools have poor decompilation support for these architectures and I can't read them—what now?
**A4**: Switch to **cross-architecture dynamic emulation**. Use qemu-user + gdb-multiarch to run the program for dynamic debugging, or use unicorn/angr to emulate the functions you care about. When static reading fails, running an emulation once to watch register changes is the fastest orthogonal pivot.
**Q5**: ARM has mixed Thumb/ARM mode causing disassembly confusion—what now?
**A5**: Specify the mode manually. The lowest address bit being 1 indicates Thumb; the disassembler may guess wrong. When you see garbled instructions, switch that segment's Thumb/ARM mode (IDA's alt+g to change the T flag) and re-disassemble. Once the mode is right, the logic becomes clear.
**Q6**: These architectures lack ready-made gadgets/backdoors—what now?
**A6**: Switch to direct syscalls and mprotect. Embedded challenges often lack libc system; the locating focus shifts to "can I use svc/syscall gadgets for execve", or use mprotect to make controllable memory executable and jump to shellcode. When gadgets are scarce, the shellcode route is actually more viable on these platforms (NX is often disabled).
### Identifying Custom Encryption/Checksum Algorithms and Locating Their Entry Point
**Q1**: In a crackme-style challenge, the input gets computed and then compared—how do I locate that algorithm function?
**A1**: Work backwards from the "final comparison point." Find the branch where the program decides success/failure (strcmp/memcmp, or a byte-by-byte cmp+jne loop). The two operands it compares: one is the transformed result of your input, the other is the target constant. The data-transformation chain upstream of the comparison point is the encryption algorithm.
**Q2**: How do I tell whether it uses a standard algorithm or a custom one?
**A2**: Search for characteristic constants. Standard algorithms have fingerprints: AES (S-box 0x63...), MD5/SHA (initialization constants), TEA/XTEA (0x9e3779b9 delta), base64 (character table), CRC (polynomial). Fingerprint found = standard algorithm, just invert it with an existing implementation; not found = custom, requires manual reversing.
**Q3**: What if it's confirmed to be a standard algorithm but has been modified (constants/rounds changed)?
**A3**: Identify the "standard skeleton + local modifications." Compare against the standard implementation, locate the changed delta/S-box/round count, and invert only that difference. Don't reverse from scratch—standing on the shoulders of the standard algorithm and tweaking parameters is fastest.
**Q4**: What if it's purely custom and logically complex, too hard to reverse by hand?
**A4**: When static hard-reversing hits a wall, pivot to **symbolic execution/constraint solving**. Use angr/z3 to model "input → comparison target" as constraints and let the solver back-derive the input, without needing to understand the algorithm's internals. This is the number-one orthogonal pivot when checksum-style reversing gets stuck.
**Q5**: The algorithm is invertible but I need the key/initial value—how do I find it statically?
**A5**: Locate the key's source: hardcoded constant (read .rodata directly), read from environment/file, or generated by another code segment. If generated, locate the generating function; if hardcoded, just copy it. The key is often right there in the immediates or data references near the algorithm function.
**Q6**: What if the algorithm is one-way (hash) and simply not invertible?
**A6**: Switch the attack surface. A one-way hash can't be inverted, so pivot to: brute force (if the input space is small), look for plaintext remnants in the program used for comparison, or check whether it's a "partial check" (only the first few bytes are verified, allowing segmented brute force). Accept that it's mathematically irreversible and move to an engineering-feasible brute-force/leak path.

### Locating Input-Handling Entry Points and Taint Sources
**Q1**: I want to find vulnerabilities systematically, and first need to know "where dirty data comes in"—how do I locate all input sources?
**A1**: Build a taint-source list and xref them: read/recv/fgets/scanf/gets (stdin/network), fread/mmap (files), getenv (environment variables), argv (command line), recvfrom (UDP). Every call site of an input function is a taint source—start tracing the data flow downward from there.
**Q2**: After input comes in, it passes through multiple layers of functions—how do I not lose track?
**A2**: Do taint propagation tracking. Use the decompiler to highlight all uses of that buffer variable, see which functions it's passed to (as arguments) and where it's copied (the strcpy/memcpy destination also becomes tainted). Follow until the tainted data reaches a dangerous sink (overflow/format string/command execution) and you've found the complete vulnerability path.
**Q3**: What if the data flow breaks at a function boundary (passed to a function I haven't examined closely)?
**A3**: Enter that function and confirm what it does to the taint: does it validate/filter (taint sanitized), use it as-is (taint continues), or use it as an index/length (possible integer vulnerability)? Don't assume intermediate functions are safe—taint tracking must penetrate function calls.
**Q4**: Too many input sources, data flow too divergent, can't keep up manually—what then?
**A4**: Pivot to automated taint analysis tools. When manual taint tracking is overwhelmed, use static taint analysis (e.g. CodeQL for source, or binary-level taint plugins) or dynamic taint (Triton/libdft) to automatically mark source→sink paths and let the tool prune for you.
**Q5**: Input is first stored into a struct/global then used asynchronously—static tracing can't connect it, what then?
**A5**: Use the storage location as the hub. After taint is stored into a global buf, switch to xref-ing that "global buf," find all places that read it, and list the "write points" and "read points" separately then pair them up. For cross-function/asynchronous scenarios, anchor on the storage location rather than the variable name.
**Q6**: Found taint reaching a sink but there's a length check in between, seemingly unexploitable—what then?
**A6**: Examine whether the check can be bypassed before giving up. Check whether the length used in the check is also controllable, whether an integer overflow invalidates the check (negative bypass, wraparound), whether it's TOCTOU (data changes again after the check). The existence of a check doesn't mean safety—attack the check itself first; only pivot to other taint paths if it truly can't be bypassed.

### Static Auditing of Integer Overflow/Type Conversion Vulnerabilities
**Q1**: I suspect an integer issue causing memory corruption—what do I watch for statically?
**A1**: Watch places where "user-controllable integers participate in memory operation sizes/indices." Signals: malloc(n*size), read(fd,buf,len), memcpy(dst,src,len), arr[idx], where n/len/idx come from user input. Audit for overflow/wraparound/sign issues that make the actual value exceed expectations.
**Q2**: Which specific integer patterns are most prone to vulnerabilities?
**A2**: Three types: ① signed/unsigned mixing—a negative number passed as size to a function expecting size_t becomes a huge value; ② multiplication overflow—n*size wraps to a small value causing malloc to be too small and subsequent out-of-bounds write; ③ truncation—assigning an int to short/char drops high bits, invalidating a check. In disassembly, note movsx (sign extension) vs movzx (zero extension).
**Q3**: How do I statically confirm a sign issue is exploitable?
**A3**: Trace whether the check and the use employ different signedness. Classic: `if((int)len > MAX) reject;` but then `memcpy(dst, src, (size_t)len)`—passing a negative len passes the check then becomes a huge copy. Locate this kind of "check uses signed, use uses unsigned" inconsistency.
**Q4**: The integer vulnerability path seems to exist but the trigger conditions are extremely strict—can't compute the input, what then?
**A4**: Pivot to constraint solving instead of hand calculation. Model and solve the critical input for integer wraparound with z3, or directly brute-force boundary values dynamically (the devil values 0, -1, 0x7fffffff, 0x80000000, 0xffffffff), without pure hand derivation.
**Q5**: No obvious integer vulnerability found but the program has lots of arithmetic—what then?
**A5**: Don't audit all arithmetic carpet-style—only audit arithmetic whose "result flows into a memory operation," ignore the rest. Take the sink (malloc/memcpy/index) as the endpoint and only look backwards at the few arithmetic expressions feeding it, greatly narrowing the scope.
**Q6**: What if the integer dimension truly has no bug?
**A6**: Stop and pivot back to the stack/heap/logic dimensions. Integer vulnerabilities are "auxiliary amplifiers"—often the trigger condition for another vulnerability rather than an independent entry point; if there's none, don't force it, return to the main line.

### Locating Logic Vulnerabilities (Non-Memory-Corruption)
**Q1**: All memory-type vulnerabilities are closed off—the challenge might be a logic vulnerability, how do I start locating it?
**A1**: Start from "permission/state decision points." Find the branches in the program that decide "whether something can be done": identity checks, balance/count checks, state machine transitions, serial/token comparisons. Logic vulnerabilities hide in the oversights of these decisions, not in buffers.
**Q2**: Which specific logic-flaw patterns should I look for?
**A2**: Common ones: ① state machine missing checks—an operation can execute without checking a prerequisite state (change password without logging in); ② race/count bypass—state is mutable between check and use; ③ negative/boundary—transfer allows negative amount to add money in reverse; ④ reuse—a one-time credential isn't marked invalid. Locate these "missing check or state mutable after check" spots.
**Q3**: How do I statically judge "missing check" for a logic vulnerability?
**A3**: Compare check consistency across similar operations. If add checks index bounds but edit doesn't, edit is the gap; if operation A requires authentication but the parallel operation B forgot to—the inconsistency is the vulnerability. Lateral comparison is a sharp tool for finding logic oversights.
**Q4**: Static reading of logic is too convoluted, too many states to reason through—what then?
**A4**: Pivot to **dynamic state probing**. Don't run the state machine in your head—interact directly: try out-of-order operations (delete then use, skip steps), boundary values (0, negative, huge), repeated submission, and observe whether the program gives unexpected responses. Logic vulnerabilities are often found by "manually trying unconventional operation sequences"—dynamic is more efficient than static.
**Q5**: A logic vulnerability can alter memory/flow—how do I escalate it to getshell?
**A5**: See what primitive it gives you. Logic bugs often provide "out-of-bounds array read/write," "arbitrary index pointer write," "modify key global variable"—treat it as a primitive and hook it back into the memory exploitation chain (modify GOT/return address/function pointer). The focus shifts to "which key structures this logic bug can read/write."
**Q6**: What if after all this effort it doesn't look like a logic challenge?
**A6**: Cut losses in time. Logic vulnerabilities are divergent and hard to exhaust; if lateral comparison and out-of-order probing both show nothing abnormal, return to the memory dimension and re-audit (maybe you missed a sink earlier). Don't diverge infinitely in the logic dimension—set a time box.

### C++ Binaries: Vtables and Object Location
**Q1**: Decompilation is full of this pointers and indirect calls—I judge it's C++, how do I sort it out statically?
**A1**: First build the "object-vtable" model. C++ object memory layout: the first 8 bytes are often the vptr (pointing to the vtable). Locate the constructor (where the object's vptr is filled in), read each virtual function address from the vtable array, and resolve the indirect call `call [rax+offset]` into a concrete virtual function.
**Q2**: Indirect call `call [reg+N]`—I don't know where it jumps, how do I locate the actual function?
**A2**: Resolve the vtable statically: N is the virtual function's offset in the vtable; find that object's vtable base address (the address assigned to vptr in the constructor); the pointer at vtable base + N is the target function. Some disassemblers auto-resolve vtables; manually, follow the constructor.
**Q3**: Where do C++ challenge vulnerabilities usually occur, and how do I locate them?
**A3**: Focus on: ① type confusion—using an object as the wrong type, misinterpreting the vptr; ② UAF on objects—after delete the vptr dangles, and if you can occupy the spot to forge a vtable you control flow; ③ container out-of-bounds (vector/string OOB). Locate whether a virtual function is still called after the object is deleted (UAF + vtable hijack is the C++ pwn main line).
**Q4**: The vtable call chain is too deep, object relationships messy—static tracing loses track, what then?
**A4**: Pivot to dynamic breakpoints to see the real vptr. Set a breakpoint at the indirect call, observe at runtime which object reg points to and which real vtable its vptr points to—one run clarifies the object type. When C++ polymorphism is hard to resolve statically, dynamic is most direct.
**Q5**: I want to hijack the vtable but don't know where to write a forged vtable—what then?
**A5**: Locate the two elements: controllable memory + controllable vptr. Find a heap chunk where you can write a complete fake object (controllable content on add), and a path that triggers use of the old vptr (UAF). Point the forged vtable's vptr to your controllable memory, and lay out fake function pointers in that memory. The locating requirement is "controllable write region" and "virtual call trigger point."
**Q6**: Symbols are stripped and name mangling is gone too—can't recognize the class, what then?
**A6**: Rely on RTTI and behavior recognition. If there's RTTI, the `type_info` often retains the class name string; without RTTI, name objects by behavior (which fields the constructor initializes, how many functions the vtable has)—don't aim to restore the original class name, just distinguish different object types to make progress.

### Time Box: When to Switch Strategy When Static Analysis Is Stuck
**Q1**: I've spent a long time statically reversing a function without a breakthrough—how do I judge whether to continue?
**A1**: Set a hard time box (e.g. force a pivot if a single function's static reading exceeds 15-20 minutes with no progress). The enemy of red team/CTF is time. Criterion: if during this time "your understanding of the vulnerability location hasn't advanced," that's the signal—it's not that you haven't read long enough, it's that the method is wrong and you should switch dimensions.
**Q2**: Which direction should I pivot to? How do I choose?
**A2**: Choose the next move by "orthogonality." Static can't read it → dynamic debugging; dynamic won't run → symbolic execution; logic unclear → black-box input fuzzing; can't find overflow → switch vulnerability type (heap/format string/logic). Always pivot to a dimension different from the currently failing method, not the same method with more effort.
**Q3**: How do I avoid "jumping back and forth, dabbling shallowly in every path"?
**A3**: Keep a hypothesis-verification ledger. Before each pivot, write down "I bet the vulnerability is type X, verifying it requires looking at Y," and give each hypothesis an explicit falsification condition. When falsified, cross it off and switch hypotheses; don't jump around by feel. Turn exploration into recorded hypothesis elimination.
**Q4**: Tried multiple paths, all stuck, truly out of ideas—what then?
**A4**: Return to the most upstream and re-collect intelligence. Often you missed a clue at the start: re-run strings to find missed paths/function names, check for a second binary/config file, look at hints in the challenge description/attachments, compare against known exploitation templates for the libc version. When stuck, "retreat to the information layer" breaks through more easily than "digging deeper into the code layer."
**Q5**: Suspect it's your tool/environment causing the stuck—what then?
**A5**: Cross-validate tools. Switch decompilers (IDA↔Ghidra↔Binja) to see if another tool recognizes it better, update databases/signatures, confirm the disassembly mode (architecture/Thumb/endianness) isn't set wrong. Sometimes "can't read it" is the tool not analyzing correctly, not that the logic is truly hard.
**Q6**: Truly short on time—how do I maximize output in limited time?
**A6**: Pivot to "breadth-first triage." Rather than digging deep into one challenge, quickly go through each candidate point judging "exploitability high/low," and concentrate fire on the one or two most likely to yield a bug (controllable stack write > obvious UAF > format string). When resources are tight, choose the path with the fewest exploitation steps and most stability, abandoning the flashy but uncertain.

### Statically Locating Gadgets and Controllable Register Landing Spots
**Q1**: I want to build a ROP chain—besides running ROPgadget, what else do I locate in the static phase?
**A1**: Locate "which registers/stack are already controlled by me at the overflow point." ROP isn't just about having gadgets—you also need to know the stack layout at trigger time: is the stack space right after the return address a continuation of my input? Which registers already point to my controllable data at ret? Only by statically computing the "control landing spots" can you plan the gadget chain.
**Q2**: There are tons of gadgets—how do I pick the few I actually need?
**A2**: Derive the required gadgets from the goal. To call execve you need `pop rdi/rsi/rdx; ret` and a syscall gadget; for ret2libc you need `pop rdi; ret` + system + "/bin/sh". First determine the exploitation form, then precisely search the gadget set per the form's checklist, rather than reading through all gadgets.
**Q3**: What if a key gadget is missing (e.g. no `pop rdx`)?
**A3**: Pivot to alternative techniques. When pop rdx is missing: find an indirect set via `mov rdx, ...; ...; ret`, use a magic gadget in libc, or use the universal gadget in `__libc_csu_init` to control multiple registers at once (old libc); if still no, switch to SROP (use sigreturn to set all registers at once, needing only one syscall gadget + controllable stack).
**Q4**: Gadgets insufficient and stack space too small to hold a long chain—what then?
**A4**: This is walled off—pivot to **stack pivot**. Find `leave; ret`/`pop rsp`-style gadgets to migrate the stack pointer to your controllable large buffer (heap/bss), gaining ample space for the full ROP chain. Insufficient space is a common wall; pivot is the standard orthogonal solution.
**Q5**: How do I statically confirm the stack pivot target is feasible?
**A5**: Locate a piece of memory that is "address-known and content-controllable": a global buffer on bss (fixed address when No PIE), or a heap chunk with a leaked address. Confirm it can hold the ROP chain and is reachable at execution time. Statically pick the landing spot, dynamically verify whether rsp lands correctly after the pivot.
**Q6**: What if there are no usable gadgets at all (tiny binary)?
**A6**: Switch the exploitation paradigm. In a gadget desert: ret2dlresolve (call arbitrary functions without leaking libc), ret2csu, or if NX is off, straight shellcode. The locating focus shifts from "finding gadgets" to "finding a primitive that can introduce more code (e.g. a writable region for dlresolve's forged structures)."
### Locating the seccomp sandbox and adjusting the exploit form
**Q1**: I got a shell but find execve is banned, suspecting a sandbox — how do I confirm statically?
**A1**: Statically search for prctl(PR_SET_SECCOMP), seccomp_init, and the BPF filter rule arrays. Locate the sandbox installation function and read its BPF rules to see which syscall numbers are banned (execve=59, execveat, etc.). Or use seccomp-tools dump to grab the rules dynamically — faster.
**Q2**: After confirming a sandbox, how should I change the exploitation goal?
**A2**: Switch from getshell to orw (open/read/write flag). The locating requirement becomes: build the syscall chain open("flag")→read→write(1) and the gadgets it needs (pop rdi/rsi/rdx + syscall). The sandbox downgrades "want a shell" to "read the file out," so confirm early to avoid getting a shell only to find it's useless.
**Q3**: What if the sandbox even bans open?
**A3**: Switch to substitute syscalls. If open is banned use openat; if read is banned use pread/readv; if write is banned use writev/sendfile/puts. Locate the equivalent syscalls allowed in the sandbox whitelist and use them to assemble an equivalent file-read flow.
**Q4**: What if the sandbox allows only a very few syscalls (e.g. only read/write/exit)?
**A4**: For extreme sandboxes, switch to side-channel / open-less reading. E.g. use an already-open fd, use the return difference of stat/access as a side-channel leak, or exploit the residue of the flag already read into memory by the program and just write it out. Accept that standard orw is walled off and move to "get the flag contents without open."
**Q5**: What if the sandbox uses seccomp's arch check or ptrace?
**A5**: Locate and bypass the check mechanism. If filtering is judged by arch, try switching to x86 compatibility mode (change the CS segment to use int 0x80 with 32-bit syscall numbers to bypass the 64-bit filter); if ptrace monitors a parent process, consider attacking the monitoring logic itself.
**Q6**: What if I just can't locate the sandbox location/rules?
**A6**: Don't hunt purely statically — go dynamic. Run to just before/after the suspected installation point and grab rules with seccomp-tools, or use strace to see which syscalls get EPERM/KILL. One dynamic run beats statically reading BPF bytecode by far.

### Locating multi-binary / shared-library interactions
**Q1**: The challenge gives a main program + several .so/other binaries — which to analyze first, and how to divide the work?
**A1**: First build a component relationship graph. The main program is the entry and logic core, reverse it first; .so files are called libraries (custom crypto/checks often live in custom .so); if there's a loader/multi-process server, clarify who calls whom and how data passes between components. Criterion: the vulnerability often sits at the boundary where "the main program calls a custom .so function."
**Q2**: The main program calls a function in a .so — how do I follow it across files?
**A2**: Locate the call to that imported symbol in the main program, note the function name, and find the implementation by symbol in the corresponding .so. Load both files in the same disassembly project (or open separately) and cross-reference. When data flow crosses files, treat the .so function as a "subroutine" and continue taint tracking.
**Q3**: The custom .so is key, but it's loaded indirectly (dlopen/dlsym) by the main program — static matching fails, what now?
**A3**: Locate dlsym's string argument to get the real function name, then find it in the .so. If the function name is also assembled at runtime, go dynamic: at the dlsym return, see the resolved address and trace back which function in the .so it lands in.
**Q4**: Components communicate over network/IPC and static analysis can't string the full flow together — what now?
**A4**: Switch to **dynamic full-chain capture**. Use strace/ltrace to follow syscalls and library calls, tcpdump/socket to capture inter-component traffic, gdb attach to each process. Distributed logic is hard to piece together statically; dynamically observing real interaction data is most direct.
**Q5**: Version issue: the libc/.so shipped with the challenge differs from my local one — how does that affect exploitation?
**A5**: Always go by the shipped one. Compute offsets with the shipped libc (use patchelf to change the main program's interpreter and rpath to point at the challenge libc, or use LD_PRELOAD/pwntools' libc parameter). Your local environment must reproduce the target environment, or all offsets will be wrong.
**Q6**: Too many components — which to reverse first?
**A6**: Prioritize "the component that processes tainted data." Whichever component directly receives user/network input and parses it is the core attack surface; pure config/logging components can be skipped first. Concentrate resources on the data-entry component, don't spread effort evenly.

### Menu-driven programs: locating command dispatch and each function's implementation
**Q1**: The program is a looping menu (enter a number to pick a function) — how do I quickly locate each function's implementation?
**A1**: Find the dispatch hub. After printing the menu there must be a read of the option (scanf/read an integer) + branch dispatch: either a chain of if/else if comparing option numbers, or a switch (compiled to a jump table jmp [table+idx*8]), or a function pointer array. Locate this dispatch point; each case/table entry directly connects to a function.
**Q2**: It's compiled to a jump table — how do I map option numbers to functions?
**A2**: Decode the jump table. The disassembler usually already recognizes `jmp ds:table[rax*8]`; follow to the table array and read out each entry's address — in index order that's "option 1→funcA, option 2→funcB." If it doesn't line up, do it manually: the pointer at table base + option number*8 is the target.
**Q3**: How do I find a hidden option (not listed in the menu but handled in code)?
**A3**: Don't just look at the menu text — look at the range of options the dispatch covers. If the menu only shows 1-5 but the branches handle 6/7 or some magic number, that's a hidden function (often a backdoor/debug feature). Compare "the displayed option set" with "the option set the code actually accepts"; the difference is the hidden entry.
**Q4**: The option number is read with scanf("%d") but I find anomalies when entering non-digits — how do I locate it?
**A4**: That's a clue, not noise — switch to the **input-parsing anomaly path**. When scanf fails to match it doesn't consume input and the variable keeps its old value, possibly causing an infinite loop or using an uninitialized option number. Check whether scanf's return value is checked; unchecked spots are often logic-vulnerability entries.
**Q5**: The dispatch logic is optimized by O2 so the correspondence is unrecognizable — what now?
**A5**: Go dynamic and build the table. Break at the dispatch point in gdb, enter 1, 2, 3... in turn, record which address each jumps to, and directly build an "option→function" map — no need to statically crack the optimized control flow.
**Q6**: Too many functions — which to reverse first?
**A6**: Reverse in order of attack value. Prioritize add/create (allocate + write, heap overflow/controllable size), edit (write, out-of-bounds), delete (free, UAF/double free), show (read, leak); skip config/help/exit first. Put resources into functions that "can read, write, and free."

### Locating global/BSS data structures and key variables
**Q1**: The logic depends on a bunch of globals (flags, counters, pointer arrays) — how do I systematically locate them?
**A1**: Infer from references to .bss/.data. Xref suspicious global addresses, see who writes and who reads them, and name them by access pattern: written by add and cleared by delete is an "object pointer array"; read only during checks is a "permission flag"; incremented on every operation is a "counter." Restore anonymous globals into meaningful structures.
**Q2**: Several globals sit adjacent — I suspect they're fields of the same struct, how do I confirm?
**A2**: Look at the base+offset access pattern. If code always accesses adjacent addresses in groups as `base + 0/8/16`, they're fields of one struct. Define a struct in the disassembler to display `base+8` as `obj->size` etc. — subsequent reading is far easier.
**Q3**: I found a key global (e.g. an "is authenticated" flag) — what use is it for exploitation?
**A3**: It's a target for logic bypass. If some out-of-bounds write/format string can modify this flag, you can skip the normal flow and directly "become authenticated/admin." Locate its exact address (fixed with No PIE, needs base added with PIE) and assess whether your existing write primitive can reach it.
**Q4**: A global buffer is in bss and has no canary protection — what does that mean?
**A4**: Switch to the relatively easier **bss overflow** path. An overflow of a global array on bss/data isn't protected by the stack canary and can overwrite adjacent globals (change a pointer array, change a function pointer, change a flag). Locate the adjacent layout: what key variable immediately follows the overflowing global is the overwrite target.
**Q5**: The index check for a global pointer array is missing — how do I turn it into arbitrary address read/write?
**A5**: Locate the index computation `array[idx]`; if idx can be negative or out of bounds with no check, `array + idx*8` can point to any address. Anchor on the array base, compute the idx needed to reach the target (GOT/return address/other globals), and it becomes an arbitrary read/write primitive.
**Q6**: Too many globals and xrefs are too messy to sort out — what now?
**A6**: Narrow to globals that "participate in decisions and in memory operations." Only care about: those read by if conditions (logic targets), those used as pointer/index/length (memory targets). Ignore pure-print/pure-constant globals. Prune by purpose; don't file a record for every global.

### Locating a program's self-check/anti-debug logic and bypassing it
**Q1**: The program misbehaves/exits as soon as it's put in a debugger, suspecting anti-debug — how do I locate it?
**A1**: Search for common anti-debug primitives: ptrace(PTRACE_TRACEME) (the second ptrace fails if being debugged), reading /proc/self/status for TracerPid, detecting INT3 (0xCC), rdtsc timing differences, getppid to judge the parent process. Xref these calls to locate the check points and their "if detected do something bad" branches.
**Q2**: I located the ptrace anti-debug — how do I bypass it?
**A2**: Pick one of three: patch out the check branch (change the jump to unconditionally take the normal path), change the return value at runtime (in gdb, after ptrace returns, set rax to the expected value), or use LD_PRELOAD to hijack ptrace so it always returns success. Static patching is the most permanent.
**Q3**: The program has code self-checking (crashes if it detects itself modified) — it crashes after I patch, what now?
**A3**: That's the self-check (checksum) at work — switch to **locating the check function first and handling it together**. Find the loop that reads its own .text, computes a hash, and compares it; patch that too or make its comparison always succeed; or switch to a dynamic method that doesn't modify the file (memory breakpoints/register value changes) to avoid triggering the file check.
**Q4**: Too many anti-debug tricks, patching one by one is too slow — what now?
**A4**: Switch to bypassing rather than eliminating one by one. Use anti-anti-debug plugins (gdb ida-like anti-anti-debug scripts, ScyllaHide, running in qemu user mode to bypass some checks), or just strace to statically observe behavior without entering a debugger, or use unicorn emulation to run only the target function, avoiding the whole anti-debug environment.
**Q5**: The anti-debug "silently changes logic when detected" (doesn't crash but takes the wrong branch) — what now?
**A5**: Beware of "silent forking" — it may deliberately mislead you into reversing fake logic. After locating the check point, focus on confirming the difference between the "detected true" and "detected false" branches; the real logic is in the "not being debugged" branch. Don't reverse the wrong branch and waste time.
**Q6**: I can't tell whether it's anti-debug or just the program's own normal logic — what now?
**A6**: Compare runs. Same input, run directly without a debugger (record output) vs run in a debugger; wherever behavior differs is the anti-debug trigger point — located in one shot. Use "in debugger or not" as the differential variable and bisect.

### Identifying key comparison points (strcmp/memcmp) and exploiting their weaknesses
**Q1**: The program compares my input with some secret — I want to locate the comparison point and see if I can cut corners, how?
**A1**: Locate the comparison function: strcmp/strncmp/memcmp/or a hand-written byte-by-byte loop. Once found, first look at the comparison style: does it "return on the first difference" (enables a timing side-channel byte-by-byte brute force), does it only compare the first N bytes (partial match passes), is the compared object a plaintext constant (just read it out).
**Q2**: The compared object is a hardcoded plaintext constant — can I just read it?
**A2**: Yes. In memcmp(user, "secret", n), "secret" is in .rodata; just strings/disassemble to read it out — answer-level info (here meaning the method: the comparison baseline plaintext can be read statically). Locating the constant reference gives you the correct input, no computation needed.
**Q3**: The comparison uses short-circuit (byte-by-byte, stops on mismatch) — how do I turn it into a brute force?
**A3**: Exploit the timing side-channel. Byte-by-byte strcmp takes longer the more correct bytes there are, so brute force byte by byte (try 256 values per byte, take the slowest). After confirming it's an "early return" implementation, switch to a timing brute-force strategy, reducing 256^n to 256*n.
**Q4**: The compared secret is generated dynamically at runtime (not a constant) and can't be read — what now?
**A4**: Can't read statically — switch to **grabbing the plaintext at the comparison point dynamically**. Break at the strcmp/memcmp entry; when the program reaches it, the "secret" argument is already visible in registers/memory — just read it out. Breaking dynamically at the comparison point is the fastest way to get a runtime secret.
**Q5**: The comparison is custom and doesn't call standard functions — how do I identify it?
**A5**: Look for the pattern "loop + element-wise cmp + break/set error flag on mismatch." A custom comparison is usually a small loop that xors or subs some array against user input byte by byte and checks for nonzero. Recognizing this loop shape locks down the comparison logic; then decide whether to read the constant or grab it dynamically.
**Q6**: After the comparison passes there are multiple more layers of checks — passing one isn't enough, what now?
**A6**: Build a checklist of the check chain and locate layer by layer. Multi-level checks (format→length→content→signature) must be located in order, each layer finding a bypass or reading the baseline — don't expect to pass in one step. Treat "passing" as a conjunction of multiple sub-conditions and break them one by one.
### Identify compiler/optimization level and adjust reversing strategy
**Q1**: The same logic reads completely differently across build artifacts — how do I first judge the compilation characteristics and then set a strategy?
**A1**: Judge from the banner and code shape. "GCC: (...) x.y.z"/clang version in `strings` gives the compiler; function prologues, stack-protector shape, and register-allocation style give the optimization level. At O0 all variables live on the stack and are straightforward; at O2/O3 there's heavy inlining, register passing, and loop vectorization. First recognize "am I facing O0 or O2" and your reading expectations will be right.
**Q2**: How should I adjust my reading posture for O0 vs O2 respectively?
**A2**: O0: trust the pseudocode, variables map to source, read line by line; stack-overflow offsets are easy to compute (all variables on the stack). O2: don't expect line-by-line correspondence to source — functions get inlined into callers, locals flow through registers — switch to "look at data flow and overall semantics"; stack offsets may be non-intuitive due to optimization.
**Q3**: I find it's LTO (link-time optimization) or PGO and even function boundaries are blurred — what now?
**A3**: Accept that functions have been cross-module inlined and reorganized; stop looking for "some source function." Understand in units of functional blocks (input-processing block, validation block) rather than functions. Use string/constant anchors to locate functional blocks and ignore which original function they belonged to.
**Q4**: I misjudged the optimization level and got stuck reading O2 code with an O0 mindset — what now?
**A4**: This is the "expectation-mismatch wall" — pivot to **recalibration + dynamic**. Once you accept the optimization is aggressive, read less pseudocode and run more dynamic: single-step in gdb and watch registers; the true semantics of optimized code is clearest at runtime. Don't use O0 patience to read an optimized vectorized loop line by line.
**Q5**: What exploit-relevant info can compiler characteristics help me infer?
**A5**: Infer protection defaults and libc behavior. Newer compilers enable PIE/Full RELRO/FORTIFY by default (_chk variants of functions); older ones may not. Seeing __printf_chk/__memcpy_chk means FORTIFY is on — format-string %n may be disabled and buffers have size checks — so you know in advance which tricks are dead.
**Q6**: What if there's no compiler banner at all (stripped)?
**A6**: Fall back to instruction-style fingerprints. Prologue/epilogue patterns, stack-alignment style, PLT stub shape, and exception-handling tables (GCC's .eh_frame vs MSVC's SEH) can distinguish GCC/Clang/MSVC/embedded toolchains. Not recognizing the exact version is fine — recognizing the toolchain family is enough to guide strategy.

### Locate array out-of-bounds (OOB) read/write points
**Q1**: I suspect an array out-of-bounds (not overflow but a bad index) — how do I locate it statically?
**A1**: Find places with `array[idx]` where idx comes from user input, and watch the index validation. Signal: a memory access of the form `base + idx*elemsize` paired with a controllable idx. Audit the checks: is there a check for idx < upper bound? Is there a check for idx >= 0 (signed negative indices are the disaster zone)? Missing either one means OOB.
**Q2**: There's an upper-bound check but I suspect it can still go OOB — where's the bug?
**A2**: Check the signedness and boundary operator of the check. `if(idx > N)` with a signed comparison lets a negative idx pass the check yet index into memory before the array (OOB toward lower addresses); `>` vs `>=` differs by one element. Locate whether the compare instruction is signed (jg/jl) or unsigned (ja/jb) — negative indices specifically defeat signed checks.
**Q3**: OOB read and OOB write have different value — how do I judge what this one can do?
**A3**: OOB read → info-leak primitive (read adjacent pointers/canary/libc addresses and echo them back); OOB write → tamper primitive (modify adjacent globals/function pointers/return address). After locating, immediately assess: what high-value targets are in the adjacent memory the OOB can reach — that decides whether it's a leak or a control primitive.
**Q4**: The index goes OOB but the stride (elemsize) is fixed and can't reach the target I want to modify — what now?
**A4**: Compute reachability; if it can't reach, pivot to other primitives. If the granularity and range of base + idx*8 can't touch the target address, assess how far the idx range (limited by its type) can cover; if it can't reach, accept this primitive is limited and go find another write point — don't grind on an unreachable target.
**Q5**: The OOB access is on an array of pointers (array[idx] is a pointer that then gets dereferenced) — what does that mean?
**A5**: This is the double power of "OOB + dereference," often upgradable to arbitrary address read/write. A bad idx lets you select a forged/adjacent pointer, and the program then reads/writes through it → if you can also control that pointer's contents, it's arbitrary read/write. Locate whether there's a paired operation of "bad idx selects a slot, then write that slot's contents."
**Q6**: I can't statically figure out how far the OOB can reach — should I give up?
**A6**: Don't compute purely statically — switch to dynamic verification. Actually run with an OOB idx and use gdb to see which address it accessed, whether the program crashed, and what was read/modified. OOB reachability is known the moment you test it dynamically — faster and more accurate than statically inferring memory layout.

### Dedicated location of info-leak primitives
**Q1**: With PIE/Canary I must get a leak first — how do I specifically hunt for leak points statically?
**A1**: Find every exit that "can send memory contents back to me": puts/write/printf/send and the source of their arguments. Any output whose argument points to "uninitialized/OOB/after-free" memory is a candidate leak. Anchor on output functions and do xrefs, checking one by one whether the data they print contains address-like content.
**Q2**: How do I judge whether a given output point can leak a valuable address (libc/PIE/canary/heap)?
**A2**: Look at "what habitually resides" in the leaked memory. Stack residue often holds libc return addresses and __libc_start_main-related values; uncleared heap chunks retain fd/bk pointers (leaking heap/libc); the canary sits adjacent to stack buffers. Locate the memory position being output and compare against that position's typical residue to judge which class of address it can leak.
**Q3**: I found a leakable point but its puts truncates at \x00 and the address leaks incompletely — what now?
**A3**: Pivot to non-truncating output or misaligned leaks. puts stops at a null byte — switch to a write-based leak point (takes a length, ignores null bytes); or exploit the fact that address low bytes are often 00 by overwriting down to only the high significant bytes so puts prints the byte segment you want. Locate whether a write-type output exists to replace puts.
**Q4**: The whole program has no point that directly outputs memory — leak has no starting point — what now?
**A4**: This path is walled — pivot to the **indirect/side-channel leak** dimension. With no direct echo, look for: error-message differences (different addresses cause different errors), boolean leaks of crash-or-not, timing differences, or brute-force a partial overwrite (1/16 chance to guess the PIE/libc nibble right). Accept there's no direct leak and move to brute force or side channels.
**Q5**: I have a leaked address — how do I statically confirm which kind of address it is and compute the base?
**A5**: Look at the address's characteristics and known offsets. libc addresses usually have a certain fixed high segment, heap addresses another, stack addresses another. Subtract "the symbol's offset in the file" from the leaked value to get the base (libc leak − leaked function's offset in libc = libc base). Locating requirement: confirm which known symbol was leaked before you can back-compute the base.
**Q6**: The leaked value differs every time and I can't compute a stable offset — what now?
**A6**: Distinguish "normal ASLR randomness" from "leaked the wrong thing." For the same address class, the low 12 bits (page offset) should be fixed each run while high bits are random — if the low bits are also scrambled, you leaked garbage rather than a stable symbol. Go back and confirm whether the leak point is really printing the variable you think it is; you may have located the wrong memory position.

### Locating exploitation of uninitialized variables / stack residue data
**Q1**: I suspect an "uninitialized variable used" bug — how do I locate it statically?
**A1**: Find paths of "declare buffer/variable → read/output before write." Typical: a local char buf[N] not zeroed, and on some branch it's puts'd/used before read fills it; or malloc (no zeroing) then read directly. Locate these "read-before-write" variables — the residue is data left on the stack/heap by the previous call.
**Q2**: How does uninitialized data become an exploitable leak or control?
**A2**: Stack residue often holds the return address/canary/pointer left by the previous function → uninitialized read + output = free leak. Heap residue (tcache-reused chunks) holds fd pointers → leaks heap/libc. Locate whether this uninitialized data gets output or used as a pointer — that decides whether it's a leak or a control primitive.
**Q3**: How do I statically confirm "what the previous call left is exactly what I want"?
**A3**: Analyze the call sequence to determine the residue contents. Stack residue depends on "which function previously used this stack region" — if you first call a function that puts a libc address at that stack slot, then call the uninitialized-read function, the residue is a libc address. Locating requirement: find the predecessor call that can "pre-place" the residue contents, and construct the call order.
**Q4**: The uninitialized path exists but the residue is uncontrollable/garbage — what now?
**A4**: Pivot to actively arranging the residue (heap/stack feng shui). By first allocating-freeing a chunk of a specific size, or first calling a specific function, "feed" the data you want into that memory, then trigger the uninitialized read. If you can't control it, lay it out first; if you can't lay it out, give up and pivot to other primitives.
**Q5**: When dynamically reproducing this bug it sometimes works and sometimes doesn't — what now?
**A5**: Residue depends on execution history, so you must fix the prior state. Ensure the operation sequence before each trigger is exactly identical (same menu-operation order) to eliminate randomness. Locate "which prior operations affect that memory residue" and fix them as the prerequisite steps of the exploit script.
**Q6**: I can't find the uninitialized point, but the challenge's leak has no other source — what now?
**A6**: Return to a broad "read-before-write" scan. Don't only watch local variables — also look at partially initialized structs (only a few fields filled, the rest residue), partially filled arrays, and new regions extended by realloc. These are all residue-leak sources; if there's truly none, pivot fully to other leak means.

### Recover library function symbols in statically linked binaries using signatures
**Q1**: Statically linked + stripped, a screen full of sub_XXXX, can't tell which are libc and which are business code — what now?
**A1**: Bring out function-signature recognition (FLIRT/Ghidra FidDB). Static linking compiles libc in, and these library functions have fixed byte patterns — run a signature library matching the target libc version and printf/malloc/strcpy etc. get their names back automatically. What's left unmatched by signatures is the real business code — the attack surface instantly converges.
**Q2**: After running signatures there's still a big unmatched area — how do I distinguish business code?
**A2**: Locate by elimination. What signatures hit are library functions — ignore them; among the remaining unnamed functions, those that call (already-identified) read/malloc/printf and contain menu/validation logic are the business core. Use "who calls known input/output functions" to narrow further.
**Q3**: I don't have a signature library for the matching version and the recognition rate is low — what now?
**A3**: Pivot to generating signatures or switching the match source. If you can determine the libc version, use the corresponding libc.a with a sig tool (e.g. IDA's sigmake, Ghidra scripts) to generate signatures yourself and apply them; or find a same-version already-symbolized reference binary and do a diff (BinDiff) to migrate symbols.
**Q4**: Signatures misidentify some business functions as library functions and lead me astray — what now?
**A4**: Beware false positives; verify by behavior. If a function "identified as strcpy" has xrefs pointing to menu logic, that's a mismatch. For key functions don't blindly trust the signature name — glance at the implementation to confirm. Signatures are an accelerator, not the truth.
**Q5**: I'm not even sure of the libc version and signatures simply don't match — what now?
**A5**: Pivot to fingerprinting the version, then come back. Use characteristic strings in libc ("GNU C Library ... release version 2.XX"), or compare the bytes of the few identified functions against known-version databases (libc-database) to determine the version, then apply the corresponding signatures. First solve the prerequisite "which libc is it."
**Q6**: Signature recovery doesn't help much on the current challenge (all business code is in-house) — what now?
**A6**: That means the attack surface was in the in-house code all along, and the signatures' value is already realized (they filtered out library noise for you). Stop investing in symbol recovery and put all effort into vulnerability auditing of that unmatched in-house function area.

### When to use angr/symbolic execution and when not to
**Q1**: I've reversed to a complex validation and I'm torn about whether to use angr symbolic execution — how do I decide?
**A1**: The criterion is "path complexity vs state space." Suitable for angr: clear goal (reach some address/avoid some address), non-exploding path branches, pure-computation validation with no heavy system interaction (crackme, serial validation). Letting the solver find the input is far faster than reversing by hand.
**Q2**: Under what conditions does angr "blow up" (path explosion / can't finish)?
**A2**: Many loop iterations that depend on input, hashes/encryption (the constraint solver can't solve one-way functions), heavy memory/syscall interaction, exponential state-space growth. Seeing a strong hash, long loops, or complex heap interaction — don't count on symbolic execution to brute-force it.
**Q3**: I decided to use angr but it runs a long time with no result — what now?
**A3**: Prune rather than wait. Use find/avoid to precisely specify the target address and the failure branches to avoid, hook complex-but-irrelevant functions (printf, complex computations) with concrete values, and start from an intermediate state (blank_state) rather than the entry, symbolizing only the key segment. Let the solver compute only the small segment you actually care about.
**Q4**: The angr path really won't run — what now?
**A4**: Pivot back to the manual/dynamic dimension. Symbolic execution isn't omnipotent — if it blows up, accept it: switch to dynamic brute force (when the input space is small), hand-reverse the algorithm, or use z3 to model only the extracted core constraints (lighter than whole-program symbolic execution). Don't burn unlimited time "waiting for angr to produce a result."
**Q5**: How do I combine symbolic execution with dynamic for higher efficiency?
**A5**: Hybrid (concolic). Use a concrete input to run up to just before the key branch (dynamic/unicorn), then switch to symbolic execution from that state to solve only the last segment; or use angr's unicorn engine to accelerate the concrete-execution part. Locating "which small segment is worth symbolizing" and using concrete values for the rest is the right answer for large programs.
**Q6**: The input solved by symbolic execution doesn't reproduce locally — what now?
**A6**: Check the differences between modeling and the real environment. angr's modeling of libc functions, syscalls, and stdin buffering may not match the real machine; confirm the find/avoid address pair (PIE base) and the input-injection method (stdin vs argv) are consistent. Locate the differences clearly, then re-solve, or fall back to dynamically verifying the real constraints.
### Positioning differences for network service/daemon-type pwn
**Q1**: The target is a network service (a pwn listening on a port). How does positioning differ from a local challenge?
**A1**: The entry point moves from main to the "connection handling function." First locate the socket/bind/listen/accept chain; the function that handles each connection after accept is the real business entry and attack surface. Don't look for vulnerabilities in main's server setup code—the vulnerability is in the parsing after network data is received.
**Q2**: The service uses a fork model (forking a child process per connection). How does this affect exploitation?
**A2**: The forked child shares the same address space layout as the parent (ASLR is not re-randomized on fork)—this is favorable: you can brute-force the canary/addresses byte-by-byte against the same connection/multiple connections (each crash only kills the child, the parent's addresses stay unchanged). Once you identify the fork model, you unlock the stable path of "brute-forcing canary/PIE."
**Q3**: How do you locate the parsing entry for network data?
**A3**: Do xref from recv/read (connection fd) and follow the data flow: after data is received into buf, which parse function processes it. Protocol parsing often has a "read length field → read body by length" pattern; focus on auditing whether that length field is controllable and unbounded (the number-one bug in network pwn is length-prefix overflow).
**Q4**: What if the service-type target won't start locally and can't be dynamically debugged?
**A4**: Switch to building a local reproduction environment. Use socat/a self-written wrapper to bridge the service's stdin/stdout to a socket and run it locally, or gdb attach to the child process after accept (set follow-fork-mode child). If you can't set it up, do pure static positioning + remote blind testing for verification. This is an essential pivot for network challenges.
**Q5**: What extra attention does positioning a multithreaded service (not fork, shared heap) require?
**A5**: Watch for inter-thread races and shared-heap pollution. A multithreaded shared heap means one connection's heap operations affect another; there may be race conditions or cross-connection UAF. Locate whether there's a global/shared connection object array, whether locks cover all accesses—the race window is the attack surface.
**Q6**: I've located an overflow but the remote has a canary, and do addresses change on fork—should I brute-force?
**A6**: First confirm fork vs exec. Pure fork (no execve) → addresses unchanged, byte-by-byte brute-forcing of canary/PIE is feasible, go with brute force. If fork+execve (reload) → addresses re-randomize each time, brute force infeasible, must find a real leak. Positioning the service restart model determines whether to use brute force or leak—this is a directional decision.

### Entry point and API positioning differences for Windows PE
**Q1**: The target is a Windows PE, not ELF. How does static entry-point positioning differ?
**A1**: The entry chain differs: PE's AddressOfEntryPoint points to CRT startup code (__scrt_common_main), which then calls mainCRTStartup→main/WinMain. For GUI programs look for WinMain, for console look for main. The positioning technique is similar to finding main in ELF, but you must recognize MSVC's CRT startup pattern rather than libc's.
**Q2**: PE has no PLT. How do you locate which dangerous APIs it calls?
**A2**: Look at the IAT (Import Address Table). PE imports are in the IAT; list the APIs imported from kernel32/ntdll/user32. Dangerous list: strcpy/sprintf/memcpy (CRT), CreateProcess/WinExec/system (execution), VirtualAlloc/VirtualProtect (RWX, shellcode), CreateFile/ReadFile (IO). Do xref on IAT entries to find call sites.
**Q3**: The API is dynamically resolved (GetProcAddress/LoadLibrary) and isn't visible in the IAT—what then?
**A3**: Locate GetProcAddress's string argument to learn which API was resolved. Malicious/packed PEs often use this to hide imports; find the LoadLibrary("xxx.dll")+GetProcAddress("API name") pairs—those strings expose the real calls. If the strings are obfuscated, switch to dynamic and catch it at GetProcAddress's return.
**Q4**: How do PE protections (GS/DEP/ASLR/CFG) map to Linux and what's their impact?
**A4**: Mapping: GS≈Canary, DEP≈NX, ASLR similar, SafeSEH/SEHOP are SEH protections, CFG (Control Flow Guard) constrains indirect call targets. When positioning, first check the PE header/load config directory to confirm which are enabled. If CFG is on, hijacking indirect calls is restricted—pivot to ROP/SEH or return addresses not protected by CFG.
**Q5**: When encountering SEH-related exploitation/exception handling, how do you position it?
**A5**: Locate exception handler registration. For 32-bit, look at the SEH chain on the stack (fs:[0]); an overflow can overwrite the SEH record to hijack the exception handler (when SafeSEH is off); for 64-bit, it's table-based SEH (.pdata/exception directory), not on the stack—pivot your approach elsewhere. First confirm bitness and SEH type, then decide strategy.
**Q6**: The Linux toolchain at hand has weak PE support and debugging is difficult—what then?
**A6**: Switch to native Windows tools/environment. IDA/Ghidra can both statically view PE, but for dynamic debugging switch to x64dbg/WinDbg + real Windows or wine. When stuck in a pure Linux environment, PE dynamic analysis must return to the Windows side—don't force gdb to debug PE.

### Reverse-locating the vulnerable function from the crash point
**Q1**: I casually fed malformed input and the program crashed. I want to use this crash to reverse-engineer where the vulnerability is—how?
**A1**: Treat the crash as a "free vulnerability signpost." Look at pc/rip and the stack at crash time: if rip lands at an illegal address (especially a value filled with input bytes, like 0x4141...) → control flow has been hijacked; trace back which function's return/indirect call diverted it—that's the overflow/hijack point. The crash address directly narrows the positioning scope.
**Q2**: The crash has rip filled (e.g. all my input bytes)—what does that mean, and what's next?
**A2**: It means the return address is controllable—stack overflow confirmed. Next use a cyclic pattern to precisely locate the offset (reverse-lookup the value in rip against the pattern to get the padding length). Jump straight from the crash to the "compute offset" stage, saving the effort of static auditing to find the overflow point.
**Q3**: The crash isn't at rip but at some memory access (reading/writing an illegal address)—how to interpret?
**A3**: That's a data pointer being corrupted, not the return address. Check whether the crashing instruction is `mov [reg], ...` (illegal write) or `mov ..., [reg]` (illegal read), and whether reg's value contains input bytes. Trace back how reg came to be → locate that corrupted pointer/index (OOB or UAF dangling pointer), and the vulnerability type is determined along with it.
**Q4**: There's a coredump but no source/symbols—how to maximize its use?
**A4**: Load the core into gdb + the binary and examine the full scene: registers, stack backtrace (bt), memory near the crash point. Even if stripped, the residual return-address chain on the stack can reconstruct the call path, locating between the last normal frame and the first corrupted frame—the vulnerability is in that function.
**Q5**: How do you use "differential crashing" to narrow down which input byte triggers it?
**A5**: Binary-search the input. Normal input doesn't crash, some malformed input does; binary search progressively closes in: whichever segment of the input, when changed, causes the crash, corresponds to the affected parsing logic. Combined with how rip/error address changes each crash, locate the specific function handling that input field. Turn a vague "the program crashed" into "the Nth byte entered which function."
**Q6**: What if you can't reproduce the crash at all, or the crash is unstable?
**A6**: The crash path's signal is too weak—pivot to **active static auditing + directed fuzz**. Don't wait passively: return to static and actively hunt for bugs from dangerous sinks; or bring in a coverage-guided fuzzer (AFL++/libFuzzer) to systematically produce crashes and automatically record trigger paths. When scattered manual crash testing is unreliable, systematic fuzzing is an orthogonal upgrade.
