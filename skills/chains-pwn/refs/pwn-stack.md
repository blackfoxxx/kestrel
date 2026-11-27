# Reverse Engineering PWN · Locating Stack Overflow Vulnerabilities and Exploitation Trade-offs

### First Step with an Unknown Binary: Let Mitigations Decide the Overall Exploitation Route
**Q1**: You have an ELF in hand, haven't reversed it yet — what do you do first to avoid wasting time?
**A1**: First run `file` to check architecture/bitness/whether it's stripped/whether it's static, then `checksec` to check Canary/NX/PIE/RELRO. These five switches basically determine the "skeleton" of the exploit: Canary decides whether you need to leak the stack canary, NX decides whether ROP is mandatory, PIE decides whether you need to leak the base address, and RELRO decides whether the GOT can be modified. Put reverse-engineering details aside for now; define the overall route first.
**Q2**: How do you plan when all mitigations are on (Full RELRO + Canary + NX + PIE)?
**A2**: This is the signal for "must leak first, then exploit." Plan it in two stages: in the first stage, use some info leak (format string / out-of-bounds read / stack residue) to obtain the libc or PIE base address and the Canary; in the second stage, perform the overflow. Don't try to punch through in one shot right away.
**Q3**: What if mitigations are almost all off (No Canary/No PIE/No NX)?
**A3**: This is the signal for "ret2shellcode or jump directly to a fixed address." Prioritize finding a writable and executable segment to place shellcode, or directly check whether there's a backdoor. The criterion is that exploitation complexity should be proportional to mitigation strength; if mitigations are weak but you're going complex, you're overthinking it.
**Q4**: checksec says NX disabled, but it crashes as soon as I stuff in shellcode — what's going on?
**A4**: Don't just trust checksec. Use `vmmap` (gdb/pwndbg) at runtime to confirm the target segment is really RWX; some loaders or page attributes don't match what the ELF header declares. Verify assumptions at runtime, not via static labels.
**Q5**: This "route determined by mitigations" judgment gets slapped by reality — you follow the plan but find the overflow simply can't be triggered. What then?
**A5**: Switch to an orthogonal dimension: from "memory corruption" to "logic bugs." Re-read the program flow and look for out-of-bounds caused by integer overflow, menu condition races, uninitialized variables, command concatenation. Stack overflow isn't the only entry point; even with all mitigations on, there can be a logic backdoor.
**Q6**: How do you quickly decide whether to keep grinding on stack overflow or switch to logic?
**A6**: Set a timebox for the stack overflow direction. If you're stuck on all three points — "can't find a controllable overflow point / can't compute the offset accurately / no leak primitive" — for longer than one timebox, switch dimensions instead of digging deeper in the same hole.

### Locating the Overflow Point: Work Backward from Dangerous Functions and Input Sources
**Q1**: After reversing, you want to find a stack overflow — where's the fastest place to start?
**A1**: First search for dangerous functions: `gets`, `read(fd, buf, oversized length)`, `scanf("%s")`, `strcpy/strcat/sprintf`, and byte-by-byte writes into stack buffers inside loops. Annotate each input source with "how many bytes it can write into how large a buffer"; anything exceeding that is a candidate.
**Q2**: In the disassembly, the read length is a variable — you can't tell the size?
**A2**: Trace back the source of that length parameter. If it comes from user-controllable input (read a size first, then read), that's a controllable-length overflow and is more dangerous; if it's a hardcoded constant, just compare it with the buffer size to decide.
**Q3**: There isn't a single dangerous function, but you're sure there's an overflow?
**A3**: Look instead at self-implemented copy loops and `alloca`/variable-length stack arrays. Many challenges don't use standard library functions but rather `for(i;i<=n;i++) buf[i]=...` — an off-by-one or a loop where the user controls n. The danger isn't in the function name but in the bounds check.
**Q4**: Static analysis isn't clear enough — can you locate it dynamically?
**A4**: Yes. Feed an oversized cyclic input, let it crash, and look at the pattern value in PC/RSP at crash time to directly locate which function and which buffer got clobbered. One dynamic fuzz run is faster than reading assembly for ages.
**Q5**: It crashed but PC wasn't overwritten with the pattern — just a segfault?
**A5**: That means what got overwritten wasn't the return address but an intermediate pointer or local variable (possibly the SFP, some struct pointer). Look at which instruction crashed and which address it accessed; determine whether a pointer was overwritten and then dereferenced — this may be another exploitation primitive (arbitrary write). Don't fixate only on controlling PC.
**Q6**: The binary is stripped, you can't even find main, and locating anything is hopeless?
**A6**: Switch to working backward from the entry point: the first argument to `__libc_start_main` is main; or do cross-references on call sites of known libc functions (printf/read) and follow the trail. Stripping only removes symbols; control flow is still there.

### Computing the Exact Offset: cyclic in One Step
**Q1**: You've confirmed the overflow; now you need the exact offset to the return address — what's the most reliable way?
**A1**: Use `cyclic 200` to generate a de Bruijn sequence and send it in; after the crash, take the 4/8 bytes in RSP (64-bit) or PC (when overwritten) and use `cyclic -l <value>` to look up the offset. This is more reliable than manually counting buffer size + SFP, especially when the compiler adds alignment/extra locals.
**Q2**: On a 64-bit program, at crash time PC isn't the pattern — instead the ret instruction faults?
**A2**: On 64-bit, a non-canonical address faults at ret; in that case look at the pattern in the stack contents pointed to by RSP and reverse-look-up the offset. Remember that on 64-bit it's "the return address stored at the top of the stack" that gets overwritten, not PC directly turning into the pattern.
**Q3**: The offset is computed, but the ret target I fill in is still wrong — off by a few bytes?
**A3**: Check stack alignment. On 64-bit, movaps requires 16-byte alignment; if RSP isn't aligned when your ROP lands, entering a libc function will crash. The common fix is to add a `ret` gadget at the head of the chain as an alignment compensation.
**Q4**: The input has a length limit — you can't even send cyclic 200?
**A4**: That means the overflow length is constrained; first use the maximum sendable length for binary search / a short pattern to locate the offset, then plan a "short chain" strategy (see stack pivot / ret2csu related chains). Offset location and exploitation length are two different things — don't conflate them.
**Q5**: The offset computed locally doesn't match remotely?
**A5**: The offset is generally environment-independent (it depends on the binary's own layout); a mismatch is usually a sending issue: an extra newline sent, inconsistent encoding, or extra interaction remotely. Go back to the send/receive synchronization dimension to troubleshoot, rather than doubting the offset.

### Canary in the Way: Leak It or Bypass It
**Q1**: checksec shows Canary, and the overflow gets stopped by `__stack_chk_fail` — how do you break it?
**A1**: Pick one of three paths: ① leak the Canary value and overwrite it back along with the rest; ② use a primitive that doesn't go through the return-address check (modify a stack local pointer/GOT); ③ if there's a fork-style service and the Canary stays the same, brute-force it byte by byte. First check whether the program has a natural leak point.
**Q2**: How do you leak the Canary?
**A2**: Find a primitive that can print stack contents out: a format string `%p` to locate the Canary slot, an out-of-bounds read, or first use `%s`/puts to read up to the byte before the Canary, which is `\x00` (the Canary's low byte is always 0x00). When locating it, recognize it by this `\x00`-terminated feature.
**Q3**: There's no output function at all — can't leak it?
**A3**: Switch to the brute-force dimension — only when the target is fork/forkserver and the Canary is the same each time. Enumerate byte by byte: correct means no crash, wrong means crash; 8 bytes is at most 8×256 tries. If it's non-fork (Canary changes on each restart), this path is dead; go to A4.
**Q4**: Can't leak it and can't brute-force it?
**A4**: Switch exploitation primitives and bypass the Canary check itself. The Canary only protects the "return address" path; if you can modify a stack function pointer, a structure that takes effect before `__stack_chk_fail`, or trigger a jump before the canary check (e.g., overwrite a loop variable to cause an arbitrary write), you never touch the return address. This is the orthogonal turn: from controlling ret to controlling data/pointers.
**Q5**: I leaked a value, but it still crashes when I put it back?
**A5**: Verify whether you placed the Canary in the right slot (it's before the SFP), and that the low byte really is `\x00`. If the leaked low byte isn't 0, then what you leaked isn't the Canary — re-locate the offset.

### NX Enabled: From Injecting Code to Reusing Code (ROP)
**Q1**: NX is on, shellcode stuffed in doesn't execute — how do you shift your thinking?
**A1**: From "injecting code" to "reusing existing code": ret2text (use code snippets from the binary itself), ret2libc (call libc functions), ROP (chain gadgets). The core is to no longer execute data on the stack, but to lay the stack out as a chain of return addresses.
**Q2**: Do ret2libc first, or first check whether there's an existing system?
**A2**: First look for an existing `system`/`/bin/sh`/backdoor function in the binary and loaded libraries; if you can do it in one step, don't build a complex ROP. Criterion: the shorter the exploit, the more reliable; exhaust the "shortcuts" before going to generic ROP.
**Q3**: Is the ret2libc layout very different between 32-bit and 64-bit?
**A3**: Very. 32-bit passes arguments via the stack: `system_addr | return address | binsh_addr`. 64-bit passes via registers: you need `pop rdi; ret` to put binsh into rdi. Don't apply the 32-bit layout to 64-bit — this is a high-frequency mistake.
**Q4**: Can't find a key gadget like `pop rdi; ret`?
**A4**: Switch to ret2csu (use the generic gadget combination in `__libc_csu_init` to control rdi/rsi/rdx), or use gadgets in libc (after leaking the base, libc has tons of gadgets). When gadgets are scarce, the battlefield shifts from "the binary itself" to "the entire libc."
**Q5**: The ROP chain is assembled, single-stepping is all correct, but it crashes on continue?
**A5**: Check stack alignment (the movaps issue) and whether some gadget in the chain has side effects (clobbering a register you need later). Telescope the stack gadget by gadget in gdb, rather than blindly sending the whole chain.
**Q6**: The entire ROP direction is a dead end (no output so can't leak libc, and not enough gadgets) — how do you turn completely?
**A6**: Switch to ret2dlresolve (forge the relocation structures so the loader resolves system for you, no libc leak needed) or BROP (blind-attack the remote and gradually brute-force gadgets). These are the orthogonal plays in a "no info leak" dead end.

### PIE Enabled: Leak the Base Address Before Anything Else
**Q1**: PIE is on, even the binary's own addresses are randomized — how do you determine ROP targets?
**A1**: All in-binary addresses (gadgets, backdoors, functions) must have the runtime base added, so the first goal is to leak the PIE base. Find any point that can leak a "code segment/return address," subtract that symbol's static offset to get the base.
**Q2**: You leaked an address — how do you confirm it belongs to the PIE segment rather than libc/stack?
**A2**: Check whether the low 12 bits (page offset) match the low 12 bits of some known static symbol — PIE loading is page-aligned, so the low 12 bits don't change. If they match, it's an in-PIE address; use it to back-compute the base.
**Q3**: You can only leak a libc address, not PIE?
**A3**: Then don't rely on in-PIE gadgets; build the exploit entirely on libc (libc base is known, and gadgets/system/binsh are all found in libc). Whichever base you lack, move the battlefield to the module whose base you know.
**Q4**: A single leak gets you neither PIE nor libc?
**A4**: Look for a "repeatedly triggerable" structure: if main returns to a menu, you can leak multiple times, one base per leak. If there's only one chance, prioritize leaking the one that lets you follow the trail to more (usually libc, because libc has everything).
**Q5**: Local leaks are normal, but the remotely leaked value clearly doesn't look like an address?
**A5**: A different remote libc version causes offset misalignment, or send/receive truncated the address. First confirm the remote libc version (see the libc identification chain), then verify whether the receive buffer ate some bytes.

### No system, No /bin/sh: Construct It or Change Targets
**Q1**: You want ret2libc but can't find the `/bin/sh` string in libc, or you don't want to execute a shell?
**A1**: First confirm it's really absent — `/bin/sh` is almost certainly in libc; search with `search '/bin/sh'` (pwndbg) or `ROPgadget --string`. If it's truly absent (minimal libc/static trimming), switch to "write the string yourself into a writable segment and then pass it as an argument."
**Q2**: How do you write `/bin/sh` into memory?
**A2**: Use a ROP segment to call `read`/`gets` to write the string into `.bss` or a known writable address, then use that address as the system argument. Or use `mprotect` to change permissions and then jump to shellcode. Criterion: with a writable segment + control over rdi/rsi/rdx, you can write.
**Q3**: Even system is banned by seccomp (execve not allowed)?
**A3**: Switch to orw: use open/read/write syscalls to directly read the flag file and print it, without spawning a shell. This is the standard turn under a seccomp sandbox. First dump the seccomp rules to confirm which syscalls are allowed.
**Q4**: How do you know which ones seccomp bans?
**A4**: Use `seccomp-tools dump ./bin` to view the BPF rules. Determine whether it's a whitelist or blacklist, whether execve/execveat is banned, and whether open must use openat. The rules determine exactly which syscall numbers orw uses.
**Q5**: orw is also a dead end (even open is banned, only read/write allowed)?
**A5**: Switch to "using an already-open fd" or alternative read primitives like `readv`/`sendfile`/`preadv`; if the flag has already been opened by the program, just read from its fd directly. In a dead end, turn from "I go open the file" to "reuse the resource it already opened."
### Can't find a gadget: ret2csu and the universal gadget
**Q1**: On 64-bit you need to control rdi/rsi/rdx to pass three arguments, but you can only find `pop rdi`, and there's no rsi/rdx. What do you do?
**A1**: Use ret2csu. At the end of `__libc_csu_init` there is a `pop rbx/rbp/r12/r13/r14/r15; ret` sequence plus a `mov rdx,r15; mov rsi,r14; mov edi,r13d; call [r12+rbx*8]` sequence, which can move r13/r14/r15 into edi/rsi/rdx. This is the classic universal piece for assembling three arguments in a static binary.
**Q2**: The program was compiled with a newer version and doesn't have the classic csu gadget?
**A2**: Look for equivalent "register-moving snippets"—the structure of `__libc_csu_init` has changed, but libc (after leaking) will definitely have plenty of `mov rsi/rdx` combinations; or use one_gadget to get a shell in one step and bypass argument passing.
**Q3**: The `call [r12+rbx*8]` in csu feels awkward to me, and I also have to set up a function pointer table?
**A3**: Yes. Set rbx=0 and have r12 point to a writable location containing the target function address (such as a GOT entry or an address you wrote). If that's too much trouble and you've already leaked libc, using libc gadgets directly is easier. Criterion: only force csu when static with no libc; if libc is available, prefer libc gadgets.
**Q4**: Can't assemble the required register combination from gadgets at all?
**A4**: Switch to SROP (sigreturn). Use a `syscall; ret` plus a controllable signal frame to set all registers at once (full control of rax/rdi/rsi/rdx/rip), bypassing gadget-by-gadget assembly. Prerequisite: you can control the stack to lay out the entire frame and can set rax=15.

### libc version unknown: identify it before talking about ret2libc
**Q1**: Remote ret2libc, but you don't know the remote libc version and are guessing offsets?
**A1**: First leak the real address of at least one libc function (via an already-resolved GOT entry, such as puts@got), then take the function's low 12 bits (the in-page offset is fixed) and query libc-database for matching versions. With two function addresses you can uniquely determine it.
**Q2**: You can only leak one function address, and the library match returns several candidates?
**A2**: Use a second function to narrow it down further, or just calculate the system/binsh offsets for each candidate libc and try them one by one. When the remote is interactive, trial-and-error is cheap; start with the most likely version.
**Q3**: How do you determine libc if you can't leak even one address?
**A3**: Switch to DynELF (resolve symbols online via an "arbitrary address leak" primitive, without needing to know the libc version) or ret2dlresolve (don't leak libc at all). Move from "identify the version" to "not depend on the version at all".
**Q4**: You matched the version and got it working locally with the same libc version, but remote still fails?
**A4**: Check whether you ran the local test with the correct loader/libc (`LD_PRELOAD` or patchelf to swap in the same libc version as remote for local reproduction). Getting it working locally with the system libc doesn't mean it will work remotely; you must reproduce locally using the remote's libc.

### Only one leak chance: what is most worthwhile to leak
**Q1**: The program gives only one output opportunity, and after leaking one address it's gone. What should you leak?
**A1**: Leak the one with the highest information density: prioritize a libc address (libc contains system/binsh/gadget/one_gadget, and one base unlocks everything). PIE base is next. Canary is only prioritized when you need a second overflow and must pass Canary.
**Q2**: But in my second stage I still need both the PIE base and libc?
**A2**: Find a way to leak the one that chains to the others in one go. For example, leak stack residue: the stack often contains a libc address (the `__libc_start_main` return address), a PIE address (the main return chain), and a stack address at the same time. Pick a location from which the others can be derived via fixed offsets.
**Q3**: One chance, and the program exits right after leaking, so there's no time to use it?
**A3**: Then this interaction must do "leak + use" in the same chain. Use ret2csu/ROP to call puts first to leak, then make control flow return to a point that can receive input again (such as main or the vuln function), and receive the payload a second time. The key is to keep the program from exiting—point the return address back to an exploitable function.
**Q4**: The program is structurally one-shot and can't loop back?
**A4**: Switch to one-shot techniques that need no leak, such as ret2dlresolve or SROP, compressing two stages into one. When there's no leak and no loop-back, pivot orthogonally to techniques that don't depend on leaking.

### Output truncated by \x00: choose the right leak function
**Q1**: Using puts to leak an address, but the address contains `\x00` and gets truncated, so you only receive half?
**A1**: The high bytes of a valid 64-bit address are often `\x00`, and puts stops at 0. Switch to `write(1, addr, n)` to output a fixed length, unaffected by 0 truncation. Criterion: if you want to leak a raw byte stream, don't use string functions.
**Q2**: You can only use puts and have no write to call?
**A2**: Exploit the fact that puts appends a newline and prints from the target address until the first `\x00`: carefully choose the leak start so your desired 6 bytes are exactly complete and immediately followed by `\x00`. Or leak multiple times, shifting by one byte each time to assemble the full address.
**Q3**: How do I pad the leaked 6 bytes into an 8-byte address?
**A3**: The top 2 bytes of a 64-bit userland address are almost always `\x00`; after receiving 6 bytes, manually append two `\x00` bytes (little-endian). `u64(data.ljust(8,'\x00'))` is the standard way.
**Q4**: When leaking with printf, `%s` hits an unreadable address and crashes outright?
**A4**: Switch to `%p` (prints the pointer value itself, no dereference) or locate a slot that is definitely readable. `%s` requires the argument to be a valid pointer; blind `%s` crashes easily, so first use `%p` to scout the stack layout and then fetch precisely.

### Not enough stack space for the ROP chain: stack pivot
**Q1**: The overflow can overwrite the return address, but the stack space after it is too small to hold the full ROP chain?
**A1**: Use a stack pivot: move rsp to a large space you control (bss/heap/already-written data area). The classic method is `leave; ret` (set rbp to target-8) or `pop rsp; ret`/`xchg`. Write the main body of the chain to the target area in advance.
**Q2**: Which memory region is most reliable to pivot to?
**A2**: Choose a writable segment with a known address and enough size, usually a fixed `.bss` address (when no PIE) or first read a large chunk of data somewhere and then pivot there. Criterion: target area address known + writable + enough space.
**Q3**: After pivoting with `leave; ret`, you find the rbp chain is messed up and it crashes later?
**A3**: Remember `leave` = `mov rsp,rbp; pop rbp`; you control rbp, and after the pivot the new stack top is at the address you set, and it will pop once more. When laying out the chain, reserve the 8 bytes consumed by this pop; don't undercount.
**Q4**: The overflow length is so small that you can't even fit one pivot gadget?
**A4**: Switch to a "two reads" approach: the first overflow does only the minimum—redirect control flow back to a read/gets, read the full second-stage payload to a fixed address, and pivot the stack there at the same time. The orthogonal solution for short overflows is "use the program's own input function to expand capacity".

### Format string + stack overflow both present: which to use first
**Q1**: A program has both a format string bug and a stack overflow. Which do you use first?
**A1**: Usually use the format string as a "recon/leak and arbitrary write" tool and the stack overflow as the "final control-flow" weapon. First use fmt to leak Canary/libc/PIE and break protections, then use the stack overflow for the killing blow. Division of labor: one provides information, the other provides control.
**Q2**: Can you do it all with only the format string and never touch the stack overflow?
**A2**: Yes—fmt's `%n` can write to an arbitrary address, directly modify the GOT (e.g. change printf@got to system) or modify the return address. If RELRO is Partial, modifying the GOT is easiest. Criterion: if the GOT is writable, prioritize fmt to modify the GOT.
**Q3**: Full RELRO, GOT not writable, and fmt's `%n` has nowhere to go?
**A3**: Switch fmt to modify "the return address on the stack" or still-writable function pointers such as `__malloc_hook`/`__free_hook` (old libc)/ exit_hook / `__stack_chk_fail` GOT. When the GOT is locked down, redirect the arbitrary write target to other writable control-flow pointers.
**Q4**: Can't figure out the fmt offset (which argument index)?
**A4**: Send `AAAA%p.%p.%p...` or `%1$p %2$p...`, and see which `%p` echoes back 0x41414141; that is the argument position where your input sits. Locate the offset with this self-identifying marker; don't hard-count the stack.

### Short and only one overflow chance: partial overwrite
**Q1**: PIE is enabled, you can only overwrite the low 1–2 bytes of the return address, and you can't leak the base. What do you do?
**A1**: Use partial overwrite: only change the low byte(s) of the return address. Because PIE is page-aligned, the low 12 bits are fixed; changing the low 1.5 bytes (using the known low 12 bits + brute-forcing the high 4 bits) can jump control flow to a target gadget or backdoor on the same page/nearby, without needing the full base.
**Q2**: The target you need to jump to and the return address are not on the same page (different low 12 bits)?
**A2**: Change the low 2 bytes (16 bits); the high 4 bits are random, requiring a 1/16 brute force. When the remote can be reconnected, the brute-force cost is acceptable. Criterion: if the jump distance is within 4KB, changing 1.5 bytes is almost reliable; crossing pages means gambling on the high bits.
**Q3**: It restarts every time and can't be brute-forced?
**A3**: Switch to finding "a usable target that is already on the same page"—reexamine the relative positions of the target function/gadget and the overflow return address, and choose a naturally nearby landing point (such as a backdoor branch within the same function). When brute force isn't possible, choose a landing point within a definite page.

### No leak and no output at all: ret2dlresolve / BROP
**Q1**: The program outputs nothing, you can't leak any address, but there is a stack overflow. Can you still exploit it?
**A1**: Yes. Two paths: ① ret2dlresolve—forge `Elf_Rela`/`Elf_Sym`/strings so the dynamic linker `_dl_runtime_resolve` resolves and calls `system` for you, without needing to know any libc address throughout; ② BROP—blind remote exploitation, brute-forcing gadgets byte by byte.
**Q2**: What are the prerequisites for ret2dlresolve?
**A2**: It requires Partial RELRO (otherwise the dl_resolve flow is broken by Full RELRO), the ability to control rsp to your forged structures, and knowledge of the binary's own .plt/.dynamic layout (no PIE or a known base). pwntools has `Ret2dlresolvePayload` to help you construct it.
**Q3**: Full RELRO also makes dlresolve fail?
**A3**: Switch to BROP (prerequisite: a fork-based service with observable crash behavior). Through "stack canary brute force + stop gadget probing + brop gadget locating + PLT scanning", gradually build a puts leak with no source and no binary. This is the ultimate orthogonal technique for pure black-box remote.
**Q4**: It's not a fork service, and BROP can't be done either?
**A4**: Then go back to the local binary and look for "implicit leaks"—error messages, return values, timing side channels, boolean signals of whether it crashed. Even one bit of output can be amplified into an oracle. When there is absolutely no oracle, accept that this path is dead and return to the main flow to find another vulnerability point.

### Under a seccomp sandbox: orw to read the flag
**Q1**: You have control flow but execve is banned by seccomp and you can't get a shell. How do you get the flag?
**A1**: Switch to orw ROP/shellcode: `open("flag")` → `read(fd, buf, n)` → `write(1, buf, n)`. Don't touch a shell; directly print the flag file contents to stdout. First dump seccomp to confirm open/read/write are allowed.
**Q2**: open is banned but openat is allowed?
**A2**: Use openat(dirfd=AT_FDCWD=-100, path, flags). Modern libc's open already goes through openat; just change the syscall number to openat, with one extra dirfd argument. Don't stubbornly stick to the open number.
**Q3**: The sandbox bans write but allows read?
**A3**: Switch to other output channels: `sendfile`, `writev`, or use existing stdout-related syscalls; even use a side channel (after reading the flag, branch on its contents to trigger different observable behaviors and brute-force it byte by byte). If output is blocked, change the output primitive.
**Q4**: seccomp uses an `ARCH` check to ban x86_64 and only allows x32/i386 syscalls?
**A4**: This is the "switch architecture calling convention" trap. Use `retfq` to switch to 32-bit mode (in ret2csu, assemble cs=0x23) or directly use the allowed syscall number table. Once you recognize arch filtering, realize you need to switch the syscall ABI.
### Statically Compiled Binary: The Arsenal Is the Binary Itself
**Q1**: `file` shows statically linked, no libc to ret2, how do I attack it?
**A1**: A static binary packs all of libc inside, so gadgets and syscalls are extremely plentiful. Just run `ROPgadget --binary ./bin` to search for `pop rax/rdi/rsi/rdx` and `syscall`, and assemble execve("/bin/sh",0,0) yourself. No leak needed—addresses are all fixed (unless PIE).
**Q2**: Can't find the `/bin/sh` string in the static binary?
**A2**: Use ROP to call read and write `/bin/sh\x00` into .bss, then execute execve. A static binary's .bss address is fixed, so write it and use it directly. Rule of thumb: static + no PIE = all addresses known; if the string is missing, write it yourself.
**Q3**: Static but PIE enabled (rare but possible)?
**A3**: Then you're back to the old path of needing a base leak—find one leak to get the PIE base, then add the base to all static gadgets. Don't be fooled by "static" and forget that PIE still needs a base.
**Q4**: Gadgets turn up in droves but you can't assemble rax=59 for execve?
**A4**: Look for `pop rax; ret`; if absent, look for a `xor eax,eax` series plus additions to build it up, or use `mov eax, ...` fragments. In static binaries `pop rax` is almost always present; if truly absent, use SROP to set rax via a signal frame.

### Program Does Secondary Validation / Actively Crashes After Overflow: Bypass the Check
**Q1**: Overflow succeeds but the program does an integrity check (comparing magic/length) before returning and just exits?
**A1**: First reverse the check logic: what does it check, where does it compare. If it checks some flag on the stack, fill that flag with a legitimate value in your payload so the check passes. Overflow doesn't mean blindly filling—preserve the legitimate structure.
**Q2**: It checks a custom cookie other than Canary?
**A2**: Treat it as a "second Canary": either leak it and fill it back in, or find a control-flow path that doesn't go through the check. Logically isomorphic to bypassing Canary—reuse that approach.
**Q3**: The check fails and you can't leak the cookie?
**A3**: Switch to "early hijack"—seize control flow before the check happens. For example, overwrite a function pointer/GOT entry that gets called before the check code, so the program jumps to you before it even reaches the check. Move the strike point ahead of the detection point.

### off-by-one: Stack Lift and Low-Byte Overwrite
**Q1**: Can only write 1 extra byte (off-by-one), can't reach the return address—any hope?
**A1**: Yes. An off-by-one on the stack can often overwrite the lowest byte of the SFP (saved rbp), causing a stack frame "lift"—after leave;ret, rsp lands in your controllable region, indirectly controlling flow. This is called off-by-one stack lift / frame misalignment.
**Q2**: After changing the low byte of rbp, how does it become PC control?
**A2**: Make rbp point to a fake stack frame you've pre-arranged (containing the target return address); when the function does `leave;ret`, it pops the address from the fake frame into rip. The key is precisely calculating what low byte of rbp lands on your controlled data.
**Q3**: The overflowing 1 byte is `\x00` (NULL off-by-one)?
**A3**: That's more constrained—you can only zero out the low byte of some pointer/length. See whether zeroing lets you "expand the buffer boundary" or "make a pointer point to a lower-address structure" to form a new primitive. NULL-byte off-by-one is mostly used on the heap; on the stack you need to see specifically what gets zeroed.
**Q4**: Can't build a stable exploit from 1 byte?
**A4**: Switch to finding a loop/copy in the program that can "amplify" this 1 byte—if this 1 byte changes a variable later used as a length/count, it may leverage a larger out-of-bounds. Shift focus from "the 1 byte itself" to "who this 1 byte corrupts."

### Crashed but Can't Tell Stack Overflow from Heap: Locate the Corruption Type
**Q1**: The program crashed, but I'm not sure if it's a stack overflow or heap corruption—how to quickly determine?
**A1**: Look at the crash point and the clobbered address. Crash at `ret`/return, clobbered address is a stack return address → stack overflow; crash inside `free`/`malloc`, reporting corruption/unlink → heap; crash dereferencing a corrupted heap pointer → heap overflow/UAF. The crash scene determines the vulnerability type.
**Q2**: Crash inside memcpy/strcpy—both are possible?
**A2**: Look at whether the destination buffer comes from the stack (rbp-relative addressing) or the heap (malloc return value). Trace back to where that buffer is allocated: a local array is stack, malloc is heap. The allocation site tells you at a glance.
**Q3**: Judged the direction wrong, spent ages on stack overflow with no luck?
**A3**: Return to the crash scene and re-judge promptly. If the return address stays intact and Canary never triggers, it's probably not a stack overflow—switch to heap or logic dimensions. Don't lock yourself in just because "the title says stack overflow"—go by the crash evidence.

### Send/Recv Synchronization: Interaction Timing Decides Success
**Q1**: exp works sometimes and not others, like random failure—could it be send/recv not synchronized?
**A1**: Very likely. Use `recvuntil(b'prompt')` to nail each interaction boundary before sending, avoiding sending before the program reads or continuing before receiving everything. For any "random failure," suspect synchronization first, not the exploit logic.
**Q2**: The program has no obvious prompt—how do I know where recvuntil receives to?
**A2**: Use `recv(timeout=)` to probe what it actually emits, and use real output fragments as sync anchors. Or sleep briefly at key points and add logging to observe the rhythm. Understand the protocol before automating.
**Q3**: Leaked data sticks to subsequent output, can't cut it cleanly?
**A3**: Precisely `recv(n)` by byte count to grab the leak, or use fixed delimiters before/after with `recvuntil` to bracket it. When packets stick together, cut precisely by structure—don't gamble on newline position with `recvline`.
**Q4**: Sync is all correct but the remote tube keeps dropping?
**A4**: Switch to investigating network/target stability and whether you triggered a remote crash-restart. Make the exp auto-reconnect and retry (especially for brute-force types), and judge exploit validity by failure-count statistics rather than single-run success.

### one_gadget Constraints Unsatisfied: Adjust Stack or Swap Gadget
**Q1**: Leaked libc, want to use one_gadget for one-step getshell, but it says constraints unsatisfied (e.g. `[rsp+0x40]==NULL`)?
**A1**: Every one_gadget candidate has register/stack constraints at execution time. First check whether the current rsp/register state naturally satisfies some candidate; if not, adjust—before jumping to one_gadget, use ROP to clear the required memory/registers to NULL.
**Q2**: None of the three candidates' constraints can be satisfied?
**A2**: Give up on one_gadget and honestly use the conventional ret2libc with `system("/bin/sh")` in two or three gadgets. one_gadget is a shortcut, not mandatory; when constraints are hard to satisfy, the conventional path is more reliable.
**Q3**: A value on the stack happens to block the constraint and can't be cleared?
**A3**: Change the trigger timing—trigger one_gadget at a different point in the function's return chain, where the stack state differs and may naturally satisfy another candidate. Or stack pivot to a clean, controllable region first and then trigger, artificially creating a stack environment that satisfies the constraints.

### read Fixed-Byte Limit Restricts Overflow Length: Second Read to Expand
**Q1**: `read(0, buf, N)`'s N is just enough to overwrite the return address plus one or two gadgets—the chain won't fit?
**A1**: In the first stage, use this limited length for a minimal ROP: call `read` once to read the full second-stage chain into a fixed writable address (.bss), and stack-pivot there simultaneously. Use the program's own read to break the length limit.
**Q2**: Only enough to overwrite the return address, not even one extra gadget?
**A2**: Then the first step is just to change the return address to "re-enter the function from the top" (e.g. vuln or main), forming a loop that allows multiple inputs, accumulating step by step. Or partial overwrite to jump to code that re-reads input.
**Q3**: Pivot to .bss but PIE is on and .bss address is unknown?
**A3**: First solve the leak to get the base, or pivot to an already-leaked stack/libc-related writable address. When the address is unknown, the pivot target must be a known address—otherwise fill in the leak link first.

### ASLR Off Locally, On Remotely: Don't Rely on Fixed Addresses
**Q1**: Locally `echo 0 > randomize_va_space` to disable ASLR and it works, but remotely with ASLR on it fails—what's the issue?
**A1**: Disabling ASLR locally fixes libc/stack addresses, so your exp may hardcode them. Remotely with ASLR on, addresses change every time. You must change all libc/stack absolute addresses to "dynamically computed after leak."
**Q2**: How to systematically find the "violating hardcodes" in the exp?
**A2**: Reproduce locally with ASLR also on. Any address that fails once enabled is one that needs dynamicizing. Build the habit of debugging with ASLR on locally—don't fool yourself by disabling it.
**Q3**: There's an address you just can't leak and can only gamble on?
**A3**: If that address is inside libc and you've leaked the libc base, you should be able to compute it—recheck whether you forgot to use the base. If it's a stack address, switch to "stack pivot to a known region" or "environment-independent techniques" to eliminate dependence on that stack address, rather than gambling on ASLR.

### Reuse main Return: Multiple Overflows to Accumulate Info
**Q1**: One overflow can only do one thing (leak or getshell, pick one), but I need both—what do I do?
**A1**: Make the first overflow's ROP chain end by returning control flow to the start of `main` (or the vuln function), forming a "finish and return to start" loop. First round leaks libc, second round uses the libc address to actually getshell. The core is ret to a re-entrant point at the chain's end.
**Q2**: After returning to main the stack state is messed up, and the second overflow's offset changed?
**A2**: Note that rsp may already be offset when main re-enters. Either fix rsp back to its original position in the chain, or accept the offset change and recompute the second-round payload per the new layout. When debugging, compare rsp at vuln entry across the two rounds.
**Q3**: Structurally main exits when it ends, can't return?
**A3**: Switch to finding another re-entrant point (processing loop, menu dispatch) and point the return address there. If it's all one-shot, switch to "leak+use within a single chain" (puts first then keep receiving in ROP) or leakless techniques. If you can't loop back, compress two steps into one.

### GOT Writable: Overwrite GOT to Hijack Control Flow
**Q1**: Partial RELRO, GOT writable, I have an arbitrary-write primitive—what's the easiest way to control flow?
**A1**: Overwrite GOT: change the GOT entry of a function that will definitely be called later (e.g. `printf`/`free`/`atoi`) to `system` (or one_gadget). When the program next calls it and the argument happens to be a controllable string (e.g. `atoi(user_input)`), it becomes `system(user_input)`. Pick the GOT entry whose "argument is controllable."
**Q2**: Which GOT entry gives the most benefit to overwrite?
**A2**: Pick a function whose first argument (rdi) is naturally my controllable string—`atoi/strlen/printf` often take user input. Change it to system; next time you pass `/bin/sh` it spawns a shell, no extra argument gadget needed.
**Q3**: Full RELRO, GOT read-only, can't overwrite?
**A3**: Switch to other writable function pointers: libc hooks (older `__free_hook`/`__malloc_hook`), `exit`-related `__exit_funcs`/tls-storage, or stack return addresses. When GOT is locked down, move the hijack target to an indirect call site that's still writable.
**Q4**: Overwrote GOT but that function is never called again afterward?
**A4**: Wasted effort. First confirm the target function "will indeed be called" on the execution path after your write. Before choosing a hijack target, confirm the call timing and arguments in the debugger—don't overwrite a dead entry.

### Pure Static ret2syscall: Assemble Registers and Issue syscall
**Q1**: Static, no libc, NX on, want execve("/bin/sh",0,0)—how to do it directly with syscall?
**A1**: Assemble ROP to set `rax=59, rdi=binsh_addr, rsi=0, rdx=0`, then `syscall; ret`. Search all gadgets from the static binary. If the binsh string is missing, read it into .bss first. This is the lowest-level approach, depending on no library function.
**Q2**: Can't find `pop rdx; ret`, can't clear rdx?
**A2**: Find equivalents: `xor edx,edx`, `pop rdx; pop rbx; ret`, or call a function that conveniently sets rdx to 0. If all else fails, use ret2csu (it can set rdx). rdx is a common weak point; csu is the fallback.
**Q3**: Not even a `syscall` gadget?
**A3**: A static binary almost always has a syscall instruction (inside libc's syscall wrappers). Use `ROPgadget --binary bin | grep syscall`. If truly absent (extreme trimming), switch to `int 0x80` (32-bit) or find vsyscall/vdso.
**Q4**: Registers assembled but execve returns -14 (EFAULT)?
**A4**: The binsh address is wrong or that region isn't readable. Confirm the written `/bin/sh\x00` address is correct, NULL-terminated, and rdi points to it. EFAULT is an address problem—go back and verify consistency between the write and the argument address.
### Brute-Forcing a Stack Overflow vs. Hunting for Logic Bugs: Trade-off Criteria
**Q1**: The program shows signs of a stack overflow, but with all protections enabled it's hard to exploit—is it worth grinding on?
**A1**: Evaluate ROI. If all protections are on and there's no leak point, a stack overflow may require an extremely complex chain; first spend a small time box scanning for logic bugs (integer overflow, race condition, format string, OOB read/write, backdoor). Pick the one with the "shortest path to flag," not the "first one you see."
**Q2**: How do I judge whether a logic bug is faster?
**A2**: Look for a "one-shot" primitive—a logic flaw giving arbitrary read/arbitrary write/direct command execution is often far faster than chaining dozens of gadgets. When there's an obvious logic hole, prioritize it.
**Q3**: Neither side is obvious and time is limited—where to invest first?
**A3**: Invest in "information gathering" first—collect all leak primitives. With a leak, stack overflow difficulty drops sharply; without a leak, even a strong overflow is hard to pull off. Information priority outranks rushing to control flow.
**Q4**: Grinding on a stack overflow with no progress after one time box?
**A4**: Force a dimension switch: change vuln type, change leak method, change exploitation technique (dlresolve/SROP/BROP). Pivot decisively; the criterion is "no new progress on the same pit consecutively" → switch, don't romance a single path.

### Stripped Binary: Locating Key Functions
**Q1**: The binary is stripped, IDA/Ghidra is full of sub_xxxx—how do I find main and the vulnerable function?
**A1**: From `_start`, find the first argument to `__libc_start_main` (rdi/stack)—that's main. Then from the input/output calls in main (read/scanf/printf—these import symbols are still there) spread via cross-references to locate the key function handling user input.
**Q2**: Can't even see names for library function calls?
**A2**: Dynamically linked library functions still have symbols in PLT/GOT (unless static). Look at the plt entry name the call points to. Only static + stripped is truly hard—then rely on FLIRT signatures/string references/syscall numbers to identify.
**Q3**: Static + stripped, functions all bare?
**A3**: Use signature matching (Ghidra/IDA's libc signature libraries) to recover standard library function names, then use string references (like "please input") to locate the handling logic. Treat identified library functions as anchors and expand outward.
**Q4**: The key function just won't be recognized, reversing is stuck?
**A4**: Go dynamic: fuzz directly to find the crash point, gdb backtraces the call stack at the crash, and reverse-locate which function it is. When static analysis fails, let the program crash to point the way.

### Finding a Backdoor Function: Jump Directly or Are There Pitfalls?
**Q1**: Reversing reveals an obvious backdoor (e.g. an uncalled function containing `system("/bin/sh")`)—can I just overwrite the return address to it?
**A1**: Most likely yes, but check two things first: ① stack alignment (64-bit movaps—if needed, ret-align first or jump to the address after the push inside the backdoor) ② whether the backdoor needs arguments already in place. With No PIE the address is fixed, jump directly; with PIE you still need to leak the base or do a partial overwrite.
**Q2**: Jumping directly to the backdoor entry crashes on movaps?
**A2**: Jump to a bit after the instruction before the `system` call inside the backdoor (skipping the misalignment caused by push rbp), or add a `ret` gadget at the start of the return chain to align. The classic "backdoor is one alignment off" pitfall.
**Q3**: The backdoor needs some argument to equal a magic value to getshell?
**A3**: Then it's not a pure address jump—you must also set the argument in the stack/registers (32-bit stack args, 64-bit set rdi). Reverse the backdoor's check condition and construct the argument along with it.
**Q4**: The "backdoor" is actually a trap (triggers detection or deletes the flag after being called)?
**A4**: Beware of overly obvious backdoors. Statically read the entire backdoor logic before jumping. If it's a trap, pivot to the real exploitation path—don't get led astray by the decoy; setters sometimes plant fake backdoors on purpose.

### After Leaking a Stack Address: Locating Data via argv/env
**Q1**: I leaked a stack address and want to put `/bin/sh` on the stack and point rdi at it—how do I locate it stably?
**A1**: The stack address changes each time, but the relative offset is stable. Use the leaked stack address as a baseline and compute the relative offset to where you write the string. Or leverage the always-present `argv[0]`/environment variables (they're at high stack addresses; the program path may contain a controllable string).
**Q2**: Can't find a stable, controllable string location on the stack?
**A2**: Don't use the stack—write to a fixed-address .bss instead (with No PIE). Stack addresses depend on a leak and offsets are easily affected by environment changes; a writable fixed segment is more stable. Criterion: if you can use a fixed address, don't gamble on the stack.
**Q3**: The leaked stack address's relative offset also changes between runs?
**A3**: That means the stack layout is affected by environment variables/argc. Unknown remote environment variables make the offset drift. Pivot to "environment-independent" data landing spots (bss/known heap addresses) to eliminate dependence on precise stack offsets.

### Remote Keeps Failing: Systematic Troubleshooting Methodology
**Q1**: Works locally, dead on remote, and I don't want to guess blindly—is there a checklist?
**A1**: Yes, by suspicion from high to low: ① libc version (reproduce locally with the remote libc via patchelf) ② stack alignment (try adding a ret at the chain start) ③ send/recv sync (recvuntil stuck at a boundary) ④ hardcoded addresses (enable local ASLR to reproduce and catch it) ⑤ one_gadget constraints/environment stack offset. Rule out item by item, don't change things randomly.
**Q2**: How do I quickly verify whether it's a libc problem?
**A2**: Take the low 12 bits of the leaked function address from remote and look it up in a database; if it doesn't match the libc you're using, that's basically it. Switch to a matching version and reproduce locally with patchelf; if it works locally, it very likely works remotely. libc is the #1 suspect for remote failure.
**Q3**: Ruled out every item and still failing—questioning life?
**A3**: Add "remote observability": send the payload in stages, each stage using an observable action (leak a value/trigger an output) to confirm how far it gets before crashing. Slice the black-box failure into segments with checkpoints to pinpoint exactly which gadget/step dies.
**Q4**: Staging reveals a certain gadget behaves differently remotely?
**A4**: Possibly that gadget belongs to libc and a version difference changes its semantics, or it lands on an alignment-sensitive point. Switch to an equivalent gadget from the binary itself (version-independent), or adjust the chain so that step lands on an alignment boundary. Replace the link that "depends on an unknown remote quantity" with a "deterministic quantity."
**Q5**: Can't figure it out at all and time is nearly up?
**A5**: Switch to an overall more robust exploitation chain: prefer ret2dlresolve (removes libc dependency), stack pivot (removes stack-address dependency), fixed-length write leak (removes truncation dependency). When single-point troubleshooting fails, wholesale replacing with an "exploitation architecture with fewer assumptions" is often faster to succeed than continuing to debug the old chain.
