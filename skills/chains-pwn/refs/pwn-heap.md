# Reverse Engineering PWN · Judging Heap Vulnerabilities (UAF/overflow)

### Once you have the binary, first determine "is this a heap challenge"
**Q1**: You have an ELF with menu-driven interaction, and you don't yet know which exploitation route to take. What's the first step to quickly classify it?
**A1**: First run `checksec` + `file` + `strings | grep -i "gnu libc"`; then check `nm/objdump` for references to `malloc/free/calloc/realloc`, and for `__libc_start_main` in the import table. If the menu options include "add/create/new" and "delete/free/remove", it's very likely a heap challenge template.
**Q2**: If there's no obvious add/delete wording, just a big buffer loop reading and writing, does that mean it's not a heap challenge?
**A2**: Not necessarily. Check whether there's `malloc(user_controlled_size)`; some challenges hide the menu inside a switch, with numeric option codes. Decompile main in IDA and look for the combination of loop + switch + `malloc/free` — that's the real criterion.
**Q3**: After determining it's a heap challenge, what's next?
**A3**: Immediately grab the libc version — use `ldd ./bin` or `strings | grep "GNU C Library"` on the `libc.so.6` from the challenge attachment. The libc version determines every exploitation technique that follows (whether tcache has safe-linking, whether hooks have been removed).
**Q4**: If this line of thinking doesn't work — the binary isn't linked against libc at all, it's statically compiled musl/uclibc. What then?
**A4**: Switch to an orthogonal dimension: static compilation means the heap manager may be musl's mallocng/oldmalloc, or a self-implemented allocator. Don't apply glibc techniques; first look at the malloc implementation in IDA and treat it as "unknown allocator reversing". musl mallocng has its own dedicated attack surface (meta structures), so you need to start from scratch.
**Q5**: While reversing, the menu function structure looks strange, like it has encryption/obfuscation. Is it worth digging into?
**A5**: Not worth burning time on the obfuscation first. First confirm whether the "vulnerability point" and "exploitation primitive" exist — no matter how heavy the obfuscation, the vulnerable logic will ultimately manifest near malloc/free/memcpy. Dynamic tracing (breaking on malloc/free in gdb) is actually faster.

### glibc version identification determines the entire playbook
**Q1**: You've confirmed it's a heap challenge and obtained the libc, but the version doesn't match any branch you're familiar with. What do you look at first?
**A1**: Look at four watersheds: ① tcache (introduced in 2.26+); ② tcache safe-linking (2.32+); ③ whether `__free_hook/__malloc_hook` exist (removed in 2.34); ④ `_IO_wfile_jumps` check (2.24+ vtable check). Use these four points to classify the libc into "old / mid / new / ultra-new" four tiers.
**Q2**: After determining it's 2.34+, the conventional hook technique is dead. How do you adjust your main approach?
**A2**: Pivot to FSOP (File Stream Oriented Programming), `_IO_list_all` attacks, `__exit_funcs` tampering, or directly overwriting a return address on the stack (if you can leak the stack). Core idea: when hooks are gone, find "the indirect call site that will definitely be reached before the program exits".
**Q3**: What happens if you misjudge the libc version?
**A3**: The consequences are severe — safe-linking's XOR algorithm only takes effect in 2.32+, so a wrong version judgment makes the address computed by tcache poisoning wrong; the fake chunk won't land and will trigger an abort. Criterion: first spin up a local docker with the same version or use patchelf to swap in the libc and get it working locally before attacking remote.
**Q4**: The remote challenge doesn't give a libc file, only an ip:port. What do you do?
**A4**: Pivot to "leak to determine version": first find a way to leak a libc function address, take the low 12-bit offset and look up the specific version on libc.rip / libc-database; or look at the trailing instruction pattern of the puts/printf implementation. Don't rashly fire the second stage before determining the version.
**Q5**: What if the libc you obtained is a patched custom build?
**A5**: Switch dimensions — don't rigidly apply CTF techniques. Use IDA to check whether checks have been added around key symbols like `__malloc_hook`, `_IO_2_1_stdout_`, etc.; if necessary, decompile the key paths of malloc/free/exit and treat the custom build as a "semi-unknown allocator".

### Quickly locate the four menu primitives: add/delete/edit/show
**Q1**: Facing a pile of sub_XXX in IDA for a heap challenge, how do you fastest identify create/delete/edit/show?
**A1**: Grab the signatures: add must contain `malloc/calloc`, delete must contain `free`, edit contains `read/fgets` and starts with an array index, show contains `puts/printf/write` outputting heap contents. Use cross-references to trace back to the menu dispatcher and lock down all four functions at once.
**Q2**: If the show function doesn't exist or was removed, what does that mean?
**A2**: It means there's no direct leak primitive — this is the challenge's core hint about difficulty. Pivot to: ① after UAF, malloc the same size so the fd/bk left in the unsorted bin lands in some tcache entry and gets read out when add is called; ② use overflow to overwrite the size of a not-yet-freed chunk, indirectly constructing a leak.
**Q3**: Reversing reveals that the size in add is a hardcoded constant, not user input. What then?
**A3**: It means the chunk size is locked. See which bin this size falls into (<0x90 tcache/fastbin; 0x90-0x400 small; >0x400 large). A fixed size actually narrows the playbook — just follow the classic exploitation routine for that bin.
**Q4**: edit has a length parameter, but it looks like there's strict bounds checking. Does that mean no overflow?
**A4**: Don't jump to conclusions. Check: ① whether the bounds comparison is signed or unsigned (signed allows passing negative numbers); ② whether length vs actual chunk size is off-by-one; ③ whether it uses functions like strcpy/strcat that ignore length. Many challenges hide the overflow in "seemingly checked" code.
**Q5**: A 5th or 6th option appears in the menu that you don't understand (e.g. gift/backdoor/debug). What then?
**A5**: Look at it first! Unconventional options added by the author are 90% key primitives — they may give you an arbitrary read, arbitrary write, or a direct libc leak. First confirm its input constraints and side effects, then decide on the exploitation plan.
**Q6**: What if the entire binary has no menu at all, and is an http server / complex business logic?
**A6**: Switch dimensions: shift from "menu challenge" thinking to "logic vulnerability hunting" thinking. Find the alloc/free pairing paths in the business logic, draw a state machine diagram, and look for paths where "something is freed in some state but the reference remains". At this point the reversing workload rises sharply; consider using AFL/libfuzzer to assist in locating.

### Determine whether it's actually UAF or overflow
**Q1**: You've confirmed there's a heap vulnerability, but you're not sure whether it's UAF or overflow. How do you classify it?
**A1**: Look at the delete function — whether the pointer is set to NULL after free / whether the index array is zeroed. Not cleared = possible UAF/double-free; cleared = most likely overflow or off-by-one. Also check whether the length edit allows writing is strictly equal to the allocated size.
**Q2**: If both vulnerabilities exist, which do you exploit first?
**A2**: Prioritize UAF — usually UAF directly gives you the ability to modify the fd pointer, a stronger primitive. For overflow, it depends on how many bytes you can overflow; off-by-one and even off-by-null require precise heap layout. Only fall back to overflow if UAF is blocked by the tcache double-free check.
**Q3**: UAF but no leak show primitive after free — difficulty spikes. What then?
**A3**: Pivot to "using UAF to create overflow": for example, UAF-overwrite some chunk's size so that the next free mistakenly coalesces into a larger chunk, thereby constructing overlapping chunks and gaining arbitrary read/write. UAF is a "meta-primitive"; don't limit yourself to classic tcache poisoning.
**Q4**: When the overflow is only 1 byte (off-by-one), how do you set the criteria?
**A4**: Check whether the overflowed byte lands exactly on the next chunk's size, and whether it's a null-byte overflow (off-by-null) or an arbitrary-value overflow. Null-byte overflow goes poison null byte / house of einherjar; arbitrary-value overflow goes unlink / chunk overlap.
**Q5**: What if it's neither standard UAF nor overflow, but "double free"?
**A5**: 2.29+ has the tcache double-free check (key field). Criterion: after one free, the tcache_perthread pointer is written at chunk[8]; before the second free you must find a way to overwrite this key. This is the signal to "switch from double-free technique to tcache dup technique".
**Q6**: If you've checked all common vulnerabilities and found nothing, could it be a logic bug on a custom structure?
**A6**: Switch dimensions: go look at the challenge's own defined chunk header — many challenges put size/next/isused fields inside the malloc'd buffer, and "reusing some index" in the business code is a logic UAF. These challenges can't rely on libc common sense; you must reverse the data structure clearly.

### How to leak libc when there's no show primitive
**Q1**: You have a UAF/overflow primitive but no show, so you can't directly print heap contents. How do you leak?
**A1**: Classic routine — exploit the fact that the fd/bk of an unsorted bin points near main_arena+0x60, and "leak part of an unsorted bin chunk's contents to somewhere that can still be printed". Method: make a business field (e.g. name) overlap with the chunk contents.
**Q2**: If all chunk sizes are <0x90 and can only go into tcache/fastbin, never unsorted bin, what then?
**A2**: Pivot to "artificially constructing a large chunk": ① malloc 7 in a row to fill tcache, then free the 8th to go into unsorted; ② use overflow to change the size field, faking a small chunk as a large chunk, then free it. This is the basic skill for no-show challenges.
**Q3**: None of the above work, and the challenge limits the number of mallocs to very few. What then?
**A3**: Switch dimensions: consider attacking without leaking libc — e.g. partial overwrite, changing only the low 2 bytes, brute-forcing the high bits (1/16 probability of hitting one_gadget within 2^4=16 attempts); or stack pivot to shellcode at a known location. Abandon the "must leak" mindset.
**Q4**: What are the key conditions for judging "can we partial overwrite"?
**A4**: ① The target address is high-bit aligned with a known address (e.g. both in libc or both in heap); ② the controllable write length is precise to the byte; ③ the brute-force count is acceptable (remote 1/16 probability, can break through in a few minutes). Only worth doing if all three are satisfied.
**Q5**: There's stdout but no puts outputting heap contents — can you modify `_IO_2_1_stdout_`'s flags to leak?
**A5**: Yes, use the FSOP leak from house of orange — modify `_IO_2_1_stdout_`'s `_IO_write_base` so the next puts starts outputting from an earlier position, incidentally leaking the libc pointer behind it. Prerequisite: versions between 2.28-2.33, where the vtable check is added but the stdout structure hasn't changed.
**Q6**: What if the sandbox even disables all output, and only alloc/free are visible?
**A6**: Switch dimensions: go side channel — oracle out memory contents via whether alloc fails (SIGSEGV/timeout) or whether a specific abort message is triggered. This is the technique for extreme challenges; ordinary challenges don't need to consider it.

### The dilemma of no edit primitive
**Q1**: There's add/delete/show but no edit (can only write once in full). How do you exploit?
**A1**: Core idea: "use free's own write capability". Freeing into tcache/fastbin writes the fd pointer to the chunk header — that's an implicit edit. After UAF, add a same-size chunk, and control fd through the initialization write during add.
**Q2**: If add uses calloc instead of malloc, are there extra pitfalls?
**A2**: Yes! calloc doesn't go through tcache, it takes directly from fastbin/smallbin, and it memsets to zero. This means tcache poisoning can't be pulled off via calloc. Criterion: if add uses calloc, you must construct things so the target chunk goes through the unsorted or smallbin path.
**Q3**: The previous idea fails — add uses calloc and the size can only go into tcache. What then?
**A3**: Pivot to: ① first fill tcache (7 frees of the same size), the 8th goes into fastbin/unsorted, then triggering calloc can take it; ② switch to cross-bin techniques like house of botcake. Abandon "direct tcache poison".
**Q4**: If add's size is different every time, can you still fill tcache?
**A4**: No — tcache is bucketed by size. In this case, look at the size range the challenge allows, pick one size to focus operations on; or use overflow to modify chunk sizes so different sizes merge.
**Q5**: add has an upper limit on size but can it be negative?
**A5**: Look at the type of the size variable. Passing a negative number as a signed int, malloc internally treats it as a huge unsigned size_t and fails, returning NULL; but if the challenge doesn't check the return value after add, you get a null-pointer write primitive where "the pointer in the structure is NULL but is still used". This is an orthogonal path.
**Q6**: No edit at all, no UAF, only overflow — can you still exploit?
**A6**: Yes, but it's hard. Pivot to house of force (old libc), house of spirit, or use overflow to change the neighboring chunk's size so free goes into the wrong bin. The core of overflow-only challenges is "using overflow to create behavioral distortion at free time".
### size pinned inside the tcache range
**Q1**: The challenge only allows size <0x80, everything goes through tcache, fastbin/unsorted are unreachable — how do we attack?
**A1**: Don't panic — tcache poisoning is itself the shortest path: after UAF, overwrite fd → tcache head points to an arbitrary address → the next malloc returns it directly. On 2.32+ you need safe-linking, so remember to transform fd as `(target >> 12) ^ target`.
**Q2**: But tcache poisoning needs a libc/heap leak, and if all sizes are in tcache range, how do we leak?
**A2**: Break the limit: first fill up tcache (7 frees) so the 8th free goes to unsorted → a libc pointer appears; or, after filling it, use an overflow to change the size before the 8th free so it crosses bins. This is the universal way to break out of a tcache challenge.
**Q3**: Under safe-linking, is leaking the heap mandatory?
**A3**: Yes. Because fd is XORed with the high bits of the chunk address — to write a target address T, you must know the chunk address P and write `P ^ T`. Leaking the heap must be prioritized ahead of leaking libc.
**Q4**: If tcache poisoning lands but malloc aborts (aligned check), what do we do?
**A4**: 2.32+ checks chunk alignment (0x10). The target address you write must be 16-byte aligned, otherwise it aborts. Criterion: a rejection means you need to nudge the target forward/backward to find an aligned point — usually the "garbage bytes" 8 bytes before a hook can tolerate being overwritten.
**Q5**: The target we want to overwrite is __free_hook, but it was removed in libc 2.34+ — what equivalent targets are there?
**A5**: Pivot: ① `_IO_list_all` → FSOP; ② `stdout->vtable` → IO_wfile_jumps; ③ some `__exit_funcs` element; ④ directly overwrite a stack return address (needs an extra stack leak). tcache poisoning is a universal weapon — the target must follow the libc version.
**Q6**: Everything goes through tcache but the double-free check won't pass — what do we do?
**A6**: Change dimension: first find a way to clear the tcache key — after UAF, one add writes business data over the key location, then a free bypasses it. Or use tcache stashing (the smallbin bypass) to avoid the double-free check entirely.

### The only-free-once restriction
**Q1**: The challenge lets each chunk be freed only once (pointer set to NULL after delete), the UAF approach is dead — what do we do?
**A1**: Pivot to overflow or house of einherjar / poison null byte — use the overflow to trigger chunk consolidation on free, producing overlapping chunks — equivalent to UAF, without needing to free the same chunk twice.
**Q2**: If the overflow is only a null byte, what can we do?
**A2**: poison null byte: set the low byte of the next chunk's size to 0, invalidating the prev_size check and causing a wrong consolidation on free. This is the classic off-by-null approach. The premise is that the high bytes of size are controllable and the prev_size field is writable.
**Q3**: 2.29+ added a chunk size vs prev_size consistency check, so poison null byte aborts outright — what do we do?
**A3**: Pivot to house of einherjar: carefully craft prev_size and PREV_INUSE so the check passes. The core is to first leak the heap base, forge prev_size = the distance to the target chunk, and make free "backward-consolidate" into a location you control.
**Q4**: A single free also can't trigger consolidation (all sizes are in tcache) — what do we do?
**A4**: Change dimension: ① enlarge the size to cross the tcache boundary (0x420 and above goes straight to unsorted/large); ② take the "logic bug" route — the challenge may have an idx boundary issue that lets you access chunks you shouldn't via negative indices.
**Q5**: What are the signals that we can give up on the UAF/double-free approach?
**A5**: Any one of three signals means pivot: ① the pointer is zeroed after delete and never used again; ② the chunk is memset to zero on free; ③ the index table entry is fully destroyed after free. At that point shift focus to overflow / logic bugs.

### tcache poisoning failure (safe-linking interception)
**Q1**: On 2.32+ we do tcache poisoning and malloc aborts after returning — where is it most likely wrong?
**A1**: safe-linking check failure. On malloc it checks whether the chunk address that fd points to matches the current chunk's alignment. Criterion: ① the target address must be 0x10-aligned; ② the fd you write must be `pos ^ target`, not the raw target; ③ you need an exact heap base before brute-forcing succeeds.
**Q2**: The heap base can't be leaked, so we can only brute-force 12 bits — is it worth it?
**A2**: Yes. The middle 3 nibbles of the heap base are random, with mmap-layer randomization. Remotely it's between 1/4096 and 1/16 (depending on strategy), doable in a few hundred seconds. But first think: can you partially leak a heap address via unsorted bin?
**Q3**: We leaked the heap but tcache poisoning still crashes — what could it be?
**A3**: Check: ① the chunk address is miscalculated (forgot the 0x10 header offset); ② the target isn't 8-byte aligned; ③ tcache count overflow. Use gdb + pwndbg's `tcache` command to look at the list state directly, don't guess.
**Q4**: If poisoning keeps failing and we're about to give up, what do we pivot to?
**A4**: Pivot to fastbin attack (size 0x20-0x80), unsorted bin attack (arbitrary write of a main_arena+fixed offset to the target), or directly large bin attack. tcache is just one technique — don't tunnel-vision.
**Q5**: We land near __free_hook but it doesn't jump to shell after triggering free — what could it be?
**A5**: ① wrong hook location (offsets differ across libc versions); ② wrong hook value (should be system but you wrote malloc); ③ free's argument isn't the "/bin/sh" string. Check: free(x) calls hook(x), so x must point to "/bin/sh" or use a one_gadget that needs no argument.

### Determining which bin a chunk lands in
**Q1**: After reversing the size, how do we quickly tell which bin this chunk will land in after free?
**A1**: Remember four thresholds: size < 0x420 (tcache); with no tcache, <=0x80 fastbin; <=0x400 smallbin; >=0x400 largebin; when it matches no bin it goes to unsorted first. Note size is the "header-inclusive" chunk size, not the malloc request size.
**Q2**: The user requests malloc(0x18) — what's the actual chunk size?
**A2**: `chunk_size = (request + 0x10 + 0x0f) & ~0x0f`, minimum 0x20. So malloc(0x18) → chunk 0x20. The criterion uses chunk_size, not request_size.
**Q3**: If tcache is full, where does it land?
**A3**: Each tcache bucket holds at most 7; once full, a free of the same size goes to fastbin (if size <=0x80) or unsorted. This is the core trick for "manufacturing unsorted": fill tcache → the 8th free goes to unsorted → get a libc leak.
**Q4**: How big must a chunk be to go into large bin?
**A4**: chunk >= 0x400. Also large bin is sorted — the first free goes to unsorted, and only the next malloc sorts it into large bin. Criterion: you must first free a large chunk, then malloc a larger one, to trigger the sort.
**Q5**: No matter what, size is stuck in a small range — how do we trigger a large-bin approach?
**A5**: Change dimension: use overflow or UAF to tamper with the size of a chunk already in unsorted, so the next sort treats it as a large chunk and puts it in large bin, then do a large bin attack. This is how to trigger large bin without changing the add size.

### Coping with __free_hook / __malloc_hook being removed
**Q1**: libc 2.34+ removed all hooks — where do we aim tcache poisoning?
**A1**: Priority list: ① `_IO_list_all` (FSOP); ② `stdout->vtable` + IO_wfile_jumps approach; ③ `__exit_funcs` (needs exit or return-from-main to trigger); ④ a stack return address (needs a stack leak). Try each for feasibility.
**Q2**: What prerequisites does FSOP need?
**A2**: ① the ability to write a controllable block of data (forge a fake IO_FILE); ② knowledge of some function address in libc (e.g. system); ③ the program will reach puts/exit to trigger a stream flush. All three are required.
**Q3**: If the program never exits (infinite menu loop), how do we trigger FSOP?
**A3**: Pivot: ① cause an exception so libc internally calls malloc_printerr → reaches stderr flush → triggers the vtable call; ② overwrite runtime structures like `_dl_open_hook`; ③ overwrite puts/printf in GOT (if not Full RELRO).
**Q4**: Aborting after hitting `_IO_list_all` means what?
**A4**: 2.24+ has a vtable check — the vtable must be within the `__libc_IO_vtables` range. Bypass: ① use a legitimate vtable like `_IO_wfile_jumps` or `_IO_str_jumps` with carefully crafted fields; ② go house of apple (the mainstream approach on 2.35+), hijacking `_wide_data->_wide_vtable`.
**Q5**: All IO approaches fail — what do we pivot to?
**A5**: Change dimension: go largebin attack + tls_dtor_list, or a similar structure on `stderr`, or brute-force __environ to find the stack and then overwrite ret. IO is just one path — don't get stuck.

### Coping under Full RELRO
**Q1**: checksec shows Full RELRO, GOT is unwritable — how does the approach change?
**A1**: Give up GOT hijack, pivot to: ① overwrite a hook inside libc (if the version allows); ② overwrite a stack return address; ③ go IO_FILE attack. Full RELRO only closes one door, not all of them.
**Q2**: PIE + Full RELRO + no leak — can we still attack?
**A2**: Very hard but possible. Check whether the challenge gives a stack cookie leak path, or whether you can use a partial overwrite to change only low bytes inside libc. If none work, pivot to logic bugs or other side channels.
**Q3**: PIE but no Full RELRO?
**A3**: You can hit GOT. But before hitting GOT you must leak the PIE base. Criterion: is there a puts(some GOT address) in the program, or a path that leaks a PIE pointer into the heap.
**Q4**: Under Full RELRO we want to overwrite a stack return address — how do we locate the stack?
**A4**: Go via `environ` — libc's `environ` points to the environment variable array on the stack, and an arbitrary read of it leaks the stack. Criterion: tcache-poison to the environ location, read out the stack address via add, then compute the ret address location.

### house of orange / large bin attack selection
**Q1**: Under what conditions do we consider house of orange?
**A1**: Three conditions simultaneously: ① no free primitive, only malloc + overflow; ② the ability to change the top chunk's size; ③ an older libc version (2.24-2.28 is best). The core is tampering with the top chunk to trigger an "automatic free" into unsorted.
**Q2**: 2.29+ added a top chunk check — can house of orange still work?
**A2**: It gets harder. Pivot to a house of orange variant — precisely craft a fake top so the new top also passes the check. Or give up house of orange and go house of einherjar / botcake.
**Q3**: What is the core primitive of large bin attack?
**A3**: Change a largebin chunk's `bk_nextsize` to (target address - 0x20); the next malloc that triggers largebin sorting writes a chunk address at the target location. Equivalent to "arbitrary write of a heap pointer".
**Q4**: What can this "arbitrary write of a heap pointer" do?
**A4**: Write to `_IO_list_all` to make it point to a forged IO_FILE on the heap; or write to `global_max_fast` so every chunk free goes to fastbin, maximizing the fastbin attack surface. This is one link in the chain, not the endpoint.
**Q5**: We want to trigger largebin but size won't go up — what do we do?
**A5**: Change dimension: first use overflow to change a medium chunk's size so it enters the largebin range, then trigger sorting. Or switch to tcache stashing — it can also "write a heap address to an arbitrary location" with lower requirements.
### Determining the IO_FILE Attack Chain Selection
**Q1**: Decided to go the FSOP route — with so many IO attacks available, how do I choose?
**A1**: Choose by libc version: ① 2.23: directly overwrite vtable, no checks; ② 2.24-2.27: vtable check exists but hook is usable, IO is a fallback; ③ 2.28-2.33: hook + `_IO_str_jumps` / `IO_wfile_jumps`; ④ 2.34+: house of apple 2 / house of some.
**Q2**: What conditions does house of apple 2 require?
**A2**: ① Ability to arbitrarily write a large, controllable block of memory (at least 0x100+ bytes); ② leak libc and heap; ③ trigger exit or puts to go through stream flush. Core idea: hijack `_wide_data->_wide_vtable->__doallocate` to point at setcontext.
**Q3**: The setcontext chain gets a shell but the sandbox bans execve — what now?
**A3**: Pivot to an ORW (open/read/write) chain — after setcontext, pivot the stack to the heap, and place a ROP chain on the heap that does open/read/write on the flag. Check the sandbox filter ahead of time with seccomp-tools.
**Q4**: When attacking IO, vtable check passes but there's no jump — what's going on?
**A4**: Check the fake IO_FILE's flags, `_lock`, `_mode`, and other fields. IO internals have a bunch of implicit checks (e.g. `_lock` can't be 0). Single-step in gdb to see exactly which field is blocking.
**Q5**: Tried every IO technique and none work — anything else?
**A5**: Change dimension: ① `tls_dtor_list` technique (requires leaking TLS); ② `__exit_funcs` unprotect (2.34+ added pointer encryption, requires extra leak); ③ directly overwrite free/malloc in the GOT (non-Full RELRO).

### Self-Rescue When libc Base Leak Fails
**Q1**: Followed the playbook and got an address via unsorted bin leak, but it doesn't match the libc base — how do I triage?
**A1**: First confirm whether this address is `main_arena+X`. main_arena sits at the end of libc's data segment, roughly 0x1e0000 away from base (varies by version). Use `libc.symbols['main_arena']` or just `p &main_arena` in gdb to get the exact offset.
**Q2**: The leaked high bits are always 0x7f but the low bits fluctuate wildly — what's up?
**A2**: High bits of 0x7f are the libc address signature (on 64-bit, libc usually lives in the 0x7f... range). Low-bit fluctuation is ASLR. Criterion: run multiple times and check whether the high bits are stable — stable means it's an in-libc address; unstable means re-examine the leak path.
**Q3**: The leaked number looks like a heap address rather than libc — what's the situation?
**A3**: It means the chunk hasn't gone to unsorted — it's in tcache/fastbin and fd points at another chunk. Pivot: fill up tcache so the next free goes to unsorted; or change the size to force it across bins.
**Q4**: No leak path at all — what to do?
**A4**: Change dimension: ① brute-force partial addresses (one_gadget's low 12 bits need no leak); ② see if you can leak a libc address left on the stack (e.g. `__libc_start_main+X`); ③ do a partial overwrite on stdout to make puts leak more. Leaking isn't only via unsorted.
**Q5**: The leaked address seems right but one_gadget doesn't work — what's up?
**A5**: one_gadget requires specific register constraints (e.g. `[rsp+0x30] == NULL`). Different trigger points have different constraints — when triggered via free_hook, rdi=chunk, so the conditions may not hold. Switch one_gadget index or switch to a ROP chain doing execve("/bin/sh", 0, 0).

### Judging Whether a Heap Base Leak Is Necessary
**Q1**: When must I leak the heap?
**A1**: ① safe-linking (2.32+) tcache poisoning; ② largebin attack needs an exact bk_nextsize; ③ the address of a fake IO_FILE in IO attacks; ④ prev_size in house of einherjar. In these cases you can't pull it off without a heap leak.
**Q2**: How is a heap leak usually obtained?
**A2**: ① tcache's fd pointer (2.32+ is XORed, needs decoding); ② smallbin/unsorted fd/bk; ③ incidental leak when a business field overlaps chunk contents. Priority: unsorted > smallbin > tcache.
**Q3**: On 2.32+ tcache fd is XORed — can I reverse it to a heap address?
**A3**: Yes. `fd = (chunk_addr >> 12) ^ next`; if next is known (e.g. NULL meaning end of list), fd is directly (chunk_addr >> 12). Shifting left 12 bits gives the heap page start. This is a reverse-leak trick.
**Q4**: No leak channel at all — what to do?
**A4**: Change dimension: brute force — the middle 3 nibbles of a heap are random, 1/4096 per machine, brute-forceable in seconds. But remote brute force is usually costly, so look for other paths first.

### Identifying off-by-one / off-by-null Characteristics
**Q1**: Reversing the edit function shows `read(fd, buf, size)` but size is exactly the chunk's allocated size — so there's no bug?
**A1**: There may still be an off-by-one: `read(fd, buf, size+1)` or a null-termination like `buf[size]=0`. This is the easiest bug to miss — a single null byte is enough to trigger the poison null byte technique.
**Q2**: If the overflow is an arbitrary 1 byte rather than null, how do I exploit it?
**A2**: Switch to house of einherjar, or directly change the next chunk's size to create chunk overlap. An arbitrary-byte off-by-one is stronger than null-byte, because you can enlarge the size so that consolidation on free crosses multiple chunks.
**Q3**: Key criteria for judging whether an off-by-one is usable?
**A3**: ① Whether chunks are adjacent (consecutive malloc order); ② whether the next chunk is freed (prev_size only takes effect then); ③ whether size checks are strict. All three satisfied = standard poison null byte scenario.
**Q4**: off-by-one but blocked by the 2.29+ size vs prev_size check — what now?
**A4**: Switch to house of einherjar: carefully craft prev_size to point at a fake chunk you forged, with the fake chunk's size matching prev_size to pass the check. Prerequisite: ability to leak heap.
**Q5**: After triage there's really no off-by-one and no other bug — what to do?
**A5**: Change dimension: re-examine the struct layout — any union field type confusion, any signed/unsigned conversion, any special realloc behavior. Heap challenge bugs often aren't in the obvious read/memcpy but in the business logic.

### Chunk Consolidation Broken by size mask
**Q1**: Overflow overwrote the next chunk's size, and I want to trigger consolidation on free, but freeing directly aborts — what's up?
**A1**: Consolidation checks: ① `chunk_size` matches the next chunk's `prev_size`; ② PREV_INUSE bit is 0; ③ 2.29+ also checks the size of the chunk after that. Any one failing = abort. Single-step in gdb to see which assert trips.
**Q2**: How do I consolidate into the "upper" chunk?
**A2**: Trigger: the current chunk's prev_size points at the previous chunk, and PREV_INUSE is 0 (meaning the previous is freed). Method: first free a chunk to create the "freed" state, then modify the middle chunk's prev_size to trigger upward consolidation.
**Q3**: Consolidation succeeds but I don't get the expected overlapping chunks — what's up?
**A3**: The consolidated large chunk goes to unsorted; the next malloc carves a small piece out of it, and the latter half's address range overlaps some original business chunk — that's the overlap. You have to malloc consecutively up to that size to get it.
**Q4**: Halfway through consolidation there are still entries of the matching size in tcache, and malloc takes from tcache first, so I can't get the large chunk — what now?
**A4**: First exhaust the tcache entries (malloc 7 times at the same size), then the next malloc must go to the unsorted large chunk. Criterion: check tcache state with the `tcache` command (pwndbg/pwngdb) before each operation.

### seccomp Sandbox Identification and Bypass
**Q1**: First thing on getting a challenge, run `seccomp-tools dump ./bin` and find execve banned but open/read/write allowed — what's the strategy?
**A1**: Go the ORW ROP chain. Prerequisite is being able to hijack the stack or go SROP. In heap challenges this usually pairs with tcache poisoning to hit __free_hook = setcontext+61 → migrate stack → ORW ROP.
**Q2**: What if even open is banned?
**A2**: Switch to `openat` (newer libc uses openat rather than open). Criterion: check the exact seccomp filter rules — at least one of openat/open/execveat should be open.
**Q3**: All syscalls banned except exit — can I still get the flag?
**A3**: Change dimension: go side channel — read the flag but don't print it, instead leak it bit by bit via alloc size or timeout duration (e.g. sleep 1 second if flag[i]=='A'). It's a very high-difficulty technique, but feasible.
**Q4**: The sandbox allows execve but not execveat — what does that mean?
**A4**: It means you can go straight to the classic system("/bin/sh") or one_gadget. Criterion: seeing execve whitelisted, prioritize the simplest path.

### Assembling the orw Chain
**Q1**: Decided on orw, setcontext is in place — how do I assemble the rop chain?
**A1**: Three stages: `open("./flag", 0)` → `read(3, buf, 0x100)` → `write(1, buf, 0x100)`. Load arguments with pop rdi/rsi/rdx gadgets. libc's pop rdx is usually found near `getcontext` as `pop rdx; ret`.
**Q2**: Can't find pop rdx — what now?
**A2**: Use `mov rdx, rXX; call rXX+X`-style gadgets (from ropper); or use `mprotect` to make some region rwx then jump to shellcode (shellcode can syscall freely).
**Q3**: The flag filename is uncertain — what now?
**A3**: First guess `./flag`, `/flag`, `flag`, `flag.txt`. Try several. Or use openat to walk the directory: first open(".") to get an fd → getdents to list → open each one.
**Q4**: read then write out but stdout is redirected or closed — what now?
**A4**: fd 1 may not work; use fd 2 (stderr) or just bounce a socket. Depends on the challenge environment: CTF usually has stdout working, so generally no worry.
**Q5**: The ORW chain runs but read returns -1 — what's up?
**A5**: ① The fd returned by open is wrong (not 3, maybe occupied by the earlier setcontext); ② wrong path; ③ argument registers clobbered by setcontext. Set a breakpoint in gdb to see open's return value. Pivot: call syscall directly instead of libc's read.
### Timing for leaking stack addresses via environ
**Q1**: I want to overwrite a stack return address — how do I leak the stack?
**A1**: The `environ` symbol in libc is a pointer to the environment variable array on the stack. Any arbitrary read of environ gives you a stack address. Tcache poisoning to environ - 8 (so that malloc returns the environ location) lets you read out stack values via add.
**Q2**: After leaking the stack, how do I compute the location of the ret address?
**A2**: environ is usually at the high end of the stack; the current function's ret is at the low end. Run it locally once under gdb and measure the offset (the delta from environ to the return address). Remote is usually stable too (unless stack padding differs).
**Q3**: After getting the ret address I fire a ROP chain but it doesn't trigger — what's going on?
**A3**: Changing only the ret isn't enough; if the target function hasn't returned yet, it won't trigger. You have to wait for the program to return naturally. In a heap challenge menu loop, the return only triggers on exit, so you may need several operations before exiting.
**Q4**: The environ leak doesn't give a valid value — what could it be?
**A4**: ①The libc version doesn't match and the environ offset is miscalculated; ②the tcache poisoning missed and didn't land on environ; ③in some stripped-down environments environ is NULL. Pivot: leak `__libc_argv` or another alias of `__environ`.

### Strategy adjustments forced by calloc's peculiarities
**Q1**: add uses calloc instead of malloc — how do I do tcache poisoning?
**A1**: calloc doesn't take from tcache (at least in classic glibc); it takes from fastbin/smallbin/unsorted. Strategy: first make the target chunk overflow out of tcache into fastbin (fill all 7 slots), then calloc will hand you the poisoned chunk.
**Q2**: The chunk calloc returns gets memset to zero — will the poisoned fd be wiped?
**A2**: It only zeroes the user data area, not the space outside the chunk header. So tcache poisoning has already pointed the chunk at the target; what calloc returns is "target address + zeroed user data" — the fd has already served its poisoning purpose.
**Q3**: If the size calloc requests happens to fall in the tcache range and fastbin can't be stuffed, what then?
**A3**: Pivot to unsorted: after filling tcache, free a larger chunk into unsorted, then carve out the target size (calloc will go down that path). Or use an overflow to force the size so it frees into unsorted.
**Q4**: If calloc's zeroing can't be bypassed at all, can I avoid the tcache approach entirely?
**A4**: Change dimension: go for techniques that don't rely on tcache return values, like largebin attack or house of orange. calloc only makes tcache poisoning harder, it doesn't kill every heap technique.

### Applicability criteria for tcache stashing attacks
**Q1**: When should I consider tcache stashing instead of poisoning?
**A1**: Three traits: ①you can operate on smallbin (size 0x90-0x400); ②you want to "arbitrarily write a heap pointer somewhere" rather than "arbitrarily malloc to somewhere"; ③the double-free check won't pass or safe-linking makes poisoning hard.
**Q2**: What is the tcache stashing primitive?
**A2**: When a chunk in smallbin gets stashed into tcache, libc treats the value at its bk position as a valid chunk and writes it somewhere (specifically the corresponding bucket or list in tcache_perthread). It's equivalent to "write a heap pointer to an arbitrary location."
**Q3**: With this primitive, what do I aim for?
**A3**: Common targets: ①write to `__free_hook` (old libc — you need to place a system pointer on the heap beforehand); ②combine with overwriting `_IO_list_all`; ③overwrite the counts in `tcache_perthread_struct` so subsequent tcache techniques work.
**Q4**: The tcache stashing hit but had no effect — how do I troubleshoot?
**A4**: Check the chunk order in smallbin — stashing takes fifo, the first stash goes to the head, so be clear whether you want to control the head or the second one. Use gdb to inspect smallbin state.

### Conditions for house of botcake
**Q1**: When do I use house of botcake?
**A1**: 2.29+ has the tcache double-free check (key field), but you want to double free in tcache anyway. botcake bypasses the check via "fill tcache + double-free in unsorted," achieving a dup in tcache.
**Q2**: What are the concrete steps?
**A2**: ①malloc 7 chunks of the same size; ②free the first 6 into tcache; ③malloc an A and a B adjacent to each other; ④free A and B (tcache is full now, so they go to unsorted); ⑤malloc one from tcache to free up a slot; ⑥free B again (legitimately into tcache); ⑦free B once more (tcache now has a free slot, so it enters tcache again and triggers the dup).
**Q3**: The steps are complex — where do people most often go wrong?
**A3**: Judging chunk adjacency is error-prone. There must be no free gap in between, otherwise A and B merge on free and the size changes. Use gdb to watch bin state at every step.
**Q4**: botcake won't work — what do I pivot to?
**A4**: Pivot to house of einherjar / house of apple / large bin attack. botcake is just one double-free bypass, not the only one. Or reason backwards from the premise "do I even need a double-free" — maybe you don't, and UAF + overwrite gets you there.

### Judging the challenge's intent: shell / orw / local modification
**Q1**: I got the challenge but don't know whether to go for a shell or orw — how do I tell?
**A1**: Look at the seccomp filter: ①no sandbox → go for a shell (execve allowed); ②execve banned but open/read/write allowed → orw; ③almost everything banned → side channel. This step sets the tone; don't start writing the exp before you've settled the direction.
**Q2**: Some challenges' intent isn't getting a flag but "modifying some global variable" — how do I tell?
**A2**: Rare, usually the "pass the check" type in CTF. Criterion: main has logic like `if (var == secret) puts(flag)`. Then you just need an arbitrary write to change var to secret, no full control-flow hijack required.
**Q3**: What's the cost of judging the direction wrong?
**A3**: You go for a shell but the sandbox bans execve — the exp hits the hook but triggers SIGSYS, all for nothing. Criterion: run seccomp-tools dump as step one, don't be lazy.
**Q4**: Midway you realize the direction is wrong — how do you adjust?
**A4**: Keep the first half (leak + hook control), swap the second half's payload (system → setcontext+ORW). No need to rewrite from scratch; the primitives from the first half are usually reusable.

### Stuck reverse-engineering a struct layout
**Q1**: Reversing the add function, I see malloc returning a buf that stores business fields, but the field offsets are unclear — what do I do?
**A1**: Dynamic debugging beats static. Break in gdb after malloc, continue once, dump the returned chunk's contents, and manually fill in the fields (name/size/ptr/next). Ten times faster than IDA struct inference.
**Q2**: The fields have unions / bitfields and IDA shows a mess — what do I do?
**A2**: Find all cross-references to that field and look at the meaning of each read/write point — the union's actual type is decided by business context. When multiple read points interpret it as different types, that may be the vulnerability (type confusion).
**Q3**: The struct has a function pointer field — how do I attack it?
**A3**: That's a "built-in hook": just UAF/overflow to overwrite the function pointer and you control rip on call. Far simpler than hitting a libc hook — prioritize this path.
**Q4**: I've been stuck on struct reversing for ages and still can't figure it out — can I give up reversing and just attack?
**A4**: Change dimension: fuzzing-style approach — trigger crashes with lots of random operations and infer key field locations. Or go semi-automated with QEMU + libafl. Not every challenge is worth meticulous reversing.

### Coping when heap feng shui won't work
**Q1**: I want chunks A B C contiguous on the heap in order A→B→C, but other chunks end up in between — what do I do?
**A1**: Check whether there are implicit allocations at malloc time (e.g. libc allocates tcache_perthread_struct 0x290 on the first malloc). These "parasitic chunks" scramble the order. Criterion: before the first malloc, look at what's already in the heap.
**Q2**: I fill tcache so the next free goes to unsorted, but it still goes to tcache — what's up?
**A2**: The tcache count is indexed by chunk_size, not request size. You may be freeing a different chunk_size. Check: are the sizes of all chunks you're stuffing into tcache exactly identical?
**Q3**: The layout is right but free doesn't trigger the expected coalescing — what could it be?
**A3**: The PREV_INUSE bit isn't set correctly. The freed chunk is adjacent but the next chunk's PREV_INUSE is still 1 (meaning the previous one isn't freed), so free won't coalesce. Check for the fastbin trap (chunks in fastbin don't get PREV_INUSE cleared).
**Q4**: No matter how I tune the layout it's wrong — what do I pivot to?
**A4**: Change dimension: stop chasing a precise layout and switch to a "spray" approach — alloc lots of various sizes and statistically see which one succeeds. Or abandon the current technique chain for one that doesn't depend on layout (e.g. largebin attack only needs one largebin chunk).

### Trace back from the exploit and re-examine the vulnerability point
**Q1**: I reversed out the vulnerability point, wrote the exp, it won't work, and repeated tuning fails — what do I do?
**A1**: Stop tuning the exp and go back to the source: did I misunderstand the vulnerability point itself? Re-trigger the vulnerability "by hand" in gdb, with no exploitation intent, just observe memory changes. Often what you think is a UAF is actually memset on free.
**Q2**: Manual triggering confirms the vulnerability really exists, but the exp still won't work — why?
**A2**: Side effects in intermediate steps — malloc allocates tcache_perthread_struct, free updates the arena, show incidentally triggers malloc/free. These side effects scramble expectations. List the side effects of every operation.
**Q3**: I've checked the side effects and it still fails — what could it be?
**A3**: libc version details — your libc differs from the actual remote by a minor version, and some offset or check differs. Use patchelf to swap your local libc to an exact match before attacking.
**Q4**: Everything checks out but it just won't work — last resort?
**A4**: Change dimension: switch to a completely different exploitation path. Sometimes one link in a technique chain just doesn't work on this challenge (e.g. the challenge disabled stdout buffering, breaking FSOP), and switching paths is faster. Don't grind on one path for more than 2 hours.
**Q5**: Time is running out and the exp still won't work — how do I cut losses?
**A5**: Keep the leak part (if you can already leak libc/heap) and try the simplest partial overwrite or brute force. Drop the complex chain — a 1/16 brute force that works beats a 100% chain missing a critical leak.

### Judging "is it a logic bug rather than a memory corruption"
**Q1**: I've spent ages and found no UAF or overflow — am I looking in the wrong direction?
**A1**: Switch to the logic-bug perspective: ①is there an idx boundary (negative, oversized) that accesses chunks it shouldn't; ②is there a realloc(0)-equivalent-free trap; ③is there a duplicate index letting two slots point to the same chunk; ④is there an integer overflow that miscalculates size.
**Q2**: I found an out-of-bounds idx read — what can I do with it?
**A2**: OOB read usually directly gives a leak primitive. Criterion: the index table is in bss, and OOB reading nearby libc function pointers or stack addresses directly yields the base.
**Q3**: I found a duplicate index (two slots pointing to the same chunk) — how do I exploit it?
**A3**: It's equivalent to UAF — slot B can still be used after slot A is deleted. All UAF techniques apply. Criterion: after one delete, show on the other slot still outputs content.
**Q4**: An integer overflow makes size huge or tiny — how do I attack it?
**A4**: Tiny (e.g. 0): malloc(0) returns a minimal chunk, and any write beyond 0 bytes is an overflow. Huge (e.g. -1 → 0xffffffff): malloc fails and returns NULL, and dereferencing NULL is a crash rather than an exploit — but NULL pointer plus offset can be attacked (in challenges where low addresses are mmap'd).
**Q5**: I've checked all of these and none apply — what else could it be?
**A5**: Change dimension: the challenge itself may be a misc/rev hybrid heap challenge. Look at the hidden logic in main — is there a hidden backdoor (unexported symbol), is there a time/pid-based algorithmic flaw. A heap challenge doesn't necessarily mean a heap vulnerability.
### Criteria and Alternatives for unsorted bin attack
**Q1**: When should you consider an unsorted bin attack?
**A1**: When you have a need to "arbitrarily write main_arena+fixed value (around 0x60) to a target address." Classic uses: overwrite `global_max_fast` so all chunks go through fastbin, or overwrite some global flag. The primitive: change the bk of an unsorted bin chunk to (target - 0x10); the next malloc triggers unsorted bin consolidation, and libc writes the chunk address to bk+0x10.
**Q2**: 2.28+ added unsorted bin integrity checks (fd/bk consistency) — can it still be exploited?
**A2**: Not directly anymore. Pivot to largebin attack — stricter but still exploitable; or use tcache poisoning to malloc directly near global_max_fast and overwrite it. In newer versions, unsorted bin attack mainly serves as one link in a combined chain rather than the primary technique.
**Q3**: After the unsorted bin attack, the target becomes main_arena+X, a "garbage value" — what use is that value itself?
**A3**: Criterion: if the target is `_IO_list_all`, then main_arena+X happens to point to a controllable fake chunk region (by carefully choosing X to match), which can trigger FSOP. This is the key step in the classic house of orange trick.
**Q4**: After the attack, the program neither crashes nor shows any exploitation effect — what's going on?
**A4**: Change dimension: check whether the value at the target was actually written. unsorted bin attack only triggers on malloc, so after modifying bk you must issue at least one malloc. Criterion: modifying bk without doing any alloc is invalid.

### Identifying and Exploiting mmap chunks
**Q1**: When chunk size is extremely large (exceeding 128KB / M_MMAP_THRESHOLD), what path is taken?
**A1**: glibc uses mmap to request directly from the kernel, bypassing the arena. Characteristics: the IS_MMAPPED (0x2) bit in the chunk header is set; on free it munmaps directly without going through bin logic. These chunks can't be exploited with traditional heap vulnerabilities.
**Q2**: If add supports an oversized size and it's user-controllable, what can be exploited?
**A2**: Attack the relative offset of mmap chunks — mmap allocations usually sit adjacent to libc or heap (depending on ASLR policy), so you can leak the mmap address to derive the libc base. This is a shortcut for leaking.
**Q3**: You want to force the mmap path but M_MMAP_THRESHOLD is too high — what to do?
**A3**: Pivot: using mallopt(M_MMAP_THRESHOLD, low_value) requires a call site in the program, which usually doesn't exist. Instead, go for "multiple mallocs to trigger arena expansion," making auxiliary regions outside the mmap sbrk appear and indirectly affecting layout.
**Q4**: If the mmap chunk attack surface is completely unusable, is it a dead end?
**A4**: Change dimension: mmap is just an auxiliary path; the main technique is still on chunks inside the arena. Return to the UAF/overflow main line and treat mmap chunks as "environmental noise."

### Troubleshooting: Works Locally but Not Remotely
**Q1**: Local exp works reliably, remote blows up — what to check first?
**A1**: Three checks: ① whether the libc version is exactly identical (reproduce with patchelf swapping libc); ② interaction method (timing of recv/recvuntil — remote network latency may cause recv to return early); ③ whether you're hitting EOF or extra output (e.g. an extra banner line).
**Q2**: Versions match but it's still unstable — what to do?
**A2**: Change tube type: pwntools' remote/process behave differently under the hood; try running process on the target machine via `ssh` — if stable, it's a network-layer issue; if unstable, it's an environment difference (e.g. remote stdout buffering differs).
**Q3**: recv doesn't get the expected data — how to troubleshoot?
**A3**: Use `context.log_level = 'debug'` to inspect the actual byte stream. Often recvuntil's match string has an extra tab / missing space. Remote tty behavior may differ from local pty behavior, causing subtle prompt format differences.
**Q4**: Remote exp succeeds probabilistically (e.g. 1/16) — how to optimize?
**A4**: Change dimension: write an outer retry script — kill and restart if no flag. Use a pwntools `try/except EOFError` loop and record the success rate. Don't obsess over single-run stability; a probabilistic approach accepting a 3-5% success rate is enough to grab the flag.
**Q5**: Remote session won't establish or keeps disconnecting — what to do?
**A5**: Check: ① whether the target rate-limits flags; ② whether your local network has a proxy dropping packets; ③ whether you need to pass pow (proof-of-work) — the hash-collision verification common in CTFs. Check the banner content to confirm.

### Tuning exp Stability
**Q1**: exp succeeds 5 out of 10 times locally — how to improve stability?
**A1**: Locate the unstable step — add prints at each step and record which step's return value differs. Common instabilities: ① dependence on chunk order within bins (mixing fifo/lifo); ② tcache count deviation due to abnormal frees; ③ ASLR high bits occasionally causing misalignment.
**Q2**: Root cause of unstable bin order?
**A2**: unsorted bin consolidation is "take from head to tail," but during consolidation chunks get moved to smallbin/largebin. Depending on when you malloc, you get different chunks. Criterion: snapshot bin state with gdb before each operation and compare differences.
**Q3**: ASLR makes some high bits uncertain — what to do?
**A3**: Pivot to partial overwrite — only modify the low 2-3 bytes, ignoring high bits. Or make the payload compatible with multiple high-bit possibilities (e.g. put multiple candidate addresses in the rop chain and rely on out-of-bounds execution to hit the right one).
**Q4**: After all this tuning it's still probabilistic — what to do?
**A4**: Change dimension: accept the probability and do outer batch retries. Or switch to a more stable but longer exploit chain (e.g. use a full leak + precise tcache poisoning instead of partial overwrite brute force). Stability and chain length are often a tradeoff.

### Deciding When to Stop and Pivot in an exp
**Q1**: The exp repeatedly fails at a certain step — what signals that "this chain is dead"?
**A1**: Three signals: ① the same crash pattern appears 3+ times; ② changing parameters still yields the same error; ③ the actual state seen in gdb completely mismatches expectations (not slightly off, but fundamentally different). At this point the chain itself is broken.
**Q2**: What direction has the highest priority to pivot to?
**A2**: Priority: ① other techniques for the same vulnerability point (UAF → tcache fails → try fastbin); ② other exploitation targets for the same leak (free_hook fails → IO_FILE); ③ switch vulnerability points (if there are multiple). Only last comes "re-examine the vulnerability point itself."
**Q3**: What should be preserved before pivoting?
**A3**: The products of the leak stage (libc/heap/stack base addresses) are usually reusable. Keep the first half of the script and only rewrite the second half. Criterion: if the leak stage reproduces = the first half is fine.
**Q4**: Stuck on the same step for a long time while time drains away — how to make the final decision?
**A4**: Change dimension — step entirely out of the heap-vulnerability perspective. Look at the challenge description, other files in the attachment, exposed ports in docker-compose. Sometimes the heap challenge is just one link, and the real breakthrough is on the web / rev / crypto side. Break out of the mindset of the challenge type.
