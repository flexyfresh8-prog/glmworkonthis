# RE_EXEC_NOTES.md — Roblox/Luau execution-call research (nthv19)

Image: `RobloxLib` 2.750.2046 build, imagebase 0; addresses are vmaddr == __TEXT file offsets.
Crash sample: `Roblox-2026-12-28-105716.ips` (app 2.750.2040, RobloxLib slide `0x10cb8c000`, libgloop slide `0x1054e8000`).

## 1. Crash PC/LR and exact trapping function

- Faulting thread `Main` (`com.apple.main-thread`) frame 0: RobloxLib offset `0x2beba80`
  (`brk #0xf000` inside the `RBXCRASH` trap sequence).
- Frame 1: `0x2beb884` in `RBXCRASH(RbxCrashReason, char const*)`; crash reason string
  `"HardAssert"` (`0x5535f35` as slid `x20`) and detail string `"Invalid Facet Access"`
  (`0x54983a5` as slid `x19`).
- Frame 2: `0x23cf1fc` — caller is `0x23cf1a4`, which is:
  ```
  w8 = *(u32 *)(x0 + 0x1540); if (w8 >= 3) RBXCRASH(0, "Invalid Facet Access");
  return x0 + 0xc38;
  ```
  `0x23cf1f8` calls `RBXCRASH` (`0x2beb860`), which eventually hits `0x2beb898` ->
  `0x2beba80: brk #0xf000`.
- Frame 3: `0x23f526c` — `0x23f5268: bl 0x23cf1a4` inside `task.defer` at `0x23f51c4`.
  Before the assert call, `0x23f5228..0x23f5248` calls `0x23f5f3c` (arg capture) then
  `0x24140d8(L)` and passes its result to `0x23cf1a4`.
- Frame 4: libgloop `0x1973e8` = vendored `luau_precall + 308`; it invoked the `c.f` pointer
  of the cached Roblox `task.defer` C closure.
- Remaining stack: `luaD_callint + 228` (`0x1b166c`), `luaD_rawrunprotected + 32`
  (`0x1b10f8`), `luaD_pcall + 64` (`0x1b2898`), `lua_pcall + 536` (`0x1a3ad8`),
  `execute_script + 2772` (`0x6e5c`).

So the exact assertion is `0x23cf1a4`'s `*(u32 *)(facet_object + 0x1540) >= 3`,
reached from `task.defer` via `0x24140d8`.

## 2. Roblox call-frame requirements (`lua_pcall` chain)

Roblox `lua_pcall` (`0x18b2770`):
- Reads `ci = L->ci` and `ci->func` TValue. `clvalue(ci->func)` becomes `x20` (the C closure
  being protected-called). It writes the error function into `ci+0x20` (savedpc/errfunc
  slot), sets CallInfo flag bit 2 (`LUA_CALLINFO_HANDLE`), then calls `luaD_pcall`
  (`0x18bf608`) with `f_call` (`0x18b2858`).
- On return from `luaD_pcall`, it restores `ci`/`top`; if `status == 0` and `L->status`
  is in `{1, 6, 0x7f}` (yield), it returns `-1` without running a continuation.
- Otherwise, on success-non-yield or error, it ALWAYS clears bit 2 and calls
  `cl->c.cont(L, status)` via `[x20+0x20]`. Therefore `L->ci->func` MUST be a valid
  C-closure TValue with a valid `c.cont` before calling Roblox `lua_pcall` through the
  vendored dispatcher.

`f_call` (`0x18b2858`) loads `func`/`nresults` and calls Roblox `luaD_call`
(`0x18beb1c`):
- `luaD_call` increments `nCcalls`, checks `>= 0xc8` (`luaD_checkCstack`), reads `ci->func`
  when `L->ci != L->base_ci`, and for C closures with non-null `c.cont` increments
  `baseCcalls` (yieldable C call). Then calls `luaD_precall` (`0x18bea78`).

Roblox `luaD_pcall` (`0x18bf608`) saves `nCcalls`/`baseCcalls`/`ci`/`base_ci`/`status` and
runs the protected boundary at `0x18be584`.

Vendored (libgloop) path:
- `lua_pcall` (`lapi.cpp:1053`) puts `c.func = L->top - (nargs + 1)`, then calls
  `luaD_pcall -> luaD_rawrunprotected -> luaD_callint` (`ldo.cpp:288`).
- `luaD_callint` skips the `L->ci->func` dereference when `ci == base_ci`.
- `luau_precall` (`lvmexecute.cpp:3054`) increments `ci`, sets `ci->func = func`,
  `ci->base = func + 1`, `ci->top`, `ci->nresults`, flags=0. For a C closure it calls
  `ccl->c.f(L)`; for an L closure it returns `PCRLUA` and vendored `performcall` runs
  vendored `luau_execute` (Proto layout differs from Roblox's native Proto, so executing
  real Roblox bytecode must route through Roblox's VM, not vendored execute).

Thus on a fresh synthetic thread from `luaE_newthread`:
- `stack_init` (`0x18c8dc8`) sets `base_ci.func = stack` where the TValue is NIL
  (`tt=0`), `base_ci.base = stack+0x10`, `base_ci.top = ...`, `ci == &base_ci`.
- Vendored `luaD_callint` tolerates this because `ci == base_ci`; `luau_precall`
  creates a new CallInfo with a valid `func` TValue before calling a C closure.
- When the called C closure is Roblox `pcall` (`luaB_pcall`, `0x18b59b4`), the Roblox
  `lua_pcall` inside it sees a valid `ci->func` = pcall closure TValue and valid `c.cont`.

`getcurrenv` (vendored `lapi.cpp:69`) returns `L->gt` when `ci == base_ci`; otherwise it
returns `curr_func(L)->env` and therefore requires a valid `ci->func` closure TValue.

`luaF_newCclosure` (`0x18bff5c`) allocates `0x30 + nup*16`, sets tt=7, `c.cont` at +0x20
zeroed, `c.f` at +0x28, env at +0x10, debugname at +0x18. Roblox `lua_pcall` expects the
caller `ci->func` closure to have had its continuation installed (as `lua_pushcclosurek`
does); cached pcall/defer TValues already carry valid `c.cont`.

## 3. Cached Roblox global `pcall` TValue

- Cached `g_pcall_value` has `tt=7` (function) and points to Roblox's C closure for global
  `pcall` (`luaB_pcall`, `0x18b59b4`).
- `luaB_pcall` first calls `0x18b475c(L, 1)` which checks argument 1 exists (else errors),
  then reads `lua_gettop`, then tail-calls Roblox `lua_pcall(L, top - 1, -1, 0)`.
- Therefore reaching `pcall` through vendored `lua_pcall` requires:
  `stack = [pcall_fn, loaded_closure]`, `top = 2`, and **`nargs = 1`**.
  `luau_precall` calls `luaB_pcall` as a C closure with `L->base = arg1` and `nargs=1`.
  `lua_gettop` is then 1, so `luaB_pcall` calls Roblox `lua_pcall(L, 0, -1, 0)` on the
  loaded closure and runs it in Roblox's native VM.
- Passing `nargs=0` while `pcall_fn` sits below the closure makes `c.func` point to the
  loaded closure and ignores `pcall_fn` (old bug).
- A direct C-level `lua_pcall` (Option A) would need only the loaded closure at top-1
  (`[loaded_closure]`, top=1, nargs=0), but that would call through vendored
  `luau_precall`/vendored interpreter; Option B (cached Roblox pcall) is the one that
  routes through Roblox's VM.

## 4. Synthetic-thread CallInfo / base_ci facts

- Roblox `luaE_newthread` (`0x18c8d30`) allocates `0x88` lua_State, copies
  global/gt/marks, calls `stack_init` (`0x18c8dc8`). It does NOT allocate userdata or run
  the userthread callback.
- `stack_init`: CI array `0x180` (8 entries), stack `0x2d0` (45 TValues), `top=stack+0x10`,
  clears stack[0] tt to NIL, sets `base_ci.func = stack` (NIL TValue), `base_ci.base =
  stack+0x10`; `L->ci == &L->base_ci`.
- `lua_newthread` (`0x18af96c`) calls `luaE_newthread`, pushes the thread TValue onto the
  parent stack, then at `0x18afa00` loads callback `*(global+0x668)` and invokes it as
  `cb(parentL, childL)`.
- Our bootstrap reproduces this: `luaE_newthread(roblox_state)` then
  `rbx_userthread(roblox_state, exploit_state)`. The callback allocates/initializes the
  child extraspace (`L->userdata` @ +0x60).
- `base_ci.func` being NIL is safe for the vendored dispatcher (`ci == base_ci` skips the
  dereference) and for the vendored `getcurrenv` (`L->gt` path); `luau_precall` installs a
  valid `ci->func` on the new frame before Roblox C closures run.
- No extra CallInfo needs to be pushed manually before vendored `lua_pcall`; it pushes the
  frame itself. `nCcalls`/status are initialized by `stack_init` and managed by
  `luaD_rawrunprotected`/`luaD_pcall`.

## 5. `task.defer` requirements and facet failure

- Cached `g_defer_value` is Roblox `task.defer` C closure at `0x23f51c4` (`tt=7`).
- Intended call: `stack = [task.defer_fn, loaded_closure]`, `lua_pcall(L, 1, 0, 0)`.
  `task.defer` captures argument 1 as the closure to schedule.
- `task.defer` prologue checks runtime flag `[0x64f9538]` / `0x298c000()` and if active
  checks `L->userdata+0xa1 == 1` (AuroraScripts flag); if true it branches to `0x23f5560`
  which throws `"task.defer is not available for AuroraScripts"`.
- Normal path calls `0x24140d8(L)`:
  `lua_getthreaddata(L)` (`0x18b2c80` returns `L->userdata` @ +0x60) ->
  `holder = *(void **)(userdata + 0x18)` -> `facet = *(void **)(holder + 0x28)`.
  Then `0x23cf1a4(facet)` checks `*(u32 *)(facet + 0x1540) < 3`; otherwise
  `RBXCRASH("HardAssert", "Invalid Facet Access")`. The crash proves the synthetic thread's
  facet chain was invalid/uninitialized (access >= 3).
- `task.delay` (`0x23f5690`) also loads `0x24140d8(L)` and uses the same facet chain
  (`0x2414b18` -> `0x2425090`), so scripts calling `task.delay` require a valid facet too.

## 6. nthv19 fix / safeguards

- `exec_run_step`: Option B pcall with `nargs=1`, stack `[pcall_fn, loaded_closure]`;
  defer with `nargs=1`, stack `[defer_fn, loaded_closure]`.
- Added `FacetProbe` logging of `userdata`, `holder`, `facet`, `access`; scanner now
  prefers a candidate lua_State whose userdata facet chain is valid (`access < 3`).
- After `rbx_userthread`, child facet is logged; if parent facet is valid and child is not,
  the parent holder pointer (`userdata+0x18`) is copied into the child extraspace and
  re-probed.
- At execution time, if defer is requested but facet is invalid, falls back to cached
  Roblox pcall (logged) instead of crashing in `task.defer`.
- Logs in `exec_run_step`: frame top/ci/base_ci/ci->func/tt, facet probe, stack 1/2
  types, `ci_func`/`tt`, nargs, pcall/defer begin top, returned status, top after, guarded
  error string; always `lua_settop(L,0)` after the protected call.
- No RobloxLib `__TEXT` pages are patched/vm_protected; bytecode length is not inflated
  for small blobs (`real_len=67`, trailer=0, sigverifymax bypass intact).

## 7. Exact-length loader / signature gate (nthv20, Ghidra 12.2 raw slices)

All addresses below are RobloxLib 2.750.2046 imagebase-0 vmaddrs. Evidence:
`decomp_ver.txt`, `decomp_lhi.txt`, `decomp_llo.txt`, `gate.txt`,
`verify_blob.txt`, `parse_sig.txt.utf8`, `parse_18d2930.txt`,
`parse_18d2a34.txt`, `parse_18d3490.txt`, `parse_24a9ac4.txt`, `blob_method.txt`.

### 7.1 Loader call chain

- `public_load = 0x18D2930(L, name, data, size, env)` wraps the real loader
  `0x18D2A34(L, ctx)` in Roblox's `luaD_rawrunprotected`.
- `0x18D2A34` parses the blob with an offset cursor and calls the validator
  `0x18D3490`. The parser's offset walk never consumes `ctx.size` as an end
  bound; `ctx.size` is used by the validator only.
- `0x18D3490` requires `0x24A9AC4(L, name, data, size, env) == 1` before the
  bytecode parser accepts the chunk.
- `0x24A9AC4` calls `0x24A9D7C` (blob method) and maps its return code through
  the jump table at `0x510EECC/0x510EED6/0x510EEE0`:
  - codes `0, 1, 2` -> `0x24A9AC4` returns false (loader FAIL),
  - codes `3..10` -> `0x24A9AC4` returns true (loader PASS).
  This is the opposite of the earlier "0 means success" assumption.

### 7.2 `0x24A9D7C` blob-method return codes

Decompiled logic:

1. Early small-blob / null-code FAIL path:
   `((flag868 & 1) == 0 && size < 0x118) || data == NULL || data[0] == 0`
   returns **1** (gate FAIL).
2. Otherwise `status = verify_blob(0x24AA7FC)(...)`; stored through `*out`.
3. `status < 0` returns **3** (gate PASS), except when
   `(flag868 & (size < 0x100)) != 0` returns **1**.
4. `status > [0x64FB7F0]` (`sigverifymax`, s32) returns **4** (PASS).
5. `status > 2` returns **5** (PASS).
6. `status == 0/1/2` enter the hash/trailer paths:
   - status 1: requires hash match `0x74171870` and `[0x64FB808] != 1`,
     otherwise FAIL (returns 0);
   - status 0: hash whitelist `0x24AAB38`;
   - status 2: requires `flag868 == 1` and `[0x64FB820] == 0`.

### 7.3 `verify_blob 0x24AA7FC` and end-relative checks

- `0x24AA7FC` dispatches `0x24AAE64` (size >= 0x48, flag868==1 path),
  `0x24AAEE4` (size >= 0x18), `0x24AAF64` (size >= 0x28), and the CRCs.
- `0x24AAEE4`: returns `0xFFFFFFFF` when `size < 0x18` or `data[0] == 0`;
  otherwise XORs `data[N-4..N-1]` with `data[N-0x18..N-0x15]` and only
  returns the 4th byte when the first three bytes equal `{0x32,0xc4,0x6a}`.
  For ordinary compiled bytecode (not coincidentally ending in that XOR
  pattern) `verify_blob` therefore returns a **negative** status.
- With `flag868` bit0 cleared (so `flag868 != 1` and bit0==0) and `size >= 0x118`:
  `0x24A9D7C` -> status negative -> code **3** -> `0x24A9AC4` true ->
  loader PASS, with an **exact-length** buffer and **no trailer/padding**.
- `SigFlag868Guard` clears only bit0 of `0x64FB868` around `public_load`;
  `SigFlag808Guard` (0x64FB808) and `SigVerifyMaxGuard` (0x64FB7F0 = INT_MAX)
  are retained as defensive guards and restored after the load.

### 7.4 Small-blob threshold and compile-time only padding

- Because the small-blob path returns 1 (FAIL) when `size < 0x118`, the
  compiled bytecode itself must be `>= 0x118` bytes. No bytes are appended to
  the loader wire buffer.
- `compile_script` compiles the user source first; if the resulting bytecode is
  `< 0x118`, it recompiles with a harmless prepended block:
  `do local __exec_bc_pad = "<320 chars>" end` before the original source.
  The padding only changes the compiler's constant/string pool and dead local
  block (O0 emits it), so the returned chunk semantics are unchanged. Verified
  locally with `luau_dump.exe`: `return 1+1` is 48B (dbg1) / 58B? baseline,
  with the 256-char pad block it is 323B (dbg1) / 312B (dbg0), both >=0x118;
  `local`/`if false` variants also stay >=0x118 at O0.
- Final invariant in `rbx_load`: `claimed_len == real_len == wire_len`,
  `trailer = 0` for every script.

## 8. Capability / Proto layout (Ghidra 12.2 raw slice, `decomp_caps2.txt`)

- `0x241288C(L)`: walks `L->ci` (`lua_State+0x30`) down to `L->base_ci`
  (`+0x50`), finds the active L-closure, and returns
  `Proto + 0x28` capabilities pointer; if null returns the fallback slot
  `0x67A11B8` (BSS), whose first qword is the capability mask.
- `0x2412830(proto, mask)`: `proto+0x28 = mask` recursively; child Proto*
  array at `proto+0x90`, child count s32 at `proto+0x9C`.
- `0x24128E4(userdata, proto)`: `userdata+0x40 & *(proto_caps ?: 0x67A11B8)`.
- `0x2412918`: copies capability mask (`userdata+0x40`), `+0x48` context, and
  `+0x50` refcounted context pointer; increments refcount at `*(ptr+0x10)`.
- `0x2412A10`: builds capability context from mask/userdata.
- `0x24140D8`: `facet = *(*(userdata+0x18)+0x28)`; `0x23CF1A4` hard-asserts
  `*(u32*)(facet+0x1540) < 3` ("Invalid Facet Access").
- `apply_loaded_closure_caps(cl)` walks the loaded Proto tree and writes the
  persistent all-ones mask pointer at `Proto+0x28` for the root and all
  descendants; called for every successful Roblox load (main script and
  UNC loadstring/loadfile).

## 9. `lua_pcall` / `luaB_pcall` confirmation (`decomp_pc.txt`)

- Roblox `lua_pcall = 0x18B2770`: reads `ci = L->ci`, `ci->func` closure TValue
  at `ci+0x10`; writes `ci+0x20 = errfunc`; sets `ci+0x2C |= 2`; calls
  `luaD_pcall(0x18BF608)`. On status 0 it checks `L->status` (after pcall)
  in `{1,6,0x7f}` (yield) and returns `-1` without continuation; otherwise it
  clears bit 2 and always calls `closure->c.cont`.
- Roblox `luaB_pcall = 0x18B59B4`: reads `lua_gettop(L)-1` as nargs and calls
  Roblox `lua_pcall`; therefore the cached pcall call must be
  `stack = [pcall_fn, loaded_closure]`, `nargs = 1`. Confirmed in current
  pipeline.

## 10. `task.defer` / `task.delay` facet requirements (`decomp_df.txt`)

- `task.defer = 0x23F51C4`, `task.delay = 0x23F5690`.
- Both read `L->userdata`, `holder = *(userdata+0x18)`, and
  `facet = *(holder+0x28)`, then call `0x23CF1A4(facet)` which asserts
  `*(u32*)(facet+0x1540) < 3`.
- Child synthetic threads must inherit the parent's facet holder (`userdata+0x18`)
  plus security contexts (`+0x48/+0x50`) and max capabilities (`+0x40`);
  `repair_child_extraspace` performs that copy, and execution prefers
  `task.defer` whenever the probed facet is valid so `task.wait`,
  `task.delay`, `task.spawn`, `ChildAdded:Connect`, and `WaitForChild`
  all resume on Roblox's own scheduler.

## 11. Stack/frame + output hook (nthv20)

- `exec_run_step` now calls `normalize_executor_frame(L, placeholder)` which
  pins `ci=base_ci`, restores `base_ci->func` to a valid cached C-closure TValue,
  sets `base=base_ci->base`, `top=base`, grows the stack with
  `lua_checkstack(128)`, and sets `base_ci->top = L->base + 128` clamped to
  `stack_last`.
- `execute_script` runs `exec_run_step` inside `luaD_rawrunprotected` using the
  private vendored `errorjmp`, then always runs
  `cleanup_executor_frame(L, placeholder)` which pins `ci`, restores base,
  clamps top, restores headroom, resets non-OK status, and settles `top=0`.
- Output hook: globals `print`, `warn`, and `pcall` are wrapped with executor C
  closures while preserving the original Roblox functions as upvalues. Print/warn
  format arguments into `exec_log` (UI Debug Log ring) and forward to Roblox's
  original print/warn; the pcall wrapper forwards to the cached original pcall
  and logs any `false, err` result to the Debug Log. `messagebox` remains the
  original UIKit alert implementation.

## 12. UNC hardening (nthv20)

- `loadfile`/`loadstring` apply `apply_loaded_closure_caps` and register the
  returned L-closure in `executor_lclosures` so Roblox capability checks and
  `isexecutorclosure` both see it.
- `newcclosure` now wraps via `pushcclosure` (Roblox C closure registered in
  `cclosure_map`); its handler and C-target `hookfunction` trampolines invoke
  Lua replacements through the cached original Roblox pcall anchored at
  `__nth_orig_pcall`, so the hook body executes in Roblox's native VM. C hooks
  are invoked directly.
- `hookfunction`: L-closure target is mutated in place (proto/env/uprefs swapped,
  upref copy bounded by the target's allocated slot count) and returns an
  independent clone of the original; C-closure target is cloned with
  `luaF_newCclosure` (fields/upvals/`cclosure_map` preserved) and its `c.f` is
  replaced by `unc_hook_trampoline`, with a `Closure* -> hook TValue` map and
  proxy-global anchor keeping the hook GC-rooted.
- `getthreadidentity`/`getidentity`/`GetIdentity` return the level stored by
  `setthreadidentity` (default 8); `setthreadidentity` writes the thread caps
  mask (all-ones for level >= 2, zero below) via `set_thread_identity`.
- `request` returns `StatusCode`, `ResponseCode`, `Body`, `StatusMessage`,
  `Success`, and a `Headers` table exposing exact and lower-cased header names;
  clipboard and messagebox marshal UIKit access to the main thread and handle
  root-view-controller presentation.

## 13. Loader retry with conditional 72-byte trailer (nthv21)

- Exact-length load (trailer=0) still succeeds for small/dialect chunks, but
  for bytecode >= threshold (~256-512B) public_load returns status=1
  "executor: bytecode corrupted" without the footer.
- `rbx_load` now tries exact-length first; only on status=1 does it discard
  the error value (`lua_settop(L, top_before)`) and retry the same compiled
  bytes on a private copy with `append_signature_trailer()` appending the
  valid 0x48-byte trailer (`kSigTrailerSize = 0x48`):
  - N-0x28..N-0x15 strided pattern `{0x32,0xc4,0x6a,0x94}` and
    N-0x18..N-0x15 `{0x32,0xc4,0x6a,0x01}`;
  - N-8..N-5 = `0x757ddc42` LE so `*(u32*)(N-8) ^ *(u32*)(N-0x18) == 0x74171870`.
- Claimed/wire length = real_len + 0x48 on retry; flags/sigverifymax guards
  are re-arm/restore around the retry. Small blobs that pass trailer=0 never
  get the footer appended, avoiding the earlier small+72 parser crash.
