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
