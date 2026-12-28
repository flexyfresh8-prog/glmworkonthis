# ipadumo executor build — state checkpoint

## Goal
Build own Roblox iOS executor (full UNC), sideloaded unsigned IPA via GitHub Actions macOS.
Base target: the Delta IPA in this folder = stock Roblox 2.750.2046-ish + injected libgloop.dylib (key-gated, UI remote — dead end for UI editing).

## Key paths
- App bundle: `extracted/Payload/Roblox.app/` (main `Roblox` bin 11MB, inject `@executable_path/libgloop.dylib` proves LC_LOAD_DYLIB injection works)
- `Frameworks/RobloxLib.framework/RobloxLib` = 111,639,424 bytes, imagebase 0, stripped, no symbols
  - __text addr/fileoff 0x4000 size 0x4dc7390
  - __const 0x4ddd000 sz 0x6a0acb ; __cstring 0x547dad0 sz 0x3a9d20
- Reference impl: `executor-ref/` = github.com/Leeksov/roblox-ios-executor (Substrate tweak, roothide-only; techniques port to dylib)
  - docs/ABI_SPEC.md + docs/REVERSING.md = method; src/offsets.h = per-build addrs (NOT ours)
  - entry hook: internal luau_load (arg1 = live lua_State*), task.defer exec, vendored Luau + BytecodeEncoder for Roblox-internal opcodes
- Ghidra: project `C:\Users\nethula\ghidra_projects\gloop` analyzed libgloop.dylib only (17MB). Scripts in `C:\Users\nethula\ghidra_scripts\`
- Anchor found: string `bytecode version mismatch` @ vmaddr/fileoff **0x5545d26** in RobloxLib (referenced by luau_load analog)
- capstone 5.0.7 installed via pip

## RE findings — RobloxLib 2.750.2046 (DONE)
- Anchor `"%s: bytecode version mismatch (expected [%d..%d], got %d)"` @ **0x5545D22**; xref scanner `find_xrefs.py` (adrp+add pairs) found code ref at **0x18d35e0**
- **luau_load = 0x18d2930** — sig `(x0=L lua_State*, x1=chunkname, x2=data, x3=size, x4=env)`, 5 args; wraps reader-callback loader 0x18be584 with reader fn **0x18d2a34**
- Bytecode validator/parser entry = **0x18d3490** (reads version byte via cursor ptr, checks bytecode ver [3..0x64] & types ver [4..7], tail-calls parser **0x24a9ac4**); error reporter = 0x18b1220 (luaL_error-style, x0=L, x1=fmt)
- 17 callers of luau_load; cluster 0x23db498–0x23db994 = script-context loaders, 0x18d2f10 ≈ loadstring builtin, 0x256ed68 another path
- lua_State field hints seen: [L+0x18]=?, [L+0x68]=name/registry-ish ptr, [L+0x10] used w/ flag bit2, stack ops via 0x18bfe38/0x18be8cc (luaD_growstack-ish)
- Tools written: `find_xrefs.py` (adrp+add string xrefs), `find_callers.py` (bl target callers) — both fast pure-python over __text

## Session 2 progress (2026-…)
- PAT from user = BAD CREDENTIALS (401) — needs fresh token to create/push `executor` repo
- Scaffold created: `executor/` = copy of executor-ref sources + NEW: `src/hook.mm`+`substrate.h` (arm64 inline hook, no Substrate), `Makefile` (plain clang dylib build), `scripts/inject_dylib.py` (Mach-O LC_LOAD_DYLIB injector), `.github/workflows/build.yml` (macos-15: make → inject → repack IPA artifact; expects `Roblox.ipa` as `base` release asset)
- **CRITICAL**: our build's lua_State layout DIFFERS from ref build (per-build shuffle confirmed). Vendored Luau headers in executor/src/3rdparty are patched to REF layout — MUST be re-patched to OUR layout (ABI_2750.md) or static_asserts fail / memory corrupts.
- Found: luau_load-internal=0x18D2A34 (hook target, (L,ctx) sig matches ref), lua_newthread=0x18AF96C, luaE_newthread=0x18C8D30 (sizeof lua_State=0x88), GC alloc=0x18C62C8, raw alloc=0x18C5FD4, userthread cb = global_State+0x668 (runtime-read, not fixed addr)
- Our lua_State map + all addrs in `executor/ABI_2750.md`

## Next RE steps (priority order)
1. Map userdata/extraspace ptr offset in lua_State (unmapped 0x58-0x67 region) + extraspace.capabilities offset — find userthread cb impl or lua_getthreaddata analog
2. Re-patch vendored headers (lstate.h/lobject.h/lapi?) to OUR layout; fix static_asserts in exploit.mm
3. Proto/LuaTable/Closure/TString layout verify for this build (parser 0x24A9AC4 write-order or emulation)
4. Opcode permutation tables T1/T2 — find via bytecode parser's opcode translate or interpreter dispatch table
5. rbx_gco_alloc adapter: our alloc sig (L,size,memcat,tag,?) vs vendored 3-arg call — wrap in exploit.mm or patch lmem.cpp
6. Wire rbx_userthread at runtime: *(void**)(*(uintptr_t*)(L+0x18)+0x668) inside init_exploit before lua_newthread
7. Then: GH repo (needs valid PAT) → CI build → sideload test → UNC

## Later
Dylib scaffold (LC_LOAD_DYLIB via insert_dylib/optool), GH Actions workflow unsigned IPA, state capture test, UNC functions, UI (Luau ScreenGui script or native overlay).

## Session 3 — vendored Luau repatched to 2.750.2046 ABI

- Reversed luaE_newthread (0x18C8D30) + stack_init + interpreter prologue +
  resume path + lua_getthreaddata (0x18B2C80): full lua_State map for THIS build
  (sizeof 0x88, field order differs from BOTH stock and the ref build).
- CommonHeader = {memcat, tt, marked} — patched lobject.h.
- lua_State + CallInfo rewritten in lstate.h; static_asserts updated in
  exploit.mm; Proto/Closure/LuaTable/TString asserts disabled pending RE.
- Allocator signatures adapted: rbx_gco_alloc now 4-arg (L,size,memcat,tag);
  all 12 luaM_newgco call sites pass their LUA_T* tag.
- rbx_userthread wired at runtime from global_State+0x668 (global=*(L+0x18)).
- extraspace/userdata @ lua_State+0x60 confirmed; caps @ +0x40 inferred.
- BytecodeEncoder identity fallback when kOpcodeT2==0.
- Makefile: added CodeGen to LUAU_BUILD_SUBDIRS (needed by Luau::compile).
- All VM .cpp sources pass clang++ -fsyntax-only on Windows.
- Remaining hard RE: Proto/LuaTable/Closure/TString layouts, opcode perm tables,
  capabilities offset — then CI build + sideload test.

## Session 3b — layouts from constructors (pushed b10faaa)

- Derived TString/LuaTable/Closure layouts from luaH_new/luaF_newL/Cclosure/
  pushcclosure disasm; patched lobject.h Closure (union@0x18, env@0x10,
  f@0x28, upvals@0x30 C / p@0x18 uprefs@0x20 L); c.debugname now TString*.
- Interpreter prologue: ci+8=Proto*, Proto.k@0x60 (vendored k@0x78 WRONG),
  ci->savedpc@0x20, dispatch@0x61E3950.
- KEY REALIZATION: exec path uses vendored luau_load+luau_execute (self-
  consistent, no opcode permutation needed) — but Roblox GC traverses our
  objects with ROBLOX layouts, so Proto/UpVal/Udata/Buffer layouts must match
  Roblox's or GC crashes. Proto RE is the critical remaining blocker.
- All VM sources still pass syntax check after Closure repatch.


## Session 4 — fake global_State architecture (pushed 3a3cc02)

MAJOR PIVOT: vendored VM no longer shares Roblox global_State at all.
- lua_State._rbxf08 (@0x08) = private global_State* (vglobal()); created via
  vendored lua_newstate(exec_alloc) at init; propagated to coroutines.
- ~130 'L->global->X' sites redirected to vglobal(L) — vendored strt, GC
  fields, callbacks, errorjmp, metatable caches are now private.
- L->global stays REAL Roblox global -> Roblox C closures (task.defer etc.)
  keep working.
- All executor allocations = calloc shims; objects never enter Roblox GC
  pages. Vendored GC dormant (checkGC/barriers no-op, RBX_GC_DISABLED
  early-returns, luaC_init marked=0). Bounded leak, acceptable.
- Consequence: NO LONGER NEED Proto/UpVal/Udata/Buffer layouts from Roblox —
  we never read Roblox-internal objects. Only LuaTable/TString/Closure/Proto
  of OUR OWN objects matter (vendored layouts, unchanged).

Remaining blockers:
- Opcode permutation: does Roblox renumber Luau opcodes? If yes, BytecodeEncoder
  needs T2 tables. Dispatch table @0x61e3000+0x950 can be dumped to compare
  handler order vs stock Luau.
- Capabilities offset inside extraspace (inferred +0x40).
- exploit.mm can't be syntax-checked on Windows (needs iOS SDK) — review
  manually before CI build.


## Session 5 — native-load architecture + CI pipeline (pushed f0fb49d, 2326d7f)

BREAKTHROUGH: scripts now load via ROBLOX's public luau_load (slide+0x18D2930,
standard 5-arg sig verified by disasm). Roblox parser builds native Proto/
Closure -> native interpreter runs them. Proto/LuaTable/TString RE no longer
needed. set_proto_capabilities disabled (proto->userdata offset unknown on
Roblox Protos; thread caps via extraspace remain).

vglobal() redesigned AGAIN: lua_State+0x08 is LIVE (interpreter writes it in
CALL path @0x18d76b4) -> per-thread pointer impossible. Now process-wide
rbx_vglobal_state published before lua_newthread (every luaM_* alloc resolves
vglobal; fallback L->global covers lua_newstate init window).

Closure layout CONFIRMED for 2.750.2046 (luaF_newLclosure @0x18BFF5C +
lua_pushcclosure @0x18B1294): size 0x30+nup*0x10, tt@1=7, nup@5, env@0x10,
p/debugname@0x18, f@0x28, upvals@0x30. Matches existing asserts.

CI: repo root IS project root (workflow paths fixed). Base release 'base'
created (id 498350751), Roblox.ipa (Delta, decrypted cryptid=0) uploading.
Workflow overwrites libgloop.dylib if present (no Mach-O patch needed) else
injects LC_LOAD_DYLIB. Slide = RobloxLib image (matched by name in dyld cb).

Runtime unknowns remaining: bytecode version byte compat, opcode permutation
(identity fallback active), capabilities offset in extraspace (+0x40 guess),
whether luau_load env=0 arg is correct for this build.

## Session 6 — startup crash and build delivery

- Crash report resolves to an older `libgloop.dylib` that writes `_G`/`shared`
  into the read-only Roblox globals table. Its `lua_setfield` ->
  `luaG_readonlyerror` stack matches that path. The tested dylib UUID is
  `92b53586-755b-3023-b94a-b4a2e1f910d5`; the checked-in source installs a
  writable proxy before globals registration.
- The crash report's RobloxLib UUID matches the workspace base binary, so the
  displayed app patch version alone does not indicate an ABI mismatch.
- Initialization is protected with Luau's raw protected-call boundary and is
  queued onto the main dispatch queue after memory scanning. `_G` points to the
  writable environment; `getrenv` exposes the original environment.
- Custom debug Proto readers and placeholder clone/hook/identity helpers are
  no longer exposed as if they were implemented. `HttpGet` is a real GET path;
  `request` handles common methods, headers, bodies, and timeouts.
- File paths are checked with directory-boundary and symlink resolution.
- GitHub Actions workflow is at the repository root, checks out the tracked
  LFS base IPA, verifies the RobloxLib UUID, and checks the dylib install name.
  `githubapikey.txt` is ignored by Git.

## Session 7 — LuaTable ABI fix + Roblox string interning (pushed 9647fa8)

- ROOT CAUSE of "task is nil": vendored LuaTable header was the REFERENCE
  build's layout. Re-derived OUR layout from luaH_new(0x18CDC58),
  luaH_getstr(0x18CDFB0), luaH_getnum(0x18CDEEC), luaV_gettable(0x18D5010),
  lua_setsafeenv(0x18B1CBC), lua_setreadonly(0x18CF1E4):
  nodemask8@3, lsizenode@4, safeenv@5, flags@6(bit1=readonly), tmcache@7,
  sizearray@8, lastfree@0xC, node@0x10, array@0x18, gclist@0x20, metatable@0x28.
  LuaNode=0x20 {val@0,key.value@0x10,extra@0x18,tt:4|next:28@0x1C} confirmed.
- luaH_get=0x18CE094, luaH_getstr=0x18CDFB0, luaH_getnum=0x18CDEEC,
  luaV_gettable=0x18D5010, lua_getfield~=0x18B1640, dummynode=0x4FA9200,
  notfound-node=0x4FA90C8, TString.hash@0x10 confirmed.
- luaS_newlstr=0x18C999C: vendored luaS_newlstr/luaS_buffinish now delegate
  to it (rbx_luaS_newlstr) so strings are Roblox-interned — pointer-equality
  and table keys work across the VM boundary.
- readonly is a bitfield (flags6 bit1); CodeGen offsetof sites use flags6.
- nthv6.ipa built via Actions run 52084115002 -> Q:\nthv6.ipa.

## Session 8 — nthv12 build (2026-12-27)

- v12 = commits 9ee0ef5 (rbx_load lua_pcall fix) + forward-decl fix for
  exec_run_step (clang error on macOS runner: used at line ~107, defined ~750).
- PAT in githubapikey.txt / user-supplied fine-grained PAT: REST API OK
  (contents/actions/release read+write via git/refs), but git smart-HTTP
  rejects it ("invalid credentials") for both ls-remote and push.
- Workaround: pushed commits via Git Data API (blobs -> trees -> commits ->
  PATCH git/refs/heads/main). Remote SHAs differ from local (API timestamps)
  but trees are IDENTICAL (remote main 39c8d24 tree == local HEAD tree
  657fc478). Local main (7b44b9c) and remote diverge in SHA only — a future
  credentialed `git push` will be non-fast-forward; reset or rebase then.
- First CI run 52111628466 failed on missing forward declaration; fixed and
  rebuilt. Run 52111967701 success -> artifact executor-ipa ->
  Q:\nthv12.ipa (151,047,306 bytes).

## Session 9 — nthv13 build (2026-12-27)

- Root cause of nthv12 crash: execute_script pushed a vendored C closure via
  lua_pushcclosurek -> luaS_new(debugname) -> vendored interner delegates to
  ROBLOX luaS_newlstr (0x18C99F8 strt bucket load) -> PAC/data fault. Bootstrap
  interns worked; execute-time intern did not.
- Fix: exec_run_step runs under luaD_rawrunprotected (errorjmp only, no
  CallInfo frame, no C closure). Pipeline: settop(0) -> ci==base_ci reset ->
  checkstack -> cached pcall TValue (luaA_pushobject) -> rbx_public_load
  ("=executor", env=0 -> L->gt proxy) -> vendored lua_pcall(L,1,MULTRET,0)
  which calls Roblox pcall -> native Proto execution.
- BUG A: g_bootstrap_done atomic; scanner skips scan/queue once set;
  init_exploit early-outs; dispatch re-checks.
- UNC: +getclipboard, HttpPost, getidentity/getthreadidentity/GetIdentity
  (return 8); per-function + total registration logging.
- PAT: githubapikey.txt token = 401 Bad credentials (STALE). Prompt PAT works
  for REST/Git Data API; git smart-HTTP still rejects fine-grained PAT.
  Pushed via Git Data API: remote main 91d2ebab.
- CI run 52127918943 success -> Q:\nthv13.IPA (151,052,444 bytes).
  On-device acceptance gates pending user test.

## Session 10 — signature-gate bypass via forged trailer (no __TEXT patch)

- nthv13/vm_protect(RX) restore fails kr=2 (KERN_PROTECTION_FAILURE) on iOS
  TXM/AMFI arm64e; executing patched __TEXT = CODESIGNING Invalid Page kill.
  ALL __TEXT patching removed: patch_bytecode_validator_check,
  verify_validator_code_pages, code_addr_is_executable, stop_exploit_scanner,
  g_validator_patch_attempted deleted; kValidator* offsets removed.
- ROOT CAUSE of load failures found by disassembling RobloxLib:
  public_load 0x18D2930 -> generic loader 0x18BE584 -> reader 0x18D2A34 ->
  validator 0x18D3490 -> gate 0x24A9AC4 (NOT the parser — an obfuscated
  signature verifier). Real undump = reader's own proto loop via 0x18D3788.
- verify_blob 0x24AA7FC runs 3 end-relative XOR checks on the blob:
    chk_-0x28 (0x24AAF64, size>=0x28): data[N-0x28+i]^data[N-0x20+i] ==
      {0x32,0xc4,0x6a,0x94}  -> returns 0 on match
    chk_-0x18 (0x24AAEE4, size>=0x18): data[N-0x4+i]^data[N-0x18+i] ==
      {0x32,0xc4,0x6a,X}     -> returns X (4th byte) on match else -1
    chk_-0x48 (0x24AAE64, size>=0x48): same vs N-0x48..N-0x45, flag868==1 path
  verify_blob returns 0 ONLY when chk_-0x28 passes AND sig checks == -1
  (w19 bit31 -> w19=0). Status 0 -> gate table maps to w20==0 -> load OK.
- BYPASS: append_signed_trailer() in exploit.mm appends 0x48 zero bytes to a
  copy of the blob in rbx_load and writes {0x32,0xc4,0x6a,0x94} at N-0x28.
  -0x18/-0x48 fields stay zero => sig checks return -1, -0x28 returns 0,
  verify_blob -> 0, gate -> success. Luau parser ignores trailing bytes
  (Roblox's own signed blobs carry trailers).
- sigptr_helper 0x24AA798 (only other verify_blob caller, from 0x23DD514)
  returns data+size-0x20 on status 0 — feeds a 0x10-byte hash/cache-key path,
  reads our zeroed trailer; not a hard gate.
- Flag bytes (all __DATA,__data, runtime FFvars): 0x64FB868 mode selector,
  0x64FB808, 0x64FB820 telemetry gate — left untouched.
- exec_run_step: added final lua_settop(L,0) before LUA_OK.
- On-device acceptance gates still pending: bootstrap on menu + in-game,
  print("ok") status=0, 488-byte GUI script green OK label.
- nthv17 built: pushed via Git Data API (commit 51eca5a), CI run 52148189423
  success -> Q:\nthv17.ipa (151,053,631 bytes) + local nthv17.ipa.

## Session 11 — nthv18 loader/globals fixes

- BUG1 (trailer crash): removed append_signed_trailer entirely. Disasm of
  reader 0x18D2A34 shows ctx.size is consumed ONLY by validator 0x18D3490;
  the proto parser walks an offset cursor through data with no size bound.
  Blob method 0x24A9D7C skips verify_blob completely when flag868 bit0==0 AND
  ctx.size<0x118 (returns small-blob code 1 before any end-relative tail
  check); gate table emulation maps code 1 -> w20=0 -> load OK. rbx_load now
  keeps the exact bytecode bytes, claims a fixed 0x48 (>= max tail offset,
  <0x118), pads the private wire copy to 0x48 when the real blob is smaller,
  and clears/restores flag868 bit0 (__DATA 0x64FB868, writable) around
  public_load via RAII with patch/restore logging. No trailer bytes, no
  inflated length.
- BUG2 (copied=1): globals copy switched rawgetfield -> getfield. Roblox
  globals resolve through the environment metatable __index, so raw lookup
  saw almost nothing. Proxy metatable __index still points at original_gt as
  fallback; log now notes fallback is active.
- offsets.h: added rbx::kSigFlag868 = 0x64FB868.

## Session 12 — nthv18b loader signature-gate bypass

- Crash forensics: added exec_install_crash_handler() (debuglog.mm) —
  sigaction SIGSEGV/SIGBUS/SIGILL/SIGABRT/SIGTRAP dumps pc/lr/sp/fault to
  executor_debug.log via async-safe write, then re-raises.
- rbx_load rewritten around the REAL gate chain (public_load 0x18D2930 ->
  generic loader 0x18BE584 -> reader 0x18D2A34 -> validator 0x18D3490 ->
  gate 0x24A9AC4 -> blob method 0x24A9D7C -> verify_blob 0x24AA7FC):
  * real_len < 0x118: EXACT len, unmodified buffer, flag868 bit0 cleared
    (small-blob exemption, no trailer, no padding).
  * real_len >= 0x118: forged 0x48 trailer on private copy, claim
    real+0x48. Parser is offset-driven and never sees a length.
- Trailer forge (append_signature_trailer): chk_-0x18 returns status 1
  (N-0x18..N-0x15={0x32,0xc4,0x6a,0x01}, N-4..N-1=0); trailer hash
  *(u32*)(N-8)^*(u32*)(N-0x18)=0x74171870 via N-8..N-5=0x757ddc42 LE.
  chk_-0x28 cannot match in this build (ldur s0 = 4 bytes -> high compare
  bytes always 0) and is bypassed anyway when verify status w19=1.
- New __DATA guards (all restore after load, old/new logged):
  flag808 (0x64FB808) forced 0 when ==1 — status-1 blobs pass only when
  flag808 != 1; verifymax (0x64FB7F0 s32) forced INT_MAX — blob method
  requires status <= threshold before trailer parse.
- Session-10 trailer was status-0 -> hash-whitelist path (0x24AAB38),
  likely why it failed; status-1 -> flag808 path skips the whitelist.

## Session 13 — nthv21: CallInfo field order fix (lapi asserts)

- On-device nthv21 log: pipeline + defer+load succeeded, then print("hi")
  emitted `[LUAU_ASSERT] idx <= L->ci->top - L->base` and
  `L->top < L->ci->top` inside exec_print_wrapper.
- ROOT CAUSE: Roblox native luaD_precall 0x18e0834 writes CallInfo
  base@0x00, proto@0x08, func@0x10, top@0x18. Our patched lstate.h had
  top@0x00 and base@0x18 (swapped). Vendored lapi api_check read base as
  top -> `ci->top - L->base == 0`. Fixed CallInfo struct order + static_asserts.
- Pushed with all current sources (exploit.mm, lstate.h, unc/debuglog/hook/
  main/offsets, NOTES/RE docs) as one Git Data API commit; built via Actions
  artifact executor-ipa; saved as nthv20.ipa and copied to Q:\nthv20.ipa.


## Session 14 - nthv22: part crash / https / small blob / loadstring

- Test results on nthv21 build (nthv20.ipa): Test A (PlayerGui lookup)
  and Test C (green Frame/TextLabel) render; Test B 20x20x20 Part at
  workspace crashes; request(https) fails `'https' scheme is not
  supported.`; loadstring("return 1+1")() loads padded 396B blob and then
  hangs.
- compile_script: removed threshold=280 source padding entirely. Exact
  compiled bytecode is passed to loader. Blobs <0x118 take 0x24A9D7C early
  return code 1, mapped to PASS by gate 0x24A9AC4 (codes 0/1/2/11 pass,
  3..10 fail). Larger blobs keep exact-first / trailer=1 retry.
- execute_script: non-yielding scripts now run synchronously through
  Roblox's own cached pcall on the main thread instead of task.defer on a
  scheduler temp thread (that temp context could build 2D UI but crashed
  when mutating Workspace Parts). defer remains for wait/yield scripts.
- HTTP: replaced httplib (plain HTTP only) with NSURLSession synchronous
  helper in unc.mm (ephemeral session, private delegate queue + semaphore,
  timeout, finishTasksAndInvalidate). Supports http/https for request,
  HttpGet, HttpPost; preserves StatusCode/ResponseCode/Body/StatusMessage/
  Success/Headers and nil+error conventions.
- loadstring/loadfile: removed duplicate apply_loaded_closure_caps call
  (rbx_load already applies once); small 67B blob now loads at exact size
  with trailer=0.
- Fixed stale gate comment in offsets.h/exploit.mm (0/1/2/11 pass, 3..10
  fail). Next build pushed as nthv22.ipa.
