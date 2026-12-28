#pragma once
#include <cstdint>
#include <cstddef>

namespace rbx {
    // RobloxLib 2.750.2046 vmaddrs (imagebase 0). See ../ABI_2750.md
    constexpr uintptr_t kLuauLoad    = 0x18D2A34; // internal load (L, ctx) — capture hook
    constexpr uintptr_t kPublicLoad  = 0x18D2930; // public luau_load (L,name,data,size,env)
    constexpr uintptr_t kLuaNewthread= 0x18AF96C;
    constexpr uintptr_t kLuaSNewlstr  = 0x18C999C; // (L,str,len)->TString*, interns into Roblox strt
    constexpr uintptr_t kGcoAlloc    = 0x18C62C8; // (L,size,memcat,tag,?) paged GC alloc
    constexpr uintptr_t kRawAlloc    = 0x18C5FD4; // (L,size) paged raw alloc

    // Roblox C API (lapi) — used to build the globals proxy inside Roblox's
    // own GC/allocator instead of the vendored calloc shim.
    constexpr uintptr_t kLuaGetfield     = 0x18B1640; // int (L, idx, k)  -> luaV_gettable
    constexpr uintptr_t kLuaRawgetfield  = 0x18B1764; // int (L, idx, k)  -> luaH_getstr raw
    constexpr uintptr_t kLuaSetfield     = 0x18B2010; // void (L, idx, k) -> luaV_settable
    constexpr uintptr_t kLuaCreatetable  = 0x18B1B1C; // void (L, narr, nrec) -> luaH_new
    constexpr uintptr_t kLuaSetmetatable = 0x18B2498; // int  (L, objindex)

    // Bytecode signature gate: public_load -> 0x18D3490 -> 0x24A9AC4 maps
    // blob-method 0x24A9D7C codes 0,1,2 -> FAIL and 3..10 -> PASS.
    // Exact-length first: compiled bytecode itself with claimed_len ==
    // real_len == wire_len and NO appended trailer/padding. On status=1
    // ("bytecode corrupted") rbx_load retries with the forged 0x48-byte
    // signature trailer appended (threshold-dependent, retry-only).
    // blobs < 0x118 return gate code 1 (FAIL) when flag868 bit0 is clear, so
    // compile_script pads the SOURCE and recompiles until bytecode >= 0x118.
    // We clear flag868 bit0, force flag808=0, force sigverifymax=INT_MAX and
    // preserve the signature-verify bypass; verify_blob's negative status on
    // ordinary bytecode tail maps to gate code 3 (PASS). __TEXT is never patched.
    constexpr uintptr_t kSigFlag868 = 0x64FB868; // __DATA FFvar mode selector
    constexpr uintptr_t kSigFlag808 = 0x64FB808; // __DATA FFvar auth-check mode
    constexpr uintptr_t kSigVerifyMax = 0x64FB7F0; // __DATA s32 max verify status (cmp w0,[x]; b.le)
    constexpr size_t kSigMinBypassSize = 0x118;    // blob-method small-blob threshold
    constexpr size_t kSigHashThreshold = 0x218;    // legacy: clamp(flag7c0=0x200,0x100,0x400)+0x18

    // Capability/identity context for Roblox's Proto/thread security checks.
    // 0x241288C(L) reads the active L-closure's Roblox-native Proto+0x28 and,
    // when null, falls back to this __DATA/BSS slot, then treats the first
    // qword there as a capability mask (0x24128E4 / 0x2412A10). A zero slot
    // masks every thread capability down to zero, causing Instance.new to
    // report missing CreateInstances and GetService("Players") to fail. It is
    // writable data (never __TEXT) and is initialized all-ones during bootstrap;
    // loaded executor Proto trees also get their caps ptr redirected to the
    // process-resident g_all_caps_mask via apply_loaded_closure_caps().
    constexpr uintptr_t kCapsFallback = 0x67A11B8; // BSS caps-mask fallback slot
    constexpr uintptr_t kProtoCapsPtr = 0x28;      // Roblox-native Proto capability pointer
    constexpr uintptr_t kProtoChildren = 0x90;     // Roblox-native Proto child array
    constexpr uintptr_t kProtoSizeP = 0x9C;        // Roblox-native Proto child count (s32)

    // userthread cb is NOT a fixed addr — read from global_State+0x668 at runtime
    // (global = *(void**)(L + 0x18))
    constexpr uintptr_t kUserthreadCb = 0x668; // global_State offset of cb

    // Opcode permutation tables CONFIRMED in RobloxLib 2.750.x (see ABI_2750.md)
    constexpr uintptr_t kOpcodeT1    = 0x4FA9240; // wire byte -> VM-internal opcode (loader rewrites code in place)
    constexpr uintptr_t kOpcodeT2    = 0x4FA9340; // VM-internal opcode -> stock LuauOpcode (checked by getOpLength)

    // lua_State offsets for THIS build (see ABI_2750.md)
    constexpr uintptr_t kLGlobal     = 0x18;
    constexpr uintptr_t kLTop        = 0x38;
    constexpr uintptr_t kLBase       = 0x20;
    constexpr uintptr_t kLStack      = 0x40;
    constexpr uintptr_t kLCi         = 0x30;
    constexpr uintptr_t kLBaseCi     = 0x50;
    constexpr uintptr_t kLGt         = 0x68;
    constexpr uintptr_t kLUserdata   = 0x60; // extraspace ptr CONFIRMED (lua_getthreaddata)
    constexpr uintptr_t kLStackLast  = 0x28;
    constexpr uintptr_t kLEndCi      = 0x48;

    // extraspace (176-byte userdata) — confirmed via 0x241288C/0x2412918
    constexpr uintptr_t kCapabilities  = 0x40; // thread cap mask (masked by caps ptr)
    constexpr uintptr_t kFacetHolder   = 0x18; // facet holder (task.defer asserts on its +0x28)
    constexpr uintptr_t kSecurityA     = 0x48; // context/security field A
    constexpr uintptr_t kSecurityB     = 0x50; // refcounted context/security ptr B
    constexpr uintptr_t kSecurityRefc  = 0x10; // refcount offset inside *kSecurityB
    constexpr uintptr_t kAuroraFlag    = 0xA1;
}
