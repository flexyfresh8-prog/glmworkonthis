#pragma once
#include <cstdint>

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

    // Bytecode signature gate: public_load -> 0x18D3490 -> 0x24A9AC4 verifies
    // end-relative XOR trailer magic. __TEXT is NEVER patched. The reader
    // (0x18D2A34) only uses ctx.size for the validator; parsing is driven by
    // the offset cursor. Blobs < 0x118 take the small-blob exemption (exact
    // len, flag868 bit0 clear). Blobs >= 0x118 get a forged 0x48-byte trailer
    // on a private copy (chk_-0x18 status 1 + trailer hash 0x74171870) with
    // flag808 forced 0 and the verify-status threshold forced high.
    constexpr uintptr_t kSigFlag868 = 0x64FB868; // __DATA FFvar mode selector
    constexpr uintptr_t kSigFlag808 = 0x64FB808; // __DATA FFvar auth-check mode
    constexpr uintptr_t kSigVerifyMax = 0x64FB7F0; // __DATA s32 max verify status (cmp w0,[x]; b.le)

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

    // extraspace (capabilities) — TODO for this build
    constexpr uintptr_t kCapabilities  = 0x40;
    constexpr uintptr_t kAuroraFlag    = 0xA1;
}
