// This file is part of the Luau programming language and is licensed under MIT License; see LICENSE.txt for details
// This code is based on Lua 5.x implementation licensed under MIT License; see lua_LICENSE.txt for details
#pragma once

#include "lobject.h"
#include "ltm.h"

// registry
#define registry(L) (&vglobal(L)->registry)

// extra stack space to handle TM calls and some other extras
#define EXTRA_STACK 5

#define BASIC_CI_SIZE 8

#define BASIC_STACK_SIZE (2 * LUA_MINSTACK)

// clang-format off
typedef struct stringtable
{
    TString** hash;
    uint32_t nuse; // number of elements
    int size;
} stringtable;
// clang-format on

/*
** informations about a call
**
** the general Lua stack frame structure is as follows:
** - each function gets a stack frame, with function "registers" being stack slots on the frame
** - function arguments are associated with registers 0+
** - function locals and temporaries follow after; usually locals are a consecutive block per scope, and temporaries are allocated after this, but
*this is up to the compiler
**
** when function doesn't have varargs, the stack layout is as follows:
** ^ (func) ^^ [fixed args] [locals + temporaries]
** where ^ is the 'func' pointer in CallInfo struct, and ^^ is the 'base' pointer (which is what registers are relative to)
**
** when function *does* have varargs, the stack layout is more complex - the runtime has to copy the fixed arguments so that the 0+ addressing still
*works as follows:
** ^ (func) [fixed args] [varargs] ^^ [fixed args] [locals + temporaries]
**
** computing the sizes of these individual blocks works as follows:
** - the number of fixed args is always matching the `numparams` in a function's Proto object; runtime adds `nil` during the call execution as
*necessary
** - the number of variadic args can be computed by evaluating (ci->base - ci->func - 1 - numparams)
**
** the CallInfo structures are allocated as an array, with each subsequent call being *appended* to this array (so if f calls g, CallInfo for g
*immediately follows CallInfo for f)
** the `nresults` field in CallInfo is set by the caller to tell the function how many arguments the caller is expecting on the stack after the
*function returns
** the `flags` field in CallInfo contains internal execution flags that are important for pcall/etc, see LUA_CALLINFO_*
*/
// clang-format off
// PATCHED to Roblox ABI (sizeof 0x30). Verified via luaD_precall 0x18e0834:
// stp base, proto, [ci] (base@0x00, proto@0x08); stp func, top, [ci+0x10]
// (func@0x10, top@0x18); savedpc@0x20, nresults@0x28, flags@0x2C.
// NOTE: base/top were previously SWAPPED (top@0x00, base@0x18), which made
// vendored lapi asserts (index2addr/api_incr_top) fail inside Roblox-created
// native C-call frames (output hooks invoked by the deferred script).
typedef struct CallInfo
{
    StkId base;                 // 0x00 base for this function CONFIRMED (luaD_precall)
    void* _rbxproto;            // 0x08 Proto*/Closure* cache — deref'd +0x60 in interpreter [inferred]
    StkId func;                 // 0x10 function index in the stack CONFIRMED
    StkId top;                  // 0x18 top for this function CONFIRMED (luaD_precall, interpreter limit)
    const Instruction* savedpc; // 0x20  CONFIRMED (read by the interpreter as the pc)
    int nresults;               // 0x28 relocated from stock 0x08 [inferred]
    unsigned int flags;         // 0x2C CONFIRMED call frame flags, see LUA_CALLINFO_*
} CallInfo;                     // sizeof == 0x30 CONFIRMED (ci walk steps -0x30)
// clang-format on

#define LUA_CALLINFO_RETURN (1 << 0) // should the interpreter return after returning from this callinfo? first frame must have this set
#define LUA_CALLINFO_HANDLE (1 << 1) // should the error thrown during execution get handled by continuation from this callinfo? func must be C
#define LUA_CALLINFO_NATIVE (1 << 2) // should this function be executed using execution callback for native code

#define curr_func(L) (clvalue(L->ci->func))
#define ci_func(ci) (clvalue((ci)->func))
#define f_isLua(ci) (!ci_func(ci)->isC)
#define isLua(ci) (ttisfunction((ci)->func) && f_isLua(ci))

struct GCStats
{
    // data for proportional-integral controller of heap trigger value
    int32_t triggerterms[32] = {0};
    uint32_t triggertermpos = 0;
    int32_t triggerintegral = 0;

    size_t atomicstarttotalsizebytes = 0;
    size_t endtotalsizebytes = 0;
    size_t heapgoalsizebytes = 0;

    double starttimestamp = 0;
    double atomicstarttimestamp = 0;
    double endtimestamp = 0;
};

#ifdef LUAI_GCMETRICS
struct GCCycleMetrics
{
    size_t starttotalsizebytes = 0;
    size_t heaptriggersizebytes = 0;

    double pausetime = 0.0; // time from end of the last cycle to the start of a new one

    double starttimestamp = 0.0;
    double endtimestamp = 0.0;

    double marktime = 0.0;
    double markassisttime = 0.0;
    double markmaxexplicittime = 0.0;
    size_t markexplicitsteps = 0;
    size_t markwork = 0;

    double atomicstarttimestamp = 0.0;
    size_t atomicstarttotalsizebytes = 0;
    double atomictime = 0.0;

    // specific atomic stage parts
    double atomictimeupval = 0.0;
    double atomictimeweak = 0.0;
    double atomictimegray = 0.0;
    double atomictimeclear = 0.0;

    double sweeptime = 0.0;
    double sweepassisttime = 0.0;
    double sweepmaxexplicittime = 0.0;
    size_t sweepexplicitsteps = 0;
    size_t sweepwork = 0;

    size_t assistwork = 0;
    size_t explicitwork = 0;

    size_t propagatework = 0;
    size_t propagateagainwork = 0;

    size_t endtotalsizebytes = 0;
};

struct GCMetrics
{
    double stepexplicittimeacc = 0.0;
    double stepassisttimeacc = 0.0;

    // when cycle is completed, last cycle values are updated
    uint64_t completedcycles = 0;

    GCCycleMetrics lastcycle;
    GCCycleMetrics currcycle;
};
#endif

// Callbacks that can be used to to redirect code execution from Luau bytecode VM to a custom implementation (AoT/JiT/sandboxing/...)
struct lua_ExecutionCallbacks
{
    void* context;
    void (*close)(lua_State* L);                 // called when global VM state is closed
    void (*destroy)(lua_State* L, Proto* proto); // called when function is destroyed
    int (*enter)(lua_State* L, Proto* proto);    // called when function is about to start/resume (when execdata is present), return 0 to exit VM
    void (*disable)(lua_State* L, Proto* proto); // called when function has to be switched from native to bytecode in the debugger
    size_t (*getmemorysize)(lua_State* L, Proto* proto); // called to request the size of memory associated with native part of the Proto
    uint8_t (*gettypemapping)(lua_State* L, const char* str, size_t len); // called to get the userdata type index
};

/*
** `global state', shared by all threads of this state
*/
// clang-format off
typedef struct global_State
{
    stringtable strt; // hash table for strings

    lua_Alloc frealloc;   // function to reallocate memory
    void* ud;             // auxiliary data to `frealloc'

    uint8_t currentwhite;
    uint8_t gcstate; // state of garbage collector

    GCObject* gray;      // list of gray objects
    GCObject* grayagain; // list of objects to be traversed atomically
    GCObject* weak;      // list of weak tables (to be cleared)

    size_t GCthreshold;                       // when totalbytes > GCthreshold, run GC step
    size_t totalbytes;                        // number of bytes currently allocated

    int gcgoal;                               // see LUAI_GCGOAL
    int gcstepmul;                            // see LUAI_GCSTEPMUL
    int gcstepsize;                           // see LUAI_GCSTEPSIZE

    struct lua_Page* freepages[LUA_SIZECLASSES]; // free page linked list for each size class for non-collectable objects
    struct lua_Page* freegcopages[LUA_SIZECLASSES]; // free page linked list for each size class for collectable objects
    struct lua_Page* allpages; // page linked list with all pages for all non-collectable object classes (available with LUAU_ASSERTENABLED)
    struct lua_Page* allgcopages; // page linked list with all pages for all collectable object classes
    struct lua_Page* sweepgcopage; // position of the sweep in `allgcopages'

    size_t memcatbytes[LUA_MEMORY_CATEGORIES]; // total amount of memory used by each memory category

    struct lua_State* mainthread;
    UpVal uvhead; // head of double-linked list of all open upvalues
    struct LuaTable* mt[LUA_T_COUNT]; // metatables for basic types
    TString* ttname[LUA_T_COUNT]; // names for basic types
    TString* tmname[TM_N]; // array with tag-method names

    TValue pseudotemp; // storage for temporary values used in pseudo2addr

    TValue registry; // registry table, used by lua_ref and LUA_REGISTRYINDEX
    int registryfree; // next free slot in registry

    struct lua_jmpbuf* errorjmp; // jump buffer data for longjmp-style error handling

    uint64_t rngstate; // PCG random number generator state
    uint64_t ptrenckey[4]; // pointer encoding key for display

    lua_Callbacks cb;

    lua_ExecutionCallbacks ecb;

    void (*udatagc[LUA_UTAG_LIMIT])(lua_State*, void*); // for each userdata tag, a gc callback to be called immediately before freeing memory
    LuaTable* udatamt[LUA_UTAG_LIMIT]; // metatables for tagged userdata

    TString* lightuserdataname[LUA_LUTAG_LIMIT]; // names for tagged lightuserdata

    GCStats gcstats;

#ifdef LUAI_GCMETRICS
    GCMetrics gcmetrics;
#endif
} global_State;
// clang-format on

/*
** `per thread' state
*/
// clang-format off
// PATCHED to RobloxLib 2.750.2046 ABI. sizeof == 0x88, derived from
// luaE_newthread (0x18C8D30) + stack_init (0x18C8DC8) + interpreter (0x18D71F8)
// + resume path (0x18BF0D4) + lua_getthreaddata (0x18B2C80). See ../ABI_2750.md.
struct lua_State
{
    uint8_t memcat;             // 0x00 inherits parent's activememcat
    uint8_t tt;                 // 0x01 GCObject tag (9 = thread)
    uint8_t marked;             // 0x02
    uint8_t status;             // 0x03
    uint8_t singlestep;         // 0x04 [inferred]
    uint8_t isactive;           // 0x05 set on resume
    uint8_t activememcat;       // 0x06
    uint8_t _rbxpad07;          // 0x07

    void* _rbxf08;              // 0x08-0x0F live Roblox interpreter field (namecall/execdata) — do not use
    GCObject* gclist;           // 0x10 GC link (barrier arg = L+0x10) [medium]
    global_State* global;       // 0x18 CONFIRMED (luaE_newthread, cb@global+0x668)
    StkId base;                 // 0x20 CONFIRMED (index2addr, interpreter)
    StkId stack_last;           // 0x28 CONFIRMED (growstack check)
    CallInfo* ci;               // 0x30 CONFIRMED
    StkId top;                  // 0x38 CONFIRMED
    StkId stack;                // 0x40 CONFIRMED (stack_init alloc)
    CallInfo* end_ci;           // 0x48 CONFIRMED
    CallInfo* base_ci;          // 0x50 CONFIRMED (ci==base_ci => not started)
    TString* namecall;          // 0x58 [inferred — was 0x70? see ABI notes]
    void* userdata;             // 0x60 CONFIRMED extraspace; capabilities @ +0x40
    LuaTable* gt;               // 0x68 CONFIRMED
    UpVal* openupval;           // 0x70 [medium-high — interpreter reads [L+0x70], [x+8]=StkId]
    unsigned short nCcalls;     // 0x78 CONFIRMED (incremented in call path)
    unsigned short baseCcalls;  // 0x7A
    int cachedslot;             // 0x7C CONFIRMED-ish (hot int field in interpreter)
    int stacksize;              // 0x80 CONFIRMED (=0x2D)
    int size_ci;                // 0x84 CONFIRMED (=8)
};                              // sizeof == 0x88

// Roblox-facing global_State* stays in ->global (@0x18, required by Roblox C
// closures). All vendored-VM internals (strt, GC fields, callbacks, errorjmp,
// metatable caches) use ONE process-wide PRIVATE global_State owned by the
// exploit (created via lua_newstate() at init). lua_State+0x08 is LIVE on
// Roblox threads (interpreter writes it during CALL paths), so it cannot hold
// the pointer — vglobal() ignores L entirely. The Luau scheduler is
// single-threaded, so sharing strt/errorjmp scratch space is safe.
// Fallback to L->global covers the window inside lua_newstate() before the
// private global is published.
extern global_State* rbx_vglobal_state;
static inline global_State* vglobal(lua_State* L)
{
    return rbx_vglobal_state ? rbx_vglobal_state : (global_State*)L->global;
}
// clang-format on

/*
** Union of all collectible objects
*/
union GCObject
{
    GCheader gch;
    struct TString ts;
    struct Udata u;
    struct Closure cl;
    struct LuaTable h;
    struct Proto p;
    struct UpVal uv;
    struct lua_State th; // thread
    struct LuauBuffer buf;
};

// macros to convert a GCObject into a specific value
#define gco2ts(o) check_exp((o)->gch.tt == LUA_TSTRING, &((o)->ts))
#define gco2u(o) check_exp((o)->gch.tt == LUA_TUSERDATA, &((o)->u))
#define gco2cl(o) check_exp((o)->gch.tt == LUA_TFUNCTION, &((o)->cl))
#define gco2h(o) check_exp((o)->gch.tt == LUA_TTABLE, &((o)->h))
#define gco2p(o) check_exp((o)->gch.tt == LUA_TPROTO, &((o)->p))
#define gco2uv(o) check_exp((o)->gch.tt == LUA_TUPVAL, &((o)->uv))
#define gco2th(o) check_exp((o)->gch.tt == LUA_TTHREAD, &((o)->th))
#define gco2buf(o) check_exp((o)->gch.tt == LUA_TBUFFER, &((o)->buf))

// macro to convert any Lua object into a GCObject
#define obj2gco(v) check_exp(iscollectable(v), cast_to(GCObject*, (v) + 0))

LUAI_FUNC lua_State* luaE_newthread(lua_State* L);
LUAI_FUNC void luaE_freethread(lua_State* L, lua_State* L1, struct lua_Page* page);
