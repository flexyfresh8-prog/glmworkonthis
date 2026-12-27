#include <substrate.h>
#include <mach/mach.h>
#include <libkern/OSCacheControl.h>
#include <string.h>
#include <stdio.h>

// arm64 inline hook: overwrite first 16 bytes with
//   ldr x16, #8 ; br x16 ; .quad replace
// trampoline = copy of originals + jump back to target+16

static bool insn_is_pcrel(uint32_t w) {
    // adrp/adr: bits 28-24 == 0x10 pattern handled below; b/bl: 0x14/0x94 top byte
    uint32_t op = w >> 24;
    if ((w & 0x9F000000) == 0x90000000) return true;  // adrp
    if ((w & 0x9F000000) == 0x10000000) return true;  // adr
    if ((w & 0xFC000000) == 0x14000000) return true;  // b/bl
    if ((w & 0xFF000010) == 0x54000000) return true;  // b.cond
    if ((w & 0x7E000000) == 0x34000000) return true;  // cbz/cbnz/tbz/tbnz
    if ((w & 0x3B000000) == 0x18000000) return true;  // ldr/str literal
    (void)op;
    return false;
}

static void *trampoline_alloc(size_t size) {
    void *p = nullptr;
    if (vm_allocate(mach_task_self(), (vm_address_t *)&p, size, VM_FLAGS_ANYWHERE) != KERN_SUCCESS)
        return nullptr;
    // Allocate RW only; we flip to RX after writing the trampoline.  iOS rejects
    // non-JIT rwx pages with CODESIGNING Invalid Page.
    if (vm_protect(mach_task_self(), (vm_address_t)p, size, false, VM_PROT_READ | VM_PROT_WRITE) != KERN_SUCCESS) {
        vm_deallocate(mach_task_self(), (vm_address_t)p, size);
        return nullptr;
    }
    return p;
}

bool MSHookFunction(void *symbol, void *replace, void **result) {
    uint32_t *target = (uint32_t *)symbol;
    for (int i = 0; i < 4; i++)
        if (insn_is_pcrel(target[i])) {
            fprintf(stderr, "executor | hook: PC-relative insn at +%d, refusing\n", i * 4);
            return false;
        }

    uint8_t *tramp = (uint8_t *)trampoline_alloc(0x1000);
    if (!tramp) return false;

    memcpy(tramp, target, 16);
    // jump back: ldr x16,#8; br x16; .quad target+16
    uint32_t *t = (uint32_t *)(tramp + 16);
    t[0] = 0x58000050;                    // ldr x16, #8
    t[1] = 0xD61F0200;                    // br x16
    *(uint64_t *)(t + 2) = (uint64_t)target + 16;

    if (result) *result = tramp;

    // patch target: make page RW, write, restore to R-X (never leave rwx/rw-)
    uint32_t patch[4] = {0x58000050, 0xD61F0200, 0, 0};
    *(uint64_t *)&patch[2] = (uint64_t)replace;
    vm_address_t page = (vm_address_t)target & ~(vm_address_t)0x3FFF;
    if (vm_protect(mach_task_self(), page, 0x4000, false, VM_PROT_READ | VM_PROT_WRITE) != KERN_SUCCESS) {
        fprintf(stderr, "executor | hook: vm_protect RW failed at %p\n", target);
        return false;
    }
    memcpy(target, patch, 16);
    if (vm_protect(mach_task_self(), page, 0x4000, false, VM_PROT_READ | VM_PROT_EXECUTE) != KERN_SUCCESS) {
        fprintf(stderr, "executor | hook: vm_protect RX restore failed at %p\n", target);
        return false;
    }
    // Flush the trampoline to RX as well (it was allocated RW).
    vm_address_t tramp_page = (vm_address_t)tramp & ~(vm_address_t)0x3FFF;
    vm_protect(mach_task_self(), tramp_page, 0x4000, false, VM_PROT_READ | VM_PROT_EXECUTE);
    sys_icache_invalidate(target, 16);
    return true;
}
