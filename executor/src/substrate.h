#pragma once
// Minimal Substrate-compatible hooking for arm64 (sideloaded, no jailbreak).
// Only safe for targets whose first 4 instructions contain no PC-relative ops
// (verified for our hook targets; MSHookFunction returns false otherwise).
#include <stdbool.h>
#include <stdint.h>

bool MSHookFunction(void *symbol, void *replace, void **result);
