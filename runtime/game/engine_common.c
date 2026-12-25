/*===-- runtime/game/engine_common.c - Checks shared by game engines ------===
 *
 * The IL2CPP and Unreal protections run the same three checks over different
 * tables: whether the engine's exported symbols were redirected, whether a
 * mod loader or memory editor is loaded, and XOR-encoding of a live
 * function-pointer table.  il2cpp_protection.c and ue4_protection.c supply the
 * symbol names, tool names and key derivation; the mechanism lives here.
 *
 *===----------------------------------------------------------------------===*/

#include "../internal.h"

#include <dlfcn.h>
#include <stdint.h>
#include <string.h>

/*
 * Distance between a symbol and the nearest one dladdr() knows about.  More
 * than a reasonable trampoline size (32 bytes) on ARM64 or x86-64 is taken as
 * an inline hook.
 */
#define MAX_SYMBOL_DELTA 32u

int kagura_engine_symbols_redirected(const char *const *symbols,
                                     const char *const *hook_images) {
    const char *reference_image = NULL;

    for (int i = 0; symbols[i] != NULL; ++i) {
        void *sym = dlsym(RTLD_DEFAULT, symbols[i]);
        /*
         * Symbol not found: this is not a binary of that engine, it is
         * stripped, or the library has not been loaded yet.  Treat as clean to
         * avoid false positives on unrelated targets.
         */
        if (!sym)
            continue;

        Dl_info info;
        if (!dladdr(sym, &info) || !info.dli_fname)
            return 1; /* dladdr failed - this is suspicious */

        /*
         * Two engine symbols that resolve to different images mean one of them
         * has been redirected to an injected library.
         */
        if (!reference_image)
            reference_image = info.dli_fname;
        else if (strcmp(reference_image, info.dli_fname) != 0)
            return 1;

        for (int j = 0; hook_images[j] != NULL; ++j)
            if (strstr(info.dli_fname, hook_images[j]))
                return 1;

        if (info.dli_saddr) {
            uintptr_t addr  = (uintptr_t)sym;
            uintptr_t saddr = (uintptr_t)info.dli_saddr;
            uintptr_t delta = addr > saddr ? addr - saddr : saddr - addr;
            if (delta > MAX_SYMBOL_DELTA)
                return 1;
        }
    }
    return 0;
}

int kagura_engine_tools_loaded(const char *const *tools) {
    /* Shared injection frameworks: dyld on Apple, dl_iterate_phdr plus
     * /proc/self/maps on Linux/Android. */
    if (kagura_image_list_contains(kagura_suspicious_image_patterns()))
        return 1;

    /* Engine-specific tooling. */
    return kagura_image_list_contains(tools) || kagura_maps_contain(tools);
}

/*
 * 64-bit left rotate that is defined for a zero rotate count.
 *
 * The obvious spelling, `(v << s) | (v >> (64 - s))`, is undefined behaviour
 * when s == 0: the right operand becomes 64, and C11 6.5.7p3 makes a shift by
 * the operand's width undefined.  That is not a theoretical concern here - the
 * caller derives s from `count & 0x3F`, and a table whose entry count is a
 * multiple of 64 is the common case, so s == 0 happens routinely.  Whatever
 * the compiler decides to emit for the undefined shift changes the key, and
 * because the table protection is a self-inverse XOR the mismatch silently
 * corrupts a live function-pointer table on the way back out.
 */
static uint64_t rotl64(uint64_t v, unsigned s) {
    return (v << s) | (v >> ((64u - s) & 63u));
}

void kagura_engine_xor_table(void *table, size_t count, uint64_t key,
                             uint64_t index_mul) {
    if (!table || count == 0)
        return;

    uintptr_t *entries = (uintptr_t *)table;

    /*
     * Rotate key by the lower 6 bits of the count to further diversify keys
     * across tables of different sizes that happen to share the same address
     * (e.g., after dlclose/dlopen recycling).
     */
    key = rotl64(key, (unsigned)(count & 0x3Fu));

    /*
     * Mix index into the key so that adjacent entries are encoded with
     * different values, preventing pattern-based recovery of the table.
     */
    for (size_t i = 0; i < count; ++i)
        entries[i] ^= (uintptr_t)(key ^ ((uint64_t)i * index_mul));
}
