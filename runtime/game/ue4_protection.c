/*===-- runtime/game/ue4_protection.c - Unreal Engine 4/5 runtime protection
 *
 * Provides integrity and anti-hook protection for Unreal Engine 4 and 5
 * (UE4/UE5) native binaries:
 *   Android : libUE4.so / libUnreal.so
 *   iOS     : UnrealGame (Mach-O executable)
 *   macOS   : GameName.app/Contents/MacOS/GameName
 *
 * Public API
 * ----------
 *   int  kagura_ue4_check_symbol_redirect(void);
 *   int  kagura_ue4_check_pak_integrity(const char *pak_path);
 *   void kagura_ue4_protect_function_table(void *vtable, size_t count);
 *   int  kagura_ue4_anti_memory_scan(void);
 *
 *===----------------------------------------------------------------------===*/

#include "../internal.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

/* ── Pak file format ─────────────────────────────────────────────────────── */

/*
 * UE4 .pak file magic: little-endian u32 at the end-of-central-directory
 * record.  UE4 paks end with the 4-byte magic 0x5A6F12E1.
 */
#define UE4_PAK_MAGIC UINT32_C(0x5A6F12E1)

/*
 * UE5 pak magic (introduced with UE 5.0).
 */
#define UE5_PAK_MAGIC UINT32_C(0x5A6F12E2)

/* =========================================================================
 * 1. kagura_ue4_check_symbol_redirect
 *
 * Uses kagura_engine_symbols_redirected() to verify that critical UE4/UE5 engine symbols resolve to
 * the same shared library image.  Hooking frameworks (Frida, Dobby) targeting
 * UE4 commonly intercept:
 *   FMemory::Malloc      — memory allocator (heap monitoring / cheats)
 *   UObject::ProcessEvent — Blueprints event dispatcher (mod loaders)
 *   GEngine              — global engine pointer (game state access)
 *
 * Returns 0 if all resolved symbols live in the same image (clean),
 * 1 if any of them is redirected to a different image.
 * ====================================================================== */

int kagura_ue4_check_symbol_redirect(void) {
    /*
     * UE4/UE5 exports these with C linkage in shipping builds when
     * WITH_ENGINE_EXPORT_SYMBOL is set, or as mangled C++ symbols otherwise.
     * We try both the common mangled forms and the C-linkage fallback names.
     */
    static const char *const SymbolNames[] = {
        /* Memory subsystem */
        "_ZN7FMemory6MallocEmi",          /* FMemory::Malloc (GCC/Clang) */
        "FMemory_Malloc",                  /* C-linkage export fallback   */
        /* Blueprint event dispatch */
        "_ZN7UObject12ProcessEventEP10UFunctionPv", /* UObject::ProcessEvent */
        /* Global engine pointer — exported as a plain pointer */
        "GEngine",
        NULL
    };

    /* Known UE4 hook / mod framework names in the image path */
    static const char *const HookImages[] = {
        "frida", "dobby", "substrate", "xposed",
        "UE4SS",          /* UE4 Script System — popular mod loader */
        "MirrorHook",     /* Mirror Hook for UE4 */
        "LuaMachine",     /* Lua scripting bridge */
        "UnrealCheats",
        NULL
    };
    return kagura_engine_symbols_redirected(SymbolNames, HookImages);
}

/* =========================================================================
 * 2. kagura_ue4_check_pak_integrity
 *
 * Opens a UE4/UE5 .pak file and validates:
 *   a) The file ends with the correct 4-byte magic (0x5A6F12E1 or 0x5A6F12E2).
 *   b) The 4-byte version field at offset -8 from EOF is in the known valid
 *      range [3, 11] (UE4.0 through UE5.3 pak format versions).
 *
 * Returns 0 if the pak appears intact, 1 if tampered or unreadable.
 * ====================================================================== */

int kagura_ue4_check_pak_integrity(const char *pak_path) {
    if (!pak_path) return 1;

    FILE *f = fopen(pak_path, "rb");
    if (!f) return 1;

    /* Seek to last 8 bytes: [version u32][magic u32] */
    if (fseek(f, -8, SEEK_END) != 0) { fclose(f); return 1; }

    uint8_t footer[8];
    if (fread(footer, 1, sizeof(footer), f) != sizeof(footer)) {
        fclose(f);
        return 1;
    }
    fclose(f);

    /* Parse magic (bytes 4–7) and version (bytes 0–3) as little-endian */
    uint32_t version, magic;
    memcpy(&version, footer,     sizeof(version));
    memcpy(&magic,   footer + 4, sizeof(magic));

    if (magic != UE4_PAK_MAGIC && magic != UE5_PAK_MAGIC)
        return 1;

    /* Valid pak format versions: 3 (UE4.0) through 11 (UE5.3) */
    if (version < 3u || version > 11u)
        return 1;

    return 0;
}

/* =========================================================================
 * 3. kagura_ue4_protect_function_table
 *
 * XOR-encodes an array of function pointers (typically a UObject vtable or
 * a native function dispatch table) with a runtime-derived 64-bit key.
 *
 * Key derivation mirrors kagura_il2cpp_protect_method_table():
 *   key = UE4_TABLE_SEED ^ (uintptr_t)vtable ^ (count * golden_ratio)
 *
 * This is idempotent: calling it twice on the same table restores pointers.
 * ====================================================================== */

#ifndef KAGURA_UE4_TABLE_SEED
#  define KAGURA_UE4_TABLE_SEED UINT64_C(0xC0FFEE1234567890)
#endif

void kagura_ue4_protect_function_table(void *vtable, size_t count) {
    uint64_t key = (uint64_t)(KAGURA_UE4_TABLE_SEED)
                   ^ (uint64_t)(uintptr_t)vtable
                   ^ (uint64_t)(count * UINT64_C(0x9E3779B97F4A7C15));
    kagura_engine_xor_table(vtable, count, key, UINT64_C(0x517CC1B727220A95));
}

/* =========================================================================
 * 4. kagura_ue4_anti_memory_scan
 *
 * Checks for known UE4 cheat / mod tools active in the process:
 *   Android/Linux: /proc/self/maps scan
 *   iOS/macOS    : loaded dylib scan via _dyld_get_image_name
 * ====================================================================== */

/*
 * UE4-specific mod loaders and memory editors.  These stay local rather than
 * joining the shared table in core/imagelist.c: they are only meaningful for
 * an Unreal title, and the generic frameworks they used to list alongside
 * ("frida-agent", "libsubstrate", "libdobby", ...) are in the shared table
 * already, so this check is now a strict superset of what it matched before.
 */
static const char *const kUE4CheatTools[] = {
    "UE4SS",
    "MirrorHook",
    "UnrealCheats",
    "libUEHook",
    "GameGuardian",
    "libGameGuardian",
    NULL
};

int kagura_ue4_anti_memory_scan(void) {
    return kagura_engine_tools_loaded(kUE4CheatTools);
}
