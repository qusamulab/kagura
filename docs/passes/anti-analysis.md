# Anti-Analysis

Source: `lib/Transforms/AntiAnalysis/`

| Flag | Pass | Effect |
|:-----|:-----|:-------|
| `-kagura-anti-debug` | AntiDebug | ptrace, Frida port, `/proc/maps`, hook, breakpoint, emulator checks (iOS/Android); IsDebuggerPresent, NtQueryInformationProcess, PEB heap flags (Windows); skipped on Wasm |
| `-kagura-tamper` | AntiTamper | Function-entry heuristics and platform-specific jailbreak/root checks at startup |
| `-kagura-pac` | PointerAuth | Software CFI via XOR-tagged function pointer globals |
| `-kagura-sv` | SymbolVisibility | Sets non-public symbols to hidden; strips from dynamic symtab |
| `-kagura-honey` | HoneyValue | Injects decoy secret globals and fake security-stub functions |
| `-kagura-bbcheck` | BasicBlockChecksum | Emits a `kagura_bb_check(block_id, expected)` call site in selected non-entry blocks, branching to the tamper hook on a zero return. **Scaffolding only** — see below |
| `-kagura-telemetry` | Telemetry | Inserts `kagura_telemetry_event(id)` probes at function entry for cheat detection. `id` is the FNV-1a-32 of the function name; the shipped implementation is a weak no-op you override |
| `-kagura-custom-guard` | CustomGuard | Injects `void guard(const char *fn_name)` calls into selected functions so you can attach your own protection. Symbol, placement and an extra name filter are configurable; the default `kagura_user_guard` is a weak no-op you override |

Most anti-analysis passes call into `libkagura_runtime.a` at run time — see
[Runtime Library](../runtime.md) for the symbol matrix and the list of directly
callable checks.

## `-kagura-custom-guard` — bring your own protection {#custom-guard}

The custom-guard pass is an extension point. It inserts a call to a guard
function you supply at the entry and/or every return of the functions Kagura
would protect, and otherwise stays out of the way: what the guard *does* — an
integrity check, a soft response, telemetry, an `abort()` — is entirely your
code. It generalises the weak-symbol hooks (`kagura_bb_check`,
`kagura_telemetry_event`) into a single configurable mechanism.

```c
// Default symbol; override it by defining a strong symbol of the same name,
// or name your own with -kagura-guard-symbol.
void kagura_user_guard(const char *fn_name) {
    if (!my_integrity_ok(fn_name))
        kagura_on_tamper_detected();   // reuse Kagura's response hook
}
```

Configure it on the command line or in the policy file's `guard` object:

```json
{
  "passes": { "custom_guard": true },
  "guard": {
    "symbol": "my_app_guard",
    "inject": "entry",
    "match":  ["payment::*", "license_*"]
  }
}
```

| Setting | CLI flag | Meaning |
|:--------|:---------|:--------|
| `symbol` | `-kagura-guard-symbol` | Guard function to call. Default `kagura_user_guard` (weak no-op). A custom name you do not define is an unresolved symbol at link time. |
| `inject` | `-kagura-guard-inject` | `entry` (default), `return` (before every return) or `both`. |
| `match`  | `-kagura-guard-match`  | Optional `*`-suffix glob list narrowing the targets *within* the functions `shouldObfuscate()` already selects. Empty means all of them. |

Selection still honours `-kagura-protect` / `-kagura-deny` / `-kagura-allow`
and the `kagura_guard` / `kagura_noguard` annotations. The enable is
`"passes": { "custom_guard": true }` like any other pass; the `guard` object
only tunes it and does nothing on its own. **Linking successfully is not proof
the guard runs** — the default implementation does nothing on purpose.

The name string passed to the guard is a per-function private constant with a
`kagura_` prefix, so later passes and the symbol map leave it alone. Verify the
guard reached the functions you meant with the [coverage
gate](../configuration.md#require-coverage-in-ci).

## `-kagura-bbcheck` detects nothing as shipped

`runtime/core/bb_check.c` defines `kagura_bb_check` as a **weak,
always-passing stub** — it ignores both arguments and returns "intact". Every
branch the pass inserts is therefore taken the safe way, on every run. The flag
costs code size and adds no anti-patching capability by itself.

That is deliberate rather than unfinished, because the data the pass hands over
cannot be verified at run time:

- `expected` is FNV-1a over the **LLVM IR opcodes** of the block, computed
  before instruction selection. IR opcodes do not exist in the emitted binary,
  so there is nothing at run time to recompute the hash from.
- `block_id` is a per-function counter that restarts at 1 in each function, so
  it is not a unique key and collides across functions.

Faking a check here — hashing an arbitrary memory range and calling it
verification — would be strictly worse than the stub: it would look like
protection while providing none and adding false positives.

Overriding the weak symbol is possible, but a correct override needs a trusted
table keyed by something stable, which means the pass first has to emit
post-codegen byte ranges (address + length + hash of the actual machine code).
Whole-function machine-code verification is also unimplemented.
`-kagura-tamper` checks selected function-entry instructions and symbol names.
