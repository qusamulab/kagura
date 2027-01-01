# Configuration

Kagura accepts a JSON policy file via `-kagura-config=<path>` to select a
profile, switch individual passes on and off, set the numeric tuning
parameters and scope everything to a set of symbols. This is the recommended
way to drive obfuscation in real projects.

It does not cover *every* `-kagura-*` flag: the build-system switches
(`-kagura-lto-safe`, `-kagura-o0-protect`, `-kagura-build-id`), the reporting
switches (`-kagura-metrics`, `-kagura-symmap`, `-kagura-symmap-out`,
`-kagura-audit`), `-kagura-autoselect` and `-kagura-vtp` have no policy-file
key and must be passed on the command line. See
[Tuning Parameters](tuning.md#what-is-settable-from-a-policy-file). Writing one
of them into `"passes"` or `"tuning"` now produces a warning that names the
flag to use instead.

## Start a project

Use the installed driver, `build/bin/kagura`, or `python3 scripts/cli/kagura-cli.py`.
Only the toolchain probes need LLVM.

```bash
kagura init --profile BALANCED
kagura schema -o kagura.schema.json
kagura doctor --config kagura.json
kagura init --profile FAST -o fast.json
kagura config-diff kagura.json fast.json
```

`init` defaults to BALANCED. Both `init` and `schema` refuse to overwrite files.
For VS Code, merge this association into `.vscode/settings.json`. Keep editor
metadata outside the policy so strict compiler checks accept the file.

```json
{
  "json.schemas": [
    {"fileMatch": ["/kagura.json"], "url": "./kagura.schema.json"}
  ]
}
```

The schema follows the bundled pass catalog. Regenerate it after upgrades.
Use `config-check` in the Python CLI to catch duplicate keys and conflicting
aliases that editor validation may miss. `config-diff` validates both files
and returns authored changes as JSON pointers with before and after values.
It normalizes profile case and option spelling, preserves list order and
does not expand implied profile defaults.

`doctor` prints JSON. Supply `--llvm-bin` or set `LLVM_PREFIX` to select LLVM,
and use `--plugin` for a specific loadable module. It exits nonzero when
the driver probe fails or a supplied policy is invalid. A successful probe
does not test linking against a target SDK.

## JSON DSL

```json
{
  "profile": "BALANCED",
  "passes": {
    "str":   true,
    "fla":   true,
    "bcf":   true,
    "honey": true,
    "mvo":   false
  },
  "tuning": {
    "bcf_prob": 40,
    "seed":     12345
  }
}
```

### Key spelling

A pass key is its `-kagura-` flag name with the prefix removed. Both spellings
are accepted, so `"str-aes"` and `"str_aes"` mean the same thing; the
underscore form is canonical and is what the generated files in
`integration/profiles/` use.

Anything the loader does not recognise is reported:

```
[kagura] warning: unknown key "str_ase" in the "passes" object of the policy
file — it is ignored, so this setting has no effect; did you mean "str_aes"?
```

Pass `-kagura-config-strict` to turn that warning into a build failure. Do
this in CI: an ignored key is a silent downgrade of the binary you ship, and
the failure mode is invisible in the output.

The policy file is read **before the pass pipeline is constructed**, not by a
pass within it. That distinction matters: pass selection is decided while the
pipeline is being built, so a loader running as a pipeline pass would always
arrive too late to influence it — which is exactly why `-kagura-config` was a
no-op prior to the current release.

Precedence, highest first:

1. An explicit `-kagura-*` command-line flag. `-kagura-config=p.json
   -kagura-str=false` disables string encryption even if `p.json` asks for it.
2. A `flavors` block matching `$KAGURA_FLAVOR`.
3. The `passes` / `tuning` / `string` objects.
4. The `profile` preset.
5. The built-in default (every pass off).

The symbol filter lists are the one deliberate exception: `"allowlist"`,
`"denylist"` and `"protect"` **merge** with an explicit `-kagura-allow` /
`-kagura-deny` / `-kagura-protect` rather than losing to it. Every entry in one
of those lists is a symbol somebody singled out on purpose, so dropping either
source would silently obfuscate something that was meant to be left alone. The
result is the union: `-kagura-deny=vendor_*` plus `"denylist": ["test_*"]`
excludes both. (Until recently the JSON simply overwrote the flag.)

Per-function
[`__attribute__((annotate("kagura_*")))`](getting-started/quick-start.md#5-per-function-control)
overrides still win on a function-by-function basis.

## Strength profiles

Built-in profiles selected by the `"profile"` key:

| Profile | Passes enabled | Tuning | Intended use |
|:--------|:---------------|:-------|:-------------|
| `FAST`     | `str` `sv` `anti_debug` | — | Debug / CI builds with minimal overhead |
| `BALANCED` | `str` `wstr` `bcf` `bbr` `bbs` `dci` `genc` `mvo` `sv` `anti_debug` `tamper` | `bcf_prob` 20, `bcf_iter` 1 | Standard release builds |
| `STRONG`   | `str_aes` `wstr` `fla` `bcf` `sub` `co` `ibr` `lt` `bbr` `bbs` `dci` `genc` `mvo` `sv` `honey` `anti_debug` `tamper` | `bcf_prob` 50, `bcf_iter` 2, `sub_iter` 2 | Security-critical shipping builds |

Every profile enables `anti_debug`, so **a profile build must link
`kagura_runtime`.**

`STRONG` is not "every pass". It deliberately leaves off the passes that change
the ABI, need a specific target, or carry an outsized cost: `ci`, `pac`, `vm`,
`fsplit`, `pe`, `elt`, `bbcheck`, `telemetry`, `cse_break` and `string_split`,
plus the two platform-gated passes `objc` and `jni` (the Apple and Android
integrations add those). Enable them explicitly in the `passes` object when you
want them.

`vtp` is not in that list because it is not a `passes` key at all —
`-kagura-vtp` is a command-line-only flag.

The ready-made files in
[`integration/profiles/`](https://github.com/qusamulab/kagura/tree/main/integration/profiles)
restate exactly these presets — both they and the compiled presets are
generated from `lib/Transforms/Profiles.def`, so a profile name means the same
thing whichever way you select it. (Until recently it did not: the JSON files
enabled `sv`, `anti-debug` and `tamper` that the compiled preset skipped.)

A profile sets defaults; anything in `"passes"` or `"tuning"` overrides the
profile's choices for that specific key.

## Broader string protection

The default string passes keep their conservative collection and lazy-use
behavior. To also encrypt short strings (including one-character literals),
printf/logging formats containing `%`, and literals referenced by global
arrays or nested structs, opt into startup decryption:

```json
{
  "profile": "CUSTOM",
  "passes": { "str_aes": true, "wstr": true },
  "string": { "aggressive": true }
}
```

The CLI equivalent is `-kagura-string-aggressive`, alongside the string pass
flags. This changes the policy of `str`, `str_aes` and `wstr`; it does not enable
them by itself. An explicit `-kagura-string-aggressive=false` overrides JSON,
and flavors may override the `string` object. Unknown keys in that object
also participate in `-kagura-config-strict` validation.

Eligible application strings use writable backing storage with a permanent
address. Initializers keep their pointers and GEP offsets; a priority-0 module
constructor decrypts the data before normal application constructors and
`main`. AES additionally stores a separate constant ciphertext blob and
requires `kagura_runtime`. This increases startup work and keeps plaintext in
memory for the lifetime of the module. Code in preinit hooks or other
priority-0 constructors must not rely on this initialization order.

Coverage remains deliberately limited to private/internal storage outside
special sections. TLS, externally visible string storage, LLVM annotations,
loader metadata, aliases and Kagura's own keys/helpers are excluded.

`str` runs before `str_aes` in the automatic pipeline. Enabling both does not
upgrade XOR-encrypted strings to AES: the earlier pass consumes those targets.
STRONG now defaults to `"str": false, "str_aes": true` so eligible narrow
strings reach AES. Use the same combination when enabling AES in other profiles.

## Limit plaintext lifetime

Enable `-kagura-string-scoped` or `"string": {"scoped": true}` alongside
`str` or `str_aes`. This option does not enable a pass itself and does not
apply to `wstr`. Eligible literals decrypt into a stack buffer immediately
before each consuming call; a volatile zeroing operation wipes it after the
call returns. Each call site and invocation has its own buffer, including
recursive and concurrent invocations.

Eligibility requires private/internal `unnamed_addr` storage (or dso-local
Windows `linkonce_odr` pooled literals) of at most 4096 bytes and only direct call-argument uses, optionally through constant GEPs or
casts. Each affected argument must be readonly and noncapturing, and the call
must be nonthrowing. Address-significant storage, escapes, returned pointers,
comparisons, instruction-valued GEPs, EH functions, operand bundles and
`musttail` calls keep the existing persistent behavior or collection exclusion.
Ordinary tail-call hints are cleared to permit the wipe. Function attributes
must truthfully describe the consumer; nonlocal exits and process termination
cannot guarantee cleanup.

`scoped` and `aggressive` can be combined: eligible literals use scoped buffers,
while other collected strings retain startup decryption and persistent storage.
Without `aggressive`, the conservative string selection still applies. AES
requires `kagura_runtime`. Scoped buffers add decryption work on every use and
do not wipe registers, copies made by consumers, or external I/O buffers.

## Attach your own protection

`-kagura-custom-guard` injects a call to a guard function you write into the
functions Kagura selects, so you can add checks Kagura does not ship. Enable it
like any pass and configure it with the `guard` object:

```json
{
  "profile": "STRONG",
  "passes": { "custom_guard": true },
  "guard": {
    "symbol": "my_app_guard",
    "inject": "entry",
    "match":  ["payment::*", "license_*"]
  }
}
```

`symbol` defaults to `kagura_user_guard`, a weak runtime no-op you override;
`inject` is `entry` (default), `return` or `both`; `match` is an optional
`*`-suffix glob list (a single string or an array) narrowing the targets within
the normal selection. The CLI equivalents are `-kagura-guard-symbol`,
`-kagura-guard-inject` and `-kagura-guard-match`. The `guard` object only tunes
the pass — it does nothing unless `custom_guard` is enabled — and a custom
`symbol` you never define is an unresolved symbol at link time. See
[Anti-Analysis Passes](passes/anti-analysis.md#custom-guard).

## Require coverage in CI

An enabled pass can still skip a function (it was denied, annotated out, or the
IR was ineligible), and nothing in the build fails when it does. The optional
`require` block turns "these functions must actually be protected" into a
checkable gate. It is **not** read by the compiler; `kagura-cli.py audit-check`
enforces it against an audit log after the build.

```json
{
  "profile": "STRONG",
  "passes": { "custom_guard": true, "str_aes": true },
  "require": [
    { "match": "payment::*", "passes": ["custom_guard", "str_aes"] },
    { "match": "license_*",  "passes": ["custom_guard"] }
  ]
}
```

```bash
clang ... -mllvm -kagura-config=kagura.json -mllvm -kagura-audit ...
python3 scripts/cli/kagura-cli.py audit-check kagura.json --log kagura_audit.json
```

`audit-check` exits non-zero and prints the gaps if any required pass did not
observably change a matching function. A pattern that matched *no* audited
function is also a gap — an empty match usually means a stale pattern or a
translation unit built without the plugin, exactly the silent downgrade the
gate exists to catch. Coverage is evidence the pass ran, not a measure of
protection strength. The same report is available from the `check_coverage` MCP
tool. Each `match` is a function-name glob; each pass key is a `passes` key.

## Worked example — bank / FinTech release

Strong profile with per-build AES key rotation so a key extracted from one
version is useless against the next:

```json title="kagura-bank.json"
{
  "profile": "STRONG",
  "passes": {
    "str_aes":  true,
    "mvo":      true,
    "pe":       true,
    "bbcheck":  true,
    "tamper":   true
  },
  "tuning": {
    "bcf_prob": 60,
    "seed":     0
  }
}
```

```bash
clang -fpass-plugin=KaguraObfuscator.dylib \
      -mllvm -kagura-config=kagura-bank.json \
      -mllvm -kagura-config-strict \
      -mllvm -kagura-build-id=$(git rev-parse HEAD) \
      -O2 -c bank_core.c -o bank_core.o
```

`bbcheck` only inserts the call sites; it needs a `kagura_bb_check` you supply.
See [Anti-Analysis Passes](passes/anti-analysis.md).

## Root keys

| Key | Type | Meaning |
|:----|:-----|:--------|
| `profile` | string | `FAST` / `BALANCED` / `STRONG` / `CUSTOM`. `CUSTOM` means "I am listing the passes myself" and applies no preset. |
| `passes` | object | Per-pass enables. Keys are `-kagura-` flag names without the prefix. `"dwarf"` additionally takes `"keep"` / `"strip"` / `"obfuscate"`. |
| `tuning` | object | The five numeric parameters: `seed`, `bcf_prob`, `bcf_iter`, `sub_iter`, `dci_prob`. |
| `string` | object | `"aggressive": true` broadens collection; `"scoped": true` limits eligible XOR/AES plaintext lifetime. Both default to `false`. |
| `guard` | object | Tunes `-kagura-custom-guard`: `"symbol"`, `"inject"` (`entry`/`return`/`both`) and `"match"` (pattern string or array). Inert unless `"passes": { "custom_guard": true }`. |
| `require` | array | CI coverage gate, enforced by `kagura-cli.py audit-check`, not the compiler. Each `{ "match", "passes" }` rule lists functions that must have been changed by the named passes. |
| `allowlist` | array of string | Same as `-kagura-allow`: when non-empty, only matching symbols are obfuscated. |
| `denylist` | array of string | Same as `-kagura-deny`: matching symbols are left alone. |
| `protect` | array of string | Same as `-kagura-protect`: force-protect matching symbols. Checked first, so it wins over `denylist`, `allowlist`, `kagura_hotpath` and per-function `kagura_no*` annotations alike. |
| `audit_out` | string | Same as `-kagura-audit-out`: where the audit log is written. Only has an effect together with `-kagura-audit`; the default is `kagura_audit.json`. |
| `flavors` | object | Per-flavor override blocks, keyed by `$KAGURA_FLAVOR`. |

All three list keys are matched against the symbol name and accept one trailing
`*` as a prefix glob (`vendor_*`). No other wildcard syntax is supported.

### Flavors

Set `KAGURA_FLAVOR` in the environment and the matching block of `"flavors"` is
applied on top of the base config, so one file can cover several build
variants:

```json title="kagura.json"
{
  "profile": "BALANCED",
  "denylist": ["test_*"],
  "flavors": {
    "staging":    { "profile": "FAST" },
    "production": { "profile": "STRONG", "passes": { "vm": true } }
  }
}
```

```bash
KAGURA_FLAVOR=production clang -fpass-plugin=KaguraObfuscator.dylib \
      -mllvm -kagura-config=kagura.json -O2 -c app.c -o app.o
```

A flavor block accepts `profile`, `passes`, `tuning`, `string`, `allowlist`, `denylist`
and `protect` — the same keys as the root, minus `flavors` and `audit_out`.

## See also

- [Tuning Parameters](tuning.md) — every CLI flag, including symbol filters
  and the `-kagura-build-id` per-build key seed.
- [Pass Order](pass-order.md) — the deterministic order in which the plugin
  applies these passes.
- [Game Protection](game-protection.md) — `Protected<T>` for run-time value
  protection (complementary to `mvo` / `pe`).

## Policy errors and shared string selection

An explicitly requested policy that is missing, unreadable, malformed JSON, or
not a root object stops compilation even without `-kagura-config-strict`.
Unknown-key warnings and strict-mode validation remain separate controls.

XOR, AES, wide-string encryption and StringSplit honor each consuming function's
allowlist / denylist / protect filters, `kagura_hotpath` and per-pass disables.
AES also honors the common `kagura_nostr` disable, including AutoSelect metadata.
If protected and excluded functions share a literal, the entire literal is
left unchanged. This preserves observable pointer identity without cloning.
