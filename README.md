<p align="center">
  <img src="assets/kagura_icon.png" width="512" alt="Kagura">
</p>

<p align="center">
  <a href="https://github.com/qusamulab/kagura/actions/workflows/ci.yml">
    <img src="https://github.com/qusamulab/kagura/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI">
  </a>
  <a href="https://github.com/qusamulab/kagura/actions/workflows/release.yml">
    <img src="https://github.com/qusamulab/kagura/actions/workflows/release.yml/badge.svg" alt="Release">
  </a>
  <img src="https://img.shields.io/badge/LLVM-17%E2%80%9322-blue?style=flat-square" alt="LLVM 17-22">
  <img src="https://img.shields.io/badge/C%2B%2B-17-orange?style=flat-square" alt="C++17">
  <img src="https://img.shields.io/badge/platforms-iOS%20%7C%20Android%20%7C%20macOS%20%7C%20Windows%20%7C%20Linux%20%7C%20Wasm-green?style=flat-square" alt="Platforms">
  <img src="https://img.shields.io/badge/license-MIT-lightgrey?style=flat-square" alt="MIT License">
  <a href="https://github.com/qusamulab/kagura/discussions">
    <img src="https://img.shields.io/github/discussions/qusamulab/kagura?style=flat-square&label=discussions" alt="Discussions">
  </a>
  <a href="https://doi.org/10.5281/zenodo.20361447">
    <img src="https://zenodo.org/badge/DOI/10.5281/zenodo.20361447.svg" alt="DOI">
  </a>
</p>

# Kagura

> **LLVM-based code obfuscation and anti-tamper toolkit for mobile, desktop, and WebAssembly targets.**

Built on the **New Pass Manager** (LLVM 17+). Loaded as a pass plugin via `-fpass-plugin` — no LLVM source tree modification required.

**Supported platforms:** iOS · Android · macOS · Windows (MSVC/Clang-CL) · Linux · WebAssembly

> On Windows, `-fpass-plugin` is unavailable (the MSVC-targeted LLVM ships with
> `LLVM_ENABLE_PLUGINS=OFF`). The passes link statically into `kagura-opt` and run over
> IR instead — see [Build from Source](docs/getting-started/build-from-source.md).

## What it protects against

| Threat | Countermeasure |
|:-------|:---------------|
| Static string extraction (`strings`, IDA imports) | XOR / AES string encryption (`kagura-str`, `kagura-str-aes`) |
| Decompiler-readable control flow | CFG flattening + bogus control flow (`kagura-fla`, `kagura-bcf`) |
| Memory editor / GameGuardian value freeze | Per-store/load XOR (`kagura-mvo`, `kagura-pe`) + `Protected<T>` runtime |
| Frida / Substrate dynamic instrumentation | Runtime hook & breakpoint detection (`kagura-anti-debug`) |
| Some function-entry modifications | `kagura-tamper` checks selected entry instructions and symbol names. Whole-function checksums are unimplemented. |
| Import table analysis | External calls via runtime-resolved thunks (`kagura-ci`) |
| Jailbreak / root detection bypass | Mach-O / ELF integrity, Magisk / Zygisk / LSPosed detection |

## Documentation

📚 **Full documentation: [qusamulab.github.io/kagura](https://qusamulab.github.io/kagura)**

| Topic | Link |
|:------|:-----|
| Install & first build | [Quick Start](https://qusamulab.github.io/kagura/getting-started/quick-start/) |
| Every pass (flags, effects, overhead) | [Passes](https://qusamulab.github.io/kagura/passes/) |
| JSON policy DSL & strength profiles | [Configuration](https://qusamulab.github.io/kagura/configuration/) |
| Xcode / Gradle / Unity / Unreal / Bazel / CMake / CocoaPods / SPM | [Integration](https://qusamulab.github.io/kagura/integration/) |
| `Protected<T>` for HP / currency / etc. | [Game Protection](https://qusamulab.github.io/kagura/game-protection/) |
| Differential, reproducible, angr / Ghidra / Frida | [Testing & Evaluation](https://qusamulab.github.io/kagura/testing/) |
| AI client policy authoring & build inspection | [kagura-mcp](mcp/README.md) |

## Quick taste

Use the `kagura` compiler driver with a matching upstream LLVM 17–22 toolchain
and Python 3.9+. Default builds include the driver and `kagura-opt`.
See the [compiler driver guide](docs/getting-started/compiler-driver.md).

```bash
export LLVM_PREFIX=/path/to/llvm
build/bin/kagura --config-check kagura.json
build/bin/kagura -kagura-config=kagura.json -O1 your_file.c -o your_file
```

```json
{ "profile": "BALANCED",
  "passes": { "str": true, "fla": true, "bcf": true, "mvo": true },
  "tuning": { "bcf_prob": 40, "seed": 12345 } }
```

## Citation

If you use Kagura in your research or build on it, please cite the [paper](https://zenodo.org/records/20361447):

```bibtex
@software{kagura,
  author    = {yotti},
  title     = {Kagura: LLVM-based Code Obfuscation and Anti-Tamper Toolkit},
  year      = {2025},
  publisher = {Zenodo},
  doi       = {10.5281/zenodo.20361447},
  url       = {https://doi.org/10.5281/zenodo.20361447}
}
```

## Community

- 💬 **[Discussions](https://github.com/qusamulab/kagura/discussions)** — questions, ideas, share your use case
- 🐞 **[Issues](https://github.com/qusamulab/kagura/issues)** — bugs and feature requests (templates provided)
- 📚 **[Documentation](https://qusamulab.github.io/kagura)** — passes, configuration, integration, testing

## Development

See the [contributor guide](docs/project/CONTRIBUTING.md),
[remaining work](docs/project/TODO.md), [changelog](docs/project/CHANGELOG.md),
and [agent development instructions](AGENTS.md).

## License

MIT — see [LICENSE](LICENSE).
