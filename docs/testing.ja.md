# テスト・評価

## 単体 / 回帰テスト

CMake の設定後に `cmake --build build --target check-kagura --parallel` を実行すると、
テストに必要なバイナリをビルドしてから CTest が走ります。ビルド済みのテストは次のコマンドで再実行できます。

```bash
cd build && ctest --output-on-failure
```

lit ベースの FileCheck テストは `tests/lit/` 配下にあります。テストの概要は `tests/regression/README.md` と `tests/pass-inputs/README.md` を参照してください。

### テストの追加先

`tests/CMakeLists.txt` でパスの実行方法を選び、`check-kagura` ターゲットを定義します。
`tests/cmake/` 配下の `*Tests.cmake` は CTest への登録を、`run_*.cmake` は個々のテストの実行を担当します。

| テスト | ファイル |
|:-------|:---------|
| パスの組み合わせ | C 入力は `tests/pass-inputs/` に置き、`tests/cmake/PassTests.cmake` に登録 |
| 静的ビルドの CLI フラグ | IR 入力は `tests/lit/` に置き、`tests/cmake/StaticToolTests.cmake` に登録 |
| ランタイムとコンパイラの共通処理 | ランタイムは `tests/runtime/`、コンパイラの共通処理は `tests/support/` |
| 統合・回帰テスト | `tests/integration/` と `tests/regression/` にそれぞれ実行スクリプトを置き、パスの実行には `tests/cmake/kagura_driver.cmake` を使用 |

## 再現可能ビルドの検証

独立した2つのディレクトリで同じ C プログラムをビルドし、変換前後の IR、オブジェクト、
実行ファイルの全バイトを比較します。シード・ビルド ID・ツールチェーンを固定し、
パスを正規化します。リンカーのメタデータも比較対象です。対象は現在のホストと指定の
パイプラインです。任意の引数は順にプラグイン、`main` のある C ファイル、シード、ビルド ID です。

```bash
./scripts/ci/verify-reproducible.sh
# [kagura-repro] PASS: identical IR, object files and linked binaries.
```

## ビルド履歴とテストレポート

実測したビルド時間をミリ秒で `BUILD_MS` に設定します。JUnit 出力には CTest 3.21 以上を
使います。テストに失敗した場合もレポートコマンドを実行できます。

```bash
ctest --test-dir build --output-junit results.xml
build/bin/kagura build-report --binary build/bin/kagura-opt \
  --elapsed-ms "$BUILD_MS" --junit build/results.xml \
  --history build/history.jsonl --label "$(git rev-parse --short HEAD)" \
  -o build/report.html
```

単体で開ける HTML にテスト結果と前回からのサイズ・時間の差を表示します。
履歴は対象バイナリとビルド構成ごとに分け、同時書き込みを避けてください。
失敗したテストがあるとレポート生成後に終了コード 1 を返します。空のテスト結果は拒否します。
Linux LLVM 19 の CI では同じ ref のキャッシュから履歴を復元し、
`kagura-linux-llvm19-report` として成果物を保存します。

## モバイルの動作確認

対応するホスト側の LLVM とプラグインを `LLVM_PREFIX` と `PLUGIN` に指定します。
`NDK_BIN` は NDK のホスト用ツールチェーンの `bin` ディレクトリです。iOS には Xcode が必要です。

```bash
python3 tests/device/smoke.py android --plugin "$PLUGIN" --ndk-bin "$NDK_BIN" --build-only
python3 tests/device/smoke.py ios --plugin "$PLUGIN" --build-only
```

ここまでで IR 変換を確認し、ARM64 向けにリンクします。実機で実行する場合は
`--build-only` を Android では `--device SERIAL`、iOS では
`--device UDID --profile PATH --identity NAME` に置き換えます。
署名の条件と端末への変更は `tests/device/README.md` を参照してください。

## 差分テスト

難読化バイナリが平文バイナリと同じ出力を生成することを検証:

```bash
./scripts/ci/differential-test.sh
# [diff-test] arithmetic_test ... PASS
# [diff-test] combined_test   ... PASS
# Results: 8 passed, 0 failed, 0 skipped
```

## App Store / Google Play 審査リスク評価

コンパイル済みバイナリをスキャンし、ストア審査拒絶を招くパターンを検出 (非 PIE, 平文 API キー, セレクタを漏らすデバッグシンボル等):

```bash
./scripts/cli/review-risk-assessment.sh path/to/MyApp.dylib --platform ios
# [HIGH    ] [SEC-PIE] ...
# [INFO    ] [ENC-DECL] No obvious encryption keyword references found.
# RESULT: No critical or high review risks detected.
```

## セキュリティ評価ハーネス

```bash
# シンボリック実行耐性 (angr)
cd tests/symbolic_exec && python3 run_angr_eval.py \
    --binary /tmp/my_binary --timeout 30

# デコンパイラ耐性 (Ghidra)
cd tests/decompiler_eval && python3 run_ghidra_eval.py \
    --binary /tmp/my_binary --ghidra /path/to/ghidra

# Frida 計装耐性 (プローブ F1-F8)
cd tests/frida_resistance && for s in probes/F*.js; do
    frida -l "$s" -f /tmp/my_binary
done

# フル レッドチームレポート
cd tests/redteam && python3 run_redteam.py \
    --binary /tmp/my_binary --report report.json
```

各サブディレクトリには独自の README があります — それぞれ
[`tests/symbolic_exec/README.md`](https://github.com/qusamulab/kagura/tree/main/tests/symbolic_exec)、
[`tests/decompiler_eval/README.md`](https://github.com/qusamulab/kagura/tree/main/tests/decompiler_eval)、
[`tests/frida_resistance/README.md`](https://github.com/qusamulab/kagura/tree/main/tests/frida_resistance)、
[`tests/redteam/README.md`](https://github.com/qusamulab/kagura/tree/main/tests/redteam) を参照。

## 追加解析ツール

| スクリプト | 目的 |
|:-----------|:-----|
| `scripts/cli/kagura-cli.py` | 設定ジェネレータ、監査ログビューア、シンボルマップアナライザ |
| `scripts/cli/kagura-diff.py` | ベースラインと難読化バイナリのセクション / シンボル / 文字列差分 (text or HTML) |
| `scripts/cli/kagura-strip.py` | ビルド後の衛生処理 — `LC_UUID` (Mach-O) / `.note.gnu.build-id` (ELF) をゼロ化してリビルド指紋を消す |
| `scripts/cli/variant_generator.py` | カスタム鍵を使った顧客 / アプリごとのバリアント生成 |
| `scripts/eval/attacker_cost_model.py` | 攻撃者のリバースエンジニアリングコスト (アナリスト時間) を推定 |
| `scripts/eval/battery_impact.py` | ランタイムパスのバッテリー / CPU 影響をモデル化 |
| `scripts/cli/license_manager.py` | 期限付きライセンストークンの生成、検証、失効 |

### `kagura-diff` — 実際にパスが何を変えたか

ベースラインバイナリと難読化済みバイナリを比較し、セクション増加・シンボル数・文字列数の差分を表示します。リリースビルドが本当に平文 API キーを除去し、非公開シンボルを隠したかを検証するのに便利です。

```bash
scripts/cli/kagura-diff.py baseline.dylib obfuscated.dylib
scripts/cli/kagura-diff.py baseline.dylib obfuscated.dylib --html report.html
```

### `kagura-strip` — 残存ビルドメタデータを消去

IR レベルのパスはリンカが後で書き込むメタデータ (`LC_UUID`, `.note.gnu.build-id`, 埋め込みビルドパス) に届きません。`strip` の**後**に `kagura-strip` を実行してください:

```bash
# macOS / iOS
strip MyApp.dylib                       # まずデバッグシンボルを除去
scripts/cli/kagura-strip.py MyApp.dylib     # LC_UUID をゼロ化

# Linux / Android
llvm-strip MyApp.so
scripts/cli/kagura-strip.py MyApp.so        # .note.gnu.build-id + .comment を削除
```
