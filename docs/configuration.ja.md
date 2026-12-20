# 設定

Kagura は `-kagura-config=<path>` で JSON ポリシーファイルを受け取り、プロファイルの選択、個々のパスの有効化・無効化、数値チューニングパラメータの設定、対象シンボルの絞り込みを行えます。実プロジェクトで難読化を運用する推奨方法です。

ただし **すべての** `-kagura-*` フラグを網羅しているわけではありません。ビルドシステム系スイッチ (`-kagura-lto-safe`, `-kagura-o0-protect`, `-kagura-build-id`)、レポート系スイッチ (`-kagura-metrics`, `-kagura-symmap`, `-kagura-symmap-out`, `-kagura-audit`)、`-kagura-autoselect`、`-kagura-vtp` にはポリシーファイル上のキーが存在せず、コマンドラインで渡す必要があります。[チューニングパラメータ](tuning.md#what-is-settable-from-a-policy-file) を参照してください。これらを `"passes"` や `"tuning"` に書くと、代わりに使うべきフラグ名を示す警告が出ます。

## プロジェクトの初期設定

インストール済みの `kagura`、ビルド先の `build/bin/kagura`、または
`python3 scripts/cli/kagura-cli.py` で実行できます。LLVM が必要なのは環境診断だけです。

```bash
kagura init --profile BALANCED
kagura schema -o kagura.schema.json
kagura doctor --config kagura.json
kagura init --profile FAST -o fast.json
kagura config-diff kagura.json fast.json
```

`init` の既定値は BALANCED です。`init` と `schema` は既存ファイルを上書きしません。
VS Code で入力候補を表示するには、次の設定を `.vscode/settings.json` に追加します。
コンパイラの厳格な検証を通すため、ポリシー本体にエディタ用のキーを加える必要はありません。

```json
{
  "json.schemas": [
    {"fileMatch": ["/kagura.json"], "url": "./kagura.schema.json"}
  ]
}
```

スキーマは同梱のパス一覧から生成するので、更新時に再生成してください。
同じキーの重複や別名の衝突は Python CLI の `config-check` で検出できます。
`config-diff` は両方のファイルを検証し、変更箇所を JSON Pointer と変更前後の値で返します。
プロファイル名の大小文字とオプション名の表記ゆれを吸収し、配列の順序は維持します。
プロファイルが暗黙に設定する既定値は展開しません。

`doctor` は JSON で診断結果を返します。LLVM は `--llvm-bin` または `LLVM_PREFIX`、
プラグインは `--plugin` で指定できます。ドライバが使えない場合や指定したポリシーが
無効な場合は非ゼロで終了します。対象 SDK とのリンクは別途確認してください。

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

### キーの綴り

パスのキーは `-kagura-` フラグ名からプレフィックスを取り除いたものです。両方の綴りを受け付けるため `"str-aes"` と `"str_aes"` は同じ意味になります。正規形はアンダースコア形で、`integration/profiles/` の生成ファイルもこちらを使います。

ローダが認識できないキーは報告されます:

```
[kagura] warning: unknown key "str_ase" in the "passes" object of the policy
file — it is ignored, so this setting has no effect; did you mean "str_aes"?
```

`-kagura-config-strict` を付けるとこの警告はビルド失敗になります。CI では必ず付けてください。無視されたキーは出荷するバイナリの保護が静かに弱まることを意味し、出力を見てもそれとは分かりません。

ポリシーファイルは **パイプラインの構築前** に読み込まれます。パイプライン内のパスとしてではありません。この区別は重要で、どのパスを有効にするかはパイプライン構築時に決まるため、パスとして動くローダでは常に手遅れになります — 本リリース以前に `-kagura-config` が完全に無効だった原因はまさにこれです。

優先順位（高い順）:

1. コマンドラインで明示指定した `-kagura-*` フラグ。`-kagura-config=p.json -kagura-str=false` は、`p.json` が要求していても文字列暗号化を無効にします。
2. `$KAGURA_FLAVOR` に一致する `flavors` ブロック。
3. `passes` / `tuning` / `string` オブジェクト。
4. `profile` プリセット。
5. 組み込みデフォルト（全パス無効）。

シンボルフィルタのリストだけは意図的な例外です。`"allowlist"` `"denylist"` `"protect"` は、明示指定された `-kagura-allow` / `-kagura-deny` / `-kagura-protect` に **負けるのではなくマージされます**。これらのリストの各項目は誰かが意図的に指定したシンボルであり、どちらか一方を捨てると、本来触らないはずのシンボルを黙って難読化してしまいます。結果は和集合になり、`-kagura-deny=vendor_*` と `"denylist": ["test_*"]` を併用すれば両方が除外されます。（以前は JSON がフラグを単純に上書きしていました。）

関数単位の [`__attribute__((annotate("kagura_*")))`](getting-started/quick-start.md#5-per-function-control) オーバーライドは関数ごとに優先されます。

## 強度プロファイル

`"profile"` キーで選択する組み込みプロファイル:

| プロファイル | パス | 用途 |
|:-------------|:-----|:-----|
| `FAST`     | `str` `sv` `anti_debug` | デバッグ / CI ビルド、最小オーバーヘッド |
| `BALANCED` | `str` `wstr` `bcf` `bbr` `bbs` `dci` `genc` `mvo` `sv` `anti_debug` `tamper`（`bcf_prob` 20, `bcf_iter` 1） | 標準リリースビルド |
| `STRONG`   | `str_aes` `wstr` `fla` `bcf` `sub` `co` `ibr` `lt` `bbr` `bbs` `dci` `genc` `mvo` `sv` `honey` `anti_debug` `tamper`（`bcf_prob` 50, `bcf_iter` 2, `sub_iter` 2） | セキュリティクリティカルな出荷ビルド |

どのプロファイルも `anti_debug` を有効にするため、**プロファイルを使うビルドは `kagura_runtime` のリンクが必須**です。

`STRONG` は「全パス」ではありません。ABI を変えるもの、特定ターゲットを要するもの、コストが大きすぎるものは意図的に除外しています: `ci`, `pac`, `vm`, `fsplit`, `pe`, `elt`, `bbcheck`, `telemetry`, `cse_break`, `string_split`。加えてプラットフォーム依存の `objc` と `jni` も含みません（これらは Apple / Android の各インテグレーションが追加します）。必要な場合は `passes` オブジェクトで明示的に有効化してください。

`vtp` がこのリストに無いのは、そもそも `passes` のキーではないからです。`-kagura-vtp` はコマンドライン専用のフラグです。

[`integration/profiles/`](https://github.com/qusamulab/kagura/tree/main/integration/profiles) の JSON はこの表とまったく同じ内容です。どちらも `lib/Transforms/Profiles.def` から生成されるため、プロファイル名の意味は選び方によらず一致します。（以前は一致していませんでした: JSON 側だけが `sv` `anti-debug` `tamper` を有効にしていました。）

プロファイルはデフォルトを設定するだけ。`"passes"` や `"tuning"` で個別キーをオーバーライドできます。

## 文字列保護の対象を広げる

既定の文字列パスは従来の選別と遅延復号を維持します。1 文字を含む短いリテラル、`%` を含む printf・ログ書式、グローバル配列や入れ子の構造体が参照する文字列も暗号化するには、起動時復号を有効にします:

```json
{
  "profile": "CUSTOM",
  "passes": { "str_aes": true, "wstr": true },
  "string": { "aggressive": true }
}
```

CLI では文字列パスのフラグと併せて `-kagura-string-aggressive` を指定します。`str`・`str_aes`・`wstr` の方針を変更する設定であり、パス自体は有効化しません。明示した `-kagura-string-aggressive=false` は JSON より優先されます。フレーバでも `string` を上書きでき、未知のキーは `-kagura-config-strict` の検証対象です。

対象の文字列にはアドレスが変わらない書き込み可能な領域を使い、初期化子内のポインタと GEP オフセットを維持します。優先度 0 のモジュールコンストラクタで、通常のアプリケーションコンストラクタと `main` より前に復号します。AES は暗号文を別の定数領域に保存し、`kagura_runtime` のリンクが必要です。起動時の処理量が増え、復号後の平文はモジュールの存続中メモリに残ります。preinit フックや同じ優先度 0 のコンストラクタからの参照は初期化順序を保証できません。

対象は特殊セクション外の private/internal な文字列領域です。TLS、外部公開された文字列領域、LLVM アノテーション、ローダ用メタデータ、エイリアス、Kagura 自身の鍵とヘルパーは対象外です。

自動パイプラインでは `str` が `str_aes` より先に実行されます。両方を有効化しても、先に XOR 暗号化された文字列が AES に置き換わるわけではありません。STRONG は既定で `"str": false, "str_aes": true` を設定し、対象のナロー文字列に AES を適用します。ほかのプロファイルで AES を使う場合も同じ組み合わせを指定してください。

## 平文の保持時間を制限する

`str` または `str_aes` と併せて `-kagura-string-scoped`、または
`"string": {"scoped": true}` を指定します。パス自体を有効にする設定ではなく、
`wstr` は対象外です。対象リテラルを呼び出し直前にスタックへ復号し、戻った直後に
volatile なゼロクリアで消去します。呼び出し箇所・再帰呼び出し・スレッドごとに
独立した領域を使います。

対象は 4096 バイト以下の private/internal な `unnamed_addr` 文字列
（Windows の dso-local `linkonce_odr` プール文字列も含む）で、すべての
利用が直接の呼び出し引数（定数 GEP・cast を含む）である必要があります。
引数は readonly かつ非キャプチャ、呼び出しは非例外であることが必要です。
アドレスに意味がある領域、外部への保存、ポインタの返却・比較、EH、operand bundle、
`musttail` などは従来の永続領域または対象外の扱いを維持します。
通常の tail ヒントは消去処理を実行できるよう解除します。
属性が実際の動作を正しく表していることが前提で、非局所ジャンプや終了時の消去は保証しません。

`aggressive` と併用すると、条件に合う文字列だけスコープ付きになり、他の文字列は
起動時復号と永続領域を使います。既定の選別条件は変更しません。
AES は `kagura_runtime` が必要です。毎回の復号コストが増え、レジスタや
呼び出し先が作るコピー、外部 I/O のバッファまでは消去しません。

## 実例 — 銀行 / FinTech リリース

STRONG プロファイル + per-build AES 鍵ローテーションで、あるバージョンから抽出された鍵が次バージョンで無効になるようにします:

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

`bbcheck` は呼び出し箇所を挿入するだけで、`kagura_bb_check` は利用者が用意する必要があります。[Anti-Analysis パス](passes/anti-analysis.md) を参照してください。

## ルートキー

| キー | 型 | 意味 |
|:-----|:---|:-----|
| `profile` | string | `FAST` / `BALANCED` / `STRONG` / `CUSTOM`。`CUSTOM` は「パスは自分で列挙する」という意味で、プリセットを適用しません。 |
| `passes` | object | パスごとの有効・無効。キーは `-kagura-` フラグ名からプレフィックスを除いたもの。`"dwarf"` だけは `"keep"` / `"strip"` / `"obfuscate"` を取ります。 |
| `tuning` | object | 数値パラメータ 5 つ: `seed`, `bcf_prob`, `bcf_iter`, `sub_iter`, `dci_prob`。 |
| `string` | object | `"aggressive": true` で対象を拡張。`"scoped": true` で条件に合う XOR/AES 文字列の平文保持を制限。両方とも既定は `false`。 |
| `allowlist` | array of string | `-kagura-allow` と同じ。空でない場合、一致するシンボルだけを難読化します。 |
| `denylist` | array of string | `-kagura-deny` と同じ。一致するシンボルは対象外になります。 |
| `protect` | array of string | `-kagura-protect` と同じ。最初に評価されるため、`denylist` `allowlist` `kagura_hotpath` および関数単位の `kagura_no*` アノテーションすべてに優先します。 |
| `audit_out` | string | `-kagura-audit-out` と同じ。監査ログの出力先。`-kagura-audit` と併用したときのみ効果があり、既定値は `kagura_audit.json` です。 |
| `flavors` | object | `$KAGURA_FLAVOR` をキーとするフレーバ別オーバーライドブロック。 |

3 つのリストキーはシンボル名に対して照合され、末尾 1 個の `*` を前方一致グロブ (`vendor_*`) として解釈します。それ以外のワイルドカード構文はサポートしていません。

### フレーバ

環境変数 `KAGURA_FLAVOR` を設定すると、`"flavors"` の一致するブロックがベース設定の上に適用されます。1 つのファイルで複数のビルドバリアントを扱えます:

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

フレーバブロックが受け付けるのは `profile`, `passes`, `tuning`, `string`, `allowlist`, `denylist`, `protect` — ルートから `flavors` と `audit_out` を除いたものです。

## 関連

- [チューニングパラメータ](tuning.md) — すべての CLI フラグ、シンボルフィルタと `-kagura-build-id` per-build 鍵シードを含む。
- [パス順序](pass-order.md) — プラグインがこれらのパスを適用する決定論的な順序。
- [ゲーム保護](game-protection.md) — 実行時値保護のための `Protected<T>` (`mvo` / `pe` を補完)。

## 設定ファイルのエラーと文字列の対象選択

明示した設定ファイルが存在しない、読み取れない、JSON として不正、または
ルートがオブジェクトでない場合は、`-kagura-config-strict` の有無にかかわらず
コンパイルを停止します。未知キーの警告・strict 時のエラーとは別の扱いです。

XOR、AES、ワイド文字列、StringSplit は、文字列を利用する各関数の
allowlist / denylist / protect、`kagura_hotpath`、パス別無効化を参照します。
AES は共通の `kagura_nostr`（AutoSelect が設定するものを含む）も尊重します。
保護対象と除外対象が同じ文字列を共有する場合、その文字列全体を変換対象から
外します。文字列の複製によるポインタ同一性の変更を避けるためです。
