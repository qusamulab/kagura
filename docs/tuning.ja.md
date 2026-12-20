# チューニングパラメータ

> **`-mllvm` 経由のフラグは LLVM 22 が必要です。** LLVM 17–21 では、clang が
> `-fpass-plugin` でプラグインを読み込む前に `-mllvm` を解析するため、すべての
> `-kagura-*` フラグが *"Unknown command line argument"* で拒否されます。同梱の
> `kagura-opt`、または `opt --load-pass-plugin=<plugin> -kagura-… -passes=…`
> を使ってください（どちらも全対応バージョンで動作します）。
> [既知の問題](https://github.com/qusamulab/kagura/blob/main/docs/project/CHANGELOG.md#known-issues)。


以下のフラグはすべて clang のコマンドラインで `-mllvm -kagura-<flag>=<value>` として指定できます。[JSON ポリシーファイル](configuration.md) に対応するキーがあるのはその一部だけです — [ポリシーファイルから設定できるもの](#what-is-settable-from-a-policy-file) を参照してください。

## コアチューニング

`"tuning"` オブジェクトが読むのは、この 5 つだけです。

| オプション | JSON キー | デフォルト | 説明 |
|:----------|:---------|:----------|:-----|
| `-kagura-seed=<N>` | `seed` | `0` (固定の既定値) | 再現可能な出力のための PRNG シード |
| `-kagura-bcf-prob=<N>` | `bcf_prob` | `30` | BB ごとの偽制御フロー確率 [0-100] |
| `-kagura-bcf-iter=<N>` | `bcf_iter` | `1` | 偽制御フローのイテレーション数 |
| `-kagura-sub-iter=<N>` | `sub_iter` | `1` | 置換のイテレーション数 |
| `-kagura-dci-prob=<N>` | `dci_prob` | `40` | 死コード挿入確率 [0-100] |

## インフラ

| オプション | JSON キー | デフォルト | 説明 |
|:----------|:---------|:----------|:-----|
| `-kagura-lto-safe` | — | `false` | LTO / ThinLTO パイプラインフェーズ中もパスを有効化 |
| `-kagura-o0-protect` | — | `false` | `-O0` 向けの軽量サブセットを有効化（下記） |
| `-kagura-dwarf=<mode>` | `passes.dwarf` | `keep` | DWARF 処理: `keep` / `strip` / `obfuscate` |
| `-kagura-build-id=<id>` | — | — | ビルド識別子を PRNG シードに混入、per-build 鍵ローテーション用 |
| `-kagura-vtp` | — | `false` | RTTI / vtable 保護 (C++ ABI) |
| `-kagura-autoselect` | — | `false` | 関数ごとにスコアを付けて適用パスを自動選択 |
| `-kagura-string-aggressive` | `string.aggressive` | `false` | 起動時復号により文字列保護の対象を拡張。詳細は [設定](configuration.ja.md) を参照 |

`-kagura-o0-protect` が解禁するのは、`-O0` でもコストが有界に収まるパスです: `str`, `str-aes`, `wstr`, `anti-debug`、および `-kagura-dwarf` が `keep` 以外のときの DWARF 制御。個々のパスは別途有効化が必要で、このフラグは解禁するだけです。`fla`, `bcf`, `vm` などの構造変換パスは `-O0` では一切実行されません。

## ビルドシステム

| オプション | JSON キー | デフォルト | 説明 |
|:----------|:---------|:----------|:-----|
| `-kagura-config=<path>` | — | — | JSON ポリシーファイルのパス |
| `-kagura-config-strict` | — | `false` | ポリシーファイルの未知キーを警告ではなくビルド失敗にする |
| `-kagura-metrics` | — | `false` | 難読化前後のメトリクスを出力 |
| `-kagura-symmap` | — | `false` | 難読化後にシンボルマップを出力 |
| `-kagura-symmap-out=<path>` | — | `kagura_symbols.json` | シンボルマップの出力ファイル |
| `-kagura-audit` | — | `false` | 関数とパスの観測結果を監査ログに出力 |
| `-kagura-audit-out=<path>` | `audit_out`（ルート） | `kagura_audit.json` | 監査ログの出力ファイル |

## シンボルフィルタ

| オプション | JSON キー | デフォルト | 説明 |
|:----------|:---------|:----------|:-----|
| `-kagura-protect=<pattern>` | `protect`（ルート） | — | マッチするシンボルを強制保護 (カンマ区切り、末尾 `*` グロブ) |
| `-kagura-deny=<pattern>` | `denylist`（ルート） | — | マッチするシンボルを全難読化から除外 |
| `-kagura-allow=<pattern>` | `allowlist`（ルート） | — | 許可リストモード: マッチするシンボルのみ難読化 |

この 3 つの JSON リストキーは、対応するフラグを置き換えるのではなく **マージ** されます。[設定](configuration.md#json-dsl) を参照してください。

## ポリシーファイルから設定できるもの {#what-is-settable-from-a-policy-file}

`"tuning"` オブジェクトが読むのは、上のコアチューニングの 5 行だけです。`"passes"` オブジェクトはパスごとの有効化キー（`-kagura-<pass>` フラグ 1 つにつき 1 キー）と `"dwarf"` を読みます。`protect` / `denylist` / `allowlist` / `audit_out` は `"tuning"` ではなくルートのキーです。

このページの残り — `-kagura-lto-safe`, `-kagura-o0-protect`, `-kagura-build-id`, `-kagura-vtp`, `-kagura-autoselect`, `-kagura-metrics`, `-kagura-symmap`, `-kagura-symmap-out`, `-kagura-audit`, `-kagura-config` — にはポリシーファイル上の表現が存在せず、コマンドラインで渡す必要があります。これらは保護ポリシーではなくビルド呼び出し側の決定事項（どの成果物をどこに書くか、そもそもパイプラインを走らせるか）だからです。`"passes"` や `"tuning"` にこれらを書くと、以前は黙って無視されていましたが、現在は代わりに使うフラグ名を示す警告が出ます。

`-kagura-string-aggressive`（既定 `false`）は JSON の `"string": {"aggressive": true}` に対応します。起動時復号により文字列保護の対象を広げます。[設定](configuration.ja.md) を参照してください。

## 再現性

既定のシードは固定です。`-kagura-seed=<N>` で値を指定でき、`-kagura-build-id=<id>` も乱数列に影響します。`scripts/ci/verify-reproducible.sh` で、対象パスが同じ条件で同じ IR・オブジェクト・実行ファイルを生成するか確認できます。詳しくは [テスト・評価](testing.ja.md) を参照してください。

## 監査ログの確認

`-kagura-audit` はモジュールごとに JSON を 1 行ずつ追記します。
`audit-view` の既定表示は変更の記録がある関数です。`--results` では
関数やモジュールに対するパスの観測結果を、変更なしのものも含めて確認できます。

```bash
python3 scripts/cli/kagura-cli.py audit-view --log audit.jsonl --build-id ci-17
python3 scripts/cli/kagura-cli.py audit-view --log audit.jsonl --build-id ci-17 \
  --results --status unchanged --function calculate --json --limit 20
```

`--build-id` は完全一致、`--module` と `--function` は大文字小文字を区別した部分一致です。
関数名を指定するとモジュール単位の結果は除外されます。`--results` では
`--status changed` または `--status unchanged` で絞り込めます。
`unchanged` には対象外、未対応、変換箇所なしの場合が含まれます。
観測記録のないパスは表示されません。IR の変化だけでは保護の強度は判断できません。

テキスト表示は該当する全件を出力し、壊れた行を標準エラーに報告します。
`--json` は [MCP](integration/mcp.ja.md) と同じ形式で全件の集計と 1 ページ分の明細を返します。
`--limit` は既定 100 件、最大 500 件です。`next_offset` を次の `--offset` に指定し、
`null` で終了します。壊れた行がある場合も正常な行を集計し、JSON では `complete` が
`false`、終了コードが 1 になります。旧形式で `pass_results` がないレコードは
`records_without_results` に数えます。
