# @local/dsh-subagent-cost-router

DSH（DeepSeek Harness）用の Host プラグインです。**サブエージェントへの委譲内容に個人情報・認証情報・機密情報が含まれないときだけ、低コスト／無料のモデル経路に委譲する**ように誘導し、含まれるときは親セッションのモデルのまま実行させます。API 料金の削減が目的です。

## 先に結論：OpenCode の「無料モデル」は DSH からは使えません

実測結果（このリポジトリの作者環境、`OPENCODE_API_KEY` を使用）:

| モデル | エンドポイント | 結果 |
|---|---|---|
| `nemotron-3-ultra-free` | `https://opencode.ai/zen/v1/chat/completions` | **HTTP 403** |
| `nemotron-3.5-lightning-free` | 同上 | **HTTP 403** |
| `mimo-v2.6-flash-free` | 同上 | **HTTP 403** |
| `muse-spark-1.3-contributor-free` | `/responses` | **HTTP 403** |
| `ling-3.0-flash-fin-free` | `/chat/completions` | **HTTP 400**（上流で Model is unavailable） |

403 の本文:

```json
{"type":"error","error":{"type":"FreeTierError","message":"OpenCode's free tier can only be used from within OpenCode. Download it at https://opencode.ai and keep building."}}
```

`x-opencode-session` ヘッダを付けても結果は同じです。**無料枠は OpenCode クライアント内からの利用に限定**されており、DSH（＝別クライアント）から API キーで叩いても通りません。したがって「OpenCode の無料モデルに委譲する」ことは現状できません（クライアント偽装による回避は本プラグインでは行いません）。

このプラグインは経路を**設定で差し替え可能**にしてあります。無料で使える現実的な選択肢は次のとおりです。

- **ローカルの OpenAI 互換サーバ**（Ollama / LM Studio / vLLM など）— 無料・従量課金なし・データが外に出ないので、機密性の観点でも最良。`credentialEnv` にダミー値を1つ入れれば動きます。
- 他のプロバイダの無料枠（pi-ai カタログに載っているもの）。
- `opencode-go`（従量課金だが安価）の軽量モデル。

```yaml
routes:
  - provider: local          # pi-ai の provider ルート名（llm-pi-ai の providers で定義）
    model: qwen3:8b
    api: chat
credentialEnv: LOCAL_LLM_KEY   # ローカルなら何でもよい（"not-needed" など）
endpoint: http://127.0.0.1:11434/v1
```

## 仕組み

DSH の pre-execute ポリシーは**引数の書き換えができない**設計です（`PreToolDecision` の JSDoc: "Input rewriting is excluded because arguments are already logged and presented"）。そこで「誘導」と「強制」を組み合わせます。

| 拡張点 | 役割 |
|---|---|
| `ctx.systemPrompt.section` | 委譲前に内容を判定し、安全なら `provider`/`model` を明示して低コスト経路へ、危険なら省略して親モデルを継承する、という方針をシステムプロンプトに注入 |
| `ctx.tools.register` (`sensitive_content_check`) | テキストを決定論的に判定して `sensitive: true/false` と一致ルールを返す（モデルの自己判断に頼らない） |
| `ctx.tools.register` (`cost_route_status`) | 設定された経路を実際に HTTP で叩き、使えるか／なぜ使えないかを報告（`FreeTierError` もここで検出） |
| `ctx.on('tools/pre-execute')` | **安全側の強制**：機密を含む内容を低コスト経路に流そうとした委譲を deny し、`provider`/`model` を外して再委譲するよう促す |

`provider`/`model` を委譲ツールが公開するには、プリセット側の `tool-subagent` が `modelSelectionSettings: true` である必要があります（同梱の Web プリセットは既定で true）。あわせて Host 設定 `subagent-model-selection-settings` の `allowedModels` に経路を登録します（`cordis.patch.yml` に含めてあります）。

## 検出ルール

`block`（＝機密。低コスト経路に送らない）: メールアドレス / 携帯・固定電話番号 / マイナンバー等の12桁番号 / 郵便番号 / 住所 / 敬称つき氏名 / 個人情報を示す語 / APIキー・トークン / 秘密鍵 / パスワード等の代入 / 機密区分（社外秘・confidential 等）/ 顧客・社内文書語 / Luhn 検証を通るカード番号

`note`（報告のみ）: ローカル絶対パス / プライベートIP

一致した値はレポートでマスクされ（`ya＊＊＊＊jp` のように）、生値は返しません。

## インストール

### 1. プロファイルの patch に追記する（今回の環境で採用）

`/root/.dsh/profiles/web/cordis.patch.yml` に追記します（`cordis.patch.yml` の内容をそのまま利用）:

```yaml
- insert:
    - id: subagent-cost-router
      name: "/root/dsh-subagent-cost-router/index.js"
      config:
        routes:
          - { provider: opencode, model: nemotron-3-ultra-free, reasoningEffort: max, api: chat }
- id: subagent-model-selection-settings
  name: "@deepseek-ai/dsh-tool-subagent/model-selection-settings"
  config:
    enabled: true
    allowedModels:
      - { provider: opencode, model: nemotron-3-ultra-free }
```

反映には Host の再起動が必要です（新しいローダー行は HMR では追加されません）。

### 2. バンドルとして入れる

```sh
dsh plugin --profile web add /root/dsh-subagent-cost-router
```

または Plugin Manager の `install_bundle` にこのディレクトリを渡します。

## 設定（すべて任意）

| フィールド | 既定 | 意味 |
|---|---|---|
| `routes` | OpenCode Zen の無料モデル4件 | 安い順に並べた低コスト経路 |
| `delegationTools` | `[subagent, subagent_fork]` | 監視する委譲ツール名 |
| `injectPolicy` | `true` | システムプロンプトへの方針注入 |
| `enforceSensitiveRouting` | `true` | 機密＋低コスト経路の委譲を deny する。`false` で警告のみ |
| `allowlist` | `[]` | 検出から除外する正規表現（例: `"@example\\.com$"`） |
| `extraPatterns` | `[]` | 追加ルール `{ id, label, pattern, severity }` |
| `credentialEnv` | `OPENCODE_API_KEY` | `cost_route_status` の疎通確認に使う資格情報 |
| `endpoint` | `https://opencode.ai/zen/v1` | 疎通確認先 |
| `probeTimeoutMs` | `20000` | 1経路あたりのタイムアウト |
| `policySectionOrder` | `1500` | プロンプト内の挿入順 |

## 検証

```sh
node --test test/index.test.mjs      # 21件のユニットテスト
node test/activation-check.mjs       # 実 dsh-tools / dsh-system-prompt での起動・ポリシー検証
```

`activation-check.mjs` は本物の cordis + `@deepseek-ai/dsh-tools` + `@deepseek-ai/dsh-system-prompt` を起動し、次を確認します。

- 2つのツールが実レジストリに登録され、実パイプライン経由で実行できる
- 方針セクションが実プロンプト組み立てに載る
- 機密＋低コスト経路の委譲が deny される
- 機密なし＋低コスト経路、および機密＋セッションモデルは通る

エージェントからは `cost_route_status` を呼ぶと経路の生死を確認できます。

## 既知の制約

- 引数の書き換えは DSH の設計上できないため、**低コスト経路の選択自体はモデルへの指示**です。強制できるのは「機密を安い経路に送らせない」方向だけです。
- 検出はヒューリスティックです。`allowlist` / `extraPatterns` で現場に合わせて調整してください。判定は deny 側（安全側）に倒れます。
- `subagent_fork` はベース構成でモデル選択を公開しないため、fork は親モデルを継承します。
- OpenCode 無料枠の 403 は**仕様**です。回避実装は入れていません。

## ライセンス

MIT
