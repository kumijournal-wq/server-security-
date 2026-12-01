# Cloudflareで診断画面を公開する

Cloudflare Tunnelを、n8nが動作するマシンの公開用ゲートウェイ `http://127.0.0.1:17844` に接続します。画面とサンプルはゲートウェイが直接配信します。入力されたURLの診断・採点・項目ごとの対策にはn8nを使用します。

## このMacの自動再起動と現在の公開URL

プロジェクトのフォルダーで `./公開URLを開く.command --cloudflare` を実行すると、このMacの現在のQuick Tunnelを開きます。共有するURLはブラウザのアドレス欄、または `.runtime/cloudflare/public-url.txt` から取得できます。トンネルの作り直し時にはCloudflareが新しいホスト名を発行するため、以前共有した相手には新しいURLを案内します。[Quick Tunnelの仕様](https://developers.cloudflare.com/tunnel/get-started/quick-tunnels/)

macOSのログイン時に公開・診断サービスを起動するには、このプロジェクトの `.runtime/cloudflare/cloudflared` にmacOS用の実行ファイルを配置し、Node.js 24以降とn8nのパスを指定します。[cloudflaredの入手先](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/downloads/)

```sh
python3 scripts/install-public-agents.py --node /absolute/path/to/node --n8n /absolute/path/to/n8n
```

公開サービスのプロセスが終了すると、ユーザーのlaunchdが再起動します。診断サービスが停止した場合も、起動処理を60秒間隔で開始します。ログインしたMacがネットワークに接続され、プロジェクトのドライブがマウントされている必要があります。n8nの準備が終わるまでは、サンプルの閲覧・CSV出力を利用できます。`/health` がHTTP 200を返すと、入力URLの診断を利用できます。

プロジェクトを外付けドライブに置くと、初回の自動起動時にmacOSが「node」のリムーバブルボリュームへのアクセスを確認することがあります。自動起動ジョブの出力は `~/Library/Logs/SiteSignal/` にあります。

自動起動を停止する場合は次を実行します。再度有効にするときは各ラベルを `launchctl enable` で有効にし、上の導入コマンドを再実行してください。

```sh
launchctl disable "gui/$(id -u)/jp.sitesignal.publication"
launchctl disable "gui/$(id -u)/jp.sitesignal.diagnostics"
launchctl bootout "gui/$(id -u)/jp.sitesignal.publication"
launchctl bootout "gui/$(id -u)/jp.sitesignal.diagnostics"
```

## 固定ドメインでの公開

1. [開発用README](../README.md)の手順で診断サービスを起動し、ローカルでサンプル結果が表示されることを確認します。
2. Cloudflareで管理するドメインを用意し、ダッシュボードの Networking → Tunnels でトンネルを作成します。画面に従い、このマシンに `cloudflared` をセットアップします。[Cloudflareのトンネル作成手順](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/get-started/create-remote-tunnel/)
3. Published application のホスト名を設定し、Service URL を `http://127.0.0.1:17844` にします。HTTP Host Header は初期設定の空欄を使用し、ブラウザーがアクセスした公開ホスト名を渡します。[Cloudflareのオリジン設定](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/configure-tunnels/origin-parameters/)
4. リポジトリ直下から、下記の例のURLを実際の公開URLに置き換えて実行します。

```sh
SITE_CHECK_PUBLIC_ORIGIN=https://check.example.org node scripts/cloudflare-gateway.mjs
```

5. トンネルを起動します。トークンファイルを使う場合は、リポジトリ外のオーナーだけが読み取れる場所に保存し、`cloudflared tunnel run --token-file /path/to/tunnel-token` を実行します。[Cloudflareの起動パラメーター](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/configure-tunnels/run-parameters/)
6. 公開URLの `/health` で `ready` が `true` になること、公開画面にURLを入力すると127項目の根拠と対策が返ることを確認します。

## 一時URLでの公開

ドメインやCloudflareアカウントを使わず開発版を公開する場合は、診断サービスを起動後に以下を実行します。[CloudflareのQuick Tunnel](https://developers.cloudflare.com/tunnel/get-started/quick-tunnels/)

```sh
cloudflared tunnel --url http://127.0.0.1:17844
```

表示された `https://….trycloudflare.com` の実際のURLを `SITE_CHECK_PUBLIC_ORIGIN` に設定して、別のターミナルで公開用ゲートウェイを起動します。トンネルを終了するとこのURLも終了します。再度トンネルを作成するときは、新しいホスト名でゲートウェイを起動し直します。

## 診断の範囲

一般のURLは入力ページと、そのHTMLが直接参照する同じオリジンのCSS・Webマニフェスト（各最大1件）を調べます。通常の応答に現れたCORSの宣言と、入力URLが返すOAuth・OpenID Connectの認可転送も判定に使います。診断サービスの起動時に `SITE_CHECK_DNSSEC_RESOLVER=cloudflare` を設定すると、一般のURLでもCloudflareのDNS over HTTPSを使って対象ホスト名のアドレスレコードを検証します。

公開画面自身のホストと、運営者が管理権限を確認したホストでは、最大5ページ、関連する公開資料・DNSも確認します。対象ホストを追加する場合は、ゲートウェイの起動時に `SITE_CHECK_PUBLIC_TARGETS` を指定します。

```sh
SITE_CHECK_PUBLIC_ORIGIN=https://check.example.org \
SITE_CHECK_PUBLIC_TARGETS=www.example.org,help.example.org \
node scripts/cloudflare-gateway.mjs
```

指定したホスト名と完全一致する場合に適用します。サブドメインは個別に記載します。公開ゲートウェイは1分あたり同じ接続元から8回、全体で24回までの診断・サンプル要求を受け付け、同時実行は3件までです。上限に達した場合はHTTP 429と再試行までの秒数を返します。
