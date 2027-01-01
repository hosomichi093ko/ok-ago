# OK-AGO — Small Tools, Better Days.

## 導入
1. Supabase等で専用PostgreSQLを作成。接続文字列（IPv4対応のSession pooler推奨）を取得。
2. このフォルダの中身をGitHubのPrivateリポジトリへアップロード。実際のSecretsは絶対にコミットしない。
3. Streamlit Community CloudでNew app、対象リポジトリ、app.py、Python 3.11を選択。Publicでデプロイ。
4. Advanced settings / Secrets に .streamlit/secrets.example.toml の内容を貼り付け、実際の接続文字列と独立した長いランダムな管理者初期PW・登録コードに変更。
5. kosuke.oku でログイン。初回は管理者初期PWを使い、Google Authenticator等にQRを登録し、登録コード・6桁コード・新PWを入力。
6. 管理者画面で利用者を登録。初期PWはユーザ名。表示された個別登録コードを本人に別経路で渡す。初回PW変更必須。

ローカルでは Python 3.11 で `pip install -r requirements.txt`、例のSecretsを `.streamlit/secrets.toml` にコピーして編集、`streamlit run app.py`。

## 仕様と制約
- 共有は相互承認後のみ。非公開は本人のみ。公開で共有者未指定の場合は全承認済みユーザに公開。経費管理は対象外。
- 12時間固定セッション。Cookieはブラウザ側コンポーネントを使用するためHttpOnlyではない。公開運用前にセキュリティレビュー推奨。DB管理者はDBにアクセス可能。TOTP秘密鍵はDBに保存されるためDBアクセスを厳格に制限すること。
- アラーム・タイマー・リマインダーは該当画面を開いて音/通知を許可した状態のみ。スマホのバックグラウンドや画面ロック中は保証されない。通知許可はiframeの制限で失敗する場合があり、その場合は画面内表示のみ。
- Pythonはメモに >python と入力すると表示される独立したブラウザ実行欄。Pyodide CDNを利用し30秒で停止。コード欄は永続化されない。サーバー実行なし。
- Word出力は基本的な文字装飾と段落内画像・チェック項目に対応。完全なレイアウト再現は未対応。
- チャットは画面再実行時に更新。月次繰り返しは該当日がない月をスキップ。予定の繰り返しは終了期限なし。
- 管理者削除は利用者のデータを削除する。ログは認証・ユーザ管理操作中心。バックアップを設定すること。
- この版は構文チェックのみ。実DB接続、スマホ、二要素認証、ブラウザコンポーネントの結合テストは未実施。
