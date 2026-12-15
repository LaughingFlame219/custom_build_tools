# NW障害試験 自動化ツール (Tera Term / ExPing 連携版)

Windows PC から **Tera Term** で機器に障害を投入し、**ExPing** で疎通と断時間を測り、合否を自動で判定する Web ツールです。

```
 ブラウザ (Web UI)
    │
 nwfault (Python)
    ├─ Tera Term : TTLマクロを自動生成 → ttpmacro.exe で実行
    │              (IF shutdown / no shutdown / show コマンド / 機器からの ping)
    └─ ExPing    : 宛先ファイルと #CONFIG# を自動生成 → ExPing.exe -R -C -O で実行
                   (判定用 ping / 障害前後の連続 ping → 結果CSVから断時間を算出)
```

> 画面は「作業」「ExPing」「Tera Term」「機器」「設定」の5つです。
> (以前あった自動試験用の「シナリオ」画面は外しました)

## 起動から終了までの流れ

### 初回だけ (画面で設定)
1. `main.py` を実行 → ブラウザで画面が開く
2. **設定** タブ: Tera Term (ttpmacro.exe) と ExPing.exe の場所、既定の保存先、ファイル名のルールを入力 →「設定を保存」
   - 「動作テスト」で ExPing が動くか、停止して保存できるかを確認
3. **機器** タブ:「＋ 機器を追加」で機器名・種別・IP・接続方法・ユーザー名・パスワードを登録
   - 「接続テスト」で Tera Term からログインできるか確認

### 毎回の作業 (作業タブ)
0. よく使う組み合わせは **作業テンプレート** に保存しておくと、選ぶだけで 宛先・機器・接続方法・コマンド・保存先 がすべて入ります (項番だけ入れて開始)
1. 項番・作業名を入力 (保存されるファイル名の例が表示されます)
2. ExPing の宛先、Tera Term で使う機器と接続方法、開始時・終了時のコマンド、保存先を指定
   - コマンドは「共通」と「機器ごと」の2段階。機器の行の「コマンド」を開くと、その機器だけのコマンドを書けます (空なら共通を使う)
   - 「この機器の既定コマンドとして保存」すると、次回からその機器を選ぶだけで入ります (機器タブの「既定のコマンド」でも編集可)
3. **開始** ボタン
   1. 宛先ごとに ExPing を起動 (連続 ping)
   2. 機器ごとに Tera Term で接続・ログイン (SSH / Telnet / コンソール / ログインマクロ)
   3. ログ取得を開始
   4. **Enter を 5 回**
   5. 開始時のコマンドを実行 (`--More--` が出たら自動でスペース)
   6. **Enter を 10 回**
   7. 作業中: 画面が実行中の表示に切り替わり、経過時間・宛先ごとの ExPing (緑=OK / 赤=NG中)・機器ごとの Tera Term の状態が出ます。Tera Term は開いたまま (ログ取得中) なので手で作業できます
4. **終了** ボタン
   1. 終了時のコマンドを実行
   2. **Enter を 5 回**
   3. Tera Term のログを保存して切断
   4. ExPing を停止 (中断 → Ping結果の保存 → 閉じる) して結果を保存
   5. 集計 (送信・ロス・断回数・最大断) を画面と 集計.csv に出す
5. 「← 新しい作業へ」で入力画面に戻る (入力内容は残っているので、項番を変えて次の作業へ)

Enter の回数は「設定」タブで変えられます (0 にすると送りません)。

### 保存のしかた (1つのフォルダに貯めていく)

保存先に、作業ごとのフォルダを作らずにそのまま貯めていきます。

```
保存先\
  3-1_TKY-CORE-01.log        ← Tera Term ログ (項番_ホスト名.log)
  3-1_core2.log
  3-1_10.10.0.10.csv         ← ExPing 結果 (項番_宛先.csv)
  3-1_10.10.0.20.csv
  集計_3-1_20261209-231044.csv
  3-2_TKY-CORE-01.log …
  _記録\                     ← 作業記録 (json)・宛先一覧
```

- 同じ名前のファイルがあるときは `_2`, `_3` … を付けて上書きしません
- Tera Term のマクロや ExPing のコピーなどの作業用ファイルは一時フォルダに置き、保存先には残しません
- 作業ごとに分けたい場合は、保存先欄の「作業ごとにフォルダを分ける」をオンにします

## 動作環境

- Windows 10 / 11
- Python 3.10 以上
- Tera Term 5 (4.x でも可)。ttpmacro.exe を使います
- ExPing 1.3x

## セットアップ

1. Python パッケージを入れる
   ```
   pip install -r requirements.txt
   ```
2. **ExPing をツール専用にコピーする** (例: `C:\tools\ExPing\`)
3. `config.yaml` に Tera Term と ExPing の場所を書く
   ```yaml
   teraterm:
     ttpmacro: 'C:\Program Files (x86)\teraterm5\ttpmacro.exe'
   exping:
     exe: 'C:\tools\ExPing\ExPing.exe'
   ```
4. `inventory.yaml` に機器 (名前・種別・IPアドレス) を書く
5. **`main.py` を実行** (ダブルクリック、`python main.py`、または `start.bat`) → ブラウザで画面が開きます
   - すでに起動している場合は、画面を開くだけです
   - 終了は黒いウィンドウを閉じるか Ctrl+C
6. 画面の **「機器」タブで、機器ごとにユーザー名・パスワード・接続方法を登録**

## 設定タブ

| 項目 | 内容 |
|---|---|
| Tera Term | ttpmacro.exe の場所、画面表示の有無、ログのタイムスタンプ、プロンプト待ち・ログイン待ちの秒数、Enter 自動入力の回数 (開始前/開始後/終了後) |
| ExPing | ExPing.exe の場所、実行間隔、タイムアウト、ブロックサイズ、-H、ExPing.ini の自動調整、動作テスト |
| 保存先 | 既定の保存先フォルダ |
| ファイル名のルール | 作業フォルダ名 / Tera Term ログ名 / ExPing 結果ファイル名 / ExPing・Tera Term タブのフォルダ名 |

ファイル名のルールは `{項目}` の組み合わせで書きます (項目はクリックで挿入。入力すると例が表示されます)。

| 項目 | 中身 |
|---|---|
| `{日時}` `{日付}` `{時刻}` | 20261209-213012 / 20261209 / 213012 |
| `{項番}` | 画面で入力した項番 (ExPing で空のときは宛先リストの順番) |
| `{作業名}` | 作業名 / 名前 / ラベル |
| `{ホスト名}` | 機器タブで登録したホスト名 (空なら機器名) |
| `{機器}` `{IP}` `{接続}` | 機器名 / IP アドレス / SSH・Telnet・コンソール・マクロ |
| `{宛先}` `{備考}` `{連番}` | ExPing の宛先 / 備考 / 宛先リストの順番 |

初期値: 作業フォルダ `{日時}_{項番}_{作業名}`、Tera Term ログ `{項番}_{ホスト名}.log`、ExPing `{項番}_{宛先}.csv`

## 機器タブ

「＋ 機器を追加」で登録し、各機器のカードで変更・削除・接続テストができます。

| 項目 | 内容 |
|---|---|
| 機器名・ホスト名・種別・IP アドレス・ポート | 種別: Cisco IOS / IOS-XE / NX-OS / IOS-XR / Arista EOS / Juniper Junos / Palo Alto (PAN-OS) / FortiGate / Linux |
| 接続方法 | SSH / Telnet / コンソール (COM・速度) / ログインマクロ (TTL) |
| ユーザー名・パスワード・enable | 機器ごとに登録 (暗号化保存)。他の機器からコピー可 |
| 詳細 | プロンプトの正規表現 (空なら自動)、SSH 公開鍵ファイル |

設定ファイル (config.yaml / inventory.yaml) を直接編集する必要はありません (「設定」タブの上級者向け欄で直接編集もできます)。

### Palo Alto / FortiGate

| 種別 | ページャ | 設定投入を選んだとき |
|---|---|---|
| Palo Alto (PAN-OS) | `set cli pager off` を自動で実行 | `configure` → コマンド → `commit` → `exit` |
| FortiGate | 設定を変えずに切れないため、`--More--` が出たら自動でスペースを送る | コマンドをそのまま実行 (`config …` 〜 `end` を書く) |

プロンプトは `admin@PA-VM>` / `FGT60F #` / `FGT60F (global) #` の形を自動で判定します。

## 機器ごとのログイン情報

「機器」タブで機器ごとに登録します。

| 項目 | 内容 |
|---|---|
| 接続方法 | SSH / Telnet / コンソール (COM番号・速度) / ログインマクロ |
| ユーザー名・パスワード | 機器ごとに登録。「他の機器からコピー」もできます |
| enable パスワード | 必要な機器だけ。ログイン後に `>` (ユーザーモード) なら自動で enable します |

- パスワードは **Windows の DPAPI で暗号化** して `credentials.dat` に保存します。保存した Windows ユーザーでしか、その PC 上で復号できません
- 画面にはパスワードを表示しません (「登録済み」とだけ出ます)
- Tera Term には実行するときだけ環境変数 (`NWF_USER` / `NWF_PASS` / `NWF_ENABLE`) で渡します。TTL ファイル・ログ・証跡には書きません
- 画面で変えた接続方法などは `device_settings.yaml` に保存され、`inventory.yaml` より優先されます

## ログインマクロの組み込み

別に作ったログインマクロ (TTL) を機器ごとに指定できます。「機器」タブで接続方法を **ログインマクロ** にして TTL ファイルを選びます。

```
ツールのマクロ
  ├─ include ログインマクロ (接続・ログインはマクロに任せる)
  │     connect …
  │     ← ここにツールがログ取得 (logopen) を差し込む (ログインの様子からログに残る)
  │     wait / sendln …
  ├─ 接続を確認、プロンプトを待つ
  └─ ページャ無効化 → コマンド実行 → (作業タブなら待機 → 終了コマンド) → ログ終了・切断
```

取り込むときに、元のマクロを次のように読み替えます (元のファイルは変更しません):

- 最初の `connect` の直後に、ツールのログ取得を差し込む
- `end` は `exit` に置き換える (ツールのマクロごと終わらないように)
- マクロ自身の `logopen` / `logclose` / `disconnect` / `closett` は無効にする (ログと切断はツールが担当)

ログインマクロの中では、次の変数が使えます。パスワードをマクロに直接書かずに済みます:

| 変数 | 中身 |
|---|---|
| `nwf_user` / `nwf_pass` / `nwf_enable` | 「機器」タブで登録したユーザー名・パスワード・enable パスワード |
| `nwf_host` / `nwf_port` | inventory の IP アドレス・ポート |
| `nwf_com` / `nwf_baud` | コンソールの COM 番号・速度 |

例:
```
msg = nwf_host
strconcat msg ':22 /ssh /2 /auth=password /user='
strconcat msg nwf_user
strconcat msg ' /passwd='
strconcat msg nwf_pass
connect msg
```

- 読み替えたマクロは一時フォルダに作り、ログイン後に削除します (元のマクロにパスワードが書かれていても証跡フォルダには残りません)
- ログインマクロがプロンプトまで進めなかった場合も、ツールが Username: / Password: に登録済みの情報で応答します

## 使い方

1. **機器** タブ
   - 「ExPing 動作テスト」で ExPing が動くか確認
   - 各機器の「接続テスト」で Tera Term からログインできるか確認 (`show version` を実行)
2. **シナリオ** タブ: シナリオを開いて **ドライラン** → 投入コマンドを確認
3. **実機で実行…** → 確認ダイアログでチェックして実行
4. **実行** タブ: 進行・判定・断時間グラフ・ログを確認。中断ボタンで即復旧
5. 終了後、**証跡ファイル** (TTL・Tera Term ログ・ExPing 結果CSV) と CSV/JSON をダウンロード

証跡は `results\<実行ID>\` にも保存されます。

## Tera Term の動き

1 操作ごとに TTL を生成して `ttpmacro.exe` で実行します。

```
connect 'ホスト:22 /ssh /2 /nosecuritywarning /auth=password /user=… /passwd=…'
logopen  … (証跡ログ)
waitregex プロンプト
sendln 'terminal length 0'        ← Junos は set cli screen-length 0
sendln 'configure terminal' / 'interface Gi0/1' / 'shutdown' / 'end'
logclose → disconnect → closett
```

- ユーザー名・パスワードは「機器」タブで機器ごとに登録したものを、実行時だけ環境変数で渡します
- プロンプトが戻らない・ログインできない場合は試験をエラーにして、注入済みの障害を自動で戻します
- `inventory.yaml` の `prompt:` にホスト名入りの正規表現を書くと、プロンプト判定が確実になります
- パスワードに空白を含む場合は Tera Term の `/passwd=` で渡せないため、公開鍵 (`keyfile:`) を使ってください
- `config.yaml` の `teraterm.show_window: false` で Tera Term を非表示にできます

機種別の投入コマンド:

| 機種 | リンク断 | 復旧 |
|---|---|---|
| cisco_ios / xe / nxos / arista_eos | configure terminal → interface X → shutdown → end | no shutdown |
| cisco_xr | configure → interface X → shutdown → commit → end | no shutdown |
| juniper_junos | configure → set interfaces X disable → commit and-quit | delete interfaces X disable |
| linux | sudo ip link set dev X down | up |

## ExPing の動き

宛先ごとに専用の宛先ファイルと環境ファイルを作り、ExPing を起動します。

```
measure_10.10.0.10_xxxx.def            ← 宛先
measure_10.10.0.10_xxxx.def.#CONFIG#   ← PingCount / PingWait / TimeOut / Parmanent=0
ExPing.exe measure_….def -R -C -O measure_…_result.csv
```

- 回数指定で実行するので、終わると ExPing は自動で閉じます (定期実行は使いません)
- 複数の宛先は宛先ごとに ExPing を同時に起動します
- 断時間の出し方
  - 結果の日時がミリ秒まであれば: **最後のOK → 次のOK の時刻差**
  - 秒までしかなければ: **連続NG数 ×(タイムアウト + 実行間隔)** で推定 (画面に「推定」と表示)
  - 分解能を上げたい場合は `exping.timeout_ms` を小さくします (例: 200)

## 保存先フォルダ

作業・ExPing・Tera Term・シナリオの各画面の下にある「保存先」で、結果の保存先を指定できます。

- 「参照…」で Windows のフォルダ選択ダイアログが開きます。パスを直接入力しても構いません
  (例: `D:\作業ログ\2026-12`、共有フォルダ `\\fileserver\share\エビデンス`、`%USERPROFILE%\Documents\NW試験`)
- フォルダがなければ作成します。書き込めない場合は開始前にエラーになります
- 「保存先の中に『日時_名前』のフォルダを作る」
  - ON (初期値): `保存先\20261209-212614-6374_作業名\` の中に保存。続けて実行しても上書きされません
  - OFF: 保存先に直接保存
- 指定した保存先は画面ごとにブラウザが覚えます (次回も同じ保存先が入った状態で開きます)
- 何も指定しない場合は `config.yaml` の `save_dir`、それも空なら このツールの `results\<種類>\` に保存します
  ```yaml
  save_dir: 'D:\作業ログ'
  ```
- 結果画面の「フォルダを開く」でエクスプローラーが開きます。画面のリンクからダウンロードもできます
  (セキュリティのため、ダウンロードできるのは保存先として使ったフォルダの中だけです)

## 作業タブ: 開始 → 作業 → 終了 をまとめて実行

工事・切替作業の前後で、ExPing と Tera Term ログをまとめて取るための画面です。

```
［開始］ ExPing を宛先ごとに起動 (連続)
          ↓ 指定秒数待つ
        Tera Term で接続 (SSH / Telnet / コンソール) → ログ取得開始 → 開始時のコマンド
          ↓
［作業中］ Tera Term は開いたまま (ログ取得中)。この間は Tera Term で自由に手作業できます
          ↓  画面の「終了」ボタン
［終了］ 終了時のコマンド → ログ取得終了 → 切断
          ↓ 指定秒数待つ (ログを取り終えたタイミング)
        ExPing を終了して結果を保存
```

保存先:
```
results\work\<日時>_<作業名>\
  teraterm\core1_20261209-211045.log      ← 開始〜終了の全ログ (手作業分も含む)
  teraterm\core1_20261209-211045.ttl
  exping\10.10.0.10_サーバ1\10.10.0.10_サーバ1.csv
  exping\集計.csv                          ← 宛先ごとの送信・ロス・断回数・最大断
  作業記録.json
```

- 「中止」は終了コマンドを実行せずに Tera Term を閉じ、ExPing を終了・保存します
- 作業中に Tera Term を手で閉じた場合は「Tera Term が閉じられました」と表示されます
- 開始/終了のコマンドはそれぞれ「設定投入」(コンフィグモードで実行) を選べます
- 終了コマンドは、ツールが Enter を1回送ってプロンプトを確認してから実行します。手作業でコンフィグモードに入ったままにしないでください

### ExPing の保存名

ExPing の結果は **`項番_宛先.csv`** で保存します。

- 画面の「項番」欄に試験項番 (例: `3-1`) を入れると `3-1_10.10.0.10.csv`、`3-1_10.10.0.20.csv`
- 項番が空なら宛先リストの順番で `1_10.10.0.10.csv`、`2_10.10.0.20.csv`
- 同じ名前のファイルが既にあるときは `_2`, `_3` … を付けて上書きしません
- 項番は作業フォルダ名にも入ります (`<日時>_<項番>_<作業名>\`)
- ExPing.exe のコピーなど作業用ファイルは `exping\_work\` に分けています
- 「終了」を押した時点でまだ NG が続いていた宛先は、画面と集計.csv に「終了時NG継続」と出ます

## 接続方法 (SSH / Telnet / コンソール)

作業タブ・Tera Term タブでは、機器ごとに接続方法を選べます (初期値は inventory.yaml の `connection`)。

| 接続方法 | Tera Term への指定 | ログイン |
|---|---|---|
| SSH | `ホスト:22 /ssh /2` | ユーザー名・パスワード (または公開鍵) を接続時に渡す |
| Telnet | `ホスト:23 /nossh /T=1` | Username: / login: / Password: に自動で応答 |
| コンソール | `/C=COM番号 /BAUD=速度` | Enter を送り、Username: / Password: が出たら自動で応答 |

- コンソールは COM 番号と速度 (9600〜115200) を選びます。同じ COM を2台で選ぶとエラーになります
- 「Press RETURN to get started」や `[yes/no]` (初期設定ダイアログ) にも応答します

## ExPing の「止めるまで連続 → 停止時に保存」の仕組み

ExPing は「中断」すると -O の自動保存をしない仕様です。そこで停止時は、人が操作するのと同じ手順をツールが ExPing の画面に対して自動で行います (Windows の標準機能で操作。追加のソフトは不要)。

1. メニュー「中断」
2. メニュー「Ping結果の保存」
3. 保存ダイアログのファイル名欄に保存先を入れて「保存」
4. ExPing を閉じる

**ExPing の「ログ自動保存」は ON でも OFF でも保存できます。**

- 宛先ごとに ExPing.exe を専用フォルダへコピーし、専用の ExPing.ini (結果の自動削除 OFF) で動かします
- 保存ファイル: `<宛先>_<備考>\<宛先>_<備考>.csv`
- ログ自動保存が ON の場合は `…_自動ログ.csv` にも記録され、
  - 作業中の画面に送信数・ロス・「NG中」が出ます (OFF の場合、途中経過は ExPing の画面で確認)
  - 画面操作での保存に失敗したときの予備として使います
- **初めて使う前に**「機器」タブの **「連続→停止して保存」** を押してください。8秒間 ping した後に上の操作を自動で行い、保存できたかを表示します。失敗した場合は ExPing のメニュー構成を表示するので、その内容を送ってもらえれば合わせます
- 自動操作中 (数秒) は ExPing の画面やダイアログに触らないでください

## 手動操作の画面

### ExPing タブ: 宛先を指定して ExPing を宛先ごとに起動

1. 宛先を1行1つで書く (ExPing.def と同じ書式。半角スペースの後は備考)
   ```
   10.10.0.10 サーバ1
   10.10.0.20 サーバ2
   ```
   「名前を付けて保存」で宛先リストを保存し、次回は「読込」で呼び出せます (`exping_targets\名前.txt`)。
2. 実行条件を **回数**・**時間(分)**・**止めるまで連続** から選ぶ。間隔・タイムアウトも指定可
3. 「ExPing 起動」→ **宛先ごとに ExPing.exe が1つずつ起動** します (画面で様子を見られます)
4. 各 ExPing の ping が終わった時点で、結果を自動で保存します
   ```
   results\exping\<日時>_<名前>\
     10.10.0.10_サーバ1.csv
     10.10.0.20_サーバ2.csv
     宛先.txt
   ```
   画面には宛先ごとの送信数・ロス・断回数・最大断が出ます。「フォルダを開く」でエクスプローラーが開きます。

- 時間指定は「時間 ÷ 間隔」を ping 回数にして ExPing に渡します。NG が続くとタイムアウト待ちの分だけ長くかかります
- 回数・時間指定の ExPing は「中断」すると結果を保存しない仕様です。途中で止めたい場合は「止めるまで連続」を選び、「停止して保存」で止めてください

シナリオからも保存した宛先リストを使えます:
```yaml
measure:
  target_list: サンプル宛先     # exping_targets\サンプル宛先.txt の宛先を全部同時に計測
```

### Tera Term タブ: ログ取得を自動で開始してコマンド実行

1. 機器を選ぶ (複数選ぶと同時に実行)
2. コマンドを1行1つで書く (`!` 始まりはコメント)。「名前を付けて保存」で `commands\名前.txt` に保存
3. 「Tera Term で実行」→ 各機器で次の順に動きます
   1. Tera Term で SSH 接続
   2. **ログ取得を開始** (logopen。タイムスタンプ付きも選べます)
   3. ページャを無効化 (terminal length 0 など)
   4. コマンドを順に実行
4. ログは機器ごとに保存されます
   ```
   results\teraterm\<日時>_<ラベル>\core1_20261209-205608.log
   ```
   画面でコマンドごとの出力を確認できます

オプション:
- **設定投入**: 機種に合わせてコンフィグモードに入ってから投入します (IOS: configure terminal 〜 end / Junos: configure 〜 commit and-quit)。実行前に確認が出ます
- **実行後も Tera Term を開いたまま**: コマンド実行後もログ取得と接続を続けます。そのまま手で作業でき、Tera Term を閉じるまでログに残ります

## シナリオの書き方 (scenarios\*.yaml)

```yaml
name: 試験名
on_fail: continue          # continue: NGでも続行 / abort: 即中止して自動復旧
steps:
  - name: リンク断
    measure:               # ExPing で断時間を計測
      targets: [10.10.0.10, 10.20.0.10]
      interval_ms: 100
      pre_s: 3             # 注入前のベースライン(秒)
      duration_s: 30       # ExPing を回す合計時間(秒)
      expect: {max_outage_ms: 3000}   # 他に max_lost (NG回数の上限)
    fault: {type: link_down, device: core1, interface: Gi0/1}
    hold: 10               # 注入後の保持(秒)
    checks:
      - type: ping                     # ツールPCから (ExPing)
        target: 10.10.0.10
        count: 10
        expect: {max_loss_pct: 0}
      - type: ping                     # 機器から (Tera Term で ping コマンド)
        from: core1
        source: Loopback0
        target: 10.20.0.10
        count: 5
        expect: {max_loss_pct: 0}
      - type: command
        device: core1
        command: show ip ospf neighbor
        expect:
          contains: [FULL]
          not_contains: [DOWN]
          regex_count: {pattern: FULL, min: 1, max: 1}
      - type: http
        url: http://10.10.0.10/
        expect: {status: 200}
  - name: 切り戻し
    restore: all           # それまでに注入した障害を全部戻す
    hold: 5
```

遅延・ロスの注入 (`type: impairment`) は、回線の途中に Linux ブリッジ (netem 装置) を挟む構成で使えます。netem 装置には Tera Term でログインして `sudo tc qdisc …` を投入します (sudo をパスワードなしで実行できるようにしておいてください)。

## 実機がなくても試せる

「シミュレーション実行」は `inventory.yaml` の `simulation:` に書いた仮想トポロジで動きます。Tera Term・ExPing は起動しません。

## 注意

- 実機試験は作業許可を得た上で、必ずドライランで投入コマンドを確認してから実行してください
- 自動ロールバックに失敗した場合はログに赤字で表示されます。手動で復旧してください
- 管理用の経路と同じ IF を落とすと、ツールが機器に戻せなくなります
- Web UI に認証はありません。`start.bat` は自分の PC (127.0.0.1) だけで開く設定です
- ExPing の実行中に ExPing の画面で「中断」を押すと自動終了しなくなり、ツールがタイムアウトするまで待ちます
