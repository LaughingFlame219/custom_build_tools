# netconv — ASA → Palo Alto / FortiGate コンフィグ変換ツール

Cisco ASA (8.3 以降の構文) の `show running-config` を読み込み、

* **asa2pan**   … PAN-OS のコンフィグモード `set` コマンド (single vsys)
* **asa2forti** … FortiOS CLI スクリプト (central NAT モード)

を出力します。Python 3.8+ 標準ライブラリのみで動作します（追加パッケージ不要）。

## 起動方法（どちらか）

1. **`netconv.html` をダブルクリック** … ブラウザで GUI が開きます。インストール不要で、Python がない PC でも使えます。
2. **`main.py` を起動** … ダブルクリック、または `python main.py`。ソースを変更していれば `netconv.html` を作り直してからブラウザで開きます。

GUI は Python 実行環境（Pyodide）を cdn.jsdelivr.net から読み込むため、インターネット接続が必要です。
コンフィグはブラウザ内で処理され、外部には送信されません。

### コマンドラインで使う場合

```bash
python main.py asa2pan   asa.cfg -o pan.txt   --report pan_report.txt
python main.py asa2forti asa.cfg -o forti.txt --report forti_report.txt

# インターフェース名の割り当てを指定する場合（未指定は ethernet1/1.. / port1.. を順に割当）
python main.py asa2pan asa.cfg --dst-zone route --if-map GigabitEthernet0/0=ethernet1/3,GigabitEthernet0/1=ethernet1/4
```

### 複数台の ASA を1台に統合する

```bash
# 変換元ごとに分ける（Palo: vsys1, vsys2… / FortiGate: VDOM）… 既定
python main.py asa2pan   fw-a.cfg fw-b.cfg -o merged_pan.txt   --report merged_report.txt
python main.py asa2forti fw-a.cfg fw-b.cfg -o merged_forti.txt --merge separate

# 1つの vsys / VDOM にまとめる（名前の先頭に変換元名）
python main.py asa2forti fw-a.cfg fw-b.cfg --merge single -o merged_forti.txt

# 統合時のインターフェース指定は「変換元の番号:」を付ける
python main.py asa2pan fw-a.cfg fw-b.cfg --if-map 1:GigabitEthernet0/0=ethernet1/1,2:GigabitEthernet0/0=ethernet1/5
```

GUI ではファイルを複数選ぶ（またはドラッグ＆ドロップする）と「統合方法」が表示されます。

### インターフェースを物理ポートにするか VLAN にするか

```bash
# 既定: ASA と同じく、インターフェースごとに物理ポート
python main.py asa2forti asa.cfg --if-mode physical
# 全インターフェースを VLAN サブインターフェースにして 1 本のトランクへ
python main.py asa2forti asa.cfg --if-mode vlan --trunk port8
# インターフェースごとの指定（どちらのモードでも。指定しないものは --if-mode に従う）
python main.py asa2forti asa.cfg --if-mode physical \
    --if-map GigabitEthernet0/0=port7,GigabitEthernet0/1=port2:auto,GigabitEthernet0/2=port2:300,GigabitEthernet0/3=vlan
```

| `--if-map` の値 | 意味 |
|---|---|
| `port3` / `ethernet1/3` | 物理ポート（そのポート） |
| `phys` | 物理ポート（番号は自動） |
| `vlan` | VLAN（トランクポート上、ID は自動） |
| `300` | VLAN 300（トランクポート上） |
| `port2:300` / `ethernet1/2:300` | VLAN 300（port2 上） |
| `port2:auto` / `port2:` | VLAN（port2 上、ID は自動） |

ID が自動の場合は、ASA のサブインターフェースの VLAN ID を使い、なければ 100 番からの空き番号を使います。

`--report` には、インターフェース対応表・件数・**変換できなかった行（行番号付き）**・変換上の注意点が出ます。必ず確認してください。

## 変換対象

| ASA | PAN-OS | FortiOS |
|---|---|---|
| interface / nameif / subinterface(vlan) | ethernet / units + zone | port / VLAN IF + zone (nameif名) |
| Port-channel (LACP) / Redundant | aggregate-ethernet aeN（LACP mode 反映。Redundant は LACP なし ae） | aggregate（lacp-mode）/ redundant |
| ip address dhcp / pppoe [setroute]・vpdn・mtu | dhcp-client / pppoe（ユーザ名・認証方式）/ mtu | mode dhcp / pppoe（username, defaultgw）/ mtu-override |
| route | virtual-router static-route | router static |
| name / object network (host, subnet, range, fqdn) | address | firewall address |
| object-group network（入れ子可） | address-group | addrgrp |
| object service / object-group service / port-object / protocol / icmp-type | service, service-group, カスタムapp（ICMP type・IPプロトコル番号） | service custom / group |
| access-list extended + access-group (in / global) | security rules | firewall policy |
| eq / neq / lt / gt / range、送信元ポート、inactive、remark、log | ○ | ○ |
| 入力の揺れ：`perm`/`ext` 等の略記、`interface redundant 1` 等の空白入り・小文字IF名、`show access-list` 出力（hitcnt/ハッシュ付き）の貼り付け | ○ | ○ |
| object NAT（dynamic interface / pool、static、static PAT） | NAT rules | central-snat-map + VIP + ippool |
| twice NAT（identity、src/dst static、dynamic、after-auto、service、pat-pool、行番号挿入 `nat (a,b) 2 ...`） | NAT rules | central-snat-map + VIP(src-filter) |
| static PAT の送信側（送信元ポート＝実ポートの通信を公開IPへ） | 送信元ポート付き service の NAT ルール | central-snat の orig-port |

### 主な設計判断（ASA の挙動を再現するため）
* **宛先ゾーン/インターフェースはルーティングから決定**（ASA-to-FGT の route_checkup の考え方を採用）。ACE の宛先アドレスを接続ルート＋静的ルートで最長一致し、全ゾーンにならない限り `to any` / `dstintf any` ではなく具体的なゾーンを設定します（`--dst-zone any` で従来動作）。
* **ゾーン = ASA の nameif**。ポリシー順は `intrazone-deny → インターフェースACL → global ACL → security-level 暗黙許可 → 暗黙deny` に展開し、ASA の first-match 動作を再現。
* **security-level**：ACL の無いインターフェースは「高→低」許可ルールを生成（`same-security-traffic` も反映）。global ACL がある場合は生成しません。
* **PAN-OS は pre-NAT 宛先で照合**するため、ASA ACL の宛先（実IP）に static NAT がかかる場合は**公開側アドレス・公開ポートを自動追加**します（例：Cisco DMZ 例の `webserver` → `[webserver webserver-external-ip]`）。
* **PAN-OS の far-interface 保護**：ASA は入口以外のインターフェースIP宛を常に破棄するため、同等の deny ルールを生成。自インターフェースIP宛は管理プロファイルに委ねます（negate-destination）。
* **FortiOS は central NAT モード**を採用。ASA 8.3+ と同様にポリシーは実IPで書け、SNAT/DNAT がポリシーから分離されるため、構造をそのまま移せます。
* **ASA の static NAT（送信方向）→ FortiOS** は「ippool なしの central-SNAT ＋ static VIP」で出力。central NAT の SNAT 優先順位（nat-source-vip → ippool → VIP による逆方向SNAT → 出口IF）により、VIP の 1:1 対応がそのまま適用されます（subnet/range も正確なオフセット対応）。
* ACL/NAT から参照されるオブジェクトのみ出力（未使用オブジェクトは出しません）。

### 未対応（レポートに警告として出ます）
`access-group ... control-plane`（to-the-box ACL：管理アクセス設定で代替）、ethertype ACL、traffic zone（メンバIFは個別ゾーンとして変換）、PPPoE パスワード、
宛先 any の identity twice NAT（ASA は mapped IF へ強制転送するが、移行先は通常ルーティング：レポートで警告）、IPv6、8.2 以前の NAT 構文（static / global / nat-control）、VPN（crypto / tunnel-group / AnyConnect）、フェイルオーバー、動的ルーティング、time-range（常時有効として変換）、outbound access-group（概算変換）、pat-pool、宛先ポート変換付き twice NAT の逆方向、FortiOS の twice NAT subnet static（one-to-one ippool で近似）、インターフェース PAT フォールバック（FortiOS）。
PAN-OS 10.2 以降で Advanced Routing（logical-router）を有効にしている場合、static route の set コマンド体系が異なるため手修正が必要です。

## ベンダー資料で裏付けた仕様（v0.2 で反映）

| 項目 | 内容 | 反映 |
|---|---|---|
| ASA ポート名 | `kerberos`=750（88 ではない）、`rpc`=111、プロトコル `igrp`=9 | 修正 |
| ASA twice NAT `service` | 送信元ポート変換は `service 実 マップ`、宛先ポート変換は `service マップ 実`。どちらかはサービスオブジェクトの中身（source / destination）で決まる | 修正（以前は destination 句の有無で判定） |
| ASA NAT 順序 | section2 は static→dynamic、アドレス数の少ない順→IPの小さい順→名前順 | 一致を確認 |
| ASA global ACL | global ACL があると security-level の暗黙許可は無効 | 一致を確認 |
| PAN-OS NAT/ポリシー | NATルールの宛先ゾーン＝NAT前宛先の経路で決定、セキュリティポリシーは NAT前アドレス＋NAT後ゾーン、サービスは外部（NAT前）ポート | 一致を確認 |
| PAN-OS 名前 | 名前は63文字以内。オブジェクト名は英数字始まり（英数字・`_` `-` `.` 空白）、ルール名は英数字・空白・`-` `_` | 修正 |
| PAN-OS カスタムApp | `default ident-by-icmp-type type N` / `ident-by-ip-protocol N` | 一致を確認 |
| FortiOS central NAT | ポリシーの NAT 設定は無視され SNAT は central-snat-map、VIP はポリシー不要で宛先は実IP | 一致を確認 |
| FortiOS VIP ポートフォワード | ポリシーのサービスは内部（mapped）ポート | 一致を確認 |
| FortiOS SNAT 優先順位 | nat-source-vip → ippool → VIP逆方向SNAT → 出口IF | 反映（subnet static の近似を解消） |
| FortiOS 名前長 | zone 35、service/address 79 | 一致を確認 |

## 検証 (`verify/`)

実機が無い前提で、次の4段で検証しています。

1. **構文リント** … 生成テキストを PAN-OS/FortiOS の文法サブセット・値範囲・名前長・参照の存在（FortiOS は定義前参照も）でチェック
2. **ゴールデンテスト** … サンプルの意図（Cisco 技術文書の説明など）から**手書きした期待結果**と照合（変換コードに依存しない正解）
3. **差分シミュレーション** … 同じパケットを ①ASA シミュレータ（元コンフィグ）②PAN-OS シミュレータ ③FortiOS シミュレータ（**生成テキストだけを読む**）に通し、許可/拒否・出口ゾーン・NAT後アドレス/ポートが一致するか比較。各 ACE/NAT から作った狙い撃ちパケット＋ランダム2万件。
4. **ミューテーションテスト** … 変換器にわざとバグを15種入れ、上記で検出できるか確認（検証自体の検証）

```bash
python3 -m verify.run samples/*.cfg     # 結果: out/verification_report.txt, 変換結果: out/*.txt
python3 -m verify.mutation
```

### サンプル
| ファイル | 出典 |
|---|---|
| `01_cisco_dmz.cfg` | Cisco TechNote 115904「ASA DMZ 構成例」のコマンドをそのまま使用 |
| `02_forum_composite.cfg` | Cisco Community の投稿・Cisco 設定ガイドに掲載された断片（ASDM の DM_INLINE グループ、service-object、ICMP グループ、twice NAT、after-auto、IP-PBX の static PAT 等）を組み合わせ、伏せ字のアドレスを補完 |
| `03_edge_cases.cfg` | 境界ケース用に作成（subinterface、global ACL、neq/lt/gt、送信元ポート、inactive、fqdn、subnet static NAT、未対応行など） |
| `04`〜`06_jp_inetfw_*.cfg` | Cisco Community「ASA: ネットワーク構成別の設定例・テンプレート」→ Internet Firewall 設定例（固定IP / PPPoE / 冗長構成）のテンプレートそのまま（略記 `perm` 含む） |
| `07`〜`09_jp_nat_*.cfg` | 同 →「ASA: NATルールタイプ別の処理の違いと 設定例」の全セクション利用例・pat-pool/行番号挿入例・自動整列例（packet-tracer の結果を期待値に使用） |
| `10_jp_acl_scenarios.cfg` | Cisco「さまざまなシナリオのためのASAアクセスコントロールリストの設定」＋「FQDN ACL の設定例」 |
| `11_jp_interfaces_showacl.cfg` | 同 → LACP / Redundant Interface / Traffic Zone の設定例＋ `show access-list` 出力の貼り付け |
| `13_jp_dns_timeout.cfg` | Cisco TechNote 222075（日本語）「特定トラフィックの接続タイムアウト設定」の DNS 37 分の例（`show conn long` の 2m0s→37m0s を期待値に使用） |
| `14_inspect_policy.cfg` | Cisco ASA 設定ガイド（Application Inspection）のコマンドで構成：工場出荷の global_policy から `no inspect sip` / `no inspect esmtp`、`inspect icmp` 追加、FTP 2121 番の class-map 検査 |
| `15_ttl_port_classes.cfg` | ポート指定のみのグローバルクラス（→ FortiGate の per-port session-ttl）、ACL any/any のクラス、idle 0（無期限）、300 秒未満、idle なしのインターフェースクラス（グローバルより優先）の組み合わせ |
| `16_timeout_halfclosed.cfg` | `timeout half-closed 0:10:00` などを1行1キーワードで書いた手書き形式 |
| `17_timeout_abbrev.cfg` | 省略形のキーワード（`timeout co … half …` / `ud` / `ic`） |
| `18_inspect_timers.cfg` | 検査対象プロトコルのタイマー（sip / h225）、sctp、sip-invite、uauth（cut-through 認証あり）、変換できない timeout 一式 |
| `12_timeouts_mpf.cfg` | Cisco ASA 9.x Firewall 設定ガイド「Connection Settings」の global timeout と MPF（class-map / policy-map / `set connection timeout` / service-policy）の例 |

### 検証の限界
シミュレータは各 OS の公開仕様に基づくモデルです。**実機パーサの受理やバージョン差（PAN-OS 9.x〜11.x、FortiOS 6.4〜7.x のキーワード差）までは保証しません**。本番投入前に、PAN-OS はラボ機/VM で candidate config に投入して `validate`、FortiOS は VM で CLI スクリプトを実行して確認してください。

## v0.3 で Cisco 日本語設定例から見つかった修正点

| 見つかった問題 | 出典サンプル | 対応 |
|---|---|---|
| `access-list X perm tcp ...`（略記・extended 省略）を構文エラーで捨てていた | 06 冗長構成テンプレート | 略記を展開 |
| subnet オブジェクトを IP リテラルへ static NAT（`static 192.168.3.0`）すると host 扱いになっていた | 09 自動整列例 | 同じサイズのサブネットとして扱う |
| `pat-pool` を未対応で行ごと捨てていた | 08 pat-pool 例 | PAT プールとして変換 |
| `nat (dmz,outside) 2 source ...`（行番号挿入）の順序を無視していた | 08 | 指定位置に挿入して評価 |
| `access-group ... control-plane` を通過トラフィック用 ACL として適用していた（outside の ACL を上書き） | 10 ACL シナリオ | 変換対象外として警告 |
| static PAT の送信側（送信元ポート一致）を変換していなかった | 07 全セクション例 | PAN: 送信元ポート service の NAT／Forti: orig-port |
| same-security intra 許可時に「他IFアドレス宛て拒否」ルールが出ていなかった | 10 | 常に生成 |
| `ip address pppoe/dhcp setroute`・vpdn・mtu・Port-channel・`interface redundant 1` を変換できなかった | 05, 11 | 変換対応 |

## v0.4 セッションタイムアウト（session TTL）変換

### ASA 側で読むもの
- `timeout conn / udp / icmp / half-closed ...`（グローバル。`0` = 無期限）
- MPF: `class-map`（`match access-list` / `match port` / `match any`）→ `policy-map` 内の
  `set connection timeout idle / embryonic / half-closed / dcd` → `service-policy ... global|interface`
- 優先順位: 入口 IF のポリシー → 出口 IF のポリシー → global ポリシー、各ポリシー内は最初に一致した class
  （IF ポリシーのどの class にも一致しなければ global ポリシーで判定）

### 変換先

| ASA | PAN-OS | FortiOS |
|---|---|---|
| `timeout conn` | `deviceconfig setting session timeout-tcp` | `config system session-ttl` → `set default`（300〜2764800） |
| `timeout udp` | `... timeout-udp` | `config system global` → `set udp-idle-timer` |
| `timeout icmp` | `... timeout-icmp` | `session-ttl` の `config port`（protocol 1） |
| `timeout half-closed` | `... timeout-tcp-half-closed` | `config system global` → `set tcp-halfclose-timer` |
| class の `idle`（TCP） | 該当部分だけを切り出した `-tmoN` ルールを元ルールの**上**に生成し、service オブジェクトの `override yes timeout N`（1〜604800） | 同様に切り出したポリシーに `set session-ttl N`（300〜2764800） |
| class の `idle`（UDP） | 同上（UDP service の override timeout） | 切り出したポリシーで `udp-idle-timer` 付きのカスタムサービス |
| class の `half-closed` | service override の `halfclose-timeout` | 個別設定なし（グローバルのみ。レポートに注記） |
| `embryonic` / `dcd` / その他 ALG 系 timeout | 対応なし（レポートに注記） | 対応なし（レポートに注記） |

範囲外の値（`0` = 無期限を含む）は各 OS の上限・下限に丸め、レポートに記録します。
検証では 3 つのシミュレータが各セッションの idle timeout も返し、ASA で timeout が明示されているフローについては
PAN/Forti 側の値が一致することをゴールデン・差分テストで確認しています（ミューテーションに「override 欠落」
「session-ttl 欠落」「MPF 優先順位の逆転」を追加し、すべて検出）。

### v0.4.1 App-ID タイムアウトと既定値の扱い

- **Palo Alto の App-ID タイムアウトは自動で効きます。** アプリごとのタイムアウトは App-ID コンテンツに定義されていて
  （Objects > Applications で確認・変更可）、アプリが識別されると application any のルールでもグローバル値より優先されます。
  そのため、グローバルの `timeout-tcp/udp` だけでは ASA の（ポート単位の）idle timer を再現できません。
- 対策としての `--pan-app-timeout`（GUI では「Palo Alto: セッションタイムアウトの扱い」）:
  - `pin`（既定）: TCP/UDP の allow ルールには `override yes timeout N halfclose-timeout M` 付きのサービスを使います。
    service any のルール（セキュリティレベル許可など）には、その上に TCP/UDP 部分だけの `-pin` ルールを作ります。
    サービス override は App-ID のタイムアウトより優先されます（Palo Alto のドキュメントで既定値が「Inherit from application」）。
    override で指定しない項目はグローバル値ではなく override 側の既定値（half-closed 120 秒）になるため、TCP では常に両方を出力します。
  - `inherit`: App-ID のタイムアウトをそのまま使います（PAN-OS 本来の運用）。この場合、アプリによっては ASA と idle timer が変わります。
- **ASA の既定値も変換します**（conn 3600 / half-closed 600 / udp 120 / icmp 2）。PAN（udp 30、icmp 6、half-closed 120）や
  FortiGate（udp 180、icmp 60、half-closed 120）とは既定値が違うので、ASA で `timeout` を書いていなくても差分を出力します。
- **FortiGate** の優先順位はアプリケーションリスト → サービス → ポリシー → `session-ttl` の port → default です（日立ソリューションズ FAQ FG-21-0054）。
  変換したポリシーにはアプリケーションリストが付かないので ASA の値がそのまま効きます。あとからアプリケーションコントロールを付けて
  `session-ttl` を設定した場合はそちらが優先される旨をレポートに出します。
- 検証: PAN シミュレータは、override がないセッションの timeout を「App-ID 依存」として返します。
  そのため、pin が漏れたフローは差分テストで不一致になります。ミューテーションに「pin なし（inherit）」と「ASA 既定値の未変換」を追加し、20/20 で検出しました。

## v0.5 `inspect` / `no inspect`（アプリケーション検査・ALG）

### ASA 側で読むもの
- `policy-map` 内の `inspect <engine>` / `no inspect <engine>`。policy-map や class への再入はマージします（`no inspect sip` を後から追記する書き方に対応）。
- class の条件：`match default-inspection-traffic`（エンジンごとの既定ポート）、`match port`（任意ポート。例：FTP 2121）、`match access-list`（ポートのみ反映）。
- 入力に policy-map / service-policy が一切ない場合は、ASA の工場出荷時ポリシー（dns, ftp, h323 h225/ras, ip-options, netbios, rsh, rtsp, skinny, esmtp, sqlnet, sunrpc, tftp, sip, xdmcp）とみなします。
- インターフェース単位の service-policy の検査も、移行先では装置全体の設定になります（レポートに注記）。

### 変換先

| ASA | FortiOS | PAN-OS |
|---|---|---|
| ftp / tftp / h323 h225 / h323 ras / rtsp / sqlnet / sunrpc / mgcp / pptp / dns / rsh / dcerpc | `config system session-helper`（ftp, tftp, h323, ras, rtsp, tns, pmap, mgcp, pptp, dns-udp, rsh, dcerpc）を ASA の検査ポートに合わせて**書き換え**。ASA が検査しないもの（工場出荷の pptp, mms, dcerpc, mgcp, rtsp 7070/8554, rsh 512 など）は削除し、非標準ポート（ftp 2121 など）は追加 | App-ID に連動して全ポートで動作。これらの ALG は無効化できないため、ASA が検査していない場合はレポートで注意（必要ならアプリケーションオーバーライド） |
| `no inspect sip`（skinny は検査） | `config voip profile` → `default` の `config sip` で `set status disable`、session-helper の sip も削除 | `set shared alg-override application sip alg-disabled yes` |
| `no inspect sip` と `no inspect skinny` | `config system settings` → `set default-voip-alg-mode kernel-helper-based`、sip の session-helper なし（SIP 検査が完全に無効） | sip / sccp の両方に alg-override |
| `no inspect skinny` のみ | VoIP プロファイル `default` の `config sccp` で `set status disable` | sccp に alg-override |
| esmtp / xdmcp / netbios / ip-options / snmp / ctiqbe / ils / http / gtp ほか | 同等機能なし（レポートに注記） | 同等機能なし（レポートに注記） |
| `inspect icmp` なし | FortiOS は ICMP をステートフルに扱うため、ASA より緩くなる旨を注記 | 同左 |

session-helper の ID は機種やバージョンで並びが違うため、ID 1..N を目的の内容で上書きし、残りの工場出荷 ID（〜20）を `delete` します
（`purge` は CLI スクリプトで確認待ちになるため使いません）。投入前に `show system session-helper` で既存の内容を確認してください。

### 検証
- 3 つのシミュレータに「この ALG がこのプロトコル/ポートに適用されるか」の判定を追加しました。
  - FortiOS 側：工場出荷の helper 表に生成スクリプトの edit/delete を適用し、VoIP の ALG モードと default プロファイルも評価します。
  - PAN-OS 側：alg-override を評価します。
- ASA と FortiOS は完全一致を要求します。PAN-OS が無効化できない ALG は「noted」として分類します。
- ミューテーションに「session-helper 書き換えなし」「VoIP 設定の欠落」「alg-override の欠落」「match port の検査クラス無視」を追加し、24/24 で検出しました。

## v0.6 複数台の統合（vsys / VDOM で分ける・分けない）

| | Palo Alto | FortiGate |
|---|---|---|
| **分ける**（`--merge separate`、既定） | 変換元ごとに `vsys1`, `vsys2`…。zone・オブジェクト・ルールは `set vsys vsysN …`。インターフェースと仮想ルータは `import` で各 vsys に割当 | `set vdom-mode multi-vdom`、変換元ごとに VDOM。インターフェース・session-helper・system global は `config global`、それ以外は `config vdom / edit <名前>` |
| **分けない**（`--merge single`） | vsys1 に統合。全オブジェクト・ルール・zone 名に `<変換元名>-` を付与 | root VDOM に統合。名前に `<変換元名>-` を付与、ポリシー・SNAT・経路の ID を振り直し |

共通の扱い：
- **変換元名**は ASA の hostname（なければファイル名）から作ります（最大 11 文字、重複時は番号付き）。VDOM 名にもこれを使います。
- **物理ポート**は変換元をまたいで重ならないように振ります（ethernet1/1… / port1… を順に）。Port-channel 番号が重なれば別の番号にします。
- **ルーティングは変換元ごとに分離**します。Palo は変換元ごとの仮想ルータ（`vr-<名前>`）、FortiGate の分けないモードは変換元ごとの VRF（`set vrf N`）、VDOM モードは VDOM 自体で分かれます。
  これで各 ASA のルーティング（デフォルトルートの向きなど）がそのまま保たれます。変換元どうしの通信が必要な場合は、VR 間・VDOM 間・VRF 間のルーティングを別途設計してください（レポートに注記）。
- **分けないモードでの zone `any`**：ASA のグローバル ACL や `nat (any,…)` は zone/interface `any` になります。1つの vsys/VDOM ではほかの変換元の通信にも一致してしまうため、その変換元の zone の一覧に置き換えます。
- **装置全体の設定**で値が食い違う場合：
  - タイマー（Palo の `deviceconfig setting session`、FortiGate の `system global` の udp-idle-timer など、分けないモードの session-ttl）は長いほうを採用します。
  - SIP/SCCP ALG のオン・オフ（Palo の alg-override、分けないモードの FortiGate VoIP 設定）は先頭の変換元を優先します。
  - FortiGate の session-helper はマルチ VDOM でもグローバル設定のため、和集合にします。
  - いずれもレポートに変換元ごとの値を出します。Palo は既定の pin モードでルールごとに TCP/UDP タイマーを固定するので、タイマーの食い違いの影響を受けるのは主に ICMP です。
- マルチ vsys には Multi Virtual System Capability の有効化と vsys ライセンス、マルチ VDOM には VDOM 数に応じたライセンスが必要です（レポートに注記）。

検証（`python -m verify.run --merge a.cfg b.cfg …`）：
- 統合コンフィグを、変換元ごとに「実機でその変換元の通信から見える範囲」（vsys/VDOM、仮想ルータ/VRF）で切り出し、元の ASA と比較します。比較の中身は単体変換と同じで、ゴールデン・差分（ランダム＋ルール由来）・ALG・タイマーです。
- **分離チェック**：各変換元から、ほかの変換元のアドレス（インターフェース IP・NAT/VIP アドレス）宛てのパケットを追加で流します。元の ASA と同じ経路と判定になり、統合先で近道をしないことを確認します。
- **構造チェック**：次のものを検出します。
  - 同名オブジェクトが内容違いで二重定義されていないか
  - 1つのインターフェースが2つの vsys / VDOM / 仮想ルータに入っていないか
  - zone や経路が別の vsys/VDOM のインターフェースを使っていないか
  - ポリシーが VRF をまたいでいないか、`any` が残っていないか
- 4台統合（グローバル ACL・集約インターフェース・タイマー/ALG の食い違いを含む組み合わせ）を、両モード・両ベンダーで通しています。
- 統合用のミューテーション7件をすべて検出します（`python -m verify.mutation --merge`）。7件の内容：
  - any 置換なし（Palo / FortiGate）
  - 仮想ルータの共有
  - VRF なし
  - VDOM 割当漏れ
  - import 漏れ
  - ポート番号の重複
- 開発中に、分けないモードの FortiGate でセクションの出力順が崩れる不具合（サービスグループがポリシーより後に出る）をこの検証で見つけて直しました。

## v0.7 インターフェースの割当方法（物理ポート / VLAN）

| | 物理ポート（`--if-mode physical`、既定） | VLAN（`--if-mode vlan`） |
|---|---|---|
| 通常のインターフェース | 1 つずつ物理ポートへ（ethernet1/1… / port1…） | トランクポート上の VLAN サブインターフェース（Palo: `ethernet1/1.100` tag 100、FortiGate: `port1-v100` vlanid 100） |
| ASA のサブインターフェース（`Gi0/1.10` / `vlan 10`） | 親ポート上の同じ VLAN | トランク上の同じ VLAN ID |
| Port-channel / Redundant | 集約インターフェース（ae / agg / red） | トランク上の VLAN（メンバーは作らない） |
| PPPoE のインターフェース | 物理ポート | 物理ポートのまま（ONU 直結が普通なので。個別指定で VLAN にもできる） |

- VLAN ID は、個別指定 → ASA の元の VLAN ID → 100 番からの空き番号の順に決めます。同じトランク上で重なる場合は空き番号に変更し、レポートに出します。
- `--trunk` を省略すると、空いている最初のポートをトランクにします。aggregate（ae1 / agg1）をトランクにした場合は、メンバーポートを別途定義してください（注記）。
- 個別指定（`--if-map`、GUI の割当先欄）はどちらのモードでも使えます。
  - `ethernet1/3` / `port3` … 物理ポート
  - `300` … トランク上の VLAN 300
  - `ethernet1/3:300` / `port3:300` … そのポートの VLAN 300
- 複数台の統合と組み合わせると、トランクは全変換元で共有し、VLAN ID も変換元をまたいで重ならないように振ります（vsys/VDOM で分けた場合も、VLAN サブインターフェースはそれぞれの vsys/VDOM に入ります）。

検証：
- 全 14 サンプルを VLAN モードでも検証しています（`python -m verify.run --vlan samples/*.cfg`）。統合との組み合わせも、4 台統合と同一コンフィグ 2 台（VLAN ID が衝突するケース）で通しています。
- 構造チェックに「同じポートで同じ VLAN ID を二重に使っていないか」を追加しました。
- VLAN 用のミューテーション 3 件を追加しました（統合時に VLAN ID を共有しない、衝突チェックの省略、タグなしでトランクに載る）。全体の検出数は 34/34 です（`python -m verify.mutation --all`）。

## v0.8 session-ttl の変換を作り直し / session-helper は既定を残して追加のみ

### FortiGate の session-ttl
FortiGate の TTL の優先順位は、アプリケーションリスト → サービス → ポリシー → per-port（`config system session-ttl / config port`）→ 全体既定 です。
ASA の設定は次のように変換します。

| ASA | FortiGate |
|---|---|
| `timeout conn` | `config system session-ttl` → `set default`（300〜2764800） |
| `timeout udp` | `config system global` → `set udp-idle-timer` |
| `timeout icmp` | `config port` に protocol 1 のエントリ |
| グローバルポリシーのクラスで、ポートだけで決まるもの（`match port`、any/any の ACL） | `config port` のエントリ（protocol 6/17、start-port / end-port、timeout 1〜2764800）。300 秒未満も設定できる |
| アドレスで絞るクラス、インターフェースのクラス | 該当部分だけのポリシーを元のポリシーの上に作り、`set session-ttl`（TCP・UDP とも。300〜2764800） |
| idle を持たないクラス（dcd だけ等） | ASA ではそのクラスが優先され、グローバル値になる。同じ扱いになるよう専用ポリシーを作る（per-port と重なる部分はグローバル値を固定） |
| idle `0`（無期限） | `never`（ポリシー・per-port とも） |

- これまでは、ポートだけで決まるクラスもポリシーに変換していました。また UDP の個別タイマーは、確認できていないサービスのキー（`udp-idle-timer`）を使っていました。今回、per-port エントリとポリシーの `session-ttl` に作り直しました。
- Palo Alto ではサービス override に「無期限」がないため、`0` は上限の 604800 秒になります（レポートに注記）。

### session-helper
- FortiGate の工場出荷時の session-helper は**削除せずに残します**。
- ASA が検査しているのに既定にないもの（例：FTP 2121、H.323 RAS 1718）だけを、ID 101 から追加します。
- ASA が検査していないのに FortiGate の既定で有効なもの（pptp、mms、rtsp 7070/8554 など）は、一覧と削除コマンドの案内をレポートに出します。
- `no inspect sip` では、VoIP の設定（proxy ALG の無効化）だけを出力します。既定の SIP session-helper（udp/5060）は残るので、SIP の処理を完全に止める場合は手動で削除してください（レポートに注記）。
- 統合時は、各変換元の追加分の和集合を出力します。

### 検証
- FortiGate シミュレータの TTL 判定を、上の優先順位どおりに直しました（サービス → ポリシー → per-port → 既定、UDP の既定は udp-idle-timer）。
- サンプル 15 で、per-port、never、300 秒未満、idle なしのインターフェースクラスの優先を確認しています。
- この作業中に、以前からあった Palo の不具合を直しました。idle なしのインターフェースクラスを飛ばしていたため、グローバルのクラスのタイマーが誤って当たっていました。
- ミューテーションに次の4件を追加し、合計 38/38 を検出しています。
  - per-port に変換しない
  - idle なしのクラスを飛ばす（Palo / FortiGate）
  - 無期限を上限値にする

## v0.8.1 `timeout half-closed` とキーワードの省略形

| ASA | Palo Alto | FortiGate |
|---|---|---|
| `timeout half-closed 0:10:00` | `set deviceconfig setting session timeout-tcp-half-closed 600`、TCP のサービス override に `halfclose-timeout 600` | `config system global` → `set tcp-halfclose-timer 600`（1〜86400） |
| クラスの `set connection timeout half-closed` | そのクラスのサービス override の `halfclose-timeout` | 個別設定はなし（グローバルのみ。レポートに注記） |
| `0`（無期限） | 604800（上限） | 86400（上限） |

- Palo のサービス override は、値を指定しない項目がグローバル値ではなく override 側の既定値（half-closed 120 秒）になります。そのため、TCP の override には必ず `halfclose-timeout` を付けます。
- `timeout` のキーワードは、ASA と同じく一意に決まる省略形を受け付けます（`half` → `half-closed`、`co` → `conn`、`ud` → `udp` など）。
- 1文字違いのつづり間違い（例：`haif-closed`）は、近いキーワードとして読み込み、パーサ警告に「typo?」として出します。どれにも当てはまらない語は無視し、警告を出します（以前は黙って捨てていました）。
- 検証に「タイマーチェック」を追加しました。half-closed はパケットシミュレーションでは見えないため、ASA の実効値と生成された設定値を直接比べます。
  - 比べる設定は、FortiGate の `tcp-halfclose-timer`、Palo の `timeout-tcp-half-closed`、全 TCP override の `halfclose-timeout` です。
  - 統合時は装置全体の値を最大値として扱います。
- ミューテーションに次の4件を追加し、合計 42/42 を検出しています。
  - half-closed を変換しない（Palo / FortiGate）
  - override から halfclose-timeout が抜ける
  - 省略形を展開しない

## v0.9 インターフェースごとの割当（物理 / VLAN とポートを個別に指定）

- GUI の手順3は、上の切り替えが「既定の割当方法」になり、その下のインターフェース一覧で1つずつ指定できます。各行の項目は次のとおりです。
  - **種類**：既定に従う / 物理ポート / VLAN
  - **ポート**：物理ポートなら割り当てるポート、VLAN なら載せるポート（空欄ならトランクポート）
  - **VLAN ID**：空欄なら ASA の VLAN ID か空き番号
- 変換後は各行に、実際の割当先（例：`→ port2-v10（port2 の VLAN 10）`）を表示します。
- 変換先（Palo / FortiGate）を切り替えても、種類と VLAN ID の指定は残ります。ポート名は製品ごとに違うため、ポートの欄だけ空に戻します。
- VLAN ID の重複は、ポートごとに管理します。トランクと同じポートを個別に指定した場合も、同じポートとして扱います。複数台の統合でも、変換元をまたいで重複しないように振ります。
- 検証：`python -m verify.ifmap_cases` で、指定どおりの割当になっていることを確かめています。あわせて、ゴールデン・差分・構造チェックも通ることを確認しています。
  - 確かめているケースは、物理既定で一部だけ VLAN、VLAN 既定で一部だけ物理、トランク上の ID 指定、トランクと同じポートで ID が重なるケース、統合です。
- 全体のミューテーションは 42/42 を検出しています。

## v0.10 ASA の timeout を全キーワードで見直し（FortiGate）

ASA コマンドリファレンスの `timeout` の全キーワードを、FortiGate 側の設定と突き合わせました。
FortiGate の既定値（session-helper 20 件、`system global` のタイマー）は、FG100F 実機の出力
（`verify/fixtures/fg100f_defaults.txt`）と一致することを `python -m verify.defaults_check` で確認しています。

| ASA（既定） | FortiGate | 備考 |
|---|---|---|
| `conn`（1h） | `session-ttl` → `default` | |
| `half-closed`（10m） | `system global` → `tcp-halfclose-timer` | |
| `udp`（2m） | `system global` → `udp-idle-timer` | |
| `icmp`（2s） | `session-ttl` → `config port`（protocol 1） | |
| `sctp`（2m） | `session-ttl` → `config port`（protocol 132、0-65535） | FortiGate の SCTP は既定だと TCP と同じ default（3600） |
| embryonic（MPF の既定 30s） | `system global` → `tcp-halfopen-timer 30` | FortiGate の既定は 10 秒 |
| クラスの `half-closed` / `embryonic` | `config firewall service custom` の `tcp-halfclose-timer` / `tcp-halfopen-timer`（1〜86400） | 該当クラスの切り出しポリシーのサービスに付与 |
| `sip`（30m） | `session-ttl` → `config port`（SIP 検査ポート、tcp/udp 5060 等） | ASA は SIP 検査中の制御接続に udp/conn ではなくこの値を使う |
| `h225`（1h） | `session-ttl` → `config port`（tcp 1720 等） | H.225 検査中の制御接続 |
| `sip-invite`（3m） | `config voip profile` → `default` → `sip` → `provisional-invite-expiry-time`（10〜3600） | 近い意味のタイマー。明示設定時のみ・SIP ALG が proxy モードのときのみ |
| `uauth`（5m） | `config user setting` → `auth-timeout`（分）/ `auth-timeout-type`（absolute → hard-timeout、inactivity → idle-timeout） | `aaa authentication match/include` がある場合のみ |
| `xlate` `pat-xlate` `h323` `mgcp` `mgcp-pat` `sip_media` `sip-provisional-media` `sip-disconnect` `sip-callinit-timeout` `sunrpc` `icmp-error` `conn-holddown` `floating-conn` `igp stale-route` `tcp-proxy-reassembly` `gsn` | 変換しない | レポートに値と理由を1件ずつ出力 |

- FortiGate の session-helper はタイマーを持ちません（名前・プロトコル・ポートのみ）。
  ヘルパーが開く期待セッションの寿命は約 30 秒で、その後のデータ用セッションには既定のタイマーが効きます。
  そのため、ASA のプロトコル別タイマーは制御ポートの per-port 設定と VoIP プロファイルに変換しています。
- 検査対象プロトコルのタイマーは、MPF の優先順位の最後（クラスより低く、conn/udp より高い）の暗黙クラスとして扱います。
  ASA シミュレータ・Palo（サービス override）・FortiGate（per-port）が同じ扱いになります。
- Palo への変換は今回は sip/h225 のサービス override のみ対応しました。SCTP タイマーは SCTP セキュリティ機能が必要なので変換していません（検証では「既知の制約」として区別）。
- 開発中に、`ip` と複数のサービスを突き合わせる処理（`atoms_intersect`）で、2つ目以降が抜け落ちる以前からの不具合を見つけて直しました（ACL が `ip any any` でクラスが TCP と UDP の両方を含む場合などに影響）。
- 検証：タイマーチェックに、tcp-halfopen-timer、クラスごとのサービスタイマー、SCTP、uauth、sip-invite を追加しました。ミューテーションも8件追加しています。

## v0.11 対応表の見直し結果を反映

公式資料（ASA 9.22 / FortiOS 7.x / PAN-OS 10.2・11.1）で対応表を見直した結果を変換に反映しました。

| ASA 設定 | FortiGate | Palo Alto |
| --- | --- | --- |
| `timeout conn 0`（無期限） | `config system session-ttl` / `set default never`（以前は 2764800） | `timeout-tcp 15999999`（最大値） |
| `timeout udp`（大きい値・0） | `udp-idle-timer` 最大 86400（レポートに注記） | `timeout-udp` の上限を 1,599,999 に修正（以前は 15,999,999 で範囲外になり得た） |
| `sysopt connection timewait` | `tcp-timewait-timer 15` | `timeout-tcp-time-wait 15` |
| `timeout sctp`（明示時） | session-ttl の protocol 132 エントリ（従来どおり） | `timeout-sctp`（1〜604,800） |
| embryonic（既定 30 秒） | `tcp-halfopen-timer 30`（従来どおり） | `timeout-tcp-init 15` + `timeout-tcp-handshake 15`（合計が embryonic） |
| `arp timeout` | 変換なし（保持時間の設定がない。`reachable-time` が近い）とレポート | 運用コマンド `set system setting arp-cache-timeout` をレポートに提示 |
| DNS 検査マップの `tcp-inspection` | `dns-tcp` tcp/53 の session-helper を追加 | （App-ID が処理） |
| inspect マップ内のタイマー（dcerpc `timeout pinhole` など） | 変換なしとレポート | 変換なしとレポート |
| `inspect gtp / sctp / diameter / m3ua` | 近い機能（FortiOS Carrier、sctp-filter、7.4.2 以降の diameter-filter）をレポートに提示 | 近い機能（GTP Security、SCTP Protection）をレポートに提示 |
| `inspect stun / vxlan / mmp / lisp / ipsec-pass-thru / ipv6 / waas` | 対応先なしとレポート | 同左 |

half-closed は、ASA が「FIN とその ACK を確認してから」、FortiGate / PAN-OS が「最初の FIN から」数え始める違いをレポートに注記します。

### 検証

- サンプル `19_timewait_dns_tcp.cfg` を追加（sysopt timewait、conn 0、PAN の UDP 上限超え、sctp、arp timeout、DNS tcp-inspection、dcerpc マップの timeout pinhole、gtp / diameter / stun）。
- タイマー検査に、tcp-timewait-timer、session-ttl default（never）、PAN の timeout-udp 上限・time-wait・sctp・tcp-init + handshake を追加。
- 変換先の上限で頭打ちにした値は「上限に合わせた（レポート済み）」として差分検査で扱います。
- 変異テストに 7 件を追加（timewait 未変換、conn 0 を 2764800 で出力、PAN の UDP 上限の旧値、PAN time-wait / sctp / embryonic 未変換、DNS tcp-inspection 無視）。
- 結果: 全19サンプル（物理・VLAN の両モード）と統合検証で問題なし。変異テスト 47/47・統合と VLAN 10/10 を検出。
