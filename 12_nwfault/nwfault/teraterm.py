"""Tera Term (ttpmacro.exe + TTL マクロ) で機器を操作する。

接続方法 (inventory の connection、または画面で上書き)
  ssh     : host:port /ssh /2  (認証はユーザー名/パスワード or 公開鍵)
  telnet  : host:port /nossh /T=1
  console : /C=<COM番号> /BAUD=<速度>   (シリアルコンソール)
telnet / console は Username: / login: / Password: が出たら応答してログインする。

パスワードは TTL に書かず、環境変数から getenv で読む。
"""
import itertools
import os
import re
import subprocess
import threading
import time
from pathlib import Path

from . import platforms

# ログには目印を書かない。進み具合は一時フォルダの状態ファイルで受け渡し、
# コマンドごとの出力は「プロンプト + コマンド」の行 (エコーバック) を探して切り分ける。

DEFAULT_PROMPT = {
    "ios": r"[\w\-./:]+(\([\w\-./]+\))?[#>] ?$",
    "xr": r"[\w\-./:]+(\([\w\-./]+\))?[#>] ?$",
    "junos": r"[\w\-.]+@[\w\-.]+[>#] ?$",
    "linux": r"[$#] ?$",
    "panos": r"[\w\-.]+@[\w\-.()]+[>#] ?$",                 # admin@PA-VM> / admin@PA-VM#
    "fortios": r"[\w\-.]+( \([\w\-. ]+\))? ?[#$] ?$",      # FGT60F # / FGT60F (global) #
}
PAGER_OFF = {"ios": "terminal length 0", "xr": "terminal length 0",
             "junos": "set cli screen-length 0", "linux": None,
             "panos": "set cli pager off",
             "fortios": None}   # FortiGate は設定変更なしにページャを切れないため --More-- に自動でスペースを送る
MORE_RE = "--More--|-- More --|--more--|<--- More --->"
_lbl = itertools.count(1)


def _wait_prompt(prompt, fail_code=12, on_fail=("goto nwf_close",)):
    """プロンプトを待つ。途中で --More-- が出たらスペースを送って続きを出す。"""
    n = next(_lbl)
    L = [f":nwf_w{n}",
         f"waitregex {_q(prompt)} {_q(MORE_RE)}",
         "if result = 2 then",
         "  send ' '",
         f"  goto nwf_w{n}",
         "endif"]
    if fail_code is not None:
        L += ["if result = 0 then", *[f"  {x}" for x in (f"setexitcode {fail_code}", *on_fail)], "endif"]
    return L


def _enters(n, prompt, timeout):
    """Tera Term で Enter を n 回押す (プロンプトが返らなくても止めない)。"""
    n = int(n or 0)
    if n <= 0:
        return []
    return [f"; Enter を {n} 回",
            "timeout = 5",
            "nwf_k = 0",
            f"while nwf_k < {n}",
            "  sendln ''",
            f"  waitregex {_q(prompt)}",
            "  nwf_k = nwf_k + 1",
            "endwhile",
            f"timeout = {timeout}"]
CONNECTIONS = ("ssh", "telnet", "console", "macro")

_seq = itertools.count(1)


def _q(s: str) -> str:
    """TTL の文字列リテラル化。"""
    s = str(s)
    if "'" not in s:
        return f"'{s}'"
    if '"' not in s:
        return f'"{s}"'
    raise ValueError(f"' と \" の両方を含む文字列は TTL で送れません: {s}")


def wrap_config(device_type, cmds):
    """設定コマンドに機種ごとのコンフィグモード出入りを付ける。"""
    f = platforms.family(device_type)
    if f == "ios":
        return ["configure terminal", *cmds, "end"]
    if f == "xr":
        body = [c for c in cmds if c != "commit"]
        return ["configure", *body, "commit", "end"]
    if f == "junos":
        return ["configure", *cmds, "commit and-quit"]
    if f == "panos":
        return ["configure", *cmds, "commit", "exit"]
    return list(cmds)   # FortiGate は config … end をそのまま書く


def connection_of(spec):
    c = (spec.get("connection") or "ssh").lower()
    if c not in CONNECTIONS:
        raise ValueError(f"connection は {CONNECTIONS} のいずれかです: {c}")
    return c


def describe_connection(spec):
    c = connection_of(spec)
    if c == "macro":
        return f"ログインマクロ {Path(str(spec.get('login_macro') or '')).name or '(未指定)'}"
    if c == "console":
        return f"コンソール COM{spec.get('com_port', '?')} {spec.get('baud', 9600)}bps"
    if c == "telnet":
        return f"Telnet {spec.get('host')}:{spec.get('port', 23)}"
    return f"SSH {spec.get('host')}:{spec.get('port', 22)}"


# ------------------------------------------------------------------ ログインマクロの取り込み
def adapt_login_macro(src: Path, dst: Path, log_path: Path, timestamp=True) -> Path:
    """別に作ったログインマクロ (TTL) を、ツールのマクロから include できる形に変換して dst に書く。

    - 最初の connect の直後に、ツールのログ取得 (logopen) を差し込む → ログインの様子からログに残る
    - end は exit に置き換える (include 先で end するとツールのマクロごと終わってしまうため)
    - マクロ自身の logopen / logclose / disconnect / closett は無効化 (ログと切断はツールが行う)
    元のファイルは変更しない。
    """
    src = Path(src)
    if not src.exists():
        raise FileNotFoundError(f"ログインマクロが見つかりません: {src}")
    raw = src.read_bytes()
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = raw.decode("cp932")
    out, injected = [f"; nwfault: {src} を取り込み用に変換したもの (元ファイルは変更していません)"], False
    for line in text.splitlines():
        code = line.split(";", 1)[0].strip().lower()
        first = code.split()[0] if code.split() else ""
        if first == "end":
            out.append(f"exit  ; [nwfault] {line.strip()}")
            continue
        if first in ("logopen", "logclose", "disconnect", "closett", "logstart", "logpause"):
            out.append(f"; [nwfault で無効化] {line}")
            continue
        out.append(line)
        if first == "connect" and not injected:
            out += [f"logopen {_q(str(log_path))} 0 0 1 {1 if timestamp else 0} 1  ; [nwfault] ログ開始",
                    "nwf_logopened = 1"]
            injected = True
    Path(dst).write_text("\n".join(out) + "\n", encoding="utf-8-sig")
    return Path(dst)


# ------------------------------------------------------------------ TTL の部品
def _header(spec, name, log_path, cfg, timestamp, macro_path=None, enters_before=0):
    """接続 → ログ開始 → ログイン → (enable) → ページャ無効化。"""
    fam = platforms.family(spec["device_type"])
    prompt = spec.get("prompt") or DEFAULT_PROMPT[fam]
    conn = connection_of(spec)
    timeout = int(spec.get("timeout", cfg.get("timeout_s", 30)))
    ts = cfg.get("log_timestamp", True) if timestamp is None else timestamp
    logopen = f"logopen {_q(str(log_path))} 0 0 1 {1 if ts else 0} 1"
    L = [f"; nwfault 自動生成 ({name} / {describe_connection(spec)})", f"timeout = {timeout}",
         "; 認証情報はツールが機器ごとに環境変数で渡す (このファイルには書かない)",
         "getenv 'NWF_USER' nwf_user", "getenv 'NWF_PASS' nwf_pass", "getenv 'NWF_ENABLE' nwf_enable",
         "nwf_logopened = 0"]
    hide = "" if cfg.get("show_window", True) else " /V"
    host, port = spec.get("host", ""), spec.get("port")

    if conn == "macro":
        # ---- ログインマクロ: ユーザーの TTL で接続・ログインし、その後をツールが引き継ぐ
        if not macro_path:
            raise ValueError(f"{name}: ログインマクロが指定されていません")
        L += [
            "; ログインマクロから使える変数",
            f"nwf_host = {_q(host)}", f"nwf_port = {_q(str(port or ''))}",
            f"nwf_com = {_q(str(spec.get('com_port') or ''))}", f"nwf_baud = {_q(str(spec.get('baud') or ''))}",
            f"nwf_log = {_q(str(log_path))}",
            f"include {_q(str(macro_path))}",
            "testlink",
            "if result <> 2 then",
            "  setexitcode 10",
            "  end",
            "endif",
            "if nwf_logopened = 0 then",
            f"  {logopen}",
            "  nwf_logopened = 1",
            "endif",
            "sendln ''",
        ]
    else:
        if conn == "ssh":
            L.append(f"nwf_con = {_q(f'{host}:{port or 22} /ssh /2 /nosecuritywarning{hide}')}")
            if spec.get("keyfile"):
                L.append(f"strconcat nwf_con {_q(' /auth=publickey /keyfile=' + spec['keyfile'] + ' /user=')}")
                L.append("strconcat nwf_con nwf_user")
            else:
                L += ["strconcat nwf_con ' /auth=password /user='", "strconcat nwf_con nwf_user",
                      "strconcat nwf_con ' /passwd='", "strconcat nwf_con nwf_pass"]
        elif conn == "telnet":
            L.append(f"nwf_con = {_q(f'{host}:{port or 23} /nossh /T=1{hide}')}")
        else:
            com = int(spec.get("com_port") or 0)
            if com <= 0:
                raise ValueError(f"{name}: コンソール接続には COM 番号 (com_port) が必要です")
            baud = int(spec.get("baud") or 9600)
            L.append(f"nwf_con = {_q(f'/C={com} /BAUD={baud}{hide}')}")
        L += [
            "connect nwf_con",
            "if result <> 2 then",
            "  setexitcode 10",
            "  end",
            "endif",
            logopen,
            "nwf_logopened = 1",
        ]
    # ---- ログイン (ssh はプロンプト待ちのみ。telnet/console は ID/パスワードに応答)
    login_to = int(cfg.get("login_timeout_s", 8))
    L += [
        "nwf_try = 0",
        f"timeout = {login_to}",
    ]
    if conn == "console":
        L.append("sendln ''")  # コンソールは Enter を送らないと何も出ないことが多い
    L += [
        ":nwf_login",
        "nwf_try = nwf_try + 1",
        "if nwf_try > 8 then",
        "  setexitcode 11",
        "  goto nwf_close",
        "endif",
        f"waitregex {_q(prompt)} 'sername: ?$' 'ogin: ?$' 'assword: ?$' '(?i)press return' '\\[yes/no\\]'",
        "if result = 1 goto nwf_ready",
        "if result = 0 then",
        "  sendln ''",
        "  goto nwf_login",
        "endif",
        "if result = 4 then",
        "  sendln nwf_pass",
        "  goto nwf_login",
        "endif",
        "if result = 5 then",
        "  sendln ''",
        "  goto nwf_login",
        "endif",
        "if result = 6 then",
        "  sendln 'no'",
        "  goto nwf_login",
        "endif",
        "sendln nwf_user",
        "goto nwf_login",
        ":nwf_ready",
        f"timeout = {timeout}",
    ]
    if fam in ("ios", "xr"):
        # enable パスワードが登録されていて、プロンプトが > (ユーザーモード) なら enable する
        L += ["strlen nwf_enable",
              "if result > 0 then",
              "  sendln ''",
              "  waitregex '> ?$' '# ?$'",
              "  if result = 1 then",
              "    sendln 'enable'",
              "    wait 'assword:'",
              "    sendln nwf_enable",
              f"    waitregex {_q(prompt)}",
              "  endif",
              "endif"]
    L += _enters(enters_before, prompt, timeout)   # コマンド前の Enter
    pager = PAGER_OFF.get(fam)
    if pager:
        L += [f"sendln {_q(pager)}", *_wait_prompt(prompt, None)]
    return L, prompt


def _send_lines(commands, prompt, key_prefix=""):
    L = []
    for i, c in enumerate(commands):
        L += [f"sendln {_q(c)}", *_wait_prompt(prompt)]
    return L


def _enter_counts(cfg):
    return (int(cfg.get("enter_before_start", 5)), int(cfg.get("enter_after_start", 10)),
            int(cfg.get("enter_after_end", 5)))


def _footer(keep_open=False):
    L = ["setexitcode 0"]
    if keep_open:
        return L + ["end", ":nwf_close", "end", ""]
    return L + [":nwf_close", "logclose", "disconnect 0", "closett", "end", ""]


def build_ttl(spec, name, commands, log_path, cfg, keep_open=False, timestamp=None, macro_path=None) -> str:
    """接続してコマンドを実行する1回限りのマクロ。keep_open なら接続とログ取得を残す。"""
    before, after, _ = _enter_counts(cfg)
    L, prompt = _header(spec, name, log_path, cfg, timestamp, macro_path, before)
    L += _send_lines(commands, prompt)
    L += _enters(after, prompt, int(spec.get("timeout", cfg.get("timeout_s", 30))))
    L += _footer(keep_open)
    return "\n".join(L)


def _status(path, word):
    """進み具合を状態ファイルに書く (ログには書かない)。"""
    return [f"fileopen nwf_st {_q(str(path))} 0", f"filewrite nwf_st {_q(word)}", "fileclose nwf_st"]


def build_session_ttl(spec, name, start_cmds, log_path, cfg, trigger: Path, end_file: Path,
                      timestamp=None, macro_path=None, status_path: Path | None = None) -> str:
    """作業用の常駐マクロ。

    開始コマンドを実行した後は Tera Term を開いたまま待機する (この間は手で操作できる)。
    trigger ファイルが置かれたら end_file のコマンドを1行ずつ実行し、ログを閉じて切断する。
    Tera Term が手で閉じられた場合は終了コード 20 で終わる。
    """
    before, after, after_end = _enter_counts(cfg)
    to = int(spec.get("timeout", cfg.get("timeout_s", 30)))
    L, prompt = _header(spec, name, log_path, cfg, timestamp, macro_path, before)   # ログイン → Enter×before
    L += _send_lines(start_cmds, prompt, "S")                                        # 開始コマンド
    L += _enters(after, prompt, to)                                                  # Enter×after
    L += _status(status_path or Path(str(trigger) + ".status"), "STARTED")
    L += [
        ":nwf_idle",
        "testlink",
        "if result <> 2 then",
        "  setexitcode 20",
        "  end",
        "endif",
        f"filesearch {_q(str(trigger))}",
        "if result = 0 then",
        "  pause 1",
        "  goto nwf_idle",
        "endif",
        "nwf_i = 0",
        f"fileopen nwf_fh {_q(str(end_file))} 0",
        ":nwf_rd",
        "filereadln nwf_fh nwf_line",
        "if result goto nwf_rd_end",
        "strlen nwf_line",
        "if result = 0 goto nwf_rd",
        "sendln nwf_line",
        *_wait_prompt(prompt, 12, ("fileclose nwf_fh", "goto nwf_close")),
        "nwf_i = nwf_i + 1",
        "goto nwf_rd",
        ":nwf_rd_end",
        "fileclose nwf_fh",
    ]
    L += _enters(after_end, prompt, to)                                              # 終了コマンド後 Enter×after_end
    L += _footer(False)
    return "\n".join(L)


# ------------------------------------------------------------------ ログ解析
PROMPT_ONLY = re.compile(r"[\w\-./:@~\[\]()]{1,80}(?: \([\w\-. ]+\))? ?[#>$%]")
TS_PREFIX = re.compile(r"^\[[^\]]{8,40}\] ?", re.M)


def _strip_ts(text):
    return TS_PREFIX.sub("", text)


MORE_LINE = re.compile(r"\s*(--More--|-- More --|--more--|<--- More --->)\s*")


def _echo_index(lines, cmd, start):
    """start 行目以降で「プロンプト + コマンド」の行を探す。"""
    c = cmd.strip()
    full = re.compile(r".{0,120}?[#>$%]\s?" + re.escape(c) + r"\s*$")
    for i in range(start, len(lines)):
        if full.fullmatch(lines[i].rstrip()):
            return i
    head = c[:30]  # 長いコマンドが折り返された場合は先頭だけで探す
    for i in range(start, len(lines)):
        if re.search(r"[#>$%]\s?" + re.escape(head), lines[i]):
            return i
    return -1


def split_by_echo(log_text: str, commands: list) -> list:
    """ログをコマンドごとの出力に分ける。エコー行・--More--・末尾のプロンプト行と空行は除く。"""
    lines = _strip_ts(log_text).replace("\r\n", "\n").replace("\r", "\n").split("\n")
    pos, idx = 0, []
    for c in commands:
        i = _echo_index(lines, c, pos)
        idx.append(i)
        if i >= 0:
            pos = i + 1
    outs = []
    for k, i in enumerate(idx):
        if i < 0:
            outs.append("")
            continue
        nxt = next((j for j in idx[k + 1:] if j >= 0), len(lines))
        body = [ln for ln in lines[i + 1:nxt] if not MORE_LINE.fullmatch(ln)]
        while body and not body[0].strip():
            body = body[1:]
        # 末尾のプロンプトだけの行 (Enter の自動入力分も含む) と空行を除く
        while body and (not body[-1].strip() or PROMPT_ONLY.fullmatch(body[-1].strip())):
            body.pop()
        outs.append("\n".join(body))
    return outs


def split_output(log_text: str, commands: list) -> list:
    return split_by_echo(log_text, commands)


def _read_log(p: Path):
    if not p.exists():
        return ""
    b = p.read_bytes()
    try:
        return b.decode("utf-8")
    except UnicodeDecodeError:
        return b.decode("cp932", errors="replace")


EXIT_MSG = {10: "接続に失敗しました (SSH/Telnet: ホスト・認証 / コンソール: COM番号・使用中でないか)",
            11: "ログイン後のプロンプトが検出できません (prompt 設定・ユーザー名/パスワードを確認)",
            12: "コマンド実行後のプロンプトが時間内に戻りません",
            20: "Tera Term が閉じられました"}


def _macro_and_env(name, spec, d: Path, stem: str, log_path: Path, timestamp, cfg):
    """ログインマクロの変換と、機器ごとの認証情報を入れた環境変数を用意する。"""
    from . import creds
    macro = None
    if connection_of(spec) == "macro":
        if not (spec.get("login_macro") or "").strip():
            raise ValueError(f"{name}: ログインマクロが登録されていません (機器タブで TTL ファイルを指定してください)")
        ts = cfg.get("log_timestamp", True) if timestamp is None else timestamp
        # 変換したマクロには元マクロの内容 (パスワードが書かれていることもある) が入るため、
        # 保存先 (証跡) ではなく一時フォルダに置き、実行後に削除する
        import tempfile
        tmp = Path(tempfile.gettempdir()) / "nwfault"
        tmp.mkdir(exist_ok=True)
        macro = adapt_login_macro(spec.get("login_macro") or "", tmp / f"{stem}_{os.getpid()}_login.ttl", log_path, ts)
    env = os.environ.copy()
    env.update(creds.env_for(name, spec))
    return macro, env


def _remove(p):
    try:
        if p:
            Path(p).unlink()
    except OSError:
        pass


def _ttpmacro_args(cfg, ttl):
    args = [cfg.get("ttpmacro", r"C:\Program Files (x86)\teraterm5\ttpmacro.exe")]
    if not cfg.get("show_window", True):
        args.append("/V")
    return args + [str(ttl)]


# ------------------------------------------------------------------ 1回実行のドライバ
class TeraTermDriver:
    def __init__(self, name, spec, cfg, workdir: Path, log=None):
        self.name, self.spec, self.cfg = name, spec, cfg
        self.device_type = spec["device_type"]
        self.workdir = Path(workdir) / "teraterm"
        self.lock = threading.Lock()
        self.log = log or (lambda *a, **k: None)

    def _run(self, commands, kind, stem=None, keep_open=False, timestamp=None, outdir=None):
        with self.lock:
            n = next(_seq)
            stem = stem or f"{n:03d}_{self.name}_{kind}"
            d = Path(outdir) if outdir else self.workdir
            d.mkdir(parents=True, exist_ok=True)
            from .naming import work_tmp
            ttl, logp = work_tmp("tt", re.sub(r"[^\w.\-]", "_", self.name)) / f"{stem}.ttl", d / f"{stem}.log"
            macro, env = _macro_and_env(self.name, self.spec, d, stem, logp, timestamp, self.cfg)
            ttl.write_text(build_ttl(self.spec, self.name, commands, logp, self.cfg, keep_open, timestamp, macro),
                           encoding="utf-8-sig")
            to = int(self.cfg.get("timeout_s", 30)) * (len(commands) + 3) + 60
            t0 = time.time()
            try:
                p = subprocess.run(_ttpmacro_args(self.cfg, ttl), timeout=to, env=env)
                code = p.returncode
            except FileNotFoundError:
                raise RuntimeError(f"ttpmacro.exe が見つかりません: {self.cfg.get('ttpmacro')}  (config.yaml を確認)")
            except subprocess.TimeoutExpired:
                raise RuntimeError(f"Tera Term マクロが {to}秒で終わりませんでした ({ttl.name})")
            finally:
                _remove(macro)
                from .naming import remove_tmp
                remove_tmp(ttl.parent)   # TTL を置いた一時フォルダを片付ける
            text = ""
            for _ in range(40 if keep_open else 20):  # ログの書き出し待ち (最後のコマンドが載るまで)
                text = _read_log(logp)
                if code != 0 or not commands or _echo_index(
                        _strip_ts(text).replace("\r", "\n").split("\n"), commands[-1], 0) >= 0:
                    break
                time.sleep(0.1)
            if code != 0:
                raise RuntimeError(f"[{self.name}] {EXIT_MSG.get(code, f'ttpmacro 終了コード {code}')} (証跡: {logp.name})")
            self.log(f"[{self.name}] Tera Term ({describe_connection(self.spec)}) {time.time() - t0:.1f}秒", "debug")
            return split_output(text, commands)

    def run_commands(self, commands, mode="exec", stem=None, keep_open=False, timestamp=None, outdir=None):
        full = wrap_config(self.device_type, commands) if mode == "config" else list(commands)
        return full, self._run(full, mode, stem, keep_open, timestamp, outdir)

    def send_show(self, cmd):
        return self._run([cmd], "show")[0]

    def send_config(self, cmds):
        return "\n".join(self._run(wrap_config(self.device_type, cmds), "config"))

    def close(self):
        pass


# ------------------------------------------------------------------ 作業セッション (開始〜終了)
class TeraTermSession:
    """開始: 接続・ログ開始・開始コマンド → 待機 (手作業可) → 終了: 終了コマンド・ログ終了・切断。"""

    def __init__(self, name, spec, cfg, outdir: Path, start_cmds, timestamp=True, stem=None):
        self.name, self.spec, self.cfg = name, spec, cfg
        self.dir = Path(outdir)
        self.dir.mkdir(parents=True, exist_ok=True)
        if not stem:
            safe_name = re.sub(r"[^\w.\-]", "_", name)
            stem = f"{safe_name}_{time.strftime('%Y%m%d-%H%M%S')}"
        from .naming import work_tmp
        tmp = work_tmp("tt", re.sub(r"[^\w.\-]", "_", name))   # マクロ・トリガーは一時フォルダ (保存先はログだけ)
        self.tmp = tmp
        self.ttl = tmp / f"{stem}.ttl"
        self.log_path = self.dir / f"{stem}.log"
        self.trigger = tmp / f"{stem}.end"
        self.end_file = tmp / f"{stem}.endcmds"
        self.status_path = tmp / f"{stem}.status"   # マクロが STARTED を書く (ログには書かない)
        self.start_cmds = list(start_cmds)
        self.end_cmds = []
        self.timestamp = timestamp
        self.proc = None
        self.state = "待機"
        self.error = None

    def start(self):
        for p in (self.trigger, self.end_file, self.status_path):
            if p.exists():
                p.unlink()
        macro, env = _macro_and_env(self.name, self.spec, self.dir, self.ttl.stem, self.log_path, self.timestamp, self.cfg)
        self.ttl.write_text(build_session_ttl(self.spec, self.name, self.start_cmds, self.log_path, self.cfg,
                                              self.trigger, self.end_file, self.timestamp, macro, self.status_path),
                            encoding="utf-8-sig")
        self._macro = macro
        try:
            self.proc = subprocess.Popen(_ttpmacro_args(self.cfg, self.ttl), env=env)
        except FileNotFoundError:
            raise RuntimeError(f"ttpmacro.exe が見つかりません: {self.cfg.get('ttpmacro')}")
        self.state = "接続・開始コマンド実行中"

    def poll(self):
        """状態を更新して返す。"""
        if self.proc is None:
            return self.state
        code = self.proc.poll()
        started = self.started_ok()
        if code is not None or started:
            _remove(getattr(self, "_macro", None))  # ログイン後は不要
        if code is None:
            if started and self.state.startswith("接続"):
                self.state = "作業中 (ログ取得中)"
        elif self.state not in ("完了", "エラー"):
            from .naming import remove_tmp
            remove_tmp(self.tmp)   # マクロ終了後は一時ファイル不要
            if code == 0:
                self.state = "完了"
            else:
                self.state, self.error = "エラー", EXIT_MSG.get(code, f"ttpmacro 終了コード {code}")
        return self.state

    def started_ok(self):
        try:
            return "STARTED" in self.status_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return False

    def finish(self, end_cmds, wait_s=None):
        """終了コマンドを渡して、ログ終了・切断まで待つ。"""
        self.end_cmds = list(end_cmds)
        if self.proc is None or self.proc.poll() is not None:
            self.poll()
            return
        self.end_file.write_text("\n".join(self.end_cmds) + "\n", encoding="utf-8")
        self.trigger.write_text("end", encoding="utf-8")
        self.state = "終了コマンド実行中"
        to = wait_s or int(self.cfg.get("timeout_s", 30)) * (len(self.end_cmds) + 2) + 30
        try:
            self.proc.wait(timeout=to)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.state, self.error = "エラー", f"終了処理が {to}秒で終わりませんでした"
            return
        self.poll()

    def outputs(self):
        cmds = self.start_cmds + self.end_cmds
        outs = split_by_echo(_read_log(self.log_path), cmds)
        n = len(self.start_cmds)
        return ([{"phase": "開始", "command": c, "output": outs[i]} for i, c in enumerate(self.start_cmds)] +
                [{"phase": "終了", "command": c, "output": outs[n + i]} for i, c in enumerate(self.end_cmds)])

    def kill(self):
        if self.proc and self.proc.poll() is None:
            self.proc.kill()
        from .naming import remove_tmp
        remove_tmp(getattr(self, "tmp", None))
