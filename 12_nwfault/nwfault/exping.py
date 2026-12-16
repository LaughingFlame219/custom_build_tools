"""ExPing 連携。

ExPing の仕様 (同梱 ExPing.txt より):
  ExPing.exe <対象ファイル> -R -C -O <結果ファイル> [-H]
    -R 起動時に自動実行 / -C 終了時にExPingも終了 / -O 結果を保存 / -H タスクバー非表示
  対象ファイルごとの環境は「<対象ファイル>.#CONFIG#」(PingCount, PingWait, TimeOut ...)
  Parmanent=1 (定期実行) だと -C で終了しないため、回数指定(Parmanent=0)で実行する。
  ExPing.ini の AutoDelete=1 だと結果が AutoDeleteCount 件で消え、-O の出力からも消える。

1宛先につき1プロセスを並列起動するので、複数宛先を同時に計測できる。
"""
import csv
import io
import math
import re
import subprocess
import threading
import time
from datetime import datetime
from pathlib import Path

ENC = "cp932"

TS_RE = re.compile(r"(\d{4})[/-](\d{1,2})[/-](\d{1,2})[ T]+(\d{1,2}):(\d{2}):(\d{2})(?:[.:](\d{1,3}))?")
RTT_RE = re.compile(r"^\s*([<>]?)\s*(\d+(?:\.\d+)?)\s*ms\s*$", re.I)
OK_WORDS = {"OK", "ＯＫ"}
NG_WORDS = {"NG", "ＮＧ"}
NG_HINT = re.compile(r"time ?out|timed out|unreachable|タイムアウト|到達でき|unknown host|failure", re.I)


# ------------------------------------------------------------------ ExPing.ini の調整
def prepare_ini(exe: Path, log=None):
    """結果の自動削除を無効化し、ポップアップを止める。初回のみ .bak を残す。"""
    ini = Path(exe).with_name("ExPing.ini")
    want = {"AutoDelete": "0", "NGPopup": "0", "OKPopup": "0", "NGSound": "0", "OKSound": "0",
            "NGCommandExec": "0", "OKCommandExec": "0", "SaveAsCsv": "1"}
    if not ini.exists():
        ini.write_text("[ExPing]\n" + "".join(f"{k}={v}\n" for k, v in want.items()), encoding=ENC)
        return
    lines = ini.read_text(encoding=ENC, errors="replace").splitlines()
    changed, seen, out, in_sec = [], set(), [], False
    for ln in lines:
        s = ln.strip()
        if s.startswith("["):
            if in_sec:  # [ExPing] セクションの末尾に足りないキーを追加
                for k, v in want.items():
                    if k not in seen:
                        out.append(f"{k}={v}")
                        changed.append(k)
                        seen.add(k)
            in_sec = s.lower() == "[exping]"
        elif in_sec and "=" in s:
            k, v = s.split("=", 1)
            if k in want:
                seen.add(k)
                if v != want[k]:
                    ln = f"{k}={want[k]}"
                    changed.append(k)
        out.append(ln)
    if in_sec:
        for k, v in want.items():
            if k not in seen:
                out.append(f"{k}={v}")
                changed.append(k)
    if "[ExPing]" not in "\n".join(out):
        out += ["[ExPing]"] + [f"{k}={v}" for k, v in want.items()]
        changed = list(want)
    if changed:
        bak = ini.with_suffix(".ini.bak")
        if not bak.exists():
            bak.write_bytes(ini.read_bytes())
        ini.write_text("\r\n".join(out) + "\r\n", encoding=ENC)
        if log:
            log(f"ExPing.ini を調整しました: {', '.join(changed)} (元の設定は ExPing.ini.bak)", "info")


def write_target(path: Path, target: str, count: int, cfg: dict, comment: str = ""):
    path.write_text(f"{target} {comment}".rstrip() + "\r\n", encoding=ENC)
    conf = {
        "PingCount": count,
        "PingWait": int(cfg.get("interval_ms", 100)),
        "Sorted": 1,
        "TimeOut": int(cfg.get("timeout_ms", 500)),
        "BlockSize": int(cfg.get("block_size", 64)),
        "TimeToLive": int(cfg.get("ttl", 255)),
        "Parmanent": 0,
        "Interval": 0,
        "MaxHops": 20,
        "ResolveHostName": 0,
    }
    Path(str(path) + ".#CONFIG#").write_text(
        "".join(f"{k}={v}\r\n" for k, v in conf.items()), encoding=ENC)


# ------------------------------------------------------------------ 結果の解析
def parse_result(text: str, target: str | None = None) -> list:
    """ExPing の結果(CSV/テキスト)を [(datetime, 成功?, rtt_ms or None, msec精度?), ...] にする。

    列の並びに依存しないよう、各行から 日時 / ＯＫ・ＮＧ / 応答時間 を探して取り出す。
    """
    rows = []
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            fields = next(csv.reader([line]))
        except Exception:
            fields = re.split(r"\s{2,}|\t", line)
        if len(fields) <= 1:
            fields = re.split(r"\s{2,}|\t|,", line)
        ts, fine, ok, rtt = None, False, None, None
        for f in fields:
            f = f.strip().strip('"')
            if ts is None and (m := TS_RE.search(f)):
                y, mo, d, h, mi, s, ms = m.groups()
                ts = datetime(int(y), int(mo), int(d), int(h), int(mi), int(s), int((ms or "0").ljust(3, "0")) * 1000)
                fine = ms is not None
                continue
            if f in OK_WORDS:
                ok = True
            elif f in NG_WORDS:
                ok = False
            elif rtt is None and (m := RTT_RE.match(f)):
                rtt = float(m.group(2)) if m.group(1) != "<" else 0.5
        if ok is None and NG_HINT.search(line):
            ok = False
        if ts is None or ok is None:
            continue
        rows.append((ts, ok, rtt if ok else None, fine))
    return rows


def analyze(rows: list, target: str, interval_ms: int, timeout_ms: int) -> dict:
    """断時間を計算する。

    ExPing の日時がミリ秒を含めば、最後のOK→次のOKの時刻差から算出。
    秒単位までしかない場合は「連続NG数 ×(タイムアウト+実行間隔)」で推定する。
    """
    n = len(rows)
    fine = n > 0 and all(r[3] for r in rows)
    # グラフ用の時刻: 秒精度なら同じ秒の中で均等に割り振る
    times = []
    i = 0
    while i < n:
        j = i
        while j < n and rows[j][0] == rows[i][0]:
            j += 1
        base = rows[i][0].timestamp()
        for k in range(i, j):
            times.append(base + (0 if fine else (k - i) / (j - i)))
        i = j
    outages, run, last_ok_t = [], 0, None
    for idx, (ts, ok, rtt, _) in enumerate(rows):
        t = times[idx]
        if ok:
            if run and last_ok_t is not None:
                ms_time = (t - last_ok_t) * 1000 - interval_ms
                ms_count = run * (timeout_ms + interval_ms)
                outages.append({"start": last_ok_t, "end": t, "lost": run,
                                "ms": round(ms_time if fine else ms_count, 1),
                                "ms_by_count": ms_count, "ms_by_time": round(ms_time, 1)})
            run, last_ok_t = 0, t
        else:
            run += 1
    lost = sum(1 for r in rows if not r[1])
    return {
        "target": target, "interval_ms": interval_ms, "timeout_ms": timeout_ms,
        "method": "時刻差" if fine else "連続NG数×(タイムアウト+間隔) による推定",
        "sent": n, "lost": lost, "outages": outages,
        "max_outage_ms": max((o["ms"] for o in outages), default=0.0),
        "unrecovered": run > 0,
        "timeline": [[round(times[k], 3), 1 if rows[k][1] else 0, rows[k][2]]
                     for k in range(0, n, max(1, n // 600))],
    }


# ------------------------------------------------------------------ 実行
class ExPingRun:
    """1宛先・指定回数の ExPing を起動して終了を待つ。"""

    def __init__(self, cfg: dict, workdir: Path, target: str, count: int, interval_ms=None, tag="ping", log=None,
                 comment="", stem=None, subdir="exping"):
        self.cfg = dict(cfg)
        if interval_ms:
            self.cfg["interval_ms"] = interval_ms
        self.exe = Path(self.cfg.get("exe", r"C:\tools\ExPing\ExPing.exe"))
        self.dir = Path(workdir) / subdir if subdir else Path(workdir)
        self.dir.mkdir(parents=True, exist_ok=True)
        safe = re.sub(r"[^\w.\-]", "_", target)
        self.stem = stem or f"{tag}_{safe}_{time.strftime('%H%M%S')}"
        self.comment = comment
        self.def_path = self.dir / f"{self.stem}.def"
        self.out_path = self.dir / f"{self.stem}_result.csv"
        self.target, self.count = target, count
        self.proc = None
        self.log = log or (lambda *a, **k: None)

    def start(self):
        if not self.exe.exists():
            raise RuntimeError(f"ExPing.exe が見つかりません: {self.exe}  (config.yaml の exping.exe を確認)")
        if self.cfg.get("manage_ini", True):
            prepare_ini(self.exe, self.log)
        write_target(self.def_path, self.target, self.count, self.cfg, self.comment)
        args = [str(self.exe), str(self.def_path), "-R", "-C", "-O", str(self.out_path)]
        if self.cfg.get("hide", False):
            args.append("-H")
        self.proc = subprocess.Popen(args, cwd=str(self.dir))
        self.started = time.time()

    def expected_seconds(self):
        return self.count * (int(self.cfg.get("interval_ms", 100)) + 20) / 1000

    def wait(self, extra_s=60):
        limit = self.expected_seconds() + extra_s + self.count * int(self.cfg.get("timeout_ms", 500)) / 1000 * 0.2
        try:
            self.proc.wait(timeout=max(limit - (time.time() - self.started), 5))
        except subprocess.TimeoutExpired:
            self.proc.kill()
            raise RuntimeError(f"ExPing ({self.target}) が終了しません。定期実行設定や中断操作がないか確認してください")
        for _ in range(30):
            if self.out_path.exists() and self.out_path.stat().st_size > 0:
                break
            time.sleep(0.1)
        if not self.out_path.exists():
            raise RuntimeError(f"ExPing の結果ファイルが作成されませんでした: {self.out_path.name}")
        text = self.out_path.read_bytes().decode(ENC, errors="replace")
        rows = parse_result(text, self.target)
        if "nwfault" in self.dir.parts and self.out_path.parent != self.dir:
            from .naming import remove_tmp
            remove_tmp(self.dir)   # 宛先ファイルなど作業用ファイルを片付ける
        if not rows:
            raise RuntimeError(f"ExPing の結果を解析できませんでした ({self.out_path.name})。先頭: {text[:200]!r}")
        return rows

    def kill(self):
        if self.proc and self.proc.poll() is None:
            self.proc.kill()

    def running(self):
        return self.proc is not None and self.proc.poll() is None

    def read_rows(self):
        if not self.out_path.exists():
            return []
        return parse_result(self.out_path.read_bytes().decode(ENC, errors="replace"), self.target)


def parse_targets(text: str) -> list:
    """ExPing.def と同じ書式 (アドレス 半角スペース 備考)。# ; ' 全角スペース始まりは注釈。"""
    out, seen = [], set()
    for line in text.splitlines():
        if not line.strip() or line[0] in "#;'\u3000":
            continue
        parts = line.strip().split(None, 1)
        addr = parts[0]
        if addr in seen:
            continue
        seen.add(addr)
        out.append({"target": addr, "comment": parts[1].strip() if len(parts) > 1 else ""})
    return out


def ping(cfg, workdir, target, count, log=None):
    """判定用の ping。ExPing で count 回打って loss% と RTT を返す。"""
    r = ExPingRun(cfg, workdir, target, count, interval_ms=cfg.get("check_interval_ms", 200), tag="check", log=log)
    r.start()
    rows = r.wait()
    ok = [x for x in rows if x[1]]
    rtts = [x[2] for x in ok if x[2] is not None]
    loss = round(100 * (len(rows) - len(ok)) / len(rows), 1)
    summary = f"ExPing {target}: 送信 {len(rows)} / 成功 {len(ok)} / ロス {loss}%"
    if rtts:
        summary += f" / RTT min/avg/max = {min(rtts)}/{sum(rtts)/len(rtts):.1f}/{max(rtts)} ms"
    metrics = {"loss_pct": loss, "rtt_min": min(rtts) if rtts else None,
               "rtt_avg": round(sum(rtts) / len(rtts), 2) if rtts else None, "rtt_max": max(rtts) if rtts else None}
    return summary + f"\n(結果ファイル: {r.out_path.name})", metrics


class ExPingMonitor:
    """切替時間計測用。start() で起動し、stop() で終了を待って解析する。"""

    def __init__(self, cfg, workdir, target, interval_ms, duration_s, log=None):
        self.cfg = cfg
        self.interval_ms = interval_ms
        count = max(10, math.ceil(duration_s * 1000 / (interval_ms + 5)))
        self.run = ExPingRun(cfg, workdir, target, count, interval_ms=interval_ms, tag="measure", log=log)
        self.target = target

    def start(self):
        self.run.start()

    def stop(self, cancelled=False):
        if cancelled:
            self.run.kill()
            return None
        rows = self.run.wait()
        res = analyze(rows, self.target, self.interval_ms, int(self.cfg.get("timeout_ms", 500)))
        res["result_file"] = self.run.out_path.name
        return res

    def kill(self):
        self.run.kill()


# ------------------------------------------------------------------ 連続実行 (終了時に保存)
class ContinuousExPing:
    """手動で止めるまで ping し続け、止めた時点までの結果を保存する。

    停止時の保存 (ExPing の「中断」では -O の自動保存が行われないため):
      1) ExPing の画面を操作して 中断 → Ping結果の保存 → ファイル名を入れて保存  … ログ自動保存の設定に関係なく使える
      2) 1) が失敗した場合、ExPing の「ログ自動保存」が有効ならそのログを使う
    宛先ごとに ExPing.exe を専用フォルダへコピーし、専用の ExPing.ini で動かす
    (結果の自動削除を無効にし、ログ自動保存が有効な場合も宛先ごとにファイルを分ける)。
    """

    def __init__(self, cfg: dict, base_dir: Path, target: str, comment="", interval_ms=None, timeout_ms=None,
                 save_path: Path | None = None):
        """save_path: 結果の保存先ファイル。省略時は 宛先_備考.csv。
        ExPing.exe のコピー・ini・自動ログなど作業用ファイルは一時フォルダに置く (保存先には結果だけを残す)。"""
        self.cfg = dict(cfg)
        self.interval = int(interval_ms or self.cfg.get("interval_ms", 100))
        self.timeout = int(timeout_ms or self.cfg.get("timeout_ms", 500))
        self.master = Path(self.cfg.get("exe", r"C:\tools\ExPing\ExPing.exe"))
        self.target, self.comment = target, comment
        safe = re.sub(r"[^\w.\-\u3040-\u30ff\u4e00-\u9fff]", "_", target + (f"_{comment}" if comment else ""))[:60]
        self.stem = safe
        from .naming import work_tmp
        self.dir = work_tmp("exping", re.sub(r"[^\w.\-]", "_", target))
        self.log_path = self.dir / f"{safe}_自動ログ.csv"
        self.save_path = Path(save_path) if save_path else Path(base_dir) / f"{safe}.csv"
        self.result_file = None
        self.note = None
        self.log = None
        self.proc = None
        self.rows, self._pos, self._buf = [], 0, b""
        self.started = None
        self.warning = None

    def _prepare(self):
        import shutil
        if not self.master.exists():
            raise RuntimeError(f"ExPing.exe が見つかりません: {self.master}  (config.yaml の exping.exe を確認)")
        self.dir.mkdir(parents=True, exist_ok=True)
        exe = self.dir / "ExPing.exe"
        shutil.copy2(self.master, exe)
        src_ini = self.master.with_name("ExPing.ini")
        lines = src_ini.read_text(encoding=ENC, errors="replace").splitlines() if src_ini.exists() else ["[ExPing]"]
        logdir = str(self.dir)
        if not logdir.endswith(("\\", "/")):
            logdir += "\\" if "\\" in logdir or ":" in logdir[:3] else "/"
        want = {"LogDirectory": logdir, "FixedLogFileName": self.log_path.name, "UseLogFileDate": "0",
                "AutoDelete": "0", "SaveAsCsv": "1", "SaveConfig": "0",
                "NGPopup": "0", "OKPopup": "0", "NGSound": "0", "OKSound": "0",
                "NGCommandExec": "0", "OKCommandExec": "0"}
        out, seen, in_sec = [], set(), False
        for ln in lines:
            s = ln.strip()
            if s.startswith("["):
                if in_sec:
                    out += [f"{k}={v}" for k, v in want.items() if k not in seen]
                    seen.update(want)
                in_sec = s.lower() == "[exping]"
            elif in_sec and "=" in s and s.split("=", 1)[0] in want:
                k = s.split("=", 1)[0]
                ln = f"{k}={want[k]}"
                seen.add(k)
            out.append(ln)
        if in_sec:
            out += [f"{k}={v}" for k, v in want.items() if k not in seen]
        if not any(l.strip().lower() == "[exping]" for l in out):
            out += ["[ExPing]"] + [f"{k}={v}" for k, v in want.items()]
        (self.dir / "ExPing.ini").write_text("\r\n".join(out) + "\r\n", encoding=ENC)
        defp = self.dir / f"{self.stem}.def"
        defp.write_text(f"{self.target} {self.comment}".rstrip() + "\r\n", encoding=ENC)
        conf = {"PingCount": 1, "PingWait": self.interval, "Sorted": 1, "TimeOut": self.timeout,
                "BlockSize": int(self.cfg.get("block_size", 64)), "TimeToLive": int(self.cfg.get("ttl", 255)),
                "Parmanent": 1, "Interval": 0, "MaxHops": 20, "ResolveHostName": 0}
        Path(str(defp) + ".#CONFIG#").write_text(
            "".join(f"{k}={v}\r\n" for k, v in conf.items()), encoding=ENC)
        return exe, defp

    def start(self):
        exe, defp = self._prepare()
        args = [str(exe), str(defp), "-R"]
        if self.cfg.get("hide", False):
            args.append("-H")
        self.proc = subprocess.Popen(args, cwd=str(self.dir))
        self.started = time.time()

    def running(self):
        return self.proc is not None and self.proc.poll() is None

    def update(self):
        """ログの増えた分だけ読み込む。"""
        if not self.log_path.exists():
            if self.started and time.time() - self.started > float(self.cfg.get("log_check_s", 10)):
                self.note = "途中経過は ExPing の画面で確認してください (ログ自動保存が無効のため)。結果は停止時に保存します"
            return
        with open(self.log_path, "rb") as f:
            f.seek(self._pos)
            chunk = f.read()
            self._pos += len(chunk)
        data = self._buf + chunk
        cut = data.rfind(b"\n")
        if cut < 0:
            self._buf = data
            return
        self._buf = data[cut + 1:]
        self.rows += parse_result(data[:cut + 1].decode(ENC, errors="replace"), self.target)
        if self.rows:
            self.note = None

    def live(self):
        self.update()
        if not self.rows:
            return None
        n, lost = len(self.rows), sum(1 for r in self.rows if not r[1])
        cur_ng = 0
        for r in reversed(self.rows):
            if r[1]:
                break
            cur_ng += 1
        return {"sent": n, "lost": lost, "now_ng": cur_ng > 0, "consecutive_ng": cur_ng,
                "last": self.rows[-1][0].strftime("%H:%M:%S") if self.rows else None}

    def stop(self, grace_s=5):
        """ExPing を中断して結果を保存し、閉じてから集計を返す。"""
        from . import exping_ui
        ui_msg = None
        if self.running():
            ok, ui_msg = exping_ui.stop_and_save(self.proc.pid, self.save_path, self.log)
            if ok:
                self.result_file = self.save_path
            if exping_ui.IS_WIN:
                exping_ui.close(self.proc.pid, grace_s)
            else:
                _close_windows(self.proc.pid)
            try:
                self.proc.wait(timeout=grace_s)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        time.sleep(0.3)
        # 画面から保存した結果 (全件) を優先し、なければ自動ログを使う
        from .naming import remove_tmp
        if self.result_file and self.result_file.exists():
            rows = parse_result(self.result_file.read_bytes().decode(ENC, errors="replace"), self.target)
            if rows:
                self.rows = rows
                self.note = None
                remove_tmp(self.dir)   # ExPing のコピーなど作業用ファイルを片付ける
                return analyze(self.rows, self.target, self.interval, self.timeout)
        self.update()
        if self._buf.strip():
            self.rows += parse_result(self._buf.decode(ENC, errors="replace"), self.target)
            self._buf = b""
        if self.rows:
            # 自動ログを保存名 (項番_宛先.csv) にコピーして結果とする
            import shutil
            try:
                shutil.copyfile(self.log_path, self.save_path)
                self.result_file = self.save_path
            except Exception:
                self.result_file = self.log_path
            self.note = f"画面からの保存に失敗したため自動ログを使用 ({ui_msg})" if ui_msg else None
            if self.result_file == self.save_path:
                remove_tmp(self.dir)
            return analyze(self.rows, self.target, self.interval, self.timeout)
        self.warning = f"結果を保存できませんでした: {ui_msg or '不明'}"
        return None

    def kill(self):
        if self.running():
            self.proc.kill()


def _close_windows(pid):
    """Windows: 指定プロセスのウィンドウに WM_CLOSE を送る。それ以外の OS では終了シグナル。"""
    import os
    if os.name != "nt":
        try:
            os.kill(pid, 15)
        except OSError:
            pass
        return
    import ctypes
    from ctypes import wintypes
    user32 = ctypes.windll.user32
    WM_CLOSE = 0x0010
    hwnds = []

    @ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    def cb(hwnd, _):
        p = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(p))
        if p.value == pid:
            hwnds.append(hwnd)
        return True

    user32.EnumWindows(cb, 0)
    for h in hwnds:
        user32.PostMessageW(h, WM_CLOSE, 0, 0)
