"""手動操作。

- ExPingSession : 宛先ごとに ExPing を起動 (回数/時間指定 → 終了時保存、または 手動停止 → 停止時保存)
- TeraTermJob   : 機器ごとにログ取得を開始してコマンドを実行
- WorkSession   : 作業の開始〜終了をまとめて行う
    開始: ExPing 起動 → Tera Term 接続・ログ開始 → 開始コマンド → (作業中: Tera Term は開いたまま)
    終了: 終了コマンド → ログ終了・切断 → ExPing 終了・保存
"""
import csv
import io
import json
import math
import random
import re
import threading
import time
import uuid
from datetime import datetime
from pathlib import Path

from . import exping, naming
from .drivers import DeviceManager

CONN_SHORT = {"ssh": "SSH", "telnet": "Telnet", "console": "コンソール", "macro": "マクロ"}


def _sub_dir(root, make_sub, name):
    """保存先の下に作るフォルダ (同名があれば _2 …)。make_sub=False なら保存先そのもの。"""
    root = Path(root)
    return naming.unique(root / name) if make_sub else root

SAFE = re.compile(r"[^\w.\-぀-ヿ一-鿿]")


def _safe(s, n=40):
    return SAFE.sub("_", s).strip("_")[:n]


def _new_id():
    return datetime.now().strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:4]


def _summary(a):
    if not a:
        return None
    rtts = [x[2] for x in a["timeline"] if x[2]]
    return {"sent": a["sent"], "lost": a["lost"],
            "loss_pct": round(100 * a["lost"] / a["sent"], 2) if a["sent"] else None,
            "outages": len(a["outages"]), "max_outage_ms": a["max_outage_ms"], "method": a["method"],
            "rtt_avg": round(sum(rtts) / len(rtts), 2) if rtts else None,
            "unrecovered": a.get("unrecovered", False),
            "outage_list": [{"start": datetime.fromtimestamp(o["start"]).strftime("%H:%M:%S.%f")[:-3],
                             "end": datetime.fromtimestamp(o["end"]).strftime("%H:%M:%S.%f")[:-3],
                             "lost": o["lost"], "ms": o["ms"]} for o in a["outages"]]}


def _out_dir(root, make_sub, sub):
    """保存先。make_sub なら 保存先/<日時>_<名前>/ を作り、そうでなければ保存先に直接置く。"""
    root = Path(root)
    return root / sub if make_sub else root


def cmd_lines(text):
    """コマンド欄の文字列を行のリストにする (空行・! で始まる行は除く)。"""
    if isinstance(text, list):
        return [c for c in text if c and c.strip()]
    return [c.rstrip() for c in (text or "").splitlines() if c.strip() and not c.lstrip().startswith("!")]


def merge_spec(inventory, name, override=None):
    """inventory の機器設定に、画面で選んだ接続方法 (ssh/telnet/console, COM, 速度) を上書きする。"""
    spec = dict(inventory.get("devices", {}).get(name) or {})
    if not spec:
        raise KeyError(f"inventory に機器 '{name}' がありません")
    for k in ("connection", "com_port", "baud", "host", "port"):
        if override and override.get(k) not in (None, ""):
            spec[k] = override[k]
    return spec


def check_console_conflicts(specs: dict):
    used = {}
    errs = []
    for n, s in specs.items():
        if (s.get("connection") or "ssh") == "console":
            p = str(s.get("com_port") or "")
            if not p:
                errs.append(f"{n}: コンソール接続の COM 番号を指定してください")
            elif p in used:
                errs.append(f"{n} と {used[p]} が同じ COM{p} を使っています")
            used[p] = n
    return errs


# ======================================================================== シミュレーション用の代役
class _SimPing:
    def __init__(self, target, comment, interval):
        self.target, self.comment, self.interval = target, comment, interval
        self.rows, self.t0, self._stop = [], None, False
        self.ng_at = random.uniform(2, 6) if random.random() < 0.6 else None
        self.warning = None

    def start(self):
        self.t0 = time.time()

    def running(self):
        return not self._stop

    def _fill(self):
        now = time.time()
        t = self.rows[-1][0].timestamp() + self.interval / 1000 if self.rows else self.t0
        while t <= now:
            ng = self.ng_at is not None and self.ng_at <= t - self.t0 < self.ng_at + 0.6
            self.rows.append((datetime.fromtimestamp(t), not ng, None if ng else round(random.uniform(0.5, 3), 1), True))
            t += self.interval / 1000

    def live(self):
        if not self._stop:
            self._fill()
        n, lost = len(self.rows), sum(1 for r in self.rows if not r[1])
        k = 0
        for r in reversed(self.rows):
            if r[1]:
                break
            k += 1
        return {"sent": n, "lost": lost, "now_ng": k > 0, "consecutive_ng": k,
                "last": self.rows[-1][0].strftime("%H:%M:%S") if self.rows else None}

    def stop(self, grace_s=5):
        self._fill()
        self._stop = True
        return exping.analyze(self.rows, self.target, self.interval, 0) if self.rows else None

    def write_csv(self, path):
        path.write_text("\r\n".join(f"{k+1},{r[0]:%Y/%m/%d %H:%M:%S}.{r[0].microsecond//1000:03d},{self.target},"
                                    f"{'ＯＫ' if r[1] else 'ＮＧ'},{(str(r[2]) + 'ms') if r[1] else 'Request timed out.'}"
                                    for k, r in enumerate(self.rows)), encoding="cp932")

    def kill(self):
        self._stop = True


class _SimTT:
    def __init__(self, name, spec, inventory, start_cmds, outdir, stem=None):
        self.name, self.spec, self.start_cmds = name, spec, start_cmds
        self.end_cmds, self.state, self.error = [], "待機", None
        self.dm = DeviceManager(inventory, True)
        self.outs = []
        self.log_path = Path(outdir) / f"{stem or _safe(name) + datetime.now().strftime('_%Y%m%d-%H%M%S')}.log"

    def start(self):
        d = self.dm.get(self.name)
        self.outs = [{"phase": "開始", "command": c, "output": d.send_show(c)} for c in self.start_cmds]
        self.state = "作業中 (ログ取得中)"

    def poll(self):
        return self.state

    def started_ok(self):
        return True

    def finish(self, end_cmds, wait_s=None):
        d = self.dm.get(self.name)
        self.end_cmds = end_cmds
        self.outs += [{"phase": "終了", "command": c, "output": d.send_show(c)} for c in end_cmds]
        self.log_path.write_text("\n".join(f"[{o['phase']}] {self.name}#{o['command']}\n{o['output']}" for o in self.outs),
                                 encoding="utf-8")
        self.state = "完了"

    def outputs(self):
        return self.outs

    def kill(self):
        self.state = "中止"


# ======================================================================== ExPing
class ExPingSession:
    """宛先ごとに ExPing を1つずつ起動する。

    mode=count/time : 回数指定で起動 (-R -C -O)。ExPing の ping 終了時に結果を保存
    mode=manual     : 止めるまで連続実行。停止ボタンで ExPing を閉じ、そこまでの結果を保存
    """

    def __init__(self, name, targets, cfg, results_dir: Path, mode="count", count=100, minutes=10,
                 interval_ms=None, timeout_ms=None, simulate=False, subdir="exping", folder=None,
                 out_root=None, make_sub=False, item_no="", shared=None, names=None):
        self.id = _new_id()
        self.name = name or ""
        self.names = names or dict(naming.DEFAULTS)
        # 保存先を他の実行と共有する (サブフォルダなし) ときは 集計・宛先 のファイル名に日時を付ける
        self.shared = (not make_sub) if shared is None else shared
        self.item_no = _safe(str(item_no or "").strip(), 30)
        self.cfg = dict(cfg)
        if interval_ms:
            self.cfg["interval_ms"] = int(interval_ms)
        if timeout_ms:
            self.cfg["timeout_ms"] = int(timeout_ms)
        self.interval = int(self.cfg.get("interval_ms", 100))
        self.timeout = int(self.cfg.get("timeout_ms", 500))
        self.mode, self.minutes = mode, float(minutes or 0)
        if mode == "count":
            self.count = int(count)
        elif mode == "time":
            self.count = max(1, math.ceil(self.minutes * 60000 / (self.interval + 5)))
        else:
            self.count = None
        self.results_dir = results_dir
        self.dir = folder or _sub_dir(out_root or results_dir / "logs", make_sub,
                                      naming.render(self.names["other_folder"], 項番=self.item_no, 作業名=self.name or "ExPing"))
        self.simulate = simulate
        self.started, self.finished, self.stopped = time.time(), None, False
        self.items = [{"no": self.item_no or str(k + 1), "idx": k + 1, "target": t["target"], "comment": t.get("comment", ""),
                       "state": "起動待ち", "error": None, "note": None,
                       "result": None, "file": None, "live": None, "obj": None} for k, t in enumerate(targets)]
        self._lock = threading.Lock()

    def start(self):
        self.dir.mkdir(parents=True, exist_ok=True)
        rec = self.dir / "_記録"
        rec.mkdir(exist_ok=True)
        (rec / self._aux("宛先", "txt")).write_text(
            "\r\n".join(f"{i['target']} {i['comment']}".rstrip() for i in self.items) + "\r\n", encoding="cp932")
        for it in self.items:
            it["save"] = self._save_name(it)
            try:
                if self.simulate:
                    it["obj"] = _SimPing(it["target"], it["comment"], self.interval)
                elif self.mode == "manual":
                    it["obj"] = exping.ContinuousExPing(self.cfg, self.dir, it["target"], it["comment"],
                                                        self.interval, self.timeout, save_path=it["save"])
                else:
                    stem = _safe(it["target"])
                    r = exping.ExPingRun(self.cfg, naming.work_tmp("exping", _safe(it["target"])), it["target"], self.count,
                                         comment=it["comment"], stem=f"{it['no']}_{stem}", subdir=None)
                    r.out_path = it["save"]
                    it["obj"] = r
                it["obj"].start()
                it["state"] = "実行中"
            except Exception as e:
                it["state"], it["error"] = "エラー", str(e)
            if not self.simulate:
                time.sleep(0.3)
        threading.Thread(target=self._watch, daemon=True).start()

    def _aux(self, base, ext):
        """集計・宛先ファイルの名前 (同じフォルダに貯めていくので 項番・日時 を付ける)。"""
        no = f"{self.item_no}_" if self.item_no else ""
        return f"{base}_{no}{self.id[:15]}.{ext}"

    def _save_name(self, it):
        """保存名: 項番_宛先.csv (同名がある場合は _2, _3 … を付ける)。"""
        # 項番が空のときは {項番} に宛先リストの順番が入る
        base = naming.render(self.names["exping_file"], 項番=it["no"], 宛先=it["target"], 備考=it["comment"],
                             連番=it["idx"], 作業名=self.name)
        p, n = self.dir / f"{base}.csv", 2
        taken = {str(i.get("save")) for i in self.items if i is not it and i.get("save")}
        while p.exists() or str(p) in taken:
            p, n = self.dir / f"{base}_{n}.csv", n + 1
        return p

    def _watch(self):
        t0 = time.time()
        while not self.finished:
            for it in self.items:
                if it["state"] != "実行中":
                    continue
                o = it["obj"]
                if self.mode == "manual" or self.simulate:
                    try:
                        it["live"] = o.live()
                        it["error"] = getattr(o, "warning", None)
                        it["note"] = getattr(o, "note", None)
                    except Exception as e:
                        it["error"] = str(e)
                    # 回数/時間指定のシミュレーションは時間が来たら終了
                    if self.simulate and self.mode != "manual" and time.time() - t0 >= min(self.count * self.interval / 1000, 8):
                        self._finish_item(it)
                elif not o.running():
                    self._collect_count(it)
            if all(i["state"] != "実行中" for i in self.items):
                self.finished = time.time()
                self._write_summary()
                break
            time.sleep(1)

    def _collect_count(self, it):
        r = it["obj"]
        for _ in range(30):
            if r.out_path.exists() and r.out_path.stat().st_size > 0:
                break
            time.sleep(0.1)
        rows = r.read_rows()
        naming.remove_tmp(r.dir)   # 宛先ファイルなど作業用ファイルを片付ける
        if not rows:
            it["state"] = "停止(未保存)" if self.stopped else "エラー"
            it["error"] = ("停止したため結果は保存されていません (ExPing の仕様)" if self.stopped
                           else "結果ファイルがありません。ExPing の画面で『中断』した可能性があります")
            return
        it["result"] = _summary(exping.analyze(rows, it["target"], self.interval, self.timeout))
        it["file"] = r.out_path.name
        it["state"] = "保存済み"

    def _finish_item(self, it):
        """連続実行 (またはシミュレーション) の宛先を止めて保存する。"""
        with self._lock:
            if it["state"] != "実行中":
                return
            it["state"] = "停止・保存中"
        o = it["obj"]
        try:
            a = o.stop()
            if isinstance(o, _SimPing):
                p = it["save"]
                o.write_csv(p)
                it["file"] = p.name
            elif getattr(o, "result_file", None):
                it["file"] = str(o.result_file.relative_to(self.dir)).replace("\\", "/")
            it["note"] = getattr(o, "note", None)
            if a:
                it["result"] = _summary(a)
                it["state"] = "保存済み"
            else:
                it["state"], it["error"] = "エラー", (getattr(o, "warning", None) or "結果が記録されていません")
        except Exception as e:
            it["state"], it["error"] = "エラー", str(e)

    def stop(self):
        """手動停止モード: 全宛先の ExPing を閉じて保存。回数指定: 強制停止 (結果は残らない)。"""
        self.stopped = True
        threads = []
        for it in self.items:
            if it["state"] != "実行中":
                continue
            if self.mode == "manual" or self.simulate:
                th = threading.Thread(target=self._finish_item, args=(it,))
                th.start()
                threads.append(th)
            else:
                it["obj"].kill()
                naming.remove_tmp(getattr(it["obj"], "dir", None))
        for th in threads:
            th.join()

    def _write_summary(self):
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["項番", "宛先", "備考", "状態", "送信", "ロス", "ロス率%", "断回数", "最大断ms", "終了時NG継続", "平均RTTms", "結果ファイル"])
        for i in self.items:
            r = i["result"] or {}
            w.writerow([i["no"], i["target"], i["comment"], i["state"], r.get("sent"), r.get("lost"), r.get("loss_pct"),
                        r.get("outages"), r.get("max_outage_ms"), "あり" if r.get("unrecovered") else "", r.get("rtt_avg"), i["file"] or ""])
        (self.dir / self._aux("集計", "csv")).write_text("\ufeff" + buf.getvalue(), encoding="utf-8")

    def to_dict(self):
        return {
            "id": self.id, "name": self.name or "ExPing", "mode": self.mode, "count": self.count, "minutes": self.minutes,
            "interval_ms": self.interval, "timeout_ms": self.timeout, "started": self.started,
            "finished": self.finished, "simulate": self.simulate,
            "expected_s": round(self.count * (self.interval + 5) / 1000) if self.count else None,
            "folder": str(self.dir),
            "item_no": self.item_no,
            "items": [{k: (str(v) if k == "save" else v) for k, v in i.items() if k != "obj"} for i in self.items],
        }


# ======================================================================== Tera Term (1回実行)
class TeraTermJob:
    def __init__(self, devices, commands, mode, keep_open, timestamp, inventory, config, results_dir: Path,
                 simulate=False, label="", overrides=None, out_root=None, make_sub=False, item_no="", dev_cmds=None):
        self.id = _new_id()
        self.names = naming.templates(config)
        self.label, self.item_no = label or "", str(item_no or "").strip()
        self.devices, self.commands = devices, commands
        self.mode, self.keep_open, self.timestamp = mode, keep_open, timestamp
        self.config, self.simulate = config, simulate
        self.overrides = overrides or {}
        self.inventory = {**inventory, "devices": {**inventory.get("devices", {}),
                                                   **{d: merge_spec(inventory, d, self.overrides.get(d)) for d in devices}}}
        self.results_dir = results_dir
        self.dir = _sub_dir(out_root or results_dir / "logs", make_sub,
                            naming.render(self.names["other_folder"], 項番=self.item_no, 作業名=self.label or "TeraTerm"))
        self.started, self.finished = time.time(), None
        from .teraterm import describe_connection
        self.dev_cmds = {d: c for d, c in (dev_cmds or {}).items() if c}   # 機器ごとのコマンド (なければ共通)
        self.items = [{"device": d, "via": describe_connection(self.inventory["devices"][d]), "state": "待機",
                       "own_commands": d in self.dev_cmds, "log": None, "outputs": [], "error": None} for d in devices]

    def start(self):
        self.dir.mkdir(parents=True, exist_ok=True)
        for it in self.items:
            threading.Thread(target=self._one, args=(it,), daemon=True).start()
        threading.Thread(target=self._wait_all, daemon=True).start()

    def _wait_all(self):
        while any(i["state"] in ("待機", "実行中") for i in self.items):
            time.sleep(0.5)
        self.finished = time.time()

    def _one(self, it):
        it["state"] = "実行中"
        dm = DeviceManager(self.inventory, self.simulate, self.config, self.dir)
        spec = self.inventory["devices"][it["device"]]
        stem = naming.unique(self.dir / (naming.render(
            self.names["teraterm_log"], 項番=self.item_no, 機器=it["device"], 作業名=self.label,
            ホスト名=spec.get("hostname") or it["device"], IP=spec.get("host", ""),
            接続=CONN_SHORT.get(spec.get("connection", "ssh"), "")) + ".log")).stem
        cmds = self.dev_cmds.get(it["device"]) or self.commands
        try:
            drv = dm.get(it["device"])
            if self.simulate:
                outs = [drv.send_show(c) if self.mode != "config" else "" for c in cmds]
                if self.mode == "config":
                    drv.send_config(cmds)
                full = cmds
                (self.dir / f"{stem}.log").write_text(
                    "\n".join(f"{it['device']}#{c}\n{o}" for c, o in zip(full, outs)), encoding="utf-8")
            else:
                full, outs = drv.run_commands(cmds, self.mode, stem=stem, keep_open=self.keep_open,
                                              timestamp=self.timestamp, outdir=self.dir)
            it["log"] = f"{stem}.log"
            it["outputs"] = [{"command": c, "output": o} for c, o in zip(full, outs)]
            it["state"] = "完了 (Tera Term 接続中・ログ取得中)" if self.keep_open and not self.simulate else "完了"
        except Exception as e:
            it["state"], it["error"] = "エラー", str(e)
            if (self.dir / f"{stem}.log").exists():
                it["log"] = f"{stem}.log"

    def to_dict(self):
        return {"id": self.id, "devices": self.devices, "commands": self.commands, "mode": self.mode,
                "keep_open": self.keep_open, "timestamp": self.timestamp, "started": self.started,
                "finished": self.finished, "simulate": self.simulate,
                "folder": str(self.dir), "items": self.items}


# ======================================================================== 作業 (開始〜終了)
class WorkSession:
    def __init__(self, name, targets, devices, start_cmds, end_cmds, inventory, config, results_dir: Path,
                 interval_ms=None, timeout_ms=None, start_mode="exec", end_mode="exec", timestamp=True,
                 pre_wait_s=3, post_wait_s=3, simulate=False, out_root=None, make_sub=False, item_no=""):
        from .teraterm import describe_connection, wrap_config
        self.id = _new_id()
        self.name = name or "作業"
        self.results_dir = results_dir
        self.item_no = str(item_no or "").strip()
        self.make_sub = make_sub
        self.names = naming.templates(config)
        self.dir = _sub_dir(out_root or results_dir / "logs", make_sub,
                            naming.render(self.names["work_folder"], 項番=self.item_no, 作業名=self.name))
        self.inventory, self.config, self.simulate = inventory, config, simulate
        self.start_cmds, self.end_cmds = start_cmds, end_cmds
        self.start_mode, self.end_mode = start_mode, end_mode
        self.timestamp = timestamp
        self.pre_wait_s, self.post_wait_s = float(pre_wait_s), float(post_wait_s)
        self.specs = {d["name"]: merge_spec(inventory, d["name"], d) for d in devices}
        # 機器ごとのコマンド (空なら共通のコマンドを使う)
        self.dev_start = {d["name"]: cmd_lines(d.get("start_commands")) for d in devices}
        self.dev_end = {d["name"]: cmd_lines(d.get("end_commands")) for d in devices}
        self._wrap = wrap_config
        self.exp = ExPingSession(self.name, targets, config.get("exping", {}), results_dir, mode="manual",
                                 interval_ms=interval_ms, timeout_ms=timeout_ms, simulate=simulate,
                                 folder=self.dir, item_no=self.item_no, shared=True,
                                 names=self.names) if targets else None
        self.tt = {}
        self.tt_items = [{"device": n, "via": describe_connection(s), "state": "待機", "error": None, "log": None,
                          "own_commands": bool(self.dev_start.get(n) or self.dev_end.get(n))}
                         for n, s in self.specs.items()]
        self.state = "準備"
        self.events = []
        self.started = time.time()
        self.work_started = self.end_requested = self.finished = None

    def log(self, msg, level="info"):
        self.events.append({"ts": time.time(), "level": level, "msg": msg})

    def _cmds(self, cmds, mode, name):
        return self._wrap(self.specs[name]["device_type"], cmds) if mode == "config" and cmds else list(cmds)

    # ---------------------------------------------------------------- 開始
    def start(self):
        threading.Thread(target=self._start, daemon=True).start()

    def _start(self):
        from .teraterm import TeraTermSession
        self.dir.mkdir(parents=True, exist_ok=True)
        try:
            self.state = "開始処理中"
            if self.exp:
                self.log(f"ExPing を起動: {len(self.exp.items)} 宛先 (間隔 {self.exp.interval}ms)")
                self.exp.start()
                bad = [i for i in self.exp.items if i["state"] == "エラー"]
                for i in bad:
                    self.log(f"ExPing 起動失敗 {i['target']}: {i['error']}", "error")
                if self.pre_wait_s:
                    self.log(f"{self.pre_wait_s:.0f}秒 待機 (ExPing のベースライン)")
                    time.sleep(self.pre_wait_s)
            ttdir = self.dir   # Tera Term ログも ExPing 結果と同じフォルダ
            for it in self.tt_items:
                n = it["device"]
                sc = self._cmds(self.dev_start.get(n) or self.start_cmds, self.start_mode, n)
                self.log(f"Tera Term 接続 [{n}] {it['via']} → ログ開始 → 開始コマンド {len(sc)}件")
                ttdir.mkdir(parents=True, exist_ok=True)
                stem = naming.unique(ttdir / (naming.render(
                    self.names["teraterm_log"], 項番=self.item_no, 機器=n, 作業名=self.name,
                    ホスト名=self.specs[n].get("hostname") or n, IP=self.specs[n].get("host", ""),
                    接続=CONN_SHORT.get(self.specs[n].get("connection", "ssh"), "")) + ".log")).stem
                if self.simulate:
                    s = _SimTT(n, self.specs[n], self.inventory, sc, ttdir, stem)
                else:
                    s = TeraTermSession(n, self.specs[n], self.config.get("teraterm", {}), ttdir, sc, self.timestamp,
                                        stem=stem)
                self.tt[n] = s
                try:
                    s.start()
                    it["log"] = s.log_path.name
                except Exception as e:
                    it["state"], it["error"] = "エラー", str(e)
            # 開始コマンドが終わるのを待つ
            limit = time.time() + int(self.config.get("teraterm", {}).get("timeout_s", 30)) * (len(self.start_cmds) + 4) + 30
            while time.time() < limit:
                self._poll_tt()
                if all(i["state"] != "接続・開始コマンド実行中" for i in self.tt_items):
                    break
                time.sleep(0.5)
            for it in self.tt_items:
                if it["state"].startswith("作業中"):
                    self.log(f"[{it['device']}] 開始コマンド完了。Tera Term はログ取得中のまま開いています", "pass")
                elif it["state"] == "エラー":
                    self.log(f"[{it['device']}] {it['error']}", "error")
            self.state = "作業中"
            self.work_started = time.time()
            self.log("作業中です。作業が終わったら『終了』を押してください")
            threading.Thread(target=self._monitor, daemon=True).start()
        except Exception as e:
            self.state = "エラー"
            self.log(f"開始処理でエラー: {e}", "error")

    def _poll_tt(self):
        for it in self.tt_items:
            s = self.tt.get(it["device"])
            if s and it["state"] != "エラー":
                it["state"] = s.poll()
                if s.error:
                    it["error"] = s.error

    def _monitor(self):
        while self.state == "作業中":
            self._poll_tt()
            time.sleep(1)

    # ---------------------------------------------------------------- 終了
    def end(self, abort=False):
        if self.state not in ("作業中", "開始処理中"):
            return False
        self.end_requested = time.time()
        self.state = "終了処理中"
        threading.Thread(target=self._end, args=(abort,), daemon=True).start()
        return True

    def _end(self, abort):
        try:
            ths = []
            for it in self.tt_items:
                s = self.tt.get(it["device"])
                if not s:
                    continue
                if abort:
                    s.kill()
                    it["state"] = "中止"
                    continue
                ec = self._cmds(self.dev_end.get(it["device"]) or self.end_cmds, self.end_mode, it["device"])
                self.log(f"[{it['device']}] 終了コマンド {len(ec)}件 → ログ終了・切断")
                th = threading.Thread(target=s.finish, args=(ec,))
                th.start()
                ths.append((it, s, th))
            for it, s, th in ths:
                th.join()
                it["state"] = s.poll()
                it["error"] = s.error
                self.log(f"[{it['device']}] {'ログ取得を終了しました' if it['state'] == '完了' else it['state']}"
                         + (f": {s.error}" if s.error else ""), "pass" if it["state"] == "完了" else "error")
            if self.exp:
                if self.post_wait_s and not abort:
                    self.log(f"{self.post_wait_s:.0f}秒 待機してから ExPing を終了")
                    time.sleep(self.post_wait_s)
                self.log("ExPing を終了して結果を保存します")
                self.exp.stop()
                self.exp.finished = time.time()
                self.exp._write_summary()
                for i in self.exp.items:
                    r = i["result"]
                    if r:
                        self.log(f"ExPing {i['target']} {i['comment']}: 送信 {r['sent']} / ロス {r['lost']} / "
                                 f"断 {r['outages']}回 / 最大断 {r['max_outage_ms']}ms"
                                 + (" / 終了時もNG継続" if r.get("unrecovered") else "") + f" → {i['file']}",
                                 "fail" if r["lost"] else "pass")
                    else:
                        self.log(f"ExPing {i['target']}: {i['error']}", "error")
            self.state = "中止" if abort else "完了"
            self.log("作業を終了しました" if not abort else "中止しました")
        except Exception as e:
            self.state = "エラー"
            self.log(f"終了処理でエラー: {e}", "error")
        finally:
            self.finished = time.time()
            self.save()

    # ---------------------------------------------------------------- 出力
    def to_dict(self):
        tts = []
        for it in self.tt_items:
            s = self.tt.get(it["device"])
            outs = []
            if s and self.state in ("完了", "中止", "エラー", "作業中", "終了処理中"):
                try:
                    outs = s.outputs()
                except Exception:
                    outs = []
            tts.append({**it, "outputs": outs})
        return {"id": self.id, "name": self.name, "item_no": self.item_no, "state": self.state, "simulate": self.simulate,
                "started": self.started, "work_started": self.work_started, "end_requested": self.end_requested,
                "finished": self.finished, "start_cmds": self.start_cmds, "end_cmds": self.end_cmds,
                "start_mode": self.start_mode, "end_mode": self.end_mode,
                "folder": str(self.dir),
                "exping": self.exp.to_dict() if self.exp else None, "teraterm": tts, "events": self.events}

    def save(self):
        try:
            rec = self.dir / "_記録"
            rec.mkdir(parents=True, exist_ok=True)
            no = f"{self.item_no}_" if self.item_no else ""
            (rec / f"作業記録_{no}{self.id[:15]}.json").write_text(json.dumps(self.to_dict(), ensure_ascii=False, indent=1),
                                                  encoding="utf-8")
        except Exception:
            pass
