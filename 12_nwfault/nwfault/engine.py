"""シナリオ実行エンジン。

安全のため、注入した障害は実行の成否・中断に関わらず最後に必ず元に戻す。
"""
import json
import re
import threading
import time
import traceback
import uuid
from datetime import datetime
from pathlib import Path

import yaml

from . import platforms, probes
from .drivers import DeviceManager

FAULT_TYPES = {"link_down", "impairment"}
CHECK_TYPES = {"ping", "http", "command"}


# ======================================================================== 検証
def validate(scn: dict, inventory: dict) -> list:
    errs = []
    devs = inventory.get("devices", {})
    if not isinstance(scn, dict):
        return ["シナリオがYAMLの辞書になっていません"]
    if not scn.get("name"):
        errs.append("name がありません")
    steps = scn.get("steps")
    if not isinstance(steps, list) or not steps:
        return errs + ["steps が空です"]
    for i, st in enumerate(steps, 1):
        p = f"step{i}({st.get('name', '')})"
        for f in _as_list(st.get("fault")):
            if f.get("type") not in FAULT_TYPES:
                errs.append(f"{p}: fault.type は {sorted(FAULT_TYPES)} のいずれか")
            if f.get("device") not in devs:
                errs.append(f"{p}: fault.device '{f.get('device')}' が inventory にありません")
            elif f.get("type") == "impairment" and devs[f["device"]]["device_type"] != "linux":
                errs.append(f"{p}: impairment は linux (netem装置) にのみ注入できます")
            if not f.get("interface"):
                errs.append(f"{p}: fault.interface がありません")
        for c in st.get("checks", []) or []:
            t = c.get("type")
            if t not in CHECK_TYPES:
                errs.append(f"{p}: check.type は {sorted(CHECK_TYPES)} のいずれか")
            if t == "command" and c.get("device") not in devs:
                errs.append(f"{p}: check.device '{c.get('device')}' が inventory にありません")
            if t == "ping" and c.get("from", "local") != "local" and c.get("from") not in devs:
                errs.append(f"{p}: ping.from '{c.get('from')}' が inventory にありません")
            if t == "command" and c.get("expect", {}).get("regex_count"):
                try:
                    re.compile(c["expect"]["regex_count"]["pattern"])
                except Exception as e:
                    errs.append(f"{p}: regex_count.pattern が不正です: {e}")
        if st.get("measure") and not any(st["measure"].get(k) for k in ("target", "targets", "target_list")):
            errs.append(f"{p}: measure.target / targets / target_list のいずれかが必要です")
    return errs


def _as_list(x):
    if x is None:
        return []
    return x if isinstance(x, list) else [x]


# ======================================================================== 実行
class Run:
    def __init__(self, scenario_name, scn, inventory, simulate, dry_run, results_dir: Path, config=None,
                 workdir: Path | None = None):
        self.id = datetime.now().strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:4]
        self.scenario_name = scenario_name
        self.scn, self.inventory = scn, inventory
        self.simulate, self.dry_run = simulate, dry_run
        self.results_dir = results_dir
        self.config = config or {}
        self.workdir = Path(workdir) if workdir else results_dir / self.id   # 証跡 (TTL・Tera Termログ・ExPing結果)
        self.events = []
        self.steps = []
        self.status = "pending"   # pending/running/passed/failed/error/aborted
        self.started = self.finished = None
        self._cancel = threading.Event()
        self._active_faults = []  # LIFO で戻す
        self.dm = None

    # ---------------------------------------------------------- ログ
    def log(self, msg, level="info", step=None):
        self.events.append({"ts": time.time(), "level": level, "msg": msg, "step": step})

    def cancel(self):
        self._cancel.set()
        self.log("中断が要求されました。障害を元に戻して終了します", "warn")

    def _sleep(self, sec):
        end = time.time() + float(sec)
        while time.time() < end:
            if self._cancel.is_set():
                raise _Aborted()
            time.sleep(max(0.0, min(0.2, end - time.time())))

    # ---------------------------------------------------------- 本体
    def start(self):
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        self.status, self.started = "running", time.time()
        if self.dry_run:
            mode = "ドライラン"
        elif self.simulate:
            mode = "シミュレーション"
        else:
            mode = f"実機 / 機器操作: {self.config.get('device_backend', 'teraterm')} / ping: {self.config.get('ping_backend', 'exping')}"
        self.log(f"試験開始: {self.scn.get('name')} [{mode}]")
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.dm = DeviceManager(self.inventory, self.simulate, self.config, self.workdir, self.log)
        any_fail = False
        try:
            for i, st in enumerate(self.scn["steps"]):
                if self._cancel.is_set():
                    raise _Aborted()
                ok = self._run_step(i, st)
                any_fail |= not ok
                if not ok and st.get("on_fail", self.scn.get("on_fail", "continue")) == "abort":
                    self.log("on_fail: abort のため以降のステップを中止します", "warn", i)
                    break
            self.status = "failed" if any_fail else "passed"
        except _Aborted:
            self.status = "aborted"
        except Exception as e:
            self.status = "error"
            self.log(f"エラー: {e}", "error")
            self.log(traceback.format_exc(), "debug")
        finally:
            self._rollback()
            self.dm.close_all()
            self.finished = time.time()
            self.log(f"試験終了: {self._status_ja()}", "info" if self.status == "passed" else "warn")
            self.save()

    def _status_ja(self):
        return {"passed": "合格", "failed": "不合格", "error": "エラー", "aborted": "中断"}.get(self.status, self.status)

    def _run_step(self, idx, st):
        rec = {"name": st.get("name", f"step{idx+1}"), "status": "running", "checks": [],
               "faults": [], "measures": [], "started": time.time()}
        self.steps.append(rec)
        self.log(f"▶ {rec['name']}", "step", idx)
        if st.get("wait"):
            self.log(f"{st['wait']}秒 待機", "info", idx)
            self._sleep(st["wait"])

        mons = []
        m = st.get("measure")
        if m and not self.dry_run:
            targets = _as_list(m.get("targets")) or _as_list(m.get("target"))
            if m.get("target_list"):  # ExPing 画面で保存した宛先リストを使う
                from .exping import parse_targets
                lp = self.results_dir.parent / "exping_targets" / f"{m['target_list']}.txt"
                if not lp.exists():
                    raise RuntimeError(f"宛先リスト '{m['target_list']}' がありません ({lp})")
                targets += [t["target"] for t in parse_targets(lp.read_text(encoding="utf-8"))]
            iv = int(m.get("interval_ms", 100))
            dur = float(m.get("duration_s") or (m.get("pre_s", 2) + float(st.get("hold", 0)) + m.get("post_margin_s", 20)))
            for t in targets:
                mon = probes.make_monitor(self.dm, t, iv, dur)
                mon.start()
                mons.append(mon)
            self.log(f"切替時間の計測開始: {', '.join(targets)} ({iv}ms間隔"
                     + ("" if self.simulate else f"・約{dur:.0f}秒") + ")", "info", idx)
            self._sleep(m.get("pre_s", 2))

        try:
            for f in _as_list(st.get("fault")):
                self._apply_fault(f, idx, rec)
            r = st.get("restore")
            if r:
                self._restore(idx, all_=(r in (True, "all")))
            if st.get("hold"):
                self.log(f"{st['hold']}秒 保持", "info", idx)
                self._sleep(st["hold"])
        except BaseException:
            for mon in mons:
                mon.kill()
            raise
        if mons:
            if not self.simulate:
                self.log("ExPing の終了を待っています…", "info", idx)
            exp = m.get("expect", {})
            for mon in mons:
                res = mon.stop()
                ok, why = True, []
                if "max_outage_ms" in exp and res["max_outage_ms"] > exp["max_outage_ms"]:
                    ok = False
                    why.append(f"最大断 {res['max_outage_ms']}ms > 基準 {exp['max_outage_ms']}ms")
                if "max_lost" in exp and res["lost"] > exp["max_lost"]:
                    ok = False
                    why.append(f"ロス {res['lost']}回 > 基準 {exp['max_lost']}回")
                if res["unrecovered"] and exp.get("must_recover", True):
                    ok = False
                    why.append("計測終了時点で未回復")
                res["passed"], res["reason"] = ok, "、".join(why) or "基準内"
                rec["measures"].append(res)
                self.log(f"切替時間 {res['target']}: 最大断 {res['max_outage_ms']}ms / 断回数 {len(res['outages'])} / "
                         f"ロス {res['lost']}/{res['sent']} → {'OK' if ok else 'NG'}",
                         "pass" if ok else "fail", idx)

        for c in st.get("checks", []) or []:
            if self._cancel.is_set():
                raise _Aborted()
            rec["checks"].append(self._check(c, idx))

        oks = [c["passed"] for c in rec["checks"] if c["passed"] is not None]
        oks += [x["passed"] for x in rec["measures"]]
        rec["status"] = "passed" if all(oks) else "failed"
        rec["finished"] = time.time()
        return rec["status"] == "passed"

    # ---------------------------------------------------------- 障害注入
    def _fault_cmds(self, f):
        dt = self.dm.device_type(f["device"])
        if f["type"] == "link_down":
            return platforms.link_down_cmds(dt, f["interface"]), platforms.link_up_cmds(dt, f["interface"])
        return (platforms.impairment_cmds(dt, f["interface"], f.get("delay_ms", 0), f.get("jitter_ms", 0),
                                          f.get("loss_pct", 0), f.get("corrupt_pct", 0), f.get("duplicate_pct", 0)),
                platforms.impairment_clear_cmds(dt, f["interface"]))

    def _apply_fault(self, f, idx, rec):
        do, undo = self._fault_cmds(f)
        desc = _fault_desc(f)
        self.log(f"障害注入: {desc}", "fault", idx)
        self.log(f"[{f['device']}] " + " / ".join(do), "cmd", idx)
        entry = {"desc": desc, "device": f["device"], "undo": undo, "applied_at": time.time()}
        # 先に登録しておき、送信途中で失敗しても戻し処理の対象にする
        self._active_faults.append(entry)
        rec["faults"].append({"desc": desc, "commands": do})
        if self.dry_run:
            return
        out = self.dm.get(f["device"]).send_config(do)
        if out and re.search(r"% ?Invalid|error|Cannot find|syntax", out, re.I):
            raise RuntimeError(f"障害注入コマンドが失敗しました: {out.strip()[:300]}")

    def _restore(self, idx, all_=True):
        n = len(self._active_faults) if all_ else 1
        for _ in range(n):
            if not self._active_faults:
                break
            e = self._active_faults.pop()
            self.log(f"復旧: {e['desc']}", "restore", idx)
            self.log(f"[{e['device']}] " + " / ".join(e["undo"]), "cmd", idx)
            if not self.dry_run:
                self.dm.get(e["device"]).send_config(e["undo"])

    def _rollback(self):
        if not self._active_faults:
            return
        self.log(f"自動ロールバック: 残っている障害 {len(self._active_faults)} 件を元に戻します", "warn")
        while self._active_faults:
            e = self._active_faults.pop()
            try:
                self.log(f"[{e['device']}] " + " / ".join(e["undo"]), "cmd")
                if not self.dry_run:
                    self.dm.get(e["device"]).send_config(e["undo"])
            except Exception as ex:
                self.log(f"ロールバック失敗 ({e['desc']}): {ex}  ※手動で復旧してください", "error")

    # ---------------------------------------------------------- 判定
    def _check(self, c, idx):
        t = c["type"]
        exp = c.get("expect", {})
        res = {"type": t, "label": c.get("name") or _check_desc(c), "passed": None, "detail": "", "output": ""}
        if self.dry_run:
            res["detail"] = "ドライランのため未実行"
            self.log(f"判定(スキップ): {res['label']}", "info", idx)
            return res
        try:
            fails = []
            if t == "ping":
                out, p = probes.ping(self.dm, c["target"], c.get("count", 5), c.get("from"), c.get("source"))
                res["output"], res["metrics"] = out, p
                loss, avg = p["loss_pct"], p["rtt_avg"]
                if loss is None:
                    fails.append("ping結果を解析できません")
                else:
                    if "max_loss_pct" in exp and loss > exp["max_loss_pct"]:
                        fails.append(f"ロス {loss}% > {exp['max_loss_pct']}%")
                    if "min_loss_pct" in exp and loss < exp["min_loss_pct"]:
                        fails.append(f"ロス {loss}% < {exp['min_loss_pct']}% (到達不可を期待)")
                    if "max_rtt_avg_ms" in exp and (avg is None or avg > exp["max_rtt_avg_ms"]):
                        fails.append(f"平均RTT {avg}ms > {exp['max_rtt_avg_ms']}ms")
                    if "min_rtt_avg_ms" in exp and (avg is None or avg < exp["min_rtt_avg_ms"]):
                        fails.append(f"平均RTT {avg}ms < {exp['min_rtt_avg_ms']}ms")
                res["detail"] = f"ロス {loss}% / 平均RTT {avg}ms"
            elif t == "http":
                h = probes.http_check(self.dm, c["url"], c.get("timeout", 5))
                res["metrics"] = h
                want = exp.get("status", 200)
                if h["status"] != want:
                    fails.append(f"ステータス {h['status']} ≠ {want} {h['error'] or ''}")
                res["detail"] = f"HTTP {h['status']} ({h['elapsed_ms'] and round(h['elapsed_ms'])}ms)"
            elif t == "command":
                out = self.dm.get(c["device"]).send_show(c["command"])
                res["output"] = out
                for s in _as_list(exp.get("contains")):
                    if s not in out:
                        fails.append(f"'{s}' が含まれない")
                for s in _as_list(exp.get("not_contains")):
                    if s in out:
                        fails.append(f"'{s}' が含まれている")
                rc = exp.get("regex_count")
                if rc:
                    n = len(re.findall(rc["pattern"], out, re.M))
                    res["detail"] = f"'{rc['pattern']}' {n}件"
                    if "min" in rc and n < rc["min"]:
                        fails.append(f"{n}件 < {rc['min']}件")
                    if "max" in rc and n > rc["max"]:
                        fails.append(f"{n}件 > {rc['max']}件")
            res["passed"] = not fails
            if fails:
                res["detail"] = (res["detail"] + " → " if res["detail"] else "") + "、".join(fails)
        except Exception as e:
            res["passed"], res["detail"] = False, f"実行エラー: {e}"
        self.log(f"判定: {res['label']} … {res['detail'] or 'OK'}", "pass" if res["passed"] else "fail", idx)
        return res

    # ---------------------------------------------------------- 出力
    def summary(self):
        return {"id": self.id, "scenario": self.scenario_name, "name": self.scn.get("name"),
                "status": self.status, "simulate": self.simulate, "dry_run": self.dry_run,
                "started": self.started, "finished": self.finished}

    def to_dict(self):
        files = []
        if self.workdir.exists():
            files = sorted(str(p.relative_to(self.workdir)).replace("\\", "/")
                           for p in self.workdir.rglob("*") if p.is_file())
        return {**self.summary(), "steps": self.steps, "events": self.events,
                "description": self.scn.get("description", ""), "files": files, "workdir": str(self.workdir)}

    def save(self):
        self.results_dir.mkdir(exist_ok=True)
        (self.results_dir / f"{self.id}.json").write_text(
            json.dumps(self.to_dict(), ensure_ascii=False, indent=1), encoding="utf-8")


class _Aborted(Exception):
    pass


def _fault_desc(f):
    if f["type"] == "link_down":
        return f"{f['device']} {f['interface']} リンク断"
    parts = []
    if f.get("delay_ms"):
        parts.append(f"遅延{f['delay_ms']}ms" + (f"±{f['jitter_ms']}ms" if f.get("jitter_ms") else ""))
    if f.get("loss_pct"):
        parts.append(f"ロス{f['loss_pct']}%")
    if f.get("corrupt_pct"):
        parts.append(f"破損{f['corrupt_pct']}%")
    if f.get("duplicate_pct"):
        parts.append(f"重複{f['duplicate_pct']}%")
    return f"{f['device']} {f['interface']} " + "・".join(parts)


def _check_desc(c):
    if c["type"] == "ping":
        return f"ping {c.get('from', 'local')}→{c['target']}"
    if c["type"] == "http":
        return f"HTTP {c['url']}"
    return f"{c['device']}: {c['command']}"


def load_yaml(text):
    return yaml.safe_load(text)
