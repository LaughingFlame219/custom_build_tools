"""疎通確認と切替時間の計測 (ExPing / OSのping / シミュレータ)。"""
import platform
import re
import shutil
import subprocess
import threading
import time

from . import exping, platforms

IS_WIN = platform.system() == "Windows"


def os_ping(target, count=5, timeout=1):
    if not shutil.which("ping"):
        raise RuntimeError("ping コマンドが見つかりません")
    if IS_WIN:
        args = ["ping", "-n", str(count), "-w", str(timeout * 1000), target]
        enc = "cp932"
    else:
        args = ["ping", "-c", str(count), "-i", "0.2", "-W", str(timeout), target]
        enc = "utf-8"
    p = subprocess.run(args, capture_output=True, timeout=count * (timeout + 1) + 10)
    return (p.stdout + p.stderr).decode(enc, errors="replace")


def ping(dm, target, count=5, src=None, source_ip=None):
    """src が None/local ならツール稼働PCから、機器名なら機器上で ping する。"""
    if src in (None, "local"):
        if dm.simulate:
            out = _sim_ping(dm, target, count)
        elif dm.config.get("ping_backend", "exping") == "exping":
            return exping.ping(dm.config.get("exping", {}), dm.workdir, target, count, dm.log)
        else:
            out = os_ping(target, count)
    else:
        cmd = platforms.device_ping_cmd(dm.device_type(src), target, count, source_ip)
        out = dm.get(src).send_show(cmd)
    return out, platforms.parse_ping(out)


def _sim_ping(dm, target, count):
    ok, rtts = 0, []
    for _ in range(count):
        s, r = dm.sim_net.probe(target)
        if s:
            ok += 1
            rtts.append(r)
        time.sleep(0.05)
    loss = 100 * (count - ok) / count
    out = f"{count} packets transmitted, {ok} received, {loss:.0f}% packet loss"
    if rtts:
        out += f"\nrtt min/avg/max/mdev = {min(rtts):.3f}/{sum(rtts)/len(rtts):.3f}/{max(rtts):.3f}/0.000 ms"
    return out


def http_check(dm, url, timeout=5):
    if dm.simulate:
        return {"status": 200, "elapsed_ms": 12.3, "error": None}
    import requests
    try:
        r = requests.get(url, timeout=timeout, verify=False)
        return {"status": r.status_code, "elapsed_ms": r.elapsed.total_seconds() * 1000, "error": None}
    except Exception as e:
        return {"status": None, "elapsed_ms": None, "error": str(e)}


def make_monitor(dm, target, interval_ms, duration_s):
    if dm.simulate:
        return SimMonitor(dm, target, interval_ms)
    if dm.config.get("ping_backend", "exping") == "exping":
        return exping.ExPingMonitor(dm.config.get("exping", {}), dm.workdir, target, interval_ms, duration_s, dm.log)
    raise RuntimeError("切替時間の計測は ping_backend: exping でのみ対応しています")


class SimMonitor:
    def __init__(self, dm, target, interval_ms):
        self.dm, self.target, self.interval_ms = dm, target, interval_ms
        self.samples, self._stop = [], threading.Event()

    def start(self):
        self._th = threading.Thread(target=self._loop, daemon=True)
        self._th.start()

    def _loop(self):
        while not self._stop.is_set():
            ok, rtt = self.dm.sim_net.probe(self.target)
            self.samples.append((time.time(), ok, rtt))
            time.sleep(self.interval_ms / 1000)

    def kill(self):
        self._stop.set()

    def stop(self, cancelled=False):
        self._stop.set()
        self._th.join(timeout=3)
        if cancelled:
            return None
        from datetime import datetime
        rows = [(datetime.fromtimestamp(t), ok, rtt, True) for t, ok, rtt in self.samples]
        return exping.analyze(rows, self.target, self.interval_ms, 0)
