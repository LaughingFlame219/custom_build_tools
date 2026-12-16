"""機器接続の切り替え: Tera Term / Netmiko / シミュレータ。"""
import os
import threading
from pathlib import Path

from .sim import SimDriver, SimNetwork


class NetmikoDriver:
    def __init__(self, name, spec):
        try:
            from netmiko import ConnectHandler
        except ImportError as e:  # pragma: no cover
            raise RuntimeError("netmiko が未インストールです: pip install netmiko") from e
        from . import creds
        self.name = name
        self.device_type = spec["device_type"]
        _c = creds.resolve(name, spec)
        params = {
            "device_type": self.device_type,
            "host": spec["host"],
            "username": _c["username"],
            "password": _c["password"],
            "port": spec.get("port", 22),
            "timeout": spec.get("timeout", 20),
        }
        if _c["secret"]:
            params["secret"] = _c["secret"]
        self.conn = ConnectHandler(**params)
        if params.get("secret"):
            self.conn.enable()
        self.lock = threading.Lock()

    def send_config(self, cmds):
        with self.lock:
            if self.device_type == "linux":
                return "\n".join(self.conn.send_command(c, read_timeout=30) for c in cmds)
            out = self.conn.send_config_set(cmds, read_timeout=60)
            if self.device_type.startswith("juniper"):
                out += self.conn.commit(and_quit=True)
            return out

    def send_show(self, cmd):
        with self.lock:
            return self.conn.send_command(cmd, read_timeout=120)

    def close(self):
        try:
            self.conn.disconnect()
        except Exception:
            pass


class DeviceManager:
    """1回の試験実行中だけ接続を保持する。"""

    def __init__(self, inventory: dict, simulate: bool, config: dict | None = None,
                 workdir: Path | None = None, log=None):
        self.inv = inventory.get("devices", {})
        self.simulate = simulate
        self.config = config or {}
        self.workdir = Path(workdir) if workdir else Path(".")
        self.log = log or (lambda *a, **k: None)
        self.sim_net = SimNetwork(inventory.get("simulation", {})) if simulate else None
        self.conns = {}

    @property
    def backend(self):
        return "sim" if self.simulate else self.config.get("device_backend", "teraterm")

    def get(self, name):
        if name not in self.inv:
            raise KeyError(f"inventory に機器 '{name}' がありません")
        if name not in self.conns:
            spec = self.inv[name]
            if self.simulate:
                self.conns[name] = SimDriver(name, spec["device_type"], self.sim_net)
            elif self.backend == "teraterm":
                from .teraterm import TeraTermDriver
                self.conns[name] = TeraTermDriver(name, spec, self.config.get("teraterm", {}), self.workdir, self.log)
            else:
                self.conns[name] = NetmikoDriver(name, spec)
        return self.conns[name]

    def device_type(self, name):
        return self.inv[name]["device_type"]

    def close_all(self):
        for c in self.conns.values():
            c.close()
        self.conns.clear()
