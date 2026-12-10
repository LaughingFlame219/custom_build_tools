"""実機なしで動作確認するためのシミュレータ。

inventory の simulation セクションに書いたトポロジに従い、
IF shutdown / netem 設定 / ping / show コマンドを疑似的に再現する。
"""
import random
import re
import threading
import time


class SimNetwork:
    def __init__(self, cfg: dict):
        self.lock = threading.Lock()
        self.convergence_ms = cfg.get("convergence_ms", 1200)
        self.restore_outage_ms = cfg.get("restore_outage_ms", 80)
        self.base_rtt_ms = cfg.get("base_rtt_ms", 2.0)
        # links: {id: {"a": "core1:Gi0/1", "b": "core2:Gi0/1", "protocol": "ospf"}}
        self.links = {}
        for lid, l in cfg.get("links", {}).items():
            self.links[lid] = {**l, "up": True}
        # targets: {ip: [[link ids...] (優先経路), [...] (予備経路)]}
        self.targets = cfg.get("targets", {})
        # netem: {"netem1:eth1": {"link": "L1"}}
        self.netem_map = cfg.get("netem", {})
        self.impair = {}  # link id -> dict
        self.outage_until = {}  # target -> epoch秒

    # ---------------------------------------------------------- 状態変更
    def _find_link(self, dev, ifname):
        key = f"{dev}:{ifname}".lower()
        for lid, l in self.links.items():
            if key in (l["a"].lower(), l["b"].lower()):
                return lid
        return None

    def _active_path(self, target):
        for i, path in enumerate(self.targets.get(target, [])):
            if all(self.links[l]["up"] for l in path):
                return i, path
        return None, None

    def set_link(self, dev, ifname, up: bool):
        with self.lock:
            lid = self._find_link(dev, ifname)
            if lid is None:
                return f"% Invalid interface {ifname}"
            before = {t: self._active_path(t)[0] for t in self.targets}
            self.links[lid]["up"] = up
            after = {t: self._active_path(t)[0] for t in self.targets}
            now = time.time()
            for t in self.targets:
                if before[t] != after[t]:
                    ms = self.convergence_ms if not up else self.restore_outage_ms
                    ms *= random.uniform(0.85, 1.15)
                    self.outage_until[t] = max(self.outage_until.get(t, 0), now + ms / 1000)
            return ""

    def set_netem(self, dev, ifname, params):
        with self.lock:
            m = self.netem_map.get(f"{dev}:{ifname}")
            if not m:
                return f"Cannot find device \"{ifname}\""
            if params is None:
                self.impair.pop(m["link"], None)
            else:
                self.impair[m["link"]] = params
            return ""

    # ---------------------------------------------------------- 観測
    def probe(self, target):
        """1パケット送信した結果 (成功, rtt_ms) を返す。"""
        with self.lock:
            if time.time() < self.outage_until.get(target, 0):
                return False, None
            _, path = self._active_path(target)
            if path is None:
                return False, None
            rtt = self.base_rtt_ms + random.uniform(0, 0.5)
            for lid in path:
                imp = self.impair.get(lid)
                if not imp:
                    continue
                if random.random() * 100 < imp.get("loss", 0) + imp.get("corrupt", 0):
                    return False, None
                rtt += imp.get("delay", 0) + random.gauss(0, imp.get("jitter", 0) or 0.0001)
            return True, max(rtt, 0.1)

    def neighbors(self, dev, protocol):
        rows = []
        with self.lock:
            for lid, l in self.links.items():
                if not l["up"] or l.get("protocol", "ospf") != protocol:
                    continue
                for me, peer in ((l["a"], l["b"]), (l["b"], l["a"])):
                    d, ifn = me.split(":")
                    if d.lower() == dev.lower():
                        rows.append((peer.split(":")[0], ifn, l.get("peer_ip", {}).get(peer.split(":")[0], "10.255.0.1")))
        return rows


class SimDriver:
    """Netmiko 互換の最小インタフェース。"""

    def __init__(self, name, device_type, net: SimNetwork):
        self.name, self.device_type, self.net = name, device_type, net

    def send_config(self, cmds):
        out, cur_if = [], None
        for c in cmds:
            c = c.strip()
            m = re.match(r"interface (\S+)", c)
            if m:
                cur_if = m.group(1)
            elif c == "shutdown" and cur_if:
                out.append(self.net.set_link(self.name, cur_if, False))
            elif c == "no shutdown" and cur_if:
                out.append(self.net.set_link(self.name, cur_if, True))
            elif m := re.match(r"set interfaces (\S+) disable", c):
                out.append(self.net.set_link(self.name, m.group(1), False))
            elif m := re.match(r"delete interfaces (\S+) disable", c):
                out.append(self.net.set_link(self.name, m.group(1), True))
            elif m := re.match(r"sudo ip link set dev (\S+) (up|down)", c):
                out.append(self.net.set_link(self.name, m.group(1), m.group(2) == "up"))
            elif m := re.match(r"sudo tc qdisc replace dev (\S+) root netem (.*)", c):
                p = {}
                for k, v in re.findall(r"(delay|loss|corrupt|duplicate) ([\d.]+)", m.group(2)):
                    p[k] = float(v)
                j = re.search(r"delay [\d.]+ms ([\d.]+)ms", m.group(2))
                if j:
                    p["jitter"] = float(j.group(1))
                out.append(self.net.set_netem(self.name, m.group(1), p))
            elif m := re.match(r"sudo tc qdisc del dev (\S+) root", c):
                out.append(self.net.set_netem(self.name, m.group(1), None))
        return "\n".join(o for o in out if o)

    def send_show(self, cmd):
        cmd_l = cmd.lower()
        m = re.match(r"ping (\S+) (?:repeat|count) (\d+)", cmd) or re.match(r"ping -c (\d+) .*?(\S+)$", cmd)
        if m:
            if cmd.startswith("ping -c"):
                count, target = int(m.group(1)), m.group(2)
            else:
                target, count = m.group(1), int(m.group(2))
            ok, rtts = 0, []
            for _ in range(count):
                s, r = self.net.probe(target)
                if s:
                    ok += 1
                    rtts.append(r)
                time.sleep(0.05)
            pct = int(ok * 100 / count)
            line = f"Success rate is {pct} percent ({ok}/{count})"
            if rtts:
                line += f", round-trip min/avg/max = {min(rtts):.1f}/{sum(rtts)/len(rtts):.1f}/{max(rtts):.1f} ms"
            return line
        if "ospf neighbor" in cmd_l:
            lines = ["Neighbor ID     Pri   State           Dead Time   Address         Interface"]
            for peer, ifn, ip in self.net.neighbors(self.name, "ospf"):
                lines.append(f"{peer:<15} 1     FULL/  -        00:00:38    {ip:<15} {ifn}")
            return "\n".join(lines)
        if "bgp" in cmd_l and "summ" in cmd_l:
            lines = ["Neighbor        V    AS MsgRcvd MsgSent   Up/Down  State/PfxRcd"]
            for peer, ifn, ip in self.net.neighbors(self.name, "bgp"):
                lines.append(f"{ip:<15} 4 65001    1234    1230  1d02h    120")
            return "\n".join(lines)
        if cmd_l.startswith("show"):
            return f"(sim) {cmd}"
        return ""

    def close(self):
        pass
