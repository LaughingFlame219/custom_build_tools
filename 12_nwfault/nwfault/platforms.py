"""機種ごとのCLIコマンド定義と出力パーサ。

対応 device_type は Netmiko の名前に合わせています。
"""
import re

IOS_LIKE = {"cisco_ios", "cisco_xe", "cisco_nxos", "arista_eos"}
XR = {"cisco_xr"}
JUNOS = {"juniper_junos", "juniper"}
LINUX = {"linux"}
PANOS = {"paloalto_panos"}
FORTI = {"fortinet"}


def family(device_type: str) -> str:
    if device_type in IOS_LIKE:
        return "ios"
    if device_type in XR:
        return "xr"
    if device_type in JUNOS:
        return "junos"
    if device_type in LINUX:
        return "linux"
    if device_type in PANOS:
        return "panos"
    if device_type in FORTI:
        return "fortios"
    if device_type == "sim":
        return "ios"
    raise ValueError(f"未対応の device_type: {device_type}")


# ---------------------------------------------------------------- リンク断
def link_down_cmds(device_type, interface):
    f = family(device_type)
    if f == "ios":
        return [f"interface {interface}", "shutdown"]
    if f == "xr":
        return [f"interface {interface}", "shutdown", "commit"]
    if f == "junos":
        return [f"set interfaces {interface} disable"]
    if f == "linux":
        return [f"sudo ip link set dev {interface} down"]


def link_up_cmds(device_type, interface):
    f = family(device_type)
    if f == "ios":
        return [f"interface {interface}", "no shutdown"]
    if f == "xr":
        return [f"interface {interface}", "no shutdown", "commit"]
    if f == "junos":
        return [f"delete interfaces {interface} disable"]
    if f == "linux":
        return [f"sudo ip link set dev {interface} up"]


# ---------------------------------------------------------------- 品質劣化(netem)
def impairment_cmds(device_type, interface, delay_ms=0, jitter_ms=0,
                    loss_pct=0, corrupt_pct=0, duplicate_pct=0):
    """遅延・ジッタ・ロス・破損は Linux の tc netem で注入する。

    物理ルータ/スイッチの多くはこれらを直接注入できないため、
    回線途中に挟んだ Linux ブリッジ(インペアメント装置)で行う想定。
    """
    if family(device_type) != "linux":
        raise ValueError("impairment は device_type: linux の機器(netem装置)でのみ使えます")
    opts = []
    if delay_ms:
        opts.append(f"delay {delay_ms}ms" + (f" {jitter_ms}ms distribution normal" if jitter_ms else ""))
    if loss_pct:
        opts.append(f"loss {loss_pct}%")
    if corrupt_pct:
        opts.append(f"corrupt {corrupt_pct}%")
    if duplicate_pct:
        opts.append(f"duplicate {duplicate_pct}%")
    if not opts:
        raise ValueError("impairment に delay_ms/loss_pct/corrupt_pct のいずれかを指定してください")
    return [f"sudo tc qdisc replace dev {interface} root netem " + " ".join(opts)]


def impairment_clear_cmds(device_type, interface):
    return [f"sudo tc qdisc del dev {interface} root"]


# ---------------------------------------------------------------- 機器からのping
def device_ping_cmd(device_type, target, count, source=None):
    f = family(device_type)
    if f in ("ios", "xr"):
        return f"ping {target} repeat {count}" + (f" source {source}" if source else "")
    if f == "junos":
        return f"ping {target} count {count} rapid" + (f" source {source}" if source else "")
    if f == "linux":
        return f"ping -c {count} -i 0.2 -W 1 {target}" + (f" -I {source}" if source else "")
    if f == "panos":
        return f"ping count {count} host {target}" + (f" source {source}" if source else "")
    if f == "fortios":
        return f"execute ping {target}"


def parse_ping(output: str) -> dict:
    """各種OSのping出力から loss% と RTT(min/avg/max) を取り出す。"""
    res = {"loss_pct": None, "rtt_min": None, "rtt_avg": None, "rtt_max": None}
    m = re.search(r"Success rate is (\d+) percent", output)
    if m:
        res["loss_pct"] = 100 - int(m.group(1))
    m = re.search(r"([\d.]+)% packet loss", output)
    if m:
        res["loss_pct"] = float(m.group(1))
    m = re.search(r"\((\d+)% (?:の損失|loss)\)", output)  # Windows ping
    if m:
        res["loss_pct"] = float(m.group(1))
    m = re.search(r"min/avg/max(?:/\w+)? = ([\d.]+)/([\d.]+)/([\d.]+)", output)
    if m:
        res["rtt_min"], res["rtt_avg"], res["rtt_max"] = map(float, m.groups())
    m = re.search(r"(?:最小|Minimum) = (\d+)ms[、,]\s*(?:最大|Maximum) = (\d+)ms[、,]\s*(?:平均|Average) = (\d+)ms", output)
    if m:
        res["rtt_min"], res["rtt_max"], res["rtt_avg"] = map(float, m.groups())
    return res
