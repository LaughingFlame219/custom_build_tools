"""Shared tables and helpers (ports, protocols, ICMP types, IP math, naming)."""
import ipaddress
import re

# ASA well-known port names -> number (tcp/udp share one table; ASA does the same per-protocol
# but the names below do not conflict in practice).
PORTS = {
    "aol": 5190, "bgp": 179, "biff": 512, "bootpc": 68, "bootps": 67, "chargen": 19,
    "cifs": 3020, "citrix-ica": 1494, "cmd": 514, "ctiqbe": 2748, "daytime": 13,
    "discard": 9, "dnsix": 195, "domain": 53, "echo": 7, "exec": 512, "finger": 79,
    "ftp": 21, "ftp-data": 20, "gopher": 70, "h323": 1720, "hostname": 101, "http": 80,
    "https": 443, "ident": 113, "imap4": 143, "irc": 194, "isakmp": 500, "kerberos": 750,
    "klogin": 543, "kshell": 544, "ldap": 389, "ldaps": 636, "login": 513,
    "lotusnotes": 1352, "lpd": 515, "mobile-ip": 434, "nameserver": 42,
    "netbios-dgm": 138, "netbios-ns": 137, "netbios-ssn": 139, "nfs": 2049, "nntp": 119,
    "ntp": 123, "pcanywhere-data": 5631, "pcanywhere-status": 5632, "pim-auto-rp": 496,
    "pop2": 109, "pop3": 110, "pptp": 1723, "radius": 1645, "radius-acct": 1646,
    "rip": 520, "rsh": 514, "rpc": 111, "rtsp": 554, "secureid-udp": 5510, "sip": 5060, "smtp": 25,
    "snmp": 161, "snmptrap": 162, "sqlnet": 1521, "ssh": 22, "sunrpc": 111, "syslog": 514,
    "tacacs": 49, "talk": 517, "telnet": 23, "tftp": 69, "time": 37, "uucp": 540,
    "vxlan": 4789, "who": 513, "whois": 43, "www": 80, "xdmcp": 177,
}

PROTOCOLS = {
    "ip": "ip", "icmp": 1, "igmp": 2, "igrp": 9, "ipinip": 4, "tcp": 6, "udp": 17, "gre": 47,
    "esp": 50, "ah": 51, "icmp6": 58, "eigrp": 88, "ospf": 89, "nos": 94, "pim": 103,
    "pcp": 108, "snp": 109, "sctp": 132, "ipsec": 50, "pptp": 47,
}
PROTO_NAME = {9: "igrp", 1: "icmp", 6: "tcp", 17: "udp", 47: "gre", 50: "esp", 51: "ah",
              88: "eigrp", 89: "ospf", 103: "pim", 2: "igmp", 132: "sctp", 4: "ipinip"}

ICMP_TYPES = {
    "echo-reply": 0, "unreachable": 3, "source-quench": 4, "redirect": 5,
    "alternate-address": 6, "echo": 8, "router-advertisement": 9,
    "router-solicitation": 10, "time-exceeded": 11, "parameter-problem": 12,
    "timestamp-request": 13, "timestamp-reply": 14, "information-request": 15,
    "information-reply": 16, "mask-request": 17, "mask-reply": 18, "traceroute": 30,
    "conversion-error": 31, "mobile-redirect": 32,
}
ICMP_NAME = {v: k for k, v in ICMP_TYPES.items()}

PORT_OPS = ("eq", "neq", "lt", "gt", "range")


def port_num(tok):
    if tok.isdigit():
        return int(tok)
    if tok in PORTS:
        return PORTS[tok]
    raise ValueError(f"unknown port name '{tok}'")


def proto_num(tok):
    if tok.isdigit():
        n = int(tok)
        return "ip" if n == 0 else n
    if tok in PROTOCOLS:
        return PROTOCOLS[tok]
    raise ValueError(f"unknown protocol '{tok}'")


def parse_port_op(tokens, i):
    """Parse 'eq 80' / 'range 1 2' ... at tokens[i]. Returns (ranges, next_index)."""
    op = tokens[i]
    if op == "range":
        lo, hi = port_num(tokens[i + 1]), port_num(tokens[i + 2])
        return [(lo, hi)], i + 3
    p = port_num(tokens[i + 1])
    if op == "eq":
        r = [(p, p)]
    elif op == "neq":
        r = [x for x in ((1, p - 1), (p + 1, 65535)) if x[0] <= x[1]]
    elif op == "lt":
        r = [(1, p - 1)] if p > 1 else []
    elif op == "gt":
        r = [(p + 1, 65535)] if p < 65535 else []
    else:
        raise ValueError(op)
    return r, i + 2


def fmt_ranges(ranges, sep=","):
    return sep.join(f"{a}" if a == b else f"{a}-{b}" for a, b in ranges)


def in_ranges(v, ranges):
    return any(a <= v <= b for a, b in ranges)


# ---------------- IP helpers ----------------
def ip2int(s):
    return int(ipaddress.IPv4Address(s))


def int2ip(n):
    return str(ipaddress.IPv4Address(n))


def mask2len(mask):
    return ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen


def net_interval(ip, mask):
    n = ipaddress.IPv4Network(f"{ip}/{mask}", strict=False)
    return (int(n.network_address), int(n.broadcast_address))


def is_ipv4(s):
    try:
        ipaddress.IPv4Address(s)
        return True
    except ValueError:
        return False


def is_mask(s):
    if not is_ipv4(s):
        return False
    try:
        ipaddress.IPv4Network(f"0.0.0.0/{s}")
        return True
    except ValueError:
        return False


def interval_to_cidrs(lo, hi):
    return [str(n) for n in ipaddress.summarize_address_range(
        ipaddress.IPv4Address(lo), ipaddress.IPv4Address(hi))]


def in_intervals(v, ivs):
    return any(a <= v <= b for a, b in ivs)


def ivs_size(ivs):
    return sum(b - a + 1 for a, b in ivs)


# ---------------- naming ----------------
class Namer:
    """Produces vendor-legal, unique names inside one namespace."""

    prefix = ""          # set by the merge (single vsys / single VDOM): source tag in front of every name

    def __init__(self, maxlen, pattern=r"[^A-Za-z0-9_.\-]", reserved=(), first=r"[A-Za-z0-9_]", prefix=None):
        self.maxlen = maxlen
        if prefix is not None:
            self.prefix = prefix
        self.first = re.compile(first)
        self.pattern = re.compile(pattern)
        self.used = {r.lower() for r in reserved}
        self.map = {}

    def get(self, key, desired=None):
        if key in self.map:
            return self.map[key]
        original = desired if desired is not None else key
        base = self.pattern.sub("_", original)
        if not base or not self.first.match(base[0]):
            base = "o_" + base
        if self.prefix:
            base = self.prefix + base
        base = base[: self.maxlen]
        name, n = base, 1
        while name.lower() in self.used:
            suf = f"_{n}"
            name = base[: self.maxlen - len(suf)] + suf
            n += 1
        self.used.add(name.lower())
        self.map[key] = name
        return name
