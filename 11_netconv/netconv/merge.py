"""Merge several ASA configurations into one PAN-OS or FortiOS configuration.

PAN-OS
  mode "vsys"   : one virtual system per source (vsys1, vsys2, ...). Zones/objects/rules live in the
                  vsys, interfaces and the per-source virtual router are imported into it.
  mode "single" : everything in vsys1. Every name gets the source tag as prefix, zone 'any' in rules
                  is replaced by the source's own zones, each source keeps its own virtual router.
FortiOS
  mode "vdom"   : multi-VDOM, one VDOM per source. Interfaces/session-helper/system global in
                  'config global', everything else inside 'config vdom / edit <tag>'.
  mode "single" : one VDOM (root). Names prefixed, policy/SNAT/route ids renumbered, interface 'any'
                  replaced by the source's zones, one VRF per source (set vrf N).

Each source keeps its own routing table (virtual router / VDOM / VRF), so the routing behaviour of
each original firewall is preserved; traffic between sources needs inter-VR/VDOM/VRF routing that
has to be designed separately (reported).

Device-wide settings that cannot be separated are merged: idle timers -> the longest value,
on/off settings (SIP/SCCP ALG) -> the first source wins, session helpers -> union. Every conflict
is reported and returned in `conflicts` so the verifier can classify the affected differences.
"""
import re
import shlex

from . import panos, fortios
from .plan import FORTI_DEFAULT_HELPERS, FORTI_HELPER_FIRST_ID

PAN_VSYS_KINDS = {"zone", "address", "address-group", "service", "service-group", "application",
                  "application-group", "rulebase", "schedule", "tag", "profiles", "profile-group"}
PAN_TIMEOUT_DEFAULTS = {"timeout-tcp": 3600, "timeout-udp": 30, "timeout-icmp": 6, "timeout-tcp-half-closed": 120,
                        "timeout-sctp": 3600, "timeout-tcp-init": 5, "timeout-tcp-handshake": 10,
                        "timeout-tcp-time-wait": 15}
PAN_TIMEOUT_PROTO = {"timeout-tcp": 6, "timeout-udp": 17, "timeout-icmp": 1}


def make_tags(names, maxlen=11):
    """Short unique tags (VDOM names are limited to 11 characters on many FortiOS versions)."""
    tags = []
    for i, n in enumerate(names, 1):
        t = re.sub(r"[^A-Za-z0-9_-]", "_", n or "")[:maxlen].strip("_-") or f"src{i}"
        if not t[0].isalpha():
            t = ("s" + t)[:maxlen]
        base, k = t, 2
        while t.lower() in (x.lower() for x in tags):
            suf = f"{k}"
            t = base[: maxlen - len(suf)] + suf
            k += 1
        tags.append(t)
    return tags


def _q(s):
    return s if re.fullmatch(r"[A-Za-z0-9_./:\-]+", s) else '"' + s.replace('"', '\\"') + '"'


def _pan_tokens(line):
    return shlex.split(line)


def _pan_join(tokens):
    return " ".join(t if t in ("[", "]") else _q(t) for t in tokens)


# ============================================================================ PAN-OS
def _trunk_of(if_map, sep):
    for v in if_map.values():
        if sep in v:
            return v.split(sep)[0]
    return None


def merge_pan(models, tags, mode="vsys", app_timeout="pin", if_maps=None, if_mode="physical", trunk=None):
    assert mode in ("vsys", "single")
    notes, views, taken, vlans = [], [], set(), {}
    device = {}          # key tuple -> {source index: value}
    alg_off = []         # per source: set of apps with alg-override disabled
    network, vsys_lines = [], []
    conflicts = {"ttl_protos": set(), "alg_keys": set()}
    for i, (m, tag) in enumerate(zip(models, tags)):
        prefix = f"{tag}-" if mode == "single" else ""
        text, snotes, if_map = panos.convert(m, (if_maps or {}).get(i), "route", app_timeout, prefix, taken,
                                             if_mode, trunk, vlans)
        trunk = trunk or _trunk_of(if_map, ".")       # one trunk shared by all sources
        notes += [f"[{tag}] {n}" for n in snotes]
        vr = f"vr-{tag}"
        vsys = f"vsys{i + 1}"
        zones = []
        src_ifs = set()
        alg_off.append(set())
        lines_net, lines_vsys = [], []
        for line in text.splitlines():
            if not line.strip():
                continue
            t = _pan_tokens(line)[1:]
            if t[:2] == ["network", "interface"]:
                src_ifs.add(t[3])
                if "units" in t:
                    src_ifs.add(t[t.index("units") + 1])
                lines_net.append(t)
            elif t[:3] == ["network", "virtual-router", "default"]:
                lines_net.append(["network", "virtual-router", vr] + t[3:])
            elif t[0] == "deviceconfig":
                device.setdefault(tuple(t[:-1]), {})[i] = t[-1]
            elif t[:2] == ["shared", "alg-override"]:
                alg_off[i].add(t[3])
            elif t[0] in PAN_VSYS_KINDS:
                if t[0] == "zone" and t[1] not in zones:
                    zones.append(t[1])
                lines_vsys.append(t)
            else:
                lines_net.append(t)
        taken |= src_ifs
        if mode == "single":
            # zone 'any' would now also match the other sources' zones
            zl = ["["] + zones + ["]"] if len(zones) > 1 else zones
            fixed = []
            for t in lines_vsys:
                if t[0] == "rulebase":
                    for kw in ("from", "to"):
                        if kw in t and t[t.index(kw) + 1] == "any":
                            k = t.index(kw)
                            t = t[:k + 1] + zl + t[k + 2:]
                fixed.append(t)
            lines_vsys = fixed
        network += lines_net
        if mode == "vsys":
            vsys_lines.append(["vsys", vsys, "display-name", tag])
            vsys_lines.append(["vsys", vsys, "import", "network", "interface", "["] +
                              sorted(set(if_map.values())) + ["]"])
            vsys_lines.append(["vsys", vsys, "import", "network", "virtual-router", vr])
            vsys_lines += [["vsys", vsys] + t for t in lines_vsys]
        else:
            vsys_lines += lines_vsys
        views.append({"tag": tag, "if_map": if_map, "vsys": vsys if mode == "vsys" else None,
                      "vr": vr, "model": m})
    out = []
    # device-wide settings
    for key, vals in device.items():
        kname = key[-1]
        allv = {i: int(vals.get(i, PAN_TIMEOUT_DEFAULTS.get(kname, 0))) for i in range(len(models))}
        v = max(allv.values())
        if len(set(allv.values())) > 1:
            notes.append(f"device-wide '{kname}' differs between sources "
                         f"({', '.join(f'{tags[i]}={x}' for i, x in allv.items())}): using {v}s")
            if kname in PAN_TIMEOUT_PROTO:
                conflicts["ttl_protos"].add(PAN_TIMEOUT_PROTO[kname])
        out.append(["set"] + list(key) + [str(v)])
    for app, key in (("sip", "sip"), ("sccp", "skinny")):
        states = [app in a for a in alg_off]
        if states[0]:
            out.append(["set", "shared", "alg-override", "application", app, "alg-disabled", "yes"])
        if len(set(states)) > 1:
            conflicts["alg_keys"].add(key)
            notes.append(f"{app} ALG is device-wide (alg-override): sources differ "
                         f"({', '.join(f'{t}={'off' if s else 'on'}' for t, s in zip(tags, states))}); "
                         f"the first source ({tags[0]}) wins")
    if mode == "vsys":
        notes.append("multi-vsys: enable 'Multi Virtual System Capability' (Device > Setup > Management) "
                     f"and check the vsys license for {len(models)} virtual systems before loading")
    notes.append("each source has its own virtual router (" + ", ".join(v["vr"] for v in views) +
                 "); traffic between sources needs inter-VR routing" +
                 (" and policies between the vsys" if mode == "vsys" else ""))
    out += [["set"] + t for t in network] + [["set"] + t for t in vsys_lines]
    return "\n".join(_pan_join(t) for t in out) + "\n", notes, views, conflicts


# ============================================================================ FortiOS
def _blocks(text):
    """Top-level 'config X' ... 'end' blocks -> [(section, [inner lines])]."""
    res, cur, depth = [], None, 0
    for line in text.splitlines():
        s = line.strip()
        if not s:
            continue
        if depth == 0:
            assert s.startswith("config "), line
            cur = (s[7:], [])
            res.append(cur)
            depth = 1
            continue
        if s.startswith("config "):
            depth += 1
        elif s == "end":
            depth -= 1
            if depth == 0:
                continue
        cur[1].append(line)
    return res


def _entries(lines):
    """Inner lines of a table block -> [(edit id/name, [lines])]."""
    res, cur, depth = [], None, 0
    for line in lines:
        s = line.strip()
        if depth == 0 and s.startswith("edit "):
            cur = (s[5:], [])
            res.append(cur)
            continue
        if depth == 0 and s == "next":
            cur = None
            continue
        if depth == 0 and s.startswith("delete "):
            res.append((s, None))
            continue
        if s.startswith("config "):
            depth += 1
        elif s == "end":
            depth -= 1
        cur[1].append(line)
    return res


def _settings(lines):
    return {shlex.split(l)[1]: shlex.split(l)[2:] for l in lines if l.strip().startswith("set ")}


def _helpers(block_lines):
    """Effective session-helper table after a generated rewrite block."""
    table = {str(i): (n, p, po) for i, (n, p, po) in enumerate(FORTI_DEFAULT_HELPERS, 1)}
    if block_lines is None:
        return list(table.values())
    for key, body in _entries(block_lines):
        if body is None:
            table.pop(key.split()[1], None)
            continue
        kv = _settings(body)
        table[key] = (kv["name"][0], int(kv["protocol"][0]), int(kv["port"][0]))
    return list(table.values())


def merge_forti(models, tags, mode="vdom", if_maps=None, if_mode="physical", trunk=None):
    assert mode in ("vdom", "single")
    notes, views, taken, vlans = [], [], set(), {}
    per_src = []
    for i, (m, tag) in enumerate(zip(models, tags)):
        prefix = f"{tag}-" if mode == "single" else ""
        text, snotes, if_map = fortios.convert(m, (if_maps or {}).get(i), "route", prefix, taken,
                                               if_mode, trunk, vlans)
        trunk = trunk or _trunk_of(if_map, "-v")
        notes += [f"[{tag}] {n}" for n in snotes]
        blocks = _blocks(text)
        ifs = [e for b, ls in blocks if b == "system interface" for e, _ in _entries(ls)]
        taken |= {e.strip('"') for e in ifs}
        zones = [e.strip('"') for b, ls in blocks if b == "system zone" for e, _ in _entries(ls)]
        per_src.append({"tag": tag, "blocks": blocks, "if_map": if_map, "zones": zones})
        views.append({"tag": tag, "if_map": if_map, "vdom": tag if mode == "vdom" else None,
                      "vrf": i if mode == "single" else None, "model": m})
    conflicts = {"ttl_protos": set(), "alg_keys": set()}
    ind = lambda n, ls: [" " * n + l for l in ls]

    # ---- interfaces (global): vdom name / VRF id
    if_lines = []
    for i, s in enumerate(per_src):
        for b, ls in s["blocks"]:
            if b != "system interface":
                continue
            for name, body in _entries(ls):
                out = []
                for l in body:
                    if l.strip().startswith("set vdom "):
                        out.append(re.sub(r'set vdom ".*"', f'set vdom "{s["tag"] if mode == "vdom" else "root"}"', l))
                        if mode == "single":
                            out.append(l[: len(l) - len(l.lstrip())] + f"set vrf {i}")
                    else:
                        out.append(l)
                if_lines += [f"    edit {name}"] + out + ["    next"]

    # ---- device-wide (global) settings
    def blk(s, name):
        for b, ls in s["blocks"]:
            if b == name:
                return ls
        return None
    glob = {"udp-idle-timer": 180, "tcp-halfclose-timer": 120, "tcp-halfopen-timer": 10, "tcp-timewait-timer": 1}
    gvals = {k: [int(_settings(blk(s, "system global") or []).get(k, [d])[0]) for s in per_src]
             for k, d in glob.items()}
    glob_out = []
    for k, vals in gvals.items():
        v = max(vals)
        if len(set(vals)) > 1:
            notes.append(f"device-wide system global '{k}' differs between sources "
                         f"({', '.join(f'{t}={x}' for t, x in zip(tags, vals))}): using {v}s")
            if k == "udp-idle-timer":
                conflicts["ttl_protos"].add(17)
        if v != glob[k]:
            glob_out.append(f"    set {k} {v}")
    # session helpers: factory table kept, the additions of all sources are combined
    adds = [[h for h in _helpers(blk(s, "system session-helper")) if h not in FORTI_DEFAULT_HELPERS]
            for s in per_src]
    helpers = []
    for a in adds:
        for h in a:
            if h not in helpers:
                helpers.append(h)
    if len({tuple(sorted(a)) for a in adds}) > 1:
        from .plan import ALG_MAP
        diff = set(helpers) - set.intersection(*[set(a) for a in adds])
        names = sorted({f"{n} {'tcp' if p == 6 else 'udp'}/{po}" for n, p, po in diff})
        notes.append("session-helper is a global setting: helpers added for some sources now also apply to the "
                     "others (" + ", ".join(names) + ")")
        for key, (_, helper, _) in ALG_MAP.items():
            if any(n == helper or (key == "dns" and n == "dns-tcp") for n, _, _ in diff):
                conflicts["alg_keys"].add(key)
    helper_out = None
    if helpers:
        helper_out = []
        for k, (n, p, po) in enumerate(helpers, FORTI_HELPER_FIRST_ID):
            helper_out += [f"    edit {k}", f"        set name {n}", f"        set protocol {p}",
                           f"        set port {po}", "    next"]

    VDOM_ONLY = lambda b: b not in ("system interface", "system global", "system session-helper")
    out = []
    if mode == "vdom":
        out += ["config system global", "    set vdom-mode multi-vdom", "end", "config vdom"]
        for t in tags:
            out += [f"    edit {t}", "    next"]
        out += ["end", "config global"]
        if glob_out:
            out += ind(4, ["config system global"] + glob_out + ["end"])
        out += ind(4, ["config system interface"] + if_lines + ["end"])
        if helper_out is not None:
            out += ind(4, ["config system session-helper"] + helper_out + ["end"])
        out.append("end")
        out.append("config vdom")
        for s in per_src:
            out.append(f"edit {s['tag']}")
            for b, ls in s["blocks"]:
                if VDOM_ONLY(b):
                    out += [f"config {b}"] + ls + ["end"]
            out.append("next")
        out.append("end")
        notes.append("multi-VDOM: 'set vdom-mode multi-vdom' logs the administrator out; load the rest after "
                     "logging in again. Check the VDOM license for " + str(len(tags)) + " VDOMs")
        notes.append("each source is its own VDOM; traffic between sources needs inter-VDOM links")
        return "\n".join(out) + "\n", notes, views, conflicts

    # ---------------------------------------------------------------- single VDOM
    # per-VDOM settings that now exist only once
    def first_or_max(section, key, default, how):
        vals = []
        for s in per_src:
            kv = _settings(blk(s, section) or [])
            vals.append(kv.get(key, [default])[0])
        if how == "max":       # 'never' (no idle timeout) is the largest value
            v = max(vals, key=lambda x: float("inf") if x == "never" else int(x))
        else:
            v = vals[0]
        if len(set(vals)) > 1:
            notes.append(f"'{section} {key}' differs between sources ({', '.join(f'{t}={x}' for t, x in zip(tags, vals))}): "
                         + (f"using {v}" if how == "max" else f"the first source ({tags[0]}) wins"))
        return v, len(set(vals)) > 1
    out += ["config system settings", "    set central-nat enable"]
    vm, c = first_or_max("system settings", "default-voip-alg-mode", "proxy-based", "first")
    if c:
        conflicts["alg_keys"] |= {"sip", "skinny"}
    if vm != "proxy-based":
        out.append(f"    set default-voip-alg-mode {vm}")
    out.append("end")
    if glob_out:
        out += ["config system global"] + glob_out + ["end"]
    if helper_out is not None:
        out += ["config system session-helper"] + helper_out + ["end"]
    dflt, c = first_or_max("system session-ttl", "default", "3600", "max")
    if c:
        conflicts["ttl_protos"].add(6)
    def port_entries(s):
        ls = blk(s, "system session-ttl") or []
        inner, depth, on = [], 0, False
        for l in ls:
            st = l.strip()
            if st == "config port" and depth == 0:
                on = True
                continue
            if on:
                if st.startswith("config "):
                    depth += 1
                elif st == "end":
                    if depth == 0:
                        on = False
                        continue
                    depth -= 1
                inner.append(l)
        res = []
        for _, body in _entries(inner):
            kv = _settings(body or [])
            res.append((int(kv["protocol"][0]), int(kv.get("start-port", ["0"])[0]) if "start-port" in kv else None,
                        int(kv["end-port"][0]) if "end-port" in kv else None, kv["timeout"][0]))
        return res
    pes = [port_entries(s) for s in per_src]
    merged_pe = {}
    for k, es in enumerate(pes):
        for proto, lo, hi, v in es:
            key = (proto, lo, hi)
            if key in merged_pe and merged_pe[key] != v:
                conflicts.setdefault("ttl_ports", set()).add(key)
                a, b = merged_pe[key], v
                pick = "never" if "never" in (a, b) else str(max(int(a), int(b)))
                notes.append(f"session-ttl port entry {proto}/{lo}-{hi}: sources differ ({a} / {b}), using {pick}")
                merged_pe[key] = pick
            else:
                merged_pe.setdefault(key, v)
    # a per-port entry applies to every source in one VDOM
    icmp_vals = [next((v for p, _, _, v in es if p == 1), "60") for es in pes]
    if len(set(icmp_vals)) > 1:
        conflicts["ttl_protos"].add(1)
        notes.append(f"ICMP session-ttl differs between sources ({', '.join(f'{t}={x}' for t, x in zip(tags, icmp_vals))}): "
                     f"using {merged_pe.get((1, None, None))}")
        merged_pe[(1, None, None)] = str(max(int(x) if x != "never" else 10 ** 9 for x in icmp_vals)) \
            if "never" not in icmp_vals else "never"
    port_sets = [sorted((p, lo, hi) for p, lo, hi, _ in es if p != 1) for es in pes]
    if len({tuple(x) for x in port_sets}) > 1:
        conflicts["ttl_ports"] = set().union(*map(set, port_sets)) - set.intersection(*map(set, port_sets))
        notes.append("single VDOM: per-port session-ttl entries are device-wide - the entries of one source "
                     "also apply to the other sources' traffic on those ports")
    if dflt != "3600" or merged_pe:
        out += ["config system session-ttl"]
        if dflt != "3600":
            out.append(f"    set default {dflt}")
        if merged_pe:
            out.append("    config port")
            for n, ((proto, lo, hi), v) in enumerate(merged_pe.items(), 1):
                out += [f"        edit {n}", f"            set protocol {proto}"]
                if lo is not None:
                    out += [f"            set start-port {lo}", f"            set end-port {hi}"]
                out += [f"            set timeout {v}", "        next"]
            out.append("    end")
        out.append("end")
    def voip_val(s, sec, key, default):
        ls = blk(s, "voip profile") or []
        on, val = False, default
        for l in ls:
            st = l.strip()
            if st == f"config {sec}":
                on = True
            elif st == "end":
                on = False
            elif on and st.startswith(f"set {key} "):
                val = st.split()[-1]
        return val
    vo = {}
    for sec, key, default, how in (("sip", "status", "enable", "first"), ("sccp", "status", "enable", "first"),
                                   ("sip", "provisional-invite-expiry-time", None, "first")):
        vals = [voip_val(s, sec, key, default) for s in per_src]
        if len(set(vals)) > 1:
            if key == "status":
                conflicts["alg_keys"].add("sip" if sec == "sip" else "skinny")
            notes.append(f"VoIP profile 'default' {sec} {key}: sources differ "
                         f"({', '.join(f'{t}={x}' for t, x in zip(tags, vals))}); the first source ({tags[0]}) wins")
        if vals[0] not in (None, "enable"):
            vo.setdefault(sec, []).append(f"{key} {vals[0]}")
    if vo:
        out += ["config voip profile", '    edit "default"']
        for sec, kvs in vo.items():
            out += [f"        config {sec}"] + [f"            set {kv}" for kv in kvs] + ["        end"]
        out += ["    next", "end"]
    # user authentication timeout (per VDOM setting, one VDOM here)
    us = [_settings(blk(s, "user setting") or []) for s in per_src]
    used = [u for u in us if u]
    if used:
        if len({tuple(sorted((k, tuple(v)) for k, v in u.items())) for u in used}) > 1 or len(used) != len(us):
            notes.append("config user setting (auth-timeout) differs between sources: the first source with "
                         "cut-through authentication wins")
        out += ["config user setting"] + [f"    set {k} {' '.join(v)}" for k, v in used[0].items()] + ["end"]
    out += ["config system interface"] + if_lines + ["end"]

    # tables: renumber numeric ids, replace interface 'any' with the source's zones
    order = []
    merged = {}
    counters = {}
    for s in per_src:
        zl = " ".join(f'"{z}"' for z in s["zones"]) or '"any"'
        for b, ls in s["blocks"]:
            if not VDOM_ONLY(b) or b in ("system settings", "system session-ttl", "voip profile", "user setting"):
                continue
            if b not in merged:
                merged[b] = []
                order.append(b)
            for name, body in _entries(ls):
                if body is None:
                    continue
                if name.isdigit():
                    counters[b] = counters.get(b, 0) + 1
                    name = str(counters[b])
                nb = []
                for l in body:
                    st = l.strip()
                    if re.match(r'set (srcintf|dstintf|extintf) "any"$', st):
                        l = l.replace('"any"', zl)
                    nb.append(l)
                merged[b] += [f"    edit {name}"] + nb + ["    next"]
    # section order: merge every source's own order (definitions before the policies that use them)
    ref = []
    for s in per_src:
        prev = None
        for b, _ in s["blocks"]:
            if b not in merged:
                continue
            if b not in ref:
                ref.insert(ref.index(prev) + 1 if prev in ref else 0, b)
            prev = b
    for b in ref:
        out += [f"config {b}"] + merged[b] + ["end"]
    notes.append("single VDOM: each source has its own VRF (" +
                 ", ".join(f"{v['tag']}=vrf {v['vrf']}" for v in views) +
                 "); traffic between sources needs route leaking between VRFs. VRF ids above 31 need FortiOS 7.2.4+")
    return "\n".join(out) + "\n", notes, views, conflicts


def merge(models, names, target, mode, app_timeout="pin", if_maps=None, if_mode="physical", trunk=None):
    tags = make_tags(names)
    if target == "pan":
        return merge_pan(models, tags, mode, app_timeout, if_maps, if_mode, trunk)
    return merge_forti(models, tags, mode, if_maps, if_mode, trunk)
