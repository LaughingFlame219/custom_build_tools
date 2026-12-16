"""Verification of merged (multi-source) configurations.

A merged config is checked per source through a *view*: the part of the merged configuration that
the source's traffic can see on the real device -
  PAN-OS : lines of the source's vsys (vsys mode) or the whole vsys1 (single mode), plus device-wide
           lines; routing only through the virtual router that holds the source's interfaces.
  FortiOS: 'config global' + the source's VDOM (vdom mode), or the whole VDOM with routing limited to
           the source's VRF (single mode).
The view is then fed to the ordinary simulators, and the source's ASA behaviour is compared with it
(golden + targeted/random differential + ALG + idle timers), exactly as for a single conversion.
Structural checks catch what a per-source view cannot see: objects defined twice with different
contents, interfaces in two vsys/VDOMs/virtual routers, zones that reference another vsys/VDOM's
interfaces, unscoped vsys objects, etc.
"""
import copy
import shlex
from collections import OrderedDict, defaultdict

from netconv.merge import PAN_VSYS_KINDS
from .sims import forti_parse


# ------------------------------------------------------------------------- PAN-OS
def _tok(line):
    return [t for t in shlex.split(line)]


def _join(t):
    return " ".join(x if x in ("[", "]") else (x if all(c.isalnum() or c in "_./:-" for c in x) else f'"{x}"')
                    for x in t)


def _vr_ifs(lines):
    vr = defaultdict(set)
    for t in lines:
        if t[1:3] == ["network", "virtual-router"] and t[4] == "interface":
            vr[t[3]] |= {x for x in t[5:] if x not in ("[", "]")}
    return vr


def pan_view(text, vsys=None, vr=None, **_):
    lines = [_tok(l) for l in text.splitlines() if l.strip()]
    vrs = _vr_ifs(lines)
    keep_if = set(vrs.get(vr, set()))
    keep_if |= {i.split(".")[0] for i in keep_if}
    for t in lines:            # aggregate members of kept aggregates
        if t[1:3] == ["network", "interface"] and "aggregate-group" in t and t[t.index("aggregate-group") + 1] in keep_if:
            keep_if.add(t[4])
    def if_key(body):        # sub-interface lines are keyed by the unit, not by the shared parent
        return body[body.index("units") + 1] if "units" in body else body[3]
    out = []
    for t in lines:
        body = t[1:]
        if body[0] == "vsys":
            if vsys is None or body[1] != vsys or body[2] in ("import", "display-name"):
                continue
            body = body[2:]
        elif body[:2] == ["network", "virtual-router"]:
            if body[2] != vr:
                continue
            body = body[:2] + ["default"] + body[3:]
        elif body[:2] == ["network", "interface"]:
            if if_key(body) not in keep_if:
                continue
        out.append(["set"] + body)
    return "\n".join(_join(t) for t in out) + "\n"


def pan_structure(text, mode):
    errs = []
    lines = [_tok(l) for l in text.splitlines() if l.strip()]
    vrs = _vr_ifs(lines)
    seen = {}
    for vr, ifs in vrs.items():
        for i in ifs:
            if i in seen:
                errs.append(f"interface {i} in two virtual routers ({seen[i]}, {vr})")
            seen[i] = vr
    imports, zone_ifs, vr_import = defaultdict(set), defaultdict(set), {}
    defs = defaultdict(set)
    tags = defaultdict(set)
    for t in lines:            # one VLAN tag per parent port
        b = t[1:]
        if b[:2] == ["network", "interface"] and "units" in b and "tag" in b:
            k = (b[3], b[b.index("tag") + 1])
            unit = b[b.index("units") + 1]
            if tags[k] - {unit}:
                errs.append(f"VLAN {k[1]} used twice on {k[0]} ({', '.join(sorted(tags[k] | {unit}))})")
            tags[k].add(unit)
    for t in lines:
        b = t[1:]
        scope = "vsys1"
        if b[0] == "vsys":
            scope, b = b[1], b[2:]
            if b[:3] == ["import", "network", "interface"]:
                imports[scope] |= {x for x in b[3:] if x not in ("[", "]")}
                continue
            if b[:3] == ["import", "network", "virtual-router"]:
                if b[3] in vr_import:
                    errs.append(f"virtual router {b[3]} imported into {vr_import[b[3]]} and {scope}")
                vr_import[b[3]] = scope
                continue
            if b[0] == "display-name":
                continue
        elif b[0] in PAN_VSYS_KINDS and mode == "vsys":
            errs.append(f"vsys-scoped line without vsys in multi-vsys mode: {' '.join(t)[:100]}")
        if b[0] == "zone" and "layer3" in b:
            zone_ifs[(scope, b[1])] |= {x for x in b[b.index("layer3") + 1:] if x not in ("[", "]")}
        # same object/rule defined with different contents (set would silently merge/overwrite)
        if b[0] in PAN_VSYS_KINDS and len(b) > 3:
            if b[0] == "rulebase":
                key, val = (scope,) + tuple(b[:5]), tuple(b[5:])
            elif b[0] == "service":      # service X protocol tcp {port ...|override ...}
                key, val = (scope,) + tuple(b[:5]), tuple(b[5:])
            else:
                key, val = (scope, b[0], b[1], b[2]), tuple(b[3:])
            defs[key].add(val)
    for key, vals in defs.items():
        if len(vals) > 1 and key[-1] not in ("description", "tag"):
            errs.append(f"conflicting definitions for {' '.join(key)}")
    if mode == "vsys":
        owner = {}
        for vs, ifs in imports.items():
            for i in ifs:
                if i in owner:
                    errs.append(f"interface {i} imported into {owner[i]} and {vs}")
                owner[i] = vs
        for (vs, z), ifs in zone_ifs.items():
            for i in ifs - imports.get(vs, set()):
                errs.append(f"zone {z} in {vs} uses interface {i} not imported into {vs}")
        for vr, ifs in vrs.items():
            vs = vr_import.get(vr)
            if vs is None:
                errs.append(f"virtual router {vr} not imported into any vsys")
            elif ifs - imports.get(vs, set()):
                errs.append(f"virtual router {vr} ({vs}) holds interfaces of another vsys")
    return errs


# ------------------------------------------------------------------------- FortiOS
def forti_view(root, vdom=None, vrf=None, **_):
    if vdom is not None:
        c = OrderedDict()
        for sec, v in root.get("global", {}).items():
            c[sec] = copy.deepcopy(v)
        for sec, v in root.get("vdom", {}).get(vdom, {}).items():
            c[sec] = copy.deepcopy(v)
        c["system interface"] = OrderedDict((n, e) for n, e in c.get("system interface", {}).items()
                                            if e.get("vdom", ["root"])[0] == vdom)
    else:
        c = copy.deepcopy(root)
    if vrf is not None:
        c["system interface"] = OrderedDict((n, e) for n, e in c.get("system interface", {}).items()
                                            if int(e.get("vrf", ["0"])[0]) == vrf)
    kept = set(c.get("system interface", {}))
    if "router static" in c:
        c["router static"] = OrderedDict((k, e) for k, e in c["router static"].items()
                                         if e.get("device", [None])[0] in kept or "blackhole" in e)
    return c


def forti_structure(text, mode):
    errs = []
    root = forti_parse(text)
    # duplicate 'edit' of the same name inside one table (forti_parse would merge them silently)
    stack, seen = [], [set()]
    for raw in text.splitlines():
        s = raw.strip()
        if s.startswith("config "):
            stack.append(s)
            seen.append(set())
        elif s == "end":
            stack.pop()
            seen.pop()
        elif s.startswith("edit "):
            key = s[5:]
            if key in seen[-1] and stack and stack[-1] != "config vdom":
                errs.append(f"'{stack[-1]}': '{key}' edited twice")
            seen[-1].add(key)
    allifs = dict(root.get("system interface", {}))
    allifs.update(root.get("global", {}).get("system interface", {}))
    seen_vlan = {}
    for n, e in allifs.items():
        if "vlanid" in e:
            k = (e.get("interface", [""])[0], e["vlanid"][0])
            if k in seen_vlan:
                errs.append(f"VLAN {k[1]} used twice on {k[0]} ({seen_vlan[k]}, {n})")
            seen_vlan[k] = n
    if mode == "vdom":
        vdoms = set(root.get("vdom", {}))
        ifs = root.get("global", {}).get("system interface", {})
        ifv = {n: e.get("vdom", ["root"])[0] for n, e in ifs.items()}
        for n, v in ifv.items():
            if v not in vdoms:
                errs.append(f"interface {n} in undefined VDOM {v}")
        for vd, secs in root.get("vdom", {}).items():
            for z, e in secs.get("system zone", {}).items():
                for i in e.get("interface", []):
                    if ifv.get(i) != vd:
                        errs.append(f"[{vd}] zone {z} uses interface {i} of VDOM {ifv.get(i)}")
            for k, e in secs.get("router static", {}).items():
                d = e.get("device", [None])[0]
                if d and ifv.get(d) != vd:
                    errs.append(f"[{vd}] static route {k} via interface {d} of VDOM {ifv.get(d)}")
            for sec in ("system interface", "system session-helper"):
                if sec in secs:
                    errs.append(f"[{vd}] '{sec}' is a global setting but appears inside the VDOM")
    elif mode == "single":
        ifs = root.get("system interface", {})
        vrf = {n: int(e.get("vrf", ["0"])[0]) for n, e in ifs.items()}
        zvrf = {}
        for z, e in root.get("system zone", {}).items():
            vs = {vrf.get(i) for i in e.get("interface", [])}
            if len(vs) > 1:
                errs.append(f"zone {z} spans VRFs {sorted(vs)}")
            zvrf[z] = vs.pop() if vs else None
        for pid, e in root.get("firewall policy", {}).items():
            vs = {zvrf.get(x, vrf.get(x)) for k in ("srcintf", "dstintf") for x in e.get(k, []) if x != "any"}
            if len(vs) > 1:
                errs.append(f"policy {pid} connects VRFs {sorted(vs)} (sources must stay separated)")
            if "any" in e.get("srcintf", []) + e.get("dstintf", []):
                errs.append(f"policy {pid} uses interface 'any' (would match other sources)")
    return errs
