"""Interface placement: ASA interfaces -> physical ports (as on the ASA) or VLAN sub-interfaces on a trunk.

if_mode  "physical": every ASA interface keeps its own port (ASA sub-interfaces stay VLANs on their
                     parent's port) - the original behaviour.
         "vlan"    : every named ASA interface becomes a VLAN sub-interface on one trunk port.
                     ASA sub-interfaces keep their VLAN id, the others get free ids from 100 up.
Per-interface override in the user map (ASA hw -> value), for either mode:
    "100"             -> VLAN 100 on the trunk
    "ethernet1/3:200" -> VLAN 200 on ethernet1/3 (port1:200 on FortiGate)
    "ethernet1/3"     -> that port as is (physical); target-native sub-interface names
                         (ethernet1/3.200, port3-v200) are passed through unchanged as well
The model is rewritten (hw names only) before the generators run, so the generators' own
sub-interface handling produces the target syntax. ASA semantics do not depend on hw names.
"""
import copy
import re

TRUNK_HW = "TrunkPort"          # synthetic ASA hw name of a trunk port


def _parse(v):
    v = (v or "").strip()
    if not v:
        return None
    if v.isdigit():
        return ("vlan", None, int(v))
    mm = re.fullmatch(r"(.+):(\d+)", v)
    if mm:
        return ("vlan", mm.group(1), int(mm.group(2)))
    return ("phys", v, None)


def apply_if_mode(m, if_mode="physical", user=None, trunk=None, used_vlans=None):
    """-> (model copy, user map for the generator, notes). used_vlans (set) is updated in place
    so that merged sources do not reuse VLAN ids on a shared trunk."""
    user = dict(user or {})
    used = used_vlans if used_vlans is not None else set()
    notes = []
    plan = {}                       # hw -> ("vlan", port|None, vid|None) | ("phys", port|None, None)
    for i in m.named_ifaces():
        p = _parse(user.get(i.hw))
        if p is None:
            if if_mode == "vlan":
                if i.addr_mode == "pppoe":
                    p = ("phys", None, None)
                    notes.append(f"{i.hw} ({i.nameif}) uses PPPoE: kept on its own port, not on the VLAN trunk "
                                 f"(map it to a VLAN explicitly if wanted)")
                else:
                    p = ("vlan", None, i.vlan or (int(i.hw.split(".")[1]) if "." in i.hw and
                                                   i.hw.split(".")[1].isdigit() else None))
            else:
                p = ("phys", None, None)
        plan[i.hw] = p
    vl = [(hw, p) for hw, p in plan.items() if p[0] == "vlan"]
    if not vl:
        return m, user, notes
    m2 = copy.deepcopy(m)
    # VLAN ids: explicit first, then the ASA's own, then free ids
    port_used = {}
    def take(port, vid, hw):
        key = port or "*trunk*"
        s = port_used.setdefault(key, set())
        shared = used if key == "*trunk*" else s
        if vid is not None and vid not in shared and 1 <= vid <= 4094:
            shared.add(vid)
            return vid
        new = 100
        while new in shared:
            new += 1
        if vid is not None:
            notes.append(f"{hw}: VLAN {vid} already used on the trunk - VLAN {new} assigned instead")
        shared.add(new)
        return new
    assigned = {}
    for hw, (_, port, vid) in sorted(vl, key=lambda x: x[1][2] is None):
        assigned[hw] = (port, take(port, vid, hw))
    trunks = {}
    for hw, (port, vid) in assigned.items():
        key = port or trunk or ""
        if key not in trunks:
            trunks[key] = f"{TRUNK_HW}{len(trunks)}"
            if key:
                user[trunks[key]] = key
    converted = set(assigned)
    keep_named = {i.hw for i in m.named_ifaces() if i.hw not in converted}
    need = {hw.partition(".")[0] for hw in keep_named} | keep_named
    for i in m.interfaces:
        if i.hw in need and i.members:
            need |= set(i.members)
    new_ifs = []
    for i in m2.interfaces:
        if i.hw in assigned:
            port, vid = assigned[i.hw]
            old = i.hw
            i.hw = f"{trunks[port or trunk or '']}.{vid}"
            i.vlan = vid
            i.members, i.lacp_mode, i.channel_group = [], None, None
            user.pop(old, None)
            new_ifs.append(i)
        elif i.hw in need or (i.channel_group is not None and f"Port-channel{i.channel_group}" in need):
            new_ifs.append(i)
    m2.interfaces = new_ifs
    tr = ", ".join(f"{k or '(first free port)'}" for k in trunks)
    notes.append("interfaces placed as VLAN sub-interfaces on trunk " + tr + ": " +
                 ", ".join(f"{h}->VLAN {v}" for h, (_, v) in assigned.items()) +
                 " - configure the same VLANs (tagged) on the switch port")
    for k in trunks:
        if k and re.match(r"^(ae|agg|red)\d+$", k):
            notes.append(f"trunk {k} is an aggregate: define its member ports on the target")
    return m2, user, notes
