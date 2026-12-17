"""CLI:  python main.py {asa2pan|asa2forti} INPUT [INPUT ...] [-o OUT] [--merge separate|single]
          [--if-map [N:]A=B,...] [--report FILE]
Several inputs are merged into one configuration: 'separate' = one vsys (PAN-OS) / VDOM (FortiOS)
per source, 'single' = everything in one vsys / VDOM with the source name as prefix."""
import argparse
import sys
from .asa import parse_asa
from . import panos, fortios


def build_report(kind, src, m, notes, if_map):
    lines = [f"# netconv report ({kind})  source={src}", "", "## interface mapping"]
    for i in m.named_ifaces():
        lines.append(f"  {i.hw:28s} nameif={i.nameif:12s} sec={i.seclevel:<3d} -> {if_map.get(i.nameif)}")
    lines += ["", f"## counts: addr-objects={len(m.addr_objs)} addr-groups={len(m.addr_groups)} "
                  f"svc-objects={len(m.svc_objs)} svc-groups={len(m.svc_groups)} "
                  f"acl-entries={sum(len(v) for v in m.acls.values())} nat-rules={len(m.nats)}", ""]
    lines.append(f"## parser warnings ({len(m.warnings)})")
    for ln, text, msg in m.warnings:
        lines.append(f"  L{ln}: {msg}\n        > {text}")
    lines += ["", f"## conversion notes ({len(notes)})"] + [f"  - {n}" for n in notes]
    return "\n".join(lines) + "\n"


MERGE_LABEL = {("asa2pan", "separate"): "vsys", ("asa2pan", "single"): "single",
               ("asa2forti", "separate"): "vdom", ("asa2forti", "single"): "single"}


def build_merge_report(kind, merge_mode, srcs, models, views, notes):
    how = {"vsys": "one vsys per source", "vdom": "one VDOM per source",
           "single": "single vsys / VDOM, names prefixed with the source tag"}[merge_mode]
    lines = [f"# netconv report ({kind}, merged: {how})", ""]
    for src, m, v in zip(srcs, models, views):
        scope = v.get("vsys") or v.get("vdom") or (f"VRF {v['vrf']}" if v.get("vrf") is not None else v.get("vr"))
        lines += [f"## source {v['tag']}  ({src})  -> {scope}", "### interface mapping"]
        for i in m.named_ifaces():
            lines.append(f"  {i.hw:28s} nameif={i.nameif:12s} sec={i.seclevel:<3d} -> {v['if_map'].get(i.nameif)}")
        lines.append(f"### parser warnings ({len(m.warnings)})")
        for ln, text, msg in m.warnings:
            lines.append(f"  L{ln}: {msg}\n        > {text}")
        lines.append("")
    lines += [f"## conversion / merge notes ({len(notes)})"] + [f"  - {n}" for n in notes]
    return "\n".join(lines) + "\n"


def parse_if_maps(spec, n):
    maps = {}
    for x in spec.split(","):
        if not x:
            continue
        idx = 0
        if ":" in x.split("=", 1)[0] and x.split(":", 1)[0].isdigit():
            idx, x = int(x.split(":", 1)[0]) - 1, x.split(":", 1)[1]
        k, v = x.split("=", 1)
        maps.setdefault(idx, {})[k] = v
    return maps


def main(argv=None):
    ap = argparse.ArgumentParser(prog="netconv", description="Cisco ASA config converter")
    ap.add_argument("mode", choices=["asa2pan", "asa2forti"])
    ap.add_argument("input", nargs="+", help="one or more ASA configs (several = merged)")
    ap.add_argument("--merge", choices=["separate", "single"], default="separate",
                    help="several inputs: 'separate' = vsys/VDOM per source (default), "
                         "'single' = one vsys/VDOM with prefixed names")
    ap.add_argument("-o", "--output")
    ap.add_argument("--report", help="write warnings/notes report to this file (default: stderr)")
    ap.add_argument("--dst-zone", choices=["route", "any"], default="route",
                    help="destination zone/interface of converted rules: derived from the routing table "
                         "(default) or 'any'")
    ap.add_argument("--pan-app-timeout", choices=["pin", "inherit"], default="pin",
                    help="PAN-OS: 'pin' (default) keeps the ASA idle timers with service-object timeout "
                         "override; 'inherit' lets each App-ID's own timeout apply")
    ap.add_argument("--if-mode", choices=["physical", "vlan"], default="physical",
                    help="'physical' (default): each ASA interface on its own port; 'vlan': every ASA "
                         "interface as a VLAN sub-interface on one trunk port (--trunk)")
    ap.add_argument("--trunk", help="trunk port for --if-mode vlan / numeric --if-map values "
                                    "(default: first free port)")
    ap.add_argument("--if-map", default="", help="per interface, comma separated ASA_HW=VALUE. VALUE: PORT (physical), "
                                                 "phys (physical, port automatic), vlan (VLAN on the trunk, "
                                                 "id automatic), ID (VLAN on the trunk), PORT:ID (VLAN on PORT), "
                                                 "PORT:auto (VLAN on PORT, id automatic); e.g. "
                                                 "Gi0/0=ethernet1/1,Gi0/1=ethernet1/2:20,Gi0/2=vlan; "
                                                 "with several inputs prefix the source number: 2:Gi0/0=ethernet1/5")
    a = ap.parse_args(argv)
    if len(a.input) > 1:
        from .merge import merge
        models = []
        for p in a.input:
            with open(p, encoding="utf-8", errors="replace") as f:
                models.append(parse_asa(f.read()))
        import os
        names = [m.hostname if m.hostname and m.hostname != "asa" else os.path.basename(p).rsplit(".", 1)[0]
                 for m, p in zip(models, a.input)]
        mm = MERGE_LABEL[(a.mode, a.merge)]
        text, notes, views, _ = merge(models, names, "pan" if a.mode == "asa2pan" else "forti", mm,
                                      a.pan_app_timeout, parse_if_maps(a.if_map, len(models)),
                                      a.if_mode, a.trunk)
        rep = build_merge_report(a.mode, mm, a.input, models, views, notes)
        _write(a, text, rep)
        return
    if_map = parse_if_maps(a.if_map, 1).get(0, {})
    a.input = a.input[0]
    with open(a.input, encoding="utf-8", errors="replace") as f:
        m = parse_asa(f.read())
    if a.mode == "asa2pan":
        text, notes, used_map = panos.convert(m, if_map, a.dst_zone, a.pan_app_timeout,
                                              if_mode=a.if_mode, trunk=a.trunk)
    else:
        text, notes, used_map = fortios.convert(m, if_map, a.dst_zone, if_mode=a.if_mode, trunk=a.trunk)
    _write(a, text, build_report(a.mode, a.input, m, notes, used_map))


def _write(a, text, rep):
    if a.output:
        with open(a.output, "w", encoding="utf-8") as f:
            f.write(text)
    else:
        sys.stdout.write(text)
    if a.report:
        with open(a.report, "w", encoding="utf-8") as f:
            f.write(rep)
    else:
        sys.stderr.write(rep)


if __name__ == "__main__":
    main()
