"""CLI:  python3 -m netconv {asa2pan|asa2forti} INPUT [-o OUT] [--if-map A=B,...] [--report FILE]"""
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


def main(argv=None):
    ap = argparse.ArgumentParser(prog="netconv", description="Cisco ASA config converter")
    ap.add_argument("mode", choices=["asa2pan", "asa2forti"])
    ap.add_argument("input")
    ap.add_argument("-o", "--output")
    ap.add_argument("--report", help="write warnings/notes report to this file (default: stderr)")
    ap.add_argument("--dst-zone", choices=["route", "any"], default="route",
                    help="destination zone/interface of converted rules: derived from the routing table "
                         "(default) or 'any'")
    ap.add_argument("--pan-app-timeout", choices=["pin", "inherit"], default="pin",
                    help="PAN-OS: 'pin' (default) keeps the ASA idle timers with service-object timeout "
                         "override; 'inherit' lets each App-ID's own timeout apply")
    ap.add_argument("--if-map", default="", help="ASA hw=target, comma separated "
                                                 "(e.g. GigabitEthernet0/0=ethernet1/1)")
    a = ap.parse_args(argv)
    if_map = dict(x.split("=", 1) for x in a.if_map.split(",") if x)
    with open(a.input, encoding="utf-8", errors="replace") as f:
        m = parse_asa(f.read())
    if a.mode == "asa2pan":
        text, notes, used_map = panos.convert(m, if_map, a.dst_zone, a.pan_app_timeout)
    else:
        text, notes, used_map = fortios.convert(m, if_map, a.dst_zone)
    if a.output:
        with open(a.output, "w", encoding="utf-8") as f:
            f.write(text)
    else:
        sys.stdout.write(text)
    rep = build_report(a.mode, a.input, m, notes, used_map)
    if a.report:
        with open(a.report, "w", encoding="utf-8") as f:
            f.write(rep)
    else:
        sys.stderr.write(rep)


if __name__ == "__main__":
    main()
