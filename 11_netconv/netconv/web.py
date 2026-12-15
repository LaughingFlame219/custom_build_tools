"""Entry points for the browser GUI (runs the same converter inside Pyodide)."""
import json
from .asa import parse_asa
from . import panos, fortios
from .__main__ import build_report


def interfaces(text):
    m = parse_asa(text)
    return json.dumps([{"hw": i.hw, "nameif": i.nameif, "sec": i.seclevel, "ip": i.ip}
                       for i in m.named_ifaces()])


def run(text, mode, if_map_json, src_name="input", app_timeout="pin"):
    m = parse_asa(text)
    if_map = {k: v for k, v in json.loads(if_map_json or "{}").items() if v.strip()}
    try:
        if mode == "asa2pan":
            out, notes, used = panos.convert(m, if_map, "route", app_timeout)
        else:
            out, notes, used = fortios.convert(m, if_map)
        err = ""
    except Exception as e:  # report instead of crashing the page
        out, notes, used, err = "", [], {}, f"{type(e).__name__}: {e}"
    rep = build_report(mode, src_name, m, notes, used)
    return json.dumps({
        "output": out, "report": rep, "error": err,
        "warnings": len(m.warnings), "notes": len(notes),
        "lines": out.count("\n"),
        "counts": {"acl": sum(len(v) for v in m.acls.values()), "nat": len(m.nats),
                   "objects": len(m.addr_objs) + len(m.addr_groups),
                   "services": len(m.svc_objs) + len(m.svc_groups)},
        "map": used,
    })
