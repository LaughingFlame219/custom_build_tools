"""Entry points for the browser GUI (runs the same converter inside Pyodide)."""
import json
from .asa import parse_asa
from . import panos, fortios
from .__main__ import build_report


def interfaces(text):
    m = parse_asa(text)
    return json.dumps([{"hw": i.hw, "nameif": i.nameif, "sec": i.seclevel, "ip": i.ip,
                        "vlan": i.vlan or (int(i.hw.split(".")[1]) if "." in i.hw and i.hw.split(".")[1].isdigit() else None)}
                       for i in m.named_ifaces()])


def run(text, mode, if_map_json, src_name="input", app_timeout="pin", if_mode="physical", trunk=""):
    m = parse_asa(text)
    if_map = {k: v for k, v in json.loads(if_map_json or "{}").items() if v.strip()}
    try:
        if mode == "asa2pan":
            out, notes, used = panos.convert(m, if_map, "route", app_timeout, if_mode=if_mode, trunk=trunk or None)
        else:
            out, notes, used = fortios.convert(m, if_map, if_mode=if_mode, trunk=trunk or None)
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


def run_multi(texts_json, names_json, mode, merge_mode, if_maps_json="{}", app_timeout="pin",
              if_mode="physical", trunk=""):
    """Several ASA configs -> one merged configuration (merge_mode: separate | single)."""
    from .merge import merge
    from .__main__ import build_merge_report, MERGE_LABEL
    texts, names = json.loads(texts_json), json.loads(names_json)
    models = [parse_asa(t) for t in texts]
    tags_src = [m.hostname if m.hostname and m.hostname != "asa" else n.rsplit(".", 1)[0]
                for m, n in zip(models, names)]
    if_maps = {int(k): {h: v for h, v in mp.items() if v.strip()}
               for k, mp in json.loads(if_maps_json or "{}").items()}
    mm = MERGE_LABEL[(mode, merge_mode)]
    try:
        out, notes, views, _ = merge(models, tags_src, "pan" if mode == "asa2pan" else "forti", mm,
                                     app_timeout, if_maps, if_mode, trunk or None)
        err = ""
    except Exception as e:
        out, notes, views, err = "", [], [{"tag": n, "if_map": {}} for n in tags_src], f"{type(e).__name__}: {e}"
    rep = build_merge_report(mode, mm, names, models, views, notes)
    return json.dumps({
        "output": out, "report": rep, "error": err,
        "warnings": sum(len(m.warnings) for m in models), "notes": len(notes),
        "lines": out.count("\n"),
        "counts": {"acl": sum(sum(len(v) for v in m.acls.values()) for m in models),
                   "nat": sum(len(m.nats) for m in models),
                   "objects": sum(len(m.addr_objs) + len(m.addr_groups) for m in models),
                   "services": sum(len(m.svc_objs) + len(m.svc_groups) for m in models)},
        "maps": [v["if_map"] for v in views], "tags": [v["tag"] for v in views],
    })
