"""Per-interface placement cases (physical / VLAN on a chosen port / VLAN on the trunk, mixed).
Each case: the requested mapping must appear exactly in the generated configs, and the usual
golden + differential + lint + structure + timer checks must pass.   python -m verify.ifmap_cases"""
import sys
from . import run

S03 = "samples/03_edge_cases.cfg"   # outside Gi0/0, users Gi0/1.10 (vlan 10), voice Gi0/1.20 (vlan 20), servers Gi0/2
CASES = [
    # (description, sample, if_mode, trunk, pan map, forti map, expected {nameif: (pan, forti)})
    ("physical default, one interface as VLAN on a chosen port", S03, "physical", None,
     {"GigabitEthernet0/1.20": "ethernet1/6:300"}, {"GigabitEthernet0/1.20": "port6:300"},
     {"voice": ("ethernet1/6.300", "port6-v300")}),
    ("vlan default, outside on its own port, servers physical (auto), users VLAN with own id on port 2",
     S03, "vlan", ("ethernet1/5", "port5"),
     {"GigabitEthernet0/0": "ethernet1/7", "GigabitEthernet0/2": "phys", "GigabitEthernet0/1.10": "ethernet1/2:auto"},
     {"GigabitEthernet0/0": "port7", "GigabitEthernet0/2": "phys", "GigabitEthernet0/1.10": "port2:"},
     {"outside": ("ethernet1/7", "port7"), "users": ("ethernet1/2.10", "port2-v10"),
      "voice": ("ethernet1/5.20", "port5-v20")}),
    ("physical default, VLAN id on the trunk without a port", S03, "physical", None,
     {"GigabitEthernet0/2": "250"}, {"GigabitEthernet0/2": "250"},
     {"servers": (".250", "-v250")}),
    # outside explicitly takes VLAN 10 on the trunk port -> users (ASA vlan 10) moves to a free id
    ("explicit port equal to the trunk: ids are shared (no duplicate 10)", S03, "vlan", ("ethernet1/5", "port5"),
     {"GigabitEthernet0/0": "ethernet1/5:10"}, {"GigabitEthernet0/0": "port5:10"},
     {"outside": ("ethernet1/5.10", "port5-v10"), "users": ("ethernet1/5.100", "port5-v100")}),
]


def main():
    bad = 0
    for desc, path, mode, trunk, mp, mf, exp in CASES:
        kw = {"if_mode": mode, "if_map_pan": mp, "if_map_forti": mf}
        if trunk:
            kw["trunk_pan"], kw["trunk_forti"] = trunk
        r = run.verify_sample(path, npk=3000, conv_kw=dict(kw))
        pm, fm = r["maps"]
        errs = []
        for nif, (pe, fe) in exp.items():
            if pe and not (pm.get(nif) == pe or (pe.startswith(".") and pm.get(nif, "").endswith(pe))):
                errs.append(f"PAN {nif} -> {pm.get(nif)} (want {pe})")
            if fe and not (fm.get(nif) == fe or (fe.startswith("-") and fm.get(nif, "").endswith(fe))):
                errs.append(f"Forti {nif} -> {fm.get(nif)} (want {fe})")
        if len(set(pm.values())) != len(pm) or len(set(fm.values())) != len(fm):
            errs.append("two interfaces on the same target interface")
        g = all(all(x[4].values()) for x in r["golden"])
        prob = errs + r["lint_pan"] + r["lint_forti"] + r.get("structure", []) + r.get("timers", []) + \
            ([] if g else ["golden failed"]) + [f"mismatch {x[0]}" for x in r["mismatches"][:3]]
        bad += bool(prob)
        print(f"{'OK  ' if not prob else 'FAIL'} {desc}\n      PAN {pm}\n      FGT {fm}")
        for e in prob[:8]:
            print("      !", e)
    # merge: two sources asking for the same VLAN on the same port
    rs = run.verify_merged([S03, S03], npk=1500, conv_kw={"if_mode": "physical"})
    print(f"merge (same sample twice): {'OK' if not any(x['structure'] or x['mismatches'] for x in rs) else 'FAIL'}")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
