"""The converter's FortiGate factory assumptions must equal a real FG100F's output."""
import os
from netconv.plan import FORTI_DEFAULT_HELPERS, FORTI_GLOBAL_TIMERS
from .sims import forti_parse


def check():
    path = os.path.join(os.path.dirname(__file__), "fixtures", "fg100f_defaults.txt")
    text = "\n".join(l for l in open(path, encoding="utf-8").read().splitlines() if not l.startswith("#"))
    root = forti_parse(text)
    real = [(e["name"][0], int(e["protocol"][0]), int(e["port"][0]))
            for _, e in sorted(root["system session-helper"].items(), key=lambda x: int(x[0]))]
    errs = []
    if real != FORTI_DEFAULT_HELPERS:
        errs.append(f"session-helper defaults differ: real={real} tool={FORTI_DEFAULT_HELPERS}")
    g = {k: int(v[0]) for k, v in root["system global"].items()}
    if g != FORTI_GLOBAL_TIMERS:
        errs.append(f"global timer defaults differ: real={g} tool={FORTI_GLOBAL_TIMERS}")
    return errs


if __name__ == "__main__":
    e = check()
    print("FG100F defaults: " + ("OK" if not e else "; ".join(e)))
    raise SystemExit(1 if e else 0)
