"""Embed the netconv package and samples into a single self-contained HTML page."""
import json, glob, os
root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
pysrc = {os.path.basename(p): open(p, encoding="utf-8").read() for p in sorted(glob.glob(f"{root}/netconv/*.py"))}
samples = {os.path.basename(p): open(p, encoding="utf-8").read() for p in sorted(glob.glob(f"{root}/samples/*.cfg"))}
safe = lambda o: json.dumps(o, ensure_ascii=False).replace("</", "<\\/")
html = open(f"{root}/web/template.html", encoding="utf-8").read()
html = html.replace("__PYSRC__", safe(pysrc)).replace("__SAMPLES__", safe(samples))
out = os.path.join(root, "netconv.html")
open(out, "w", encoding="utf-8").write(html)
print("wrote", os.path.basename(out), len(html), "bytes")
