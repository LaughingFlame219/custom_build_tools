"""netconv launcher.

  python main.py                      -> opens the GUI (netconv.html) in your browser
  python main.py asa2pan  asa.cfg     -> command line conversion (same options as before:
  python main.py asa2forti asa.cfg       -o FILE, --report FILE, --if-map JSON, --dst-zone, --pan-app-timeout)

You can also just double-click netconv.html. The GUI loads the Python runtime (Pyodide)
from cdn.jsdelivr.net, so an internet connection is needed; nothing is uploaded.
"""
import glob
import os
import sys
import webbrowser
from pathlib import Path

ROOT = Path(__file__).resolve().parent
HTML = ROOT / "netconv.html"
SOURCES = ["netconv/*.py", "samples/*.cfg", "web/template.html", "web/build.py"]


def html_is_stale():
    if not HTML.exists():
        return True
    t = HTML.stat().st_mtime
    return any(os.path.getmtime(p) > t for pat in SOURCES for p in glob.glob(str(ROOT / pat)))


def open_gui():
    if html_is_stale():
        import runpy
        runpy.run_path(str(ROOT / "web" / "build.py"), run_name="__main__")
    print(f"GUI: {HTML}")
    if not webbrowser.open(HTML.as_uri()):
        print("Could not start a browser - open the file above manually.")


def main():
    if len(sys.argv) <= 1 or sys.argv[1] in ("gui", "--gui"):
        open_gui()
        return
    sys.path.insert(0, str(ROOT))
    from netconv.__main__ import main as cli
    cli()


if __name__ == "__main__":
    main()
