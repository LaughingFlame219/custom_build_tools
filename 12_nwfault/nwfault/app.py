"""Web UI / REST API (Flask)。"""
import csv
import io
import json
import os
import re
from pathlib import Path

import yaml
from flask import Flask, Response, abort, jsonify, request, send_from_directory

from .engine import Run, load_yaml, validate

BASE = Path(os.environ.get("NWFAULT_HOME", Path(__file__).resolve().parent.parent))
SCN_DIR = BASE / "scenarios"
RES_DIR = BASE / "results"
INV_FILE = BASE / "inventory.yaml"
CFG_FILE = BASE / "config.yaml"
DEV_SETTINGS = BASE / "device_settings.yaml"   # 画面で変えた機器設定 (接続方法・ログインマクロなど)
STATIC = Path(__file__).resolve().parent / "static"
PRESET_DIRS = {"targets": BASE / "exping_targets", "commands": BASE / "commands", "work": BASE / "work_templates"}
PRESET_EXT = {"work": ".json"}

app = Flask(__name__, static_folder=None)
from . import creds  # noqa: E402
creds.init(BASE)
try:
    from .naming import cleanup_old_tmp
    cleanup_old_tmp()   # 前回の異常終了などで残った一時ファイルを片付ける
except Exception:
    pass


def _fix_mojibake_names():
    """zip を展開したときに文字化けした日本語ファイル名 (UTF-8 を Shift-JIS として読んだもの) を元に戻す。
    例: 莠句燕遒ｺ隱浩cisco.txt → 事前確認_cisco.txt"""
    for d in (BASE / "commands", BASE / "exping_targets", BASE / "work_templates", BASE / "scenarios"):
        if not d.exists():
            continue
        for p in d.iterdir():
            name = p.name
            if name.isascii():
                continue
            for enc in ("cp932", "cp437"):   # 展開したソフトによって読み違え方が違う
                try:
                    fixed = name.encode(enc).decode("utf-8")
                except (UnicodeEncodeError, UnicodeDecodeError):
                    continue
                if fixed != name and not (d / fixed).exists():
                    try:
                        p.rename(d / fixed)
                        print(f"文字化けしたファイル名を直しました: {name} → {fixed}")
                    except OSError:
                        pass
                break


try:
    _fix_mojibake_names()
except Exception:
    pass
DEV_KEYS = ("connection", "login_macro", "com_port", "baud", "prompt")
RUNS = {}
ALLOWED_ROOTS = set()   # ダウンロード・フォルダを開く を許可する保存先
EXP_SESSIONS = {}
TT_JOBS = {}
WORKS = {}
NAME_RE = re.compile(r"^[\w\-぀-ヿ一-鿿]+$")


def _dev_settings():
    if DEV_SETTINGS.exists():
        return yaml.safe_load(DEV_SETTINGS.read_text(encoding="utf-8")) or {}
    return {}


def _inventory():
    """inventory.yaml に、画面で変更した機器設定 (device_settings.yaml) を重ねたもの。"""
    inv = yaml.safe_load(INV_FILE.read_text(encoding="utf-8")) or {}
    ov = _dev_settings()
    for name, spec in (inv.get("devices") or {}).items():
        for k, v in (ov.get(name) or {}).items():
            if k in DEV_KEYS and v not in (None, ""):
                spec[k] = v
    return inv


def _config():
    return (yaml.safe_load(CFG_FILE.read_text(encoding="utf-8")) or {}) if CFG_FILE.exists() else {}


def _save_root(body, kind):
    """画面で指定された保存先 (なければ config.yaml の save_dir、それもなければ results/<種類>)。

    戻り値: (保存先 Path または None, サブフォルダを作るか, エラー)
    """
    raw = (body.get("save_dir") or _config().get("save_dir") or "").strip().strip('"')
    make_sub = bool(body.get("subfolder", False))   # 既定: 1つのフォルダに貯めていく
    if not raw:
        return None, make_sub, None
    p = Path(os.path.expandvars(os.path.expanduser(raw)))
    if not p.is_absolute():
        return None, make_sub, f"保存先はフルパスで指定してください (例: C:\\作業ログ\\2026 または \\\\server\\share): {raw}"
    try:
        p.mkdir(parents=True, exist_ok=True)
        t = p / ".nwfault_write_test"
        t.write_text("x", encoding="utf-8")
        t.unlink()
    except Exception as e:
        return None, make_sub, f"保存先に書き込めません: {p} ({e})"
    ALLOWED_ROOTS.add(p.resolve())
    return p, make_sub, None


def _allowed(path: Path) -> bool:
    path = path.resolve()
    roots = {RES_DIR.resolve(), *ALLOWED_ROOTS}
    cfg = (_config().get("save_dir") or "").strip()
    if cfg:
        roots.add(Path(cfg).resolve())
    return any(path == r or r in path.parents for r in roots)


def _scn_path(name):
    if not NAME_RE.match(name):
        abort(400, "シナリオ名に使えない文字が含まれています")
    return SCN_DIR / f"{name}.yaml"


@app.get("/")
def index():
    return send_from_directory(STATIC, "index.html")


# ---------------------------------------------------------------- シナリオ
@app.get("/api/scenarios")
def list_scenarios():
    out = []
    for p in sorted(SCN_DIR.glob("*.yaml")):
        try:
            d = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
            out.append({"id": p.stem, "name": d.get("name", p.stem), "description": d.get("description", ""),
                        "steps": len(d.get("steps", []) or [])})
        except Exception as e:
            out.append({"id": p.stem, "name": p.stem, "description": f"YAMLエラー: {e}", "steps": 0})
    return jsonify(out)


@app.get("/api/scenarios/<name>")
def get_scenario(name):
    p = _scn_path(name)
    if not p.exists():
        abort(404)
    return jsonify({"id": name, "yaml": p.read_text(encoding="utf-8")})


@app.put("/api/scenarios/<name>")
def save_scenario(name):
    text = request.json.get("yaml", "")
    errs = _validate_text(text)
    if errs:
        return jsonify({"ok": False, "errors": errs}), 400
    _scn_path(name).write_text(text, encoding="utf-8")
    return jsonify({"ok": True})


@app.delete("/api/scenarios/<name>")
def delete_scenario(name):
    p = _scn_path(name)
    if p.exists():
        p.unlink()
    return jsonify({"ok": True})


@app.post("/api/validate")
def validate_api():
    errs = _validate_text(request.json.get("yaml", ""))
    return jsonify({"ok": not errs, "errors": errs})


def _validate_text(text):
    try:
        scn = load_yaml(text)
    except Exception as e:
        return [f"YAML構文エラー: {e}"]
    return validate(scn, _inventory())


# ---------------------------------------------------------------- 機器
@app.get("/api/inventory")
def get_inventory():
    return jsonify({"yaml": INV_FILE.read_text(encoding="utf-8"),
                    "devices": {k: {kk: vv for kk, vv in v.items() if "pass" not in kk and "secret" not in kk}
                                for k, v in (_inventory().get("devices") or {}).items()}})


@app.put("/api/inventory")
def put_inventory():
    text = request.json.get("yaml", "")
    try:
        d = yaml.safe_load(text)
        assert isinstance(d, dict) and isinstance(d.get("devices"), dict)
    except Exception as e:
        return jsonify({"ok": False, "errors": [f"devices: を含むYAMLにしてください ({e})"]}), 400
    INV_FILE.write_text(text, encoding="utf-8")
    return jsonify({"ok": True})


@app.post("/api/inventory/test/<device>")
def test_device(device):
    from .drivers import DeviceManager
    simulate = request.json.get("simulate", True)
    wd = RES_DIR / "_device_test"
    dm = DeviceManager(_inventory(), simulate, _config(), wd)
    try:
        d = dm.get(device)
        out = d.send_show(request.json.get("command") or "show version")
        return jsonify({"ok": True, "output": out[:4000]})
    except Exception as e:
        return jsonify({"ok": False, "output": str(e)})
    finally:
        dm.close_all()


# ---------------------------------------------------------------- 実行
@app.post("/api/runs")
def start_run():
    body = request.json
    name = body["scenario"]
    text = body.get("yaml") or _scn_path(name).read_text(encoding="utf-8")
    errs = _validate_text(text)
    if errs:
        return jsonify({"ok": False, "errors": errs}), 400
    simulate = bool(body.get("simulate", True))
    if not simulate and not body.get("confirm"):
        return jsonify({"ok": False, "errors": ["実機実行には confirm: true が必要です"]}), 400
    if any(r.status == "running" and not r.simulate and not r.dry_run for r in RUNS.values()) and not simulate:
        return jsonify({"ok": False, "errors": ["別の実機試験が実行中です"]}), 409
    root, make_sub, err = _save_root(body, "runs")
    if err:
        return jsonify({"ok": False, "errors": [err]}), 400
    run = Run(name, load_yaml(text), _inventory(), simulate, bool(body.get("dry_run")), RES_DIR, _config())
    if root:
        run.workdir = root / f"{run.id}_{name}" if make_sub else root
    RUNS[run.id] = run
    run.start()
    return jsonify({"ok": True, "id": run.id})


@app.get("/api/runs/<rid>")
def get_run(rid):
    since = int(request.args.get("since", 0))
    r = RUNS.get(rid)
    if r:
        d = r.to_dict()
    else:
        p = RES_DIR / f"{rid}.json"
        if not p.exists() or not NAME_RE.match(rid):
            abort(404)
        d = json.loads(p.read_text(encoding="utf-8"))
    d["events"] = d["events"][since:]
    d["event_offset"] = since
    return jsonify(d)


@app.post("/api/runs/<rid>/cancel")
def cancel_run(rid):
    r = RUNS.get(rid)
    if not r:
        abort(404)
    r.cancel()
    return jsonify({"ok": True})


@app.get("/api/history")
def history():
    out = []
    for p in sorted(RES_DIR.glob("*.json"), reverse=True)[:200]:
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
            out.append({k: d.get(k) for k in ("id", "scenario", "name", "status", "simulate", "dry_run", "started", "finished")})
        except Exception:
            pass
    running = [r.summary() for r in RUNS.values() if r.status == "running"]
    return jsonify(running + out)


@app.get("/api/runs/<rid>/export.csv")
def export_csv(rid):
    p = RES_DIR / f"{rid}.json"
    if not NAME_RE.match(rid) or not p.exists():
        abort(404)
    d = json.loads(p.read_text(encoding="utf-8"))
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["ステップ", "種別", "項目", "結果", "詳細"])
    for s in d["steps"]:
        for f in s.get("faults", []):
            w.writerow([s["name"], "障害注入", f["desc"], "", " / ".join(f["commands"])])
        for m in s.get("measures", []):
            w.writerow([s["name"], "切替時間", m["target"], "OK" if m.get("passed") else "NG",
                        f"最大断 {m['max_outage_ms']}ms ({m.get('method', '')}), 断回数 {len(m['outages'])}, "
                        f"ロス {m['lost']}/{m['sent']}"])
        for c in s.get("checks", []):
            r = "-" if c["passed"] is None else ("OK" if c["passed"] else "NG")
            w.writerow([s["name"], c["type"], c["label"], r, c["detail"]])
    return Response("﻿" + buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename={rid}.csv"})


# ---------------------------------------------------------------- 機器ごとの設定・認証情報
@app.get("/api/devices")
def list_devices():
    inv = _inventory()
    out = []
    for n, v in (inv.get("devices") or {}).items():
        st = creds.status(n)
        fallback = bool(v.get("username") or v.get("username_env"))
        out.append({"name": n, "device_type": v.get("device_type"), "host": v.get("host", ""),
                    "hostname": v.get("hostname", ""),
                    "start_commands": v.get("start_commands", ""), "end_commands": v.get("end_commands", ""),
                    "connection": v.get("connection", "ssh"), "login_macro": v.get("login_macro", ""),
                    "com_port": v.get("com_port"), "baud": v.get("baud", 9600), **st,
                    "env_fallback": (not st["username"] and fallback)})
    return jsonify({"devices": out, "secure": creds.secure()})


DEV_NAME_RE = re.compile(r"^[\w.\-]{1,40}$")
DEVICE_TYPES = ["cisco_ios", "cisco_xe", "cisco_nxos", "cisco_xr", "arista_eos", "juniper_junos",
                "paloalto_panos", "fortinet", "linux"]
SPEC_KEYS = ("device_type", "hostname", "host", "port", "connection", "com_port", "baud", "login_macro", "prompt", "keyfile",
             "start_commands", "end_commands")


def _raw_inventory():
    return (yaml.safe_load(INV_FILE.read_text(encoding="utf-8")) or {}) if INV_FILE.exists() else {}


def _write_inventory(inv):
    INV_FILE.write_text(
        "# 機器一覧 (画面の「機器」タブで編集できます。ユーザー名・パスワードはここには保存されません)\n"
        + yaml.safe_dump(inv, allow_unicode=True, sort_keys=False, default_flow_style=False), encoding="utf-8")


def _apply_device(b, spec, errs):
    for k in SPEC_KEYS:
        if k not in b:
            continue
        v = b[k]
        if isinstance(v, str):
            v = v.strip() if k in ("start_commands", "end_commands") else v.strip().strip('"')
        if k in ("port", "com_port", "baud") and v not in (None, ""):
            try:
                v = int(v)
            except ValueError:
                errs.append(f"{k} は数字で入力してください")
                continue
        if v in (None, ""):
            spec.pop(k, None)
        else:
            spec[k] = v
    if spec.get("device_type") not in DEVICE_TYPES:
        errs.append(f"種別を選んでください ({', '.join(DEVICE_TYPES)})")
    conn = spec.get("connection", "ssh")
    if conn in ("ssh", "telnet") and not spec.get("host"):
        errs.append("SSH / Telnet には IP アドレス (ホスト) が必要です")
    if conn == "console" and not spec.get("com_port"):
        errs.append("コンソール接続の COM 番号を指定してください")
    if conn == "macro":
        lm = spec.get("login_macro", "")
        if not lm:
            errs.append("ログインマクロ (TTL ファイル) を指定してください")
        elif not Path(lm).is_file():
            errs.append(f"ログインマクロが見つかりません: {lm}")
    if spec.get("prompt"):
        try:
            re.compile(spec["prompt"])
        except re.error as e:
            errs.append(f"プロンプトの正規表現が不正です: {e}")


def _save_creds(name, b):
    if any(k in b for k in ("username", "password", "secret", "clear_password", "clear_secret")):
        creds.set(name, username=b.get("username"), password=b.get("password") or None,
                  secret=b.get("secret") or None, clear_password=bool(b.get("clear_password")),
                  clear_secret=bool(b.get("clear_secret")))


def _fold_overlay(name):
    """古い device_settings.yaml の設定を inventory.yaml に移す (以降は inventory.yaml だけを使う)。"""
    ov = _dev_settings()
    if name in ov:
        ov.pop(name)
        DEV_SETTINGS.write_text(yaml.safe_dump(ov, allow_unicode=True), encoding="utf-8")


@app.post("/api/devices")
def add_device():
    b = request.json
    name = (b.get("name") or "").strip()
    raw = _raw_inventory()
    devs = raw.setdefault("devices", {}) or {}
    raw["devices"] = devs
    errs = []
    if not DEV_NAME_RE.match(name):
        errs.append("機器名は英数字・-・_・. で 40 文字以内にしてください")
    elif name in devs:
        errs.append(f"{name} はすでにあります")
    spec = {"connection": "ssh"}
    _apply_device(b, spec, errs)
    if errs:
        return jsonify({"ok": False, "errors": errs}), 400
    devs[name] = spec
    _write_inventory(raw)
    _save_creds(name, b)
    return jsonify({"ok": True})


@app.put("/api/devices/<name>")
def put_device(name):
    raw = _raw_inventory()
    devs = raw.get("devices") or {}
    if name not in devs:
        abort(404)
    b = request.json
    spec = dict(_inventory()["devices"][name])  # 古い画面設定も含めた現在値
    errs = []
    new = (b.get("new_name") or name).strip()
    if new != name and (not DEV_NAME_RE.match(new) or new in devs):
        errs.append(f"機器名 {new} は使えません (重複または使えない文字)")
    _apply_device(b, spec, errs)
    if errs:
        return jsonify({"ok": False, "errors": errs}), 400
    _fold_overlay(name)
    if new != name:
        devs = {(new if k == name else k): v for k, v in devs.items()}
        creds.copy(name, new)
        creds.delete(name)
    devs[new] = {k: v for k, v in spec.items() if v not in (None, "")}
    raw["devices"] = devs
    _write_inventory(raw)
    _save_creds(new, b)
    return jsonify({"ok": True, "name": new})


@app.delete("/api/devices/<name>")
def delete_device(name):
    raw = _raw_inventory()
    if name in (raw.get("devices") or {}):
        raw["devices"].pop(name)
        _write_inventory(raw)
    _fold_overlay(name)
    creds.delete(name)
    return jsonify({"ok": True})


# ---------------------------------------------------------------- 設定 (画面のフォーム用)
SETTING_DEFAULTS = {
    "save_dir": "",
    "device_backend": "teraterm",
    "ping_backend": "exping",
    "teraterm": {"ttpmacro": r"C:\Program Files (x86)\teraterm5\ttpmacro.exe", "show_window": True,
                 "timeout_s": 30, "login_timeout_s": 8, "log_timestamp": True,
                 "enter_before_start": 5, "enter_after_start": 10, "enter_after_end": 5},
    "exping": {"exe": r"C:\tools\ExPing\ExPing.exe", "interval_ms": 100, "timeout_ms": 500,
               "check_interval_ms": 200, "block_size": 64, "hide": False, "manage_ini": True},
}


@app.get("/api/settings")
def get_settings():
    from . import naming
    cfg = _config()
    out = {}
    for k, v in SETTING_DEFAULTS.items():
        out[k] = {**v, **(cfg.get(k) or {})} if isinstance(v, dict) else cfg.get(k, v)
    out["naming"] = naming.templates(cfg)
    return jsonify({"settings": out, "naming_labels": naming.LABELS, "naming_fields": naming.FIELDS,
                    "naming_order": list(naming.LABELS),
                    "naming_defaults": naming.DEFAULTS, "default_results": str(RES_DIR)})


@app.put("/api/settings")
def put_settings():
    from . import naming
    b = request.json
    errs = []
    for k, t in (b.get("naming") or {}).items():
        errs += [f"{naming.LABELS.get(k, k)}: {e}" for e in naming.check(t or "")]
    if b.get("save_dir"):
        p = Path(os.path.expandvars(b["save_dir"].strip().strip('"')))
        if not p.is_absolute():
            errs.append("既定の保存先はフルパスで指定してください")
    if errs:
        return jsonify({"ok": False, "errors": errs}), 400
    cfg = _config()
    for k in ("save_dir", "device_backend", "ping_backend"):
        if k in b:
            cfg[k] = (b[k] or "").strip().strip('"') if isinstance(b[k], str) else b[k]
    for sec in ("teraterm", "exping"):
        if isinstance(b.get(sec), dict):
            cur = cfg.setdefault(sec, {}) or {}
            for k, v in b[sec].items():
                cur[k] = v.strip().strip('"') if isinstance(v, str) else v
            cfg[sec] = cur
    if isinstance(b.get("naming"), dict):
        cfg["naming"] = {k: (v or naming.DEFAULTS[k]).strip() for k, v in b["naming"].items() if k in naming.DEFAULTS}
    CFG_FILE.write_text("# ツール設定 (画面の「設定」タブで編集できます)\n" +
                        yaml.safe_dump(cfg, allow_unicode=True, sort_keys=False), encoding="utf-8")
    return jsonify({"ok": True})


@app.post("/api/naming/preview")
def naming_preview():
    from . import naming
    t = request.json.get("naming") or {}
    v = request.json.get("values") or {}
    no = v.get("項番", "3-1")
    ex = {
        "work_folder": naming.render(t.get("work_folder") or naming.DEFAULTS["work_folder"], 項番=no, 作業名=v.get("作業名", "IOS更新")),
        "teraterm_log": naming.render(t.get("teraterm_log") or naming.DEFAULTS["teraterm_log"], 項番=no, 機器="core1",
                                      ホスト名=v.get("ホスト名", "TKY-CORE-01"), IP="192.0.2.11",
                                      作業名=v.get("作業名", "IOS更新"), 接続="SSH") + ".log",
        "exping_file": naming.render(t.get("exping_file") or naming.DEFAULTS["exping_file"], 項番=no or "1",
                                     宛先="10.10.0.10", 備考="サーバ1", 連番=1, 作業名=v.get("作業名", "IOS更新")) + ".csv",
        "other_folder": naming.render(t.get("other_folder") or naming.DEFAULTS["other_folder"], 項番=no, 作業名=v.get("作業名", "作業前確認")),
    }
    errs = {k: naming.check(x or "") for k, x in t.items()}
    return jsonify({"examples": ex, "errors": errs})


@app.post("/api/devices/<name>/copy-creds")
def copy_creds(name):
    src = request.json.get("from")
    creds.copy(src, name)
    return jsonify({"ok": True})


@app.post("/api/pick-file")
def pick_file():
    """このPCでファイル選択ダイアログを開く (ログインマクロの TTL 選択用)。"""
    import subprocess
    import sys
    init = request.json.get("initial") or ""
    code = ("import sys,os,tkinter as tk;from tkinter import filedialog;r=tk.Tk();r.withdraw();"
            "r.attributes('-topmost',True);r.update();i=sys.argv[1];"
            "p=filedialog.askopenfilename(initialdir=os.path.dirname(i) if i else None,title=sys.argv[2]+' を選択',"
            "filetypes=[(sys.argv[2],sys.argv[3]),('すべて','*.*')]);sys.stdout.write(p or '')")
    try:
        kind = {"ttl": ("Tera Term マクロ", "*.ttl"), "exe": ("プログラム", "*.exe")}.get(request.json.get("kind"), ("Tera Term マクロ", "*.ttl"))
        out = subprocess.run([sys.executable, "-c", code, init, *kind], capture_output=True, timeout=600,
                             env={**os.environ, "PYTHONIOENCODING": "utf-8"})
        if out.returncode != 0:
            return jsonify({"ok": False, "errors": ["ファイル選択ダイアログを開けません。パスを直接入力してください"]})
        path = out.stdout.decode("utf-8", errors="replace").strip()
        return jsonify({"ok": True, "path": str(Path(path)) if path else ""})
    except Exception as e:
        return jsonify({"ok": False, "errors": [str(e)]})


# ---------------------------------------------------------------- ツール設定
@app.get("/api/config")
def get_config():
    return jsonify({"yaml": CFG_FILE.read_text(encoding="utf-8") if CFG_FILE.exists() else ""})


@app.put("/api/config")
def put_config():
    text = request.json.get("yaml", "")
    try:
        d = yaml.safe_load(text)
        assert isinstance(d, dict)
    except Exception as e:
        return jsonify({"ok": False, "errors": [f"YAMLが不正です ({e})"]}), 400
    CFG_FILE.write_text(text, encoding="utf-8")
    return jsonify({"ok": True})


@app.post("/api/exping/test")
def exping_test():
    from . import exping
    target = request.json.get("target", "127.0.0.1")
    try:
        out, m = exping.ping(_config().get("exping", {}), RES_DIR / "_exping_test", target, 3)
        return jsonify({"ok": m["loss_pct"] is not None, "output": out})
    except Exception as e:
        return jsonify({"ok": False, "output": str(e)})


@app.post("/api/exping/test-save")
def exping_test_save():
    """連続実行 → 停止時に画面操作で保存、の流れを1宛先で試す。"""
    import time as _t
    from . import exping, exping_ui
    target = request.json.get("target", "127.0.0.1")
    ce = exping.ContinuousExPing(_config().get("exping", {}), RES_DIR / "_exping_test" / _t.strftime("%Y%m%d-%H%M%S"), target)
    try:
        ce.start()
        _t.sleep(8)
        pid = ce.proc.pid
        diag = exping_ui.describe(pid) if exping_ui.IS_WIN else ""
        a = ce.stop()
        if not a:
            return jsonify({"ok": False, "output": f"{ce.warning}\n\n--- ExPing の画面情報 ---\n{diag}"})
        how = "画面から保存" if ce.result_file == ce.save_path else "自動ログ"
        return jsonify({"ok": True, "output": f"{how}: {ce.result_file}\n送信 {a['sent']} / ロス {a['lost']} / 最大断 {a['max_outage_ms']}ms"
                        + (f"\n注意: {ce.note}" if ce.note else "")})
    except Exception as e:
        ce.kill()
        return jsonify({"ok": False, "output": str(e)})


# ---------------------------------------------------------------- 証跡ファイル
@app.get("/api/runs/<rid>/files/<path:fp>")
def run_file(rid, fp):
    if not NAME_RE.match(rid):
        abort(404)
    r = RUNS.get(rid)
    if r:
        base = r.workdir.resolve()
    else:
        p = RES_DIR / f"{rid}.json"
        if not p.exists():
            abort(404)
        base = Path(json.loads(p.read_text(encoding="utf-8")).get("workdir") or RES_DIR / rid).resolve()
    # base は実行記録に書かれた証跡フォルダ。その中のファイルだけ返す
    target = (base / fp).resolve()
    if base not in target.parents or not target.is_file():
        abort(404)
    return send_from_directory(base, str(target.relative_to(base)), as_attachment=True)


# ---------------------------------------------------------------- 保存した宛先リスト / コマンド
def _preset_path(kind, name):
    if kind not in PRESET_DIRS or not NAME_RE.match(name):
        abort(400, "名前に使えない文字が含まれています")
    PRESET_DIRS[kind].mkdir(exist_ok=True)
    return PRESET_DIRS[kind] / f"{name}{PRESET_EXT.get(kind, '.txt')}"


@app.get("/api/presets/<kind>")
def list_presets(kind):
    if kind not in PRESET_DIRS:
        abort(404)
    d = PRESET_DIRS[kind]
    return jsonify(sorted(p.stem for p in d.glob("*" + PRESET_EXT.get(kind, ".txt"))) if d.exists() else [])


@app.get("/api/presets/<kind>/<name>")
def get_preset(kind, name):
    p = _preset_path(kind, name)
    if not p.exists():
        abort(404)
    return jsonify({"name": name, "text": p.read_text(encoding="utf-8")})


@app.put("/api/presets/<kind>/<name>")
def put_preset(kind, name):
    _preset_path(kind, name).write_text(request.json.get("text", ""), encoding="utf-8")
    return jsonify({"ok": True})


@app.delete("/api/presets/<kind>/<name>")
def del_preset(kind, name):
    p = _preset_path(kind, name)
    if p.exists():
        p.unlink()
    return jsonify({"ok": True})


# ---------------------------------------------------------------- ExPing 手動実行
@app.post("/api/exping/sessions")
def start_exping():
    from . import exping
    from .manual import ExPingSession
    b = request.json
    targets = exping.parse_targets(b.get("targets", ""))
    if not targets:
        return jsonify({"ok": False, "errors": ["宛先がありません"]}), 400
    if len(targets) > 50:
        return jsonify({"ok": False, "errors": ["宛先は50件までにしてください"]}), 400
    root, make_sub, err = _save_root(b, "exping")
    if err:
        return jsonify({"ok": False, "errors": [err]}), 400
    s = ExPingSession(b.get("name", ""), targets, _config().get("exping", {}), RES_DIR, out_root=root, make_sub=make_sub,
                      mode=b.get("mode", "count"), count=b.get("count", 100), minutes=b.get("minutes", 10),
                      interval_ms=b.get("interval_ms"), timeout_ms=b.get("timeout_ms"),
                      simulate=bool(b.get("simulate")), item_no=b.get("item_no", ""),
                      names=__import__("nwfault.naming", fromlist=["templates"]).templates(_config()))
    EXP_SESSIONS[s.id] = s
    s.start()
    return jsonify({"ok": True, "id": s.id})


@app.get("/api/exping/sessions")
def list_exping():
    return jsonify([s.to_dict() for s in sorted(EXP_SESSIONS.values(), key=lambda x: -x.started)])


@app.get("/api/exping/sessions/<sid>")
def get_exping(sid):
    s = EXP_SESSIONS.get(sid) or abort(404)
    return jsonify(s.to_dict())


@app.post("/api/exping/sessions/<sid>/stop")
def stop_exping(sid):
    s = EXP_SESSIONS.get(sid) or abort(404)
    s.stop()
    return jsonify({"ok": True})


# ---------------------------------------------------------------- Tera Term 手動実行
def _parse_devices(b, inv):
    """devices: ["core1", ...] または [{"name": "core1", "connection": "console", "com_port": 3, "baud": 9600}, ...]"""
    from .manual import check_console_conflicts, merge_spec
    devs, ov, errs = [], {}, []
    b.setdefault("_dev_cmds", {})
    for d in b.get("devices") or []:
        if isinstance(d, str):
            d = {"name": d}
        n = d.get("name")
        if n not in inv.get("devices", {}):
            errs.append(f"機器 '{n}' が inventory にありません")
            continue
        devs.append(n)
        ov[n] = {k: d.get(k) for k in ("connection", "com_port", "baud")}
        b["_dev_cmds"][n] = {k: d.get(k) or "" for k in ("commands", "start_commands", "end_commands")}
    if not errs:
        specs = {n: merge_spec(inv, n, ov[n]) for n in devs}
        errs += check_console_conflicts(specs)
        errs += [f"{n}: ログインマクロが登録されていません (機器タブで TTL ファイルを指定してください)"
                 for n, sp in specs.items() if sp.get("connection") == "macro" and not sp.get("login_macro")]
    return devs, ov, errs


def _cmd_lines(text):
    return [c.rstrip() for c in (text or "").splitlines() if c.strip() and not c.lstrip().startswith("!")]


@app.post("/api/teraterm/jobs")
def start_tt():
    from .manual import TeraTermJob
    b = request.json
    inv = _inventory()
    devs, ov, errs = _parse_devices(b, inv)
    cmds = _cmd_lines(b.get("commands"))
    dev_cmds = {n: _cmd_lines(b["_dev_cmds"].get(n, {}).get("commands")) for n in devs}
    if not devs and not errs:
        errs.append("機器を選んでください")
    no_cmd = [n for n in devs if not (dev_cmds.get(n) or cmds)]
    if no_cmd:
        errs.append(f"コマンドを入力してください (共通、または機器ごと: {', '.join(no_cmd)})")
    root, make_sub, err = _save_root(b, "teraterm")
    if err:
        errs.append(err)
    if errs:
        return jsonify({"ok": False, "errors": errs}), 400
    j = TeraTermJob(devs, cmds, b.get("mode", "exec"), bool(b.get("keep_open")), bool(b.get("timestamp", True)),
                    inv, _config(), RES_DIR, simulate=bool(b.get("simulate")), label=b.get("label", ""), overrides=ov,
                    out_root=root, make_sub=make_sub, item_no=b.get("item_no", ""), dev_cmds=dev_cmds)
    TT_JOBS[j.id] = j
    j.start()
    return jsonify({"ok": True, "id": j.id})


# ---------------------------------------------------------------- 作業 (開始〜終了)
@app.post("/api/work")
def start_work():
    from . import exping
    from .manual import WorkSession
    b = request.json
    inv = _inventory()
    devs, ov, errs = _parse_devices(b, inv)
    targets = exping.parse_targets(b.get("targets", ""))
    if not devs and not targets:
        errs.append("機器か ExPing の宛先のどちらかを指定してください")
    if len(targets) > 50:
        errs.append("宛先は50件までにしてください")
    if not b.get("simulate"):
        busy = [w.name for w in WORKS.values() if not w.simulate and w.state in ("開始処理中", "作業中", "終了処理中")]
        used = {str(s.get("com_port")) for w in WORKS.values() if w.state in ("開始処理中", "作業中", "終了処理中")
                for s in w.specs.values() if s.get("connection") == "console"}
        for n in devs:
            if ov[n].get("connection") == "console" and str(ov[n].get("com_port")) in used:
                errs.append(f"COM{ov[n]['com_port']} は実行中の作業で使用中です")
    root, make_sub, err = _save_root(b, "work")
    if err:
        errs.append(err)
    if errs:
        return jsonify({"ok": False, "errors": errs}), 400
    w = WorkSession(b.get("name", ""), targets, [{"name": n, **ov[n], **b["_dev_cmds"].get(n, {})} for n in devs],
                    _cmd_lines(b.get("start_commands")), _cmd_lines(b.get("end_commands")), inv, _config(), RES_DIR,
                    interval_ms=b.get("interval_ms"), timeout_ms=b.get("timeout_ms"),
                    start_mode=b.get("start_mode", "exec"), end_mode=b.get("end_mode", "exec"),
                    timestamp=bool(b.get("timestamp", True)), pre_wait_s=b.get("pre_wait_s", 3),
                    post_wait_s=b.get("post_wait_s", 3), simulate=bool(b.get("simulate")),
                    out_root=root, make_sub=make_sub, item_no=b.get("item_no", ""))
    WORKS[w.id] = w
    w.start()
    return jsonify({"ok": True, "id": w.id})


@app.get("/api/work")
def list_work():
    return jsonify([{k: v for k, v in w.to_dict().items() if k in ("id", "name", "item_no", "state", "started", "finished", "simulate")}
                    for w in sorted(WORKS.values(), key=lambda x: -x.started)])


@app.get("/api/work/<wid>")
def get_work(wid):
    w = WORKS.get(wid) or abort(404)
    return jsonify(w.to_dict())


@app.post("/api/work/<wid>/end")
def end_work(wid):
    w = WORKS.get(wid) or abort(404)
    ok = w.end(abort=bool(request.json.get("abort")))
    return jsonify({"ok": ok, "errors": [] if ok else [f"状態が『{w.state}』のため終了できません"]})


@app.get("/api/teraterm/jobs")
def list_tt():
    return jsonify([j.to_dict() for j in sorted(TT_JOBS.values(), key=lambda x: -x.started)])


@app.get("/api/teraterm/jobs/<jid>")
def get_tt(jid):
    j = TT_JOBS.get(jid) or abort(404)
    return jsonify(j.to_dict())


# ---------------------------------------------------------------- ファイル
@app.get("/api/file")
def any_file():
    """保存先のファイルをダウンロード (許可された保存先の中だけ)。"""
    p = Path(request.args.get("path", ""))
    if not p.is_absolute() or not _allowed(p) or not p.is_file():
        abort(404)
    return send_from_directory(p.parent, p.name, as_attachment=True)


@app.post("/api/open-folder")
def open_folder():
    """保存先フォルダをエクスプローラーで開く (Windows のみ)。"""
    p = Path(request.json.get("path", ""))
    if not p.is_absolute() or not _allowed(p) or not p.is_dir():
        return jsonify({"ok": False, "errors": [f"フォルダがありません: {p}"]})
    if os.name != "nt":
        return jsonify({"ok": False, "errors": [f"Windows 以外では開けません: {p}"]})
    os.startfile(str(p))
    return jsonify({"ok": True})


@app.post("/api/pick-folder")
def pick_folder():
    """このPCでフォルダ選択ダイアログを開く (ツールは自分のPCで動いている前提)。"""
    import subprocess
    import sys
    init = request.json.get("initial") or str(RES_DIR)
    code = ("import sys,tkinter as tk;from tkinter import filedialog;r=tk.Tk();r.withdraw();"
            "r.attributes('-topmost',True);r.update();"
            "p=filedialog.askdirectory(initialdir=sys.argv[1],title='保存先フォルダを選択',mustexist=False);"
            "sys.stdout.write(p or '')")
    try:
        out = subprocess.run([sys.executable, "-c", code, init], capture_output=True, timeout=600,
                             env={**os.environ, "PYTHONIOENCODING": "utf-8"})
        path = out.stdout.decode("utf-8", errors="replace").strip()
        if out.returncode != 0:
            return jsonify({"ok": False, "errors": ["フォルダ選択ダイアログを開けません。パスを直接入力してください"]})
        return jsonify({"ok": True, "path": str(Path(path)) if path else ""})
    except Exception as e:
        return jsonify({"ok": False, "errors": [f"フォルダ選択ダイアログを開けません: {e}"]})


@app.get("/api/save-default")
def save_default():
    cfg = (_config().get("save_dir") or "").strip()
    return jsonify({"save_dir": cfg, "default_display": cfg or str(RES_DIR / "logs")})


def main():
    import argparse
    ap = argparse.ArgumentParser(description="ネットワーク障害試験 自動化ツール")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8080)
    a = ap.parse_args()
    print(f"http://{a.host}:{a.port}/ で起動します")
    app.run(host=a.host, port=a.port, threaded=True)


if __name__ == "__main__":
    main()
