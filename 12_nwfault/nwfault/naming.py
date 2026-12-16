"""ファイル名・フォルダ名のルール (画面の「設定」タブで変更)。

書式の中の {項目} が置き換わる。使える項目:
  {日時} 20261209-213012   {日付} 20261209   {時刻} 213012
  {項番} 画面で入力した項番        {作業名} 作業名 / 名前 / ラベル
  {機器} 機器名 (Tera Term)        {接続} SSH / Telnet / コンソール / マクロ
  {ホスト名} 機器タブで登録したホスト名 (空なら機器名)   {IP} 機器の IP アドレス
  {宛先} ExPing の宛先             {備考} 宛先の備考
  {連番} 宛先リストの順番 (1, 2, 3 …)
空の項目の前後の「_」「-」は詰める。ファイル名に使えない文字は「_」にする。
"""
import re
from datetime import datetime
from pathlib import Path

DEFAULTS = {
    "work_folder": "{日時}_{項番}_{作業名}",
    "teraterm_log": "{項番}_{ホスト名}",
    "exping_file": "{項番}_{宛先}",
    "other_folder": "{日時}_{項番}_{作業名}",
}
LABELS = {
    "work_folder": "作業フォルダ名",
    "teraterm_log": "Tera Term ログ名 (.log)",
    "exping_file": "ExPing 結果ファイル名 (.csv)",
    "other_folder": "ExPing / Tera Term タブのフォルダ名",
}
FIELDS = ["日時", "日付", "時刻", "項番", "作業名", "ホスト名", "機器", "IP", "接続", "宛先", "備考", "連番"]
BAD = re.compile(r'[\\/:*?"<>|\r\n\t]')


def templates(config: dict) -> dict:
    t = dict(DEFAULTS)
    for k, v in ((config or {}).get("naming") or {}).items():
        if k in t and isinstance(v, str) and v.strip():
            t[k] = v.strip()
    return t


def render(template: str, now: datetime | None = None, **vals) -> str:
    now = now or datetime.now()
    v = {"日時": now.strftime("%Y%m%d-%H%M%S"), "日付": now.strftime("%Y%m%d"), "時刻": now.strftime("%H%M%S")}
    v.update({k: ("" if x is None else str(x)) for k, x in vals.items()})

    def sub(m):
        return BAD.sub("_", v.get(m.group(1), m.group(0))).strip()

    s = re.sub(r"\{(\w+)\}", sub, template)
    s = re.sub(r"[_\-\s]{2,}", lambda m: m.group(0).strip()[:1] or "_", s)  # 空の項目で重なった区切りを詰める
    s = s.strip("_- .")
    return BAD.sub("_", s)[:150] or now.strftime("%Y%m%d-%H%M%S")


def work_tmp(*parts) -> Path:
    """マクロや ExPing のコピーなど、ログ以外の作業用ファイルを置く一時フォルダ (保存先を汚さない)。"""
    import os
    import tempfile
    import time
    p = Path(tempfile.gettempdir()) / "nwfault" / "_".join([*parts, str(os.getpid()), str(int(time.time() * 1000))])
    p.mkdir(parents=True, exist_ok=True)
    return p


def remove_tmp(p):
    """work_tmp で作った一時フォルダを消す。"""
    import shutil
    if p and Path(p).exists() and "nwfault" in Path(p).parts:
        shutil.rmtree(p, ignore_errors=True)


def cleanup_old_tmp(hours=24):
    """前回までに残った一時フォルダ (異常終了したときなど) を消す。"""
    import shutil
    import tempfile
    import time
    root = Path(tempfile.gettempdir()) / "nwfault"
    if not root.exists():
        return
    limit = time.time() - hours * 3600
    for d in root.iterdir():
        try:
            if d.stat().st_mtime < limit:
                shutil.rmtree(d, ignore_errors=True) if d.is_dir() else d.unlink()
        except OSError:
            pass


def unique(path: Path) -> Path:
    """同名があれば _2, _3 … を付ける。"""
    if not path.exists():
        return path
    n = 2
    while True:
        p = path.with_name(f"{path.stem}_{n}{path.suffix}")
        if not p.exists():
            return p
        n += 1


def check(template: str) -> list:
    errs = []
    for f in re.findall(r"\{(\w+)\}", template):
        if f not in FIELDS:
            errs.append(f"{{{f}}} は使えません (使える項目: {' '.join('{' + x + '}' for x in FIELDS)})")
    return errs
