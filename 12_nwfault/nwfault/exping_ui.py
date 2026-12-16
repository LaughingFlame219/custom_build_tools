"""ExPing の画面を Win32 API で操作して、Ping 結果を保存する (Windows 専用・追加ライブラリ不要)。

ExPing の「中断」では -O の自動保存が行われないため、停止時は人が操作するのと同じ手順を自動で行う:
  1. メニュー「中断」
  2. メニュー「Ping結果の保存」
  3. 保存ダイアログのファイル名欄にパスを入れて「保存」
  4. ウィンドウを閉じる
ExPing は Delphi 製で標準のメニュー/コモンダイアログを使うため、WM_COMMAND と WM_SETTEXT で操作できる。

診断:  python -m nwfault.exping_ui <PID>   … ExPing のウィンドウとメニュー項目を一覧表示
"""
import os
import sys
import time
from pathlib import Path

IS_WIN = os.name == "nt"

if IS_WIN:
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    user32.SendMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    user32.SendMessageW.restype = ctypes.c_ssize_t
    user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    user32.GetMenu.restype = wintypes.HMENU
    user32.GetSubMenu.restype = wintypes.HMENU
    user32.GetSubMenu.argtypes = [wintypes.HMENU, ctypes.c_int]
    user32.GetMenuItemCount.argtypes = [wintypes.HMENU]
    user32.GetMenuItemID.argtypes = [wintypes.HMENU, ctypes.c_int]
    user32.GetMenuItemID.restype = wintypes.UINT
    user32.GetMenuStringW.argtypes = [wintypes.HMENU, wintypes.UINT, wintypes.LPWSTR, ctypes.c_int, wintypes.UINT]
    user32.GetMenuState.argtypes = [wintypes.HMENU, wintypes.UINT, wintypes.UINT]
    user32.GetMenuState.restype = wintypes.UINT
    for _f, _a, _r in [("GetClassNameW", [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int], ctypes.c_int),
                       ("GetWindowTextW", [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int], ctypes.c_int),
                       ("GetWindowTextLengthW", [wintypes.HWND], ctypes.c_int),
                       ("IsWindowVisible", [wintypes.HWND], wintypes.BOOL),
                       ("GetDlgCtrlID", [wintypes.HWND], ctypes.c_int),
                       ("GetMenu", [wintypes.HWND], wintypes.HMENU),
                       ("GetWindowThreadProcessId", [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)], wintypes.DWORD),
                       ("EnumWindows", [WNDENUMPROC, wintypes.LPARAM], wintypes.BOOL),
                       ("EnumChildWindows", [wintypes.HWND, WNDENUMPROC, wintypes.LPARAM], wintypes.BOOL)]:
        getattr(user32, _f).argtypes, getattr(user32, _f).restype = _a, _r

WM_COMMAND, WM_SETTEXT, WM_CLOSE, BM_CLICK = 0x0111, 0x000C, 0x0010, 0x00F5
MF_BYPOSITION, MF_BYCOMMAND, MF_GRAYED, MF_DISABLED = 0x400, 0x0, 0x1, 0x2

STOP_WORDS = ["中断"]
SAVE_WORDS = ["Ping結果の保存", "結果の保存"]
SAVE_EXCLUDE = ["統計", "Trace", "トレース", "対象"]


# ------------------------------------------------------------------ ウィンドウ
def _class(h):
    b = ctypes.create_unicode_buffer(256)
    user32.GetClassNameW(h, b, 256)
    return b.value


def _text(h):
    n = user32.GetWindowTextLengthW(h)
    b = ctypes.create_unicode_buffer(n + 1)
    user32.GetWindowTextW(h, b, n + 1)
    return b.value


def windows_of(pid):
    out = []

    def cb(h, _):
        p = wintypes.DWORD()
        user32.GetWindowThreadProcessId(h, ctypes.byref(p))
        if p.value == pid:
            out.append(h)
        return True

    user32.EnumWindows(WNDENUMPROC(cb), 0)
    return out


def children(h):
    out = []

    def cb(c, _):
        out.append(c)
        return True

    user32.EnumChildWindows(h, WNDENUMPROC(cb), 0)
    return out


def main_window(pid):
    """メニューを持つウィンドウ (= ExPing のメイン画面)。"""
    for h in windows_of(pid):
        if user32.GetMenu(h):
            return h
    return None


# ------------------------------------------------------------------ メニュー
def menu_items(hmenu, path=""):
    """[(表示名パス, コマンドID, 無効か), ...] を再帰的に返す。"""
    items = []
    n = user32.GetMenuItemCount(hmenu)
    for i in range(max(n, 0)):
        b = ctypes.create_unicode_buffer(256)
        user32.GetMenuStringW(hmenu, i, b, 256, MF_BYPOSITION)
        name = b.value.replace("&", "").split("\t")[0].strip()
        sub = user32.GetSubMenu(hmenu, i)
        if sub:
            items += menu_items(sub, f"{path}{name} > ")
        else:
            cid = user32.GetMenuItemID(hmenu, i)
            st = user32.GetMenuState(hmenu, i, MF_BYPOSITION)
            if name:
                items.append((path + name, cid, bool(st & (MF_GRAYED | MF_DISABLED))))
    return items


def _find(items, words, exclude=()):
    for w in words:
        for name, cid, dis in items:
            leaf = name.split(" > ")[-1].replace(" ", "")
            if w.replace(" ", "") in leaf and not any(x in leaf for x in exclude):
                return name, cid, dis
    return None


def describe(pid):
    lines = []
    for h in windows_of(pid):
        lines.append(f"window {h:#x} class={_class(h)} title={_text(h)!r} visible={bool(user32.IsWindowVisible(h))}")
        m = user32.GetMenu(h)
        if m:
            for name, cid, dis in menu_items(m):
                lines.append(f"   menu id={cid:<6} {'(無効) ' if dis else ''}{name}")
    return "\n".join(lines)


# ------------------------------------------------------------------ 保存ダイアログ
def _wait_dialog(pid, timeout=8, exclude=()):
    end = time.time() + timeout
    while time.time() < end:
        for h in windows_of(pid):
            if h not in exclude and _class(h) == "#32770" and user32.IsWindowVisible(h):
                return h
        time.sleep(0.1)
    return None


def _filename_edit(dlg):
    """ファイル名欄 (エクスプローラー形式: ID 1148 / 旧形式: ID 1152 の Edit、または ComboBox 内の Edit)。"""
    kids = children(dlg)
    for c in kids:
        if user32.GetDlgCtrlID(c) in (1148, 1152) and _class(c) == "Edit":
            return c
    for c in kids:
        if user32.GetDlgCtrlID(c) == 1148:  # ComboBoxEx32 / ComboBox
            for cc in children(c):
                if _class(cc) == "Edit":
                    return cc
    for c in kids:  # 最後の手段: 最初の表示中の Edit
        if _class(c) == "Edit" and user32.IsWindowVisible(c):
            return c
    return None


def _click_ok(dlg):
    for c in children(dlg):
        if user32.GetDlgCtrlID(c) == 1 and _class(c) == "Button":
            user32.PostMessageW(c, BM_CLICK, 0, 0)
            return True
    user32.PostMessageW(dlg, WM_COMMAND, 1, 0)
    return True


def _dismiss_popups(pid, main, known):
    """保存後に確認ダイアログ (上書き確認など) が出たら「はい/OK」を押す。"""
    for h in windows_of(pid):
        if h != main and h not in known and _class(h) == "#32770" and user32.IsWindowVisible(h):
            for c in children(h):
                if _class(c) == "Button" and user32.GetDlgCtrlID(c) in (1, 6):  # IDOK / IDYES
                    user32.PostMessageW(c, BM_CLICK, 0, 0)
                    break


# ------------------------------------------------------------------ 本体
def stop_and_save(pid: int, save_path: Path, log=None, timeout=15):
    """ExPing を中断して Ping 結果を save_path に保存する。成功なら (True, メッセージ)。"""
    say = log or (lambda *a, **k: None)
    if not IS_WIN:
        return _fake_save(pid, Path(save_path), timeout) if os.environ.get("NWFAULT_FAKE_UI") else \
            (False, "画面操作による保存は Windows でのみ使えます")
    save_path = Path(save_path)
    main = None
    end = time.time() + 5
    while time.time() < end and not main:
        main = main_window(pid)
        time.sleep(0.2)
    if not main:
        return False, "ExPing のメイン画面が見つかりません"
    hm = user32.GetMenu(main)
    items = menu_items(hm)
    stop = _find(items, STOP_WORDS)
    save = _find(items, SAVE_WORDS, SAVE_EXCLUDE)
    if not save:
        return False, "メニューに「Ping結果の保存」が見つかりません\n" + describe(pid)
    # 1. 中断 (実行中でなければ無効になっているのでスキップ)
    if stop and not stop[2]:
        user32.PostMessageW(main, WM_COMMAND, stop[1], 0)
    # 「Ping結果の保存」が押せるようになるまで待つ
    end = time.time() + timeout
    while time.time() < end:
        s = _find(menu_items(hm), SAVE_WORDS, SAVE_EXCLUDE)
        if s and not s[2]:
            break
        time.sleep(0.2)
    else:
        return False, "中断後も「Ping結果の保存」が有効になりません\n" + describe(pid)
    # 2. Ping結果の保存
    before = set(h for h in windows_of(pid) if _class(h) == "#32770")
    user32.PostMessageW(main, WM_COMMAND, save[1], 0)
    dlg = _wait_dialog(pid, 8, before)
    if not dlg:
        return False, "保存ダイアログが開きません\n" + describe(pid)
    # 3. ファイル名を入れて保存
    if save_path.exists():
        save_path.unlink()
    edit = _filename_edit(dlg)
    if not edit:
        return False, "保存ダイアログのファイル名欄が見つかりません"
    buf = ctypes.create_unicode_buffer(str(save_path))
    user32.SendMessageW(edit, WM_SETTEXT, 0, ctypes.cast(buf, ctypes.c_void_p).value)
    time.sleep(0.2)
    _click_ok(dlg)
    end = time.time() + timeout
    while time.time() < end:
        _dismiss_popups(pid, main, before | {dlg})
        if save_path.exists() and save_path.stat().st_size > 0:
            time.sleep(0.5)  # 書き込み完了待ち
            say(f"ExPing の画面から結果を保存しました: {save_path.name}", "debug")
            return True, "保存しました"
        time.sleep(0.2)
    return False, "保存ボタンを押しましたがファイルが作成されませんでした"


def _fake_save(pid, save_path, timeout):
    """テスト用 (Windows 以外): 代役 ExPing にシグナルで保存を依頼する。"""
    import signal
    req = Path(f"/tmp/nwf_fake_save_{pid}")
    req.write_text(str(save_path), encoding="utf-8")
    os.kill(pid, signal.SIGUSR1)
    end = time.time() + timeout
    while time.time() < end:
        if save_path.exists() and save_path.stat().st_size > 0:
            time.sleep(0.2)
            return True, "保存しました (テスト)"
        time.sleep(0.1)
    return False, "保存されませんでした (テスト)"


def close(pid, grace_s=5):
    """ウィンドウを閉じる。終了確認が出たら「はい/OK」を押す。"""
    if not IS_WIN:
        return
    main = main_window(pid)
    for h in windows_of(pid):
        user32.PostMessageW(h, WM_CLOSE, 0, 0)
    end = time.time() + grace_s
    while time.time() < end and windows_of(pid):
        _dismiss_popups(pid, main, set())
        time.sleep(0.3)


if __name__ == "__main__":
    if len(sys.argv) < 2 or not IS_WIN:
        print("使い方 (Windows): python -m nwfault.exping_ui <ExPing の PID>")
        sys.exit(1)
    print(describe(int(sys.argv[1])))
