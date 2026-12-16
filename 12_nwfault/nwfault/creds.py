"""機器ごとの認証情報 (ユーザー名・パスワード・enable パスワード)。

Windows では DPAPI (CryptProtectData) で暗号化して credentials.dat に保存する。
暗号化したファイルは、保存した Windows ユーザーでしかこの PC 上で復号できない。
(Windows 以外は開発・テスト用に base64 で保存し、画面に注意を出す)

Tera Term には、マクロ実行時だけ環境変数 NWF_USER / NWF_PASS / NWF_ENABLE で渡す。
TTL ファイルやログにパスワードは書かない。
"""
import base64
import json
import os
import threading
from pathlib import Path

IS_WIN = os.name == "nt"
_lock = threading.Lock()
_path: Path | None = None


def init(base: Path):
    global _path
    _path = Path(base) / "credentials.dat"


# ------------------------------------------------------------------ DPAPI
if IS_WIN:
    import ctypes
    from ctypes import wintypes

    class _BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    _crypt32 = ctypes.windll.crypt32
    _kernel32 = ctypes.windll.kernel32

    def _protect(data: bytes) -> bytes:
        buf = ctypes.create_string_buffer(data, len(data))
        blob_in = _BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
        blob_out = _BLOB()
        if not _crypt32.CryptProtectData(ctypes.byref(blob_in), "nwfault", None, None, None, 0x1,
                                         ctypes.byref(blob_out)):
            raise OSError("CryptProtectData に失敗しました")
        try:
            return ctypes.string_at(blob_out.pbData, blob_out.cbData)
        finally:
            _kernel32.LocalFree(blob_out.pbData)

    def _unprotect(data: bytes) -> bytes:
        buf = ctypes.create_string_buffer(data, len(data))
        blob_in = _BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
        blob_out = _BLOB()
        if not _crypt32.CryptUnprotectData(ctypes.byref(blob_in), None, None, None, None, 0x1,
                                           ctypes.byref(blob_out)):
            raise OSError("CryptUnprotectData に失敗しました (別の Windows ユーザー・別PCで保存された可能性)")
        try:
            return ctypes.string_at(blob_out.pbData, blob_out.cbData)
        finally:
            _kernel32.LocalFree(blob_out.pbData)
else:
    def _protect(data: bytes) -> bytes:
        return data

    def _unprotect(data: bytes) -> bytes:
        return data


def _enc(s: str) -> str:
    return base64.b64encode(_protect(s.encode("utf-8"))).decode("ascii")


def _dec(s: str) -> str:
    return _unprotect(base64.b64decode(s)).decode("utf-8")


# ------------------------------------------------------------------ 保存・読込
def _load() -> dict:
    if not _path or not _path.exists():
        return {}
    try:
        return json.loads(_path.read_text(encoding="utf-8")).get("devices", {})
    except Exception:
        return {}


def _save(d: dict):
    _path.write_text(json.dumps({"format": "dpapi" if IS_WIN else "plain-base64", "devices": d},
                                ensure_ascii=False, indent=1), encoding="utf-8")


def status(name: str) -> dict:
    """画面表示用 (パスワードそのものは返さない)。"""
    c = _load().get(name, {})
    return {"username": c.get("username", ""), "has_password": bool(c.get("password")),
            "has_secret": bool(c.get("secret"))}


def set(name: str, username=None, password=None, secret=None, clear_password=False, clear_secret=False):
    with _lock:
        d = _load()
        c = d.setdefault(name, {})
        if username is not None:
            c["username"] = username
        if clear_password:
            c.pop("password", None)
        elif password:
            c["password"] = _enc(password)
        if clear_secret:
            c.pop("secret", None)
        elif secret:
            c["secret"] = _enc(secret)
        _save(d)


def copy(src: str, dst: str):
    with _lock:
        d = _load()
        if src in d:
            d[dst] = dict(d[src])
            _save(d)


def delete(name: str):
    with _lock:
        d = _load()
        d.pop(name, None)
        _save(d)


def get(name: str) -> dict:
    c = _load().get(name, {})
    out = {"username": c.get("username", "")}
    for k in ("password", "secret"):
        out[k] = _dec(c[k]) if c.get(k) else ""
    return out


def resolve(name: str, spec: dict) -> dict:
    """機器の認証情報。保存済みのものを優先し、なければ inventory の username / *_env を使う。"""
    c = get(name)
    user = c["username"] or spec.get("username") or os.environ.get(spec.get("username_env", ""), "")
    pw = c["password"] or spec.get("password") or os.environ.get(spec.get("password_env", ""), "")
    sec = c["secret"] or os.environ.get(spec.get("secret_env", ""), "")
    return {"username": user, "password": pw, "secret": sec}


def env_for(name: str, spec: dict) -> dict:
    """Tera Term マクロに渡す環境変数。"""
    c = resolve(name, spec)
    return {"NWF_USER": c["username"], "NWF_PASS": c["password"], "NWF_ENABLE": c["secret"]}


def secure() -> bool:
    return IS_WIN
