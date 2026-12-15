"""NW障害試験 自動化ツール 起動スクリプト。

    python main.py          (またはダブルクリック / start.bat)

サーバーを起動してブラウザで画面を開きます。終了はこのウィンドウを閉じるか Ctrl+C。
すでに起動している場合は、ブラウザで画面を開くだけです。
"""
import os
import socket
import sys
import threading
import urllib.request
import webbrowser

HOST = "127.0.0.1"
PORTS = range(8080, 8100)

os.chdir(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def already_running():
    """このツールが既に動いているポートを探す。"""
    for port in PORTS:
        try:
            with urllib.request.urlopen(f"http://{HOST}:{port}/api/save-default", timeout=0.5) as r:
                if r.status == 200:
                    return port
        except Exception:
            continue
    return None


def free_port():
    for port in PORTS:
        with socket.socket() as s:
            try:
                s.bind((HOST, port))
                return port
            except OSError:
                continue
    raise SystemExit("空いているポートがありません (8080〜8099)")


REQUIRED = {"flask": "flask", "yaml": "pyyaml", "requests": "requests"}  # import名: pip名


def ensure_packages():
    """必要なパッケージが無ければ、確認してから pip でインストールする。"""
    import importlib.util
    import subprocess
    missing = [pip for mod, pip in REQUIRED.items() if importlib.util.find_spec(mod) is None]
    if not missing:
        return
    print("必要なパッケージが入っていません: " + ", ".join(missing))
    print(f"  使用中の Python: {sys.executable}")
    ans = input("今すぐインストールしますか? [Y/n] ").strip().lower()
    if ans not in ("", "y", "yes"):
        print("\n次のコマンドでインストールしてから、もう一度実行してください:")
        print(f'  "{sys.executable}" -m pip install ' + " ".join(missing))
        input("\nEnter で終了")
        sys.exit(1)
    cmd = [sys.executable, "-m", "pip", "install", *missing]
    print("> " + " ".join(cmd))
    if subprocess.call(cmd) != 0:
        print("\nインストールに失敗しました。社内ネットワークでプロキシが必要な場合は、次のように指定してください:")
        print(f'  "{sys.executable}" -m pip install --proxy http://プロキシ:ポート ' + " ".join(missing))
        input("\nEnter で終了")
        sys.exit(1)
    print("インストールしました。\n")


def main():
    ensure_packages()
    port = already_running()
    if port:
        url = f"http://{HOST}:{port}/"
        print(f"すでに起動しています。ブラウザで開きます: {url}")
        webbrowser.open(url)
        return
    from nwfault.app import app
    port = free_port()
    url = f"http://{HOST}:{port}/"
    print("=" * 60)
    print(" NW障害試験 自動化ツール")
    print(f" 画面: {url}")
    print(" 終了: このウィンドウを閉じるか Ctrl+C")
    print("=" * 60)
    threading.Timer(1.2, lambda: webbrowser.open(url)).start()
    import logging
    logging.getLogger("werkzeug").setLevel(logging.WARNING)  # アクセスログを抑える
    app.run(host=HOST, port=port, threaded=True, use_reloader=False)


if __name__ == "__main__":
    main()
