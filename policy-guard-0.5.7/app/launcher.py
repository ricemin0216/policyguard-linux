"""跨平台打包启动入口：双击可执行文件或命令行运行

用法:
    policy-guard                        # 默认 127.0.0.1:27080 起，占用则自动顺延，并打开浏览器
    policy-guard --port 9000            # 指定起始端口
    policy-guard --host 0.0.0.0         # 指定监听地址（Linux 服务器/容器场景配合 --no-browser）
    policy-guard --no-browser           # 不自动打开浏览器（无桌面环境的 Linux 推荐）
"""

import multiprocessing
import socket
import sys
import threading
import webbrowser

import uvicorn

from app.main import app

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 27080


def _find_free_port(start: int) -> int:
    for port in range(start, start + 20):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    return start


def _option(args: list[str], name: str, default: str) -> str:
    if name in args and args.index(name) + 1 < len(args):
        return args[args.index(name) + 1]
    return default


def _open_browser(url: str) -> None:
    try:
        webbrowser.open(url)
    except Exception:
        # 无桌面环境的 Linux 没有可用浏览器，访问地址已打印在终端。
        pass


def main() -> None:
    multiprocessing.freeze_support()
    args = sys.argv[1:]
    host = _option(args, "--host", DEFAULT_HOST)
    port = int(_option(args, "--port", str(DEFAULT_PORT)))
    if host == DEFAULT_HOST:
        port = _find_free_port(port)
    url = f"http://127.0.0.1:{port}" if host in ("0.0.0.0", "::") else f"http://{host}:{port}"

    if "--no-browser" not in args:
        threading.Timer(2.0, _open_browser, args=(f"{url}/",)).start()

    print("=" * 60)
    print("  临时防护策略生成工具")
    print(f"  服务地址: {url}")
    print("  按 Ctrl+C 停止服务")
    print("=" * 60)
    uvicorn.run(app, host=host, port=port, log_level="info")


if __name__ == "__main__":
    main()
