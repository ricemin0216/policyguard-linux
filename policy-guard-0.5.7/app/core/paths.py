import sys
from pathlib import Path


def project_root() -> Path:
    """项目根目录：兼容 PyInstaller 冻结环境（数据文件解包到 _MEIPASS）"""
    if getattr(sys, "frozen", False):
        return Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent))
    return Path(__file__).resolve().parent.parent.parent
