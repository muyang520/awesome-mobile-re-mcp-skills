#!/usr/bin/env python3
"""MuScrcpy — Apple-style native-feeling multi-iPhone & multi-Android mirror control center.

Automatically follows macOS / Windows / Linux system Light & Dark appearance in real time.
Supports PySide6, PyQt6, and PyQt5.
Features:
- Clean Apple Settings-inspired single-page device card layout (zero clutter)
- Multi-iPhone (zero-iproxy native usbmuxd USB + Wi-Fi 60 FPS H.264 via `mu_ios_agent`) & Multi-Android (ADB USB + Wi-Fi scrcpy)
- 1-click grid-tiled multi-window launch, per-device `···` action menu (USB->Wi-Fi pairing, rename, engine choice, install, remove)
- Drag-and-drop `.ipa`/`.apk` installation

Author: 沐阳 (GitHub: muyang520 | Bilibili: 和沐阳学逆向与Ai | WeChat: Ays971124)

Usage:
  python3 mcp_servers/ios_re_mcp/mobile_scrcpy_gui.py
  python3 mcp_servers/ios_re_mcp/mobile_scrcpy_gui.py --check --json
"""

import argparse
import datetime
import json
import os
import platform
import shutil
import subprocess
import sys
import threading
import urllib.parse
import webbrowser

SCRIPT_DIR = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

# Prepend bundled scrcpy/adb/native tool dirs on ALL platforms so zero-dependency standalone builds find them automatically
_bundled_paths = [
    os.path.join(SCRIPT_DIR, "bundled_scrcpy"),
    os.path.join(SCRIPT_DIR, "bundled_bin"),
]
if platform.system() != "Windows":
    for _bd in _bundled_paths:
        if os.path.isdir(_bd):
            for _bn in ("scrcpy", "adb", "ios-scrcpy"):
                _bp = os.path.join(_bd, _bn)
                if os.path.isfile(_bp) and not os.access(_bp, os.X_OK):
                    try:
                        os.chmod(_bp, 0o755)
                    except OSError:
                        pass
_cur_path = os.environ.get("PATH", "").split(os.pathsep)
_add_paths = [p for p in _bundled_paths if os.path.isdir(p) and p not in _cur_path]
if platform.system() == "Darwin":
    _extra = [
        os.path.expanduser("~/.pyenv/shims"),
        os.path.expanduser("~/.local/bin"),
        os.path.expanduser("~/Library/Android/sdk/platform-tools"),
        "/opt/homebrew/bin",
        "/usr/local/bin",
        "/usr/bin",
        "/bin",
    ]
    _add_paths.extend([p for p in _extra if p not in _cur_path and p not in _add_paths])
if _add_paths:
    os.environ["PATH"] = os.pathsep.join(_add_paths + _cur_path)

import drivers  # noqa: E402
import fleet  # noqa: E402
import ios_scrcpy  # noqa: E402
import usbmux  # noqa: E402

ASSETS_DIR = os.path.join(SCRIPT_DIR, "assets")
APP_ICON_PNG = os.path.join(ASSETS_DIR, "app_icon.png")
APP_ICON_ICO = os.path.join(ASSETS_DIR, "AppIcon.ico")
APP_ICON_ICNS = os.path.join(ASSETS_DIR, "AppIcon.icns")

APP_NAME = "MuScrcpy"
APP_VERSION = "1.3.0"
AUTHOR_NAME = "沐阳"
AUTHOR_GITHUB_HANDLE = "muyang520"
AUTHOR_GITHUB_URL = "https://github.com/muyang520"
AUTHOR_REPO_URL = "https://github.com/muyang520/awesome-mobile-re-mcp-skills"
AUTHOR_BILIBILI_NAME = "和沐阳学逆向与Ai"
AUTHOR_BILIBILI_URL = "https://space.bilibili.com/439348342"
AUTHOR_WECHAT = "Ays971124"
PREFS_PATH = os.path.expanduser("~/.muscrcpy_prefs.json")


def load_gui_prefs(path=PREFS_PATH):
    if os.path.isfile(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                return data
        except (OSError, json.JSONDecodeError):
            pass
    return {}


def save_gui_prefs(prefs, path=PREFS_PATH):
    try:
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        tmp = path + f".tmp.{os.getpid()}"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(prefs, f, ensure_ascii=False, indent=2)
        os.replace(tmp, path)
    except OSError:
        pass


def check_platform_environment(sys_name=None, probes=None):
    """Inspect current OS (Windows / macOS / Linux) dependencies for first-run setup guidance."""
    os_name = sys_name or platform.system()
    if probes is None:
        sc_st = ios_scrcpy.probe_scrcpy_status()
        probes = {
            "adb": bool(shutil.which("adb")),
            "scrcpy": bool(sc_st.get("available")),
            "scrcpy_bundled": bool(sc_st.get("bundled")),
            "scrcpy_glibc_mismatch": bool(sc_st.get("glibc_mismatch")),
            "scrcpy_error": str(sc_st.get("error") or ""),
            "usbmux": bool(usbmux.is_usbmux_available()),
            "native_ios": bool(ios_scrcpy.find_native_binary()),
            "mac_ios_app": bool(os.path.isfile(ios_scrcpy.BIN_PATH) or shutil.which("clang")),
            "frozen": bool(getattr(sys, "frozen", False)),
        }

    items = []
    if os_name == "Windows":
        platform_label = "Windows"
        if probes.get("scrcpy") and probes.get("adb"):
            items.append({
                "id": "android_scrcpy",
                "name": "Android 投屏引擎 (scrcpy + adb)",
                "status": "ok",
                "status_text": "已内置就绪" if probes.get("scrcpy_bundled") else "已就绪",
                "detail": "支持 Android USB 与 Wi-Fi 60FPS 投屏，开箱即用。",
                "copy_cmd": "",
                "open_url": "",
                "action_label": "",
            })
        else:
            items.append({
                "id": "android_scrcpy",
                "name": "Android 投屏引擎 (scrcpy + adb)",
                "status": "missing",
                "status_text": "需安装",
                "detail": "未检测到 scrcpy 或 adb；源码运行请安装 scrcpy，或直接使用独立打包版 MuScrcpy.exe。",
                "copy_cmd": "winget install Genymobile.scrcpy",
                "open_url": "https://github.com/Genymobile/scrcpy/releases",
                "action_label": "复制安装命令",
            })

        if probes.get("native_ios"):
            items.append({
                "id": "ios_engine",
                "name": "iOS 60FPS 投屏引擎 (ios-scrcpy.exe)",
                "status": "ok",
                "status_text": "已内置就绪",
                "detail": "已内置原生 SDL2 + FFmpeg 硬件加速渲染引擎，支持无线/USB 投屏。",
                "copy_cmd": "",
                "open_url": "",
                "action_label": "",
            })
        else:
            items.append({
                "id": "ios_engine",
                "name": "iOS 60FPS 投屏引擎 (ios-scrcpy.exe)",
                "status": "missing",
                "status_text": "未编译",
                "detail": "未找到 ios-scrcpy.exe（源码运行需编译 ios_scrcpy_native，建议直接运行独立版 MuScrcpy.exe）。",
                "copy_cmd": "",
                "open_url": AUTHOR_REPO_URL,
                "action_label": "查看仓库说明",
            })

        if probes.get("usbmux"):
            items.append({
                "id": "win_usbmux",
                "name": "iPhone USB 驱动服务 (Apple usbmuxd)",
                "status": "ok",
                "status_text": "服务已运行",
                "detail": "支持 iPhone 插线 USB 直连与一键转为无线连接。",
                "copy_cmd": "",
                "open_url": "",
                "action_label": "",
            })
        else:
            items.append({
                "id": "win_usbmux",
                "name": "iPhone USB 驱动服务 (Apple 设备 / iTunes)",
                "status": "optional",
                "status_text": "USB连iPhone需装",
                "detail": "未检测到 Apple usbmuxd 服务。仅用 Wi-Fi 连 iPhone 或只投安卓可忽略；若需 USB 插线连 iPhone，请安装微软商店「Apple 设备」或 iTunes。",
                "copy_cmd": "winget install Apple.iTunes",
                "open_url": "https://apps.microsoft.com/detail/9np83lwlpz9k",
                "action_label": "微软商店下载",
            })

        mobile_tips = [
            "iPhone：需已越狱并安装对应架构的 mu_ios_agent .deb 后 Respring；新版免 Token 插件可直接填局域网 IP 连接。",
            "Android：在手机「设置 → 开发者选项」打开「USB 调试」（小米/红米需同时开启「USB 调试（安全设置）」以允许鼠标点击）。",
        ]

    elif os_name == "Darwin":
        platform_label = "macOS"
        if probes.get("mac_ios_app"):
            items.append({
                "id": "mac_ios_engine",
                "name": "iOS 原生 60FPS 投屏 (IosScrcpy.app + usbmuxd)",
                "status": "ok",
                "status_text": "已内置就绪",
                "detail": "macOS 系统自带 usbmuxd，已内置 CoreMediaIO 硬件投屏，USB 与 Wi-Fi 开箱即用。",
                "copy_cmd": "",
                "open_url": "",
                "action_label": "",
            })
        else:
            items.append({
                "id": "mac_ios_engine",
                "name": "iOS 原生投屏编译工具 (Xcode CLT)",
                "status": "missing",
                "status_text": "需安装",
                "detail": "源码运行未检测到 clang，请安装 Xcode Command Line Tools，或直接运行独立打包版 MuScrcpy.app。",
                "copy_cmd": "xcode-select --install",
                "open_url": "",
                "action_label": "复制安装命令",
            })

        if probes.get("scrcpy") and probes.get("adb"):
            items.append({
                "id": "mac_android_scrcpy",
                "name": "Android 投屏引擎 (scrcpy + adb)",
                "status": "ok",
                "status_text": "已就绪",
                "detail": "支持 Android USB 与 Wi-Fi 60FPS 投屏。",
                "copy_cmd": "",
                "open_url": "",
                "action_label": "",
            })
        else:
            items.append({
                "id": "mac_android_scrcpy",
                "name": "Android 投屏引擎 (scrcpy + adb)",
                "status": "optional",
                "status_text": "投安卓需安装",
                "detail": "macOS 独立包未内置 Android 工具链；仅投屏 iPhone 可忽略，如需投屏 Android 请先用 Homebrew 安装：",
                "copy_cmd": "brew install scrcpy android-platform-tools",
                "open_url": "https://brew.sh",
                "action_label": "复制安装命令",
            })

        mobile_tips = [
            "macOS 首次启动自签名 App 若系统拦截，可在终端运行：xattr -cr /Applications/MuScrcpy.app",
            "iPhone：越狱机安装 mu_ios_agent .deb 并 Respring 后支持鼠标触控、打字与 Wi-Fi；未装插件也可 USB 仅观看。",
            "Android：开启手机「USB 调试」，装好 scrcpy + adb 后点右上角「刷新」即可识别。",
        ]

    else:
        platform_label = "Linux"
        if probes.get("native_ios"):
            items.append({
                "id": "linux_ios_engine",
                "name": "iOS 60FPS 投屏引擎 (ios-scrcpy)",
                "status": "ok",
                "status_text": "已内置就绪",
                "detail": "已内置便携版 SDL2 + FFmpeg，兼容 Ubuntu 20.04 / 22.04 / 24.04。",
                "copy_cmd": "",
                "open_url": "",
                "action_label": "",
            })
        else:
            items.append({
                "id": "linux_ios_engine",
                "name": "iOS 60FPS 投屏编译依赖 (SDL2 + FFmpeg)",
                "status": "missing",
                "status_text": "需安装",
                "detail": "源码运行未检测到已编译的 ios-scrcpy，请安装编译依赖后重试，或使用独立版 MuScrcpy。",
                "copy_cmd": "sudo apt install -y build-essential cmake pkg-config libsdl2-dev libavcodec-dev libavutil-dev",
                "open_url": "",
                "action_label": "复制安装命令",
            })

        if probes.get("scrcpy") and probes.get("adb"):
            items.append({
                "id": "linux_android_scrcpy",
                "name": "Android 投屏引擎 (scrcpy + adb)",
                "status": "ok",
                "status_text": "已内置就绪" if probes.get("scrcpy_bundled") else "已就绪 (系统版)",
                "detail": "支持 Android USB 与 Wi-Fi 60FPS 投屏。",
                "copy_cmd": "",
                "open_url": "",
                "action_label": "",
            })
        elif probes.get("scrcpy_glibc_mismatch"):
            items.append({
                "id": "linux_android_scrcpy",
                "name": "Android 投屏引擎 (系统版 scrcpy)",
                "status": "missing",
                "status_text": "旧系统需装",
                "detail": "当前系统 glibc 低于 2.35（如 Ubuntu 20.04），内置官方 scrcpy 无法运行；安装系统版后软件会自动切换使用：",
                "copy_cmd": "sudo apt install -y scrcpy",
                "open_url": "",
                "action_label": "复制安装命令",
            })
        else:
            items.append({
                "id": "linux_android_scrcpy",
                "name": "Android 投屏引擎 (scrcpy + adb)",
                "status": "missing",
                "status_text": "需安装",
                "detail": "未检测到可用的 scrcpy 或 adb，请安装后点「重新检测」：",
                "copy_cmd": "sudo apt install -y scrcpy adb",
                "open_url": "",
                "action_label": "复制安装命令",
            })

        if probes.get("usbmux"):
            items.append({
                "id": "linux_usbmux",
                "name": "iPhone USB 连接服务 (usbmuxd)",
                "status": "ok",
                "status_text": "服务已运行",
                "detail": "支持 iPhone USB 直连与无线配对。",
                "copy_cmd": "",
                "open_url": "",
                "action_label": "",
            })
        else:
            items.append({
                "id": "linux_usbmux",
                "name": "iPhone USB 连接服务 (usbmuxd)",
                "status": "optional",
                "status_text": "USB连iPhone需装",
                "detail": "未检测到 /var/run/usbmuxd。仅用 Wi-Fi 连 iPhone 或只投安卓可忽略；插线连 iPhone 请安装 usbmuxd：",
                "copy_cmd": "sudo apt install -y usbmuxd",
                "open_url": "",
                "action_label": "复制安装命令",
            })

        mobile_tips = [
            "若精简桌面首次启动报 Qt xcb-cursor 缺失，补装一次：sudo apt install -y libxcb-cursor0",
            "若 USB 插安卓提示无权限，可安装 udev 规则：sudo apt install -y android-sdk-platform-tools-common",
            "iPhone 越狱机安装 mu_ios_agent .deb 并 Respring 后，直接填局域网 IP 即可无线连接。",
        ]

    missing_cnt = sum(1 for it in items if it["status"] == "missing")
    optional_cnt = sum(1 for it in items if it["status"] == "optional")
    return {
        "platform": os_name,
        "platform_label": platform_label,
        "all_ok": (missing_cnt == 0 and optional_cnt == 0),
        "missing_count": missing_cnt,
        "optional_count": optional_cnt,
        "items": items,
        "mobile_tips": mobile_tips,
    }


def _import_qt():
    """Import PySide6, PyQt6, or PyQt5 with a tiny compatibility layer."""
    for name in ("PySide6", "PyQt6", "PyQt5"):
        try:
            if name == "PySide6":
                from PySide6 import QtCore, QtGui, QtWidgets
                sig = QtCore.Signal
            elif name == "PyQt6":
                from PyQt6 import QtCore, QtGui, QtWidgets
                sig = QtCore.pyqtSignal
            else:
                from PyQt5 import QtCore, QtGui, QtWidgets
                sig = QtCore.pyqtSignal
            return name, QtCore, QtGui, QtWidgets, sig
        except ImportError:
            continue
    return None, None, None, None, None


QT_BINDING, QtCore, QtGui, QtWidgets, QtSignal = _import_qt()


def _qt_enum(cls, group_name, member_name):
    grp = getattr(cls, group_name, None)
    if grp is not None and hasattr(grp, member_name):
        return getattr(grp, member_name)
    return getattr(cls, member_name)


def detect_system_dark_mode(app=None):
    """Detect current OS appearance (macOS / Windows / Linux) so the UI follows system theme."""
    sys_name = platform.system()
    if sys_name == "Darwin":
        try:
            res = subprocess.run(
                ["defaults", "read", "-g", "AppleInterfaceStyle"],
                capture_output=True,
                text=True,
                timeout=1.5,
            )
            return res.returncode == 0 and "dark" in res.stdout.strip().lower()
        except Exception:
            pass
    elif sys_name == "Windows":
        try:
            import winreg  # type: ignore

            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
            ) as k:
                val, _ = winreg.QueryValueEx(k, "AppsUseLightTheme")
                return int(val) == 0
        except Exception:
            pass
    if app is not None and QtGui is not None:
        try:
            role = _qt_enum(QtGui.QPalette, "ColorRole", "Window")
            return app.palette().color(role).lightness() < 128
        except Exception:
            pass
    return False


def build_apple_stylesheet(dark=False):
    """Generate authentic macOS Sonoma/Sequoia HIG stylesheet for Light or Dark mode."""
    if dark:
        p = {
            "bg": "#1C1C1E",
            "card": "#2C2C2E",
            "card_border": "#3A3A3C",
            "card_hover": "#323236",
            "seg_track": "#2C2C2E",
            "seg_active": "#48484A",
            "seg_active_border": "#636366",
            "text": "#F5F5F7",
            "text_sec": "#98989D",
            "text_ter": "#6E6E73",
            "accent": "#0A84FF",
            "accent_hover": "#0071E3",
            "accent_pressed": "#005BBF",
            "btn_bg": "#3A3A3C",
            "btn_border": "#48484A",
            "btn_hover": "#48484A",
            "btn_pressed": "#2C2C2E",
            "danger_text": "#FF453A",
            "danger_border": "#5E2B2A",
            "danger_hover": "#452424",
            "input_bg": "#1C1C1E",
            "input_border": "#48484A",
            "log_bg": "#141416",
            "ios_pill_bg": "rgba(10, 132, 255, 0.18)",
            "ios_pill_fg": "#64D2FF",
            "and_pill_bg": "rgba(48, 209, 88, 0.18)",
            "and_pill_fg": "#30D158",
            "online_fg": "#30D158",
            "offline_fg": "#8E8E93",
            "divider": "#38383A",
            "popup_bg": "#2C2C2E",
        }
    else:
        p = {
            "bg": "#F5F5F7",
            "card": "#FFFFFF",
            "card_border": "#E5E5EA",
            "card_hover": "#FAFAFC",
            "seg_track": "#E5E5EA",
            "seg_active": "#FFFFFF",
            "seg_active_border": "#D1D1D6",
            "text": "#1D1D1F",
            "text_sec": "#6E6E73",
            "text_ter": "#8E8E93",
            "accent": "#007AFF",
            "accent_hover": "#0066D6",
            "accent_pressed": "#0055B3",
            "btn_bg": "#FFFFFF",
            "btn_border": "#D1D1D6",
            "btn_hover": "#F2F2F7",
            "btn_pressed": "#E5E5EA",
            "danger_text": "#D70015",
            "danger_border": "#F2C6C2",
            "danger_hover": "#FFF2F2",
            "input_bg": "#FFFFFF",
            "input_border": "#D1D1D6",
            "log_bg": "#FAFAFC",
            "ios_pill_bg": "rgba(0, 122, 255, 0.12)",
            "ios_pill_fg": "#007AFF",
            "and_pill_bg": "rgba(52, 199, 89, 0.14)",
            "and_pill_fg": "#248A3D",
            "online_fg": "#248A3D",
            "offline_fg": "#8E8E93",
            "divider": "#E5E5EA",
            "popup_bg": "#FFFFFF",
        }

    qss = f"""
    QMainWindow, QDialog, QWidget {{
        background-color: {p['bg']};
        color: {p['text']};
        font-family: "PingFang SC", "Helvetica Neue", "Microsoft YaHei", "Segoe UI", sans-serif;
        font-size: 13px;
    }}
    QLabel {{
        background: transparent;
        color: {p['text']};
    }}
    QLabel#SecLabel {{
        color: {p['text_sec']};
        font-size: 12px;
    }}
    QLabel#HintLabel {{
        color: {p['text_ter']};
        font-size: 11px;
    }}
    QLabel#CardTitle {{
        color: {p['text']};
        font-size: 13px;
        font-weight: 600;
    }}
    QLabel#DevTitle {{
        color: {p['text']};
        font-size: 13.5px;
        font-weight: 600;
    }}
    QLabel#DevSub {{
        color: {p['text_sec']};
        font-size: 11.5px;
    }}
    QLabel#IosBadge {{
        background-color: {p['ios_pill_bg']};
        color: {p['ios_pill_fg']};
        border-radius: 6px;
        padding: 3px 8px;
        font-size: 11px;
        font-weight: 600;
    }}
    QLabel#AndroidBadge {{
        background-color: {p['and_pill_bg']};
        color: {p['and_pill_fg']};
        border-radius: 6px;
        padding: 3px 8px;
        font-size: 11px;
        font-weight: 600;
    }}
    QLabel#GitHubBadge {{
        background-color: rgba(142, 142, 147, 0.20);
        color: {p['text']};
        border-radius: 6px;
        padding: 3px 8px;
        font-size: 11px;
        font-weight: 600;
    }}
    QLabel#BiliBadge {{
        background-color: rgba(251, 114, 153, 0.14);
        color: #FB7299;
        border-radius: 6px;
        padding: 3px 8px;
        font-size: 11px;
        font-weight: 600;
    }}
    QLabel#WeChatBadge {{
        background-color: rgba(7, 193, 96, 0.14);
        color: #07C160;
        border-radius: 6px;
        padding: 3px 8px;
        font-size: 11px;
        font-weight: 600;
    }}
    QLabel#HeaderTitle {{
        color: {p['text']};
        font-size: 16px;
        font-weight: 700;
    }}
    QLabel#AboutTitle {{
        color: {p['text']};
        font-size: 18px;
        font-weight: 700;
    }}
    QFrame#Divider {{
        background-color: {p['divider']};
        border: none;
        max-height: 1px;
        min-height: 1px;
    }}
    QPushButton#AvatarBtn {{
        background-color: transparent;
        border: none;
        border-radius: 8px;
        padding: 0px;
    }}
    QPushButton#AvatarBtn:hover {{
        background-color: {p['btn_hover']};
    }}
    QLabel#OnlineLabel {{
        color: {p['online_fg']};
        font-size: 12px;
        font-weight: 500;
    }}
    QLabel#WarnLabel {{
        color: #D97706;
        font-size: 12px;
        font-weight: 500;
    }}
    QLabel#OfflineLabel {{
        color: {p['offline_fg']};
        font-size: 12px;
    }}
    QLabel#EnvOkBadge {{
        background-color: {p['and_pill_bg']};
        color: {p['and_pill_fg']};
        border-radius: 6px;
        padding: 3px 8px;
        font-size: 11px;
        font-weight: 600;
    }}
    QLabel#EnvWarnBadge {{
        background-color: rgba(217, 119, 6, 0.16);
        color: #D97706;
        border-radius: 6px;
        padding: 3px 8px;
        font-size: 11px;
        font-weight: 600;
    }}
    QLabel#EnvErrBadge {{
        background-color: rgba(255, 59, 48, 0.14);
        color: {p['danger_text']};
        border-radius: 6px;
        padding: 3px 8px;
        font-size: 11px;
        font-weight: 600;
    }}
    QLabel#CmdPreview {{
        background-color: {p['seg_track']};
        color: {p['text']};
        border: 1px solid {p['card_border']};
        border-radius: 6px;
        padding: 4px 8px;
        font-family: "SF Mono", "Cascadia Code", "Consolas", monospace;
        font-size: 11.5px;
    }}
    QLabel#StatusCapsule {{
        background-color: {p['card']};
        color: {p['text_sec']};
        border: 1px solid {p['card_border']};
        border-radius: 12px;
        padding: 4px 11px;
        font-size: 12px;
    }}
    QFrame#Card {{
        background-color: {p['card']};
        border: 1px solid {p['card_border']};
        border-radius: 12px;
    }}
    QFrame#DeviceRowCard {{
        background-color: {p['card']};
        border: 1px solid {p['card_border']};
        border-radius: 12px;
    }}
    QFrame#DeviceRowCard:hover {{
        background-color: {p['card_hover']};
    }}
    QPushButton {{
        background-color: {p['btn_bg']};
        color: {p['text']};
        border: 1px solid {p['btn_border']};
        border-radius: 7px;
        padding: 5px 12px;
        font-size: 12.5px;
        font-weight: 500;
    }}
    QPushButton:hover {{
        background-color: {p['btn_hover']};
    }}
    QPushButton:pressed {{
        background-color: {p['btn_pressed']};
    }}
    QPushButton:disabled {{
        color: {p['text_ter']};
        opacity: 0.6;
    }}
    QPushButton#PrimaryBtn {{
        background-color: {p['accent']};
        color: #FFFFFF;
        border: 1px solid {p['accent']};
        font-weight: 600;
    }}
    QPushButton#PrimaryBtn:hover {{
        background-color: {p['accent_hover']};
        border-color: {p['accent_hover']};
    }}
    QPushButton#PrimaryBtn:pressed {{
        background-color: {p['accent_pressed']};
    }}
    QPushButton#PrimaryBtn:disabled {{
        background-color: {p['btn_bg']};
        color: {p['text_ter']};
        border-color: {p['btn_border']};
    }}
    QPushButton#DangerBtn {{
        background-color: {p['btn_bg']};
        color: {p['danger_text']};
        border: 1px solid {p['danger_border']};
        font-weight: 500;
    }}
    QPushButton#DangerBtn:hover {{
        background-color: {p['danger_hover']};
    }}
    QPushButton#IconBtn {{
        background-color: {p['btn_bg']};
        color: {p['text']};
        border: 1px solid {p['btn_border']};
        border-radius: 7px;
        padding: 4px 10px;
        font-size: 14px;
        font-weight: 600;
    }}
    QPushButton#IconBtn:hover {{
        background-color: {p['btn_hover']};
    }}
    QPushButton#RemarkTag {{
        background-color: {p['ios_pill_bg']};
        color: {p['accent']};
        border: none;
        border-radius: 5px;
        padding: 2px 8px;
        font-size: 11px;
        font-weight: 500;
    }}
    QPushButton#RemarkTag:hover {{
        background-color: {p['btn_hover']};
    }}
    QPushButton#RemarkAdd {{
        background-color: transparent;
        color: {p['text_ter']};
        border: 1px dashed {p['btn_border']};
        border-radius: 5px;
        padding: 1px 7px;
        font-size: 11px;
        font-weight: 400;
    }}
    QPushButton#RemarkAdd:hover {{
        color: {p['accent']};
        border-color: {p['accent']};
    }}
    QLineEdit {{
        background-color: {p['input_bg']};
        color: {p['text']};
        border: 1px solid {p['input_border']};
        border-radius: 7px;
        padding: 6px 10px;
        font-size: 12.5px;
    }}
    QLineEdit:focus {{
        border: 1.5px solid {p['accent']};
    }}
    QComboBox {{
        background-color: {p['btn_bg']};
        color: {p['text']};
        border: 1px solid {p['btn_border']};
        border-radius: 7px;
        padding: 5px 24px 5px 10px;
        font-size: 12.5px;
    }}
    QComboBox:hover {{
        background-color: {p['btn_hover']};
    }}
    QComboBox::drop-down {{
        subcontrol-origin: padding;
        subcontrol-position: top right;
        width: 22px;
        border: none;
    }}
    QComboBox::down-arrow {{
        width: 0px;
        height: 0px;
        border-left: 4px solid transparent;
        border-right: 4px solid transparent;
        border-top: 5px solid {p['text_sec']};
        margin-right: 6px;
    }}
    QComboBox QAbstractItemView {{
        background-color: {p['popup_bg']};
        color: {p['text']};
        border: 1px solid {p['card_border']};
        border-radius: 8px;
        selection-background-color: {p['accent']};
        selection-color: #FFFFFF;
        padding: 4px;
        outline: none;
    }}
    QCheckBox {{
        background: transparent;
        color: {p['text']};
        spacing: 7px;
        font-size: 12.5px;
    }}
    QCheckBox::indicator {{
        width: 16px;
        height: 16px;
        border-radius: 4px;
        border: 1.5px solid {p['btn_border']};
        background-color: {p['input_bg']};
    }}
    QCheckBox::indicator:hover {{
        border-color: {p['accent']};
    }}
    QCheckBox::indicator:checked {{
        background-color: {p['accent']};
        border: 1.5px solid {p['accent']};
    }}
    QScrollArea {{
        background: transparent;
        border: none;
    }}
    QScrollArea > QWidget > QWidget {{
        background: transparent;
    }}
    QMenu {{
        background-color: {p['popup_bg']};
        color: {p['text']};
        border: 1px solid {p['card_border']};
        border-radius: 8px;
        padding: 4px;
    }}
    QMenu::item {{
        padding: 6px 16px;
        border-radius: 5px;
    }}
    QMenu::item:selected {{
        background-color: {p['accent']};
        color: #FFFFFF;
    }}
    QMenu::separator {{
        height: 1px;
        background: {p['divider']};
        margin: 4px 8px;
    }}
    """
    return qss


if QT_BINDING is not None:

    class _TaskBridge(QtCore.QObject):
        done = QtSignal(str, object)
        log = QtSignal(str)


    class AboutDialog(QtWidgets.QDialog):
        """Apple-style About dialog for MuScrcpy with clickable author & community links."""

        def __init__(self, parent=None):
            super().__init__(parent)
            self.setWindowTitle(f"关于 {APP_NAME}")
            self.setFixedWidth(464)

            lay = QtWidgets.QVBoxLayout(self)
            lay.setContentsMargins(22, 20, 22, 18)
            lay.setSpacing(14)

            # Top hero: Avatar icon + Title + Version + Tagline
            hero = QtWidgets.QHBoxLayout()
            hero.setSpacing(14)
            if os.path.isfile(APP_ICON_PNG):
                ico = QtWidgets.QLabel()
                pix = QtGui.QPixmap(APP_ICON_PNG).scaled(
                    72,
                    72,
                    _qt_enum(QtCore.Qt, "AspectRatioMode", "KeepAspectRatio"),
                    _qt_enum(QtCore.Qt, "TransformationMode", "SmoothTransformation"),
                )
                ico.setPixmap(pix)
                ico.setFixedSize(72, 72)
                hero.addWidget(ico)

            hero_txt = QtWidgets.QVBoxLayout()
            hero_txt.setSpacing(3)
            title_row = QtWidgets.QHBoxLayout()
            title_row.setSpacing(8)
            lbl_t = QtWidgets.QLabel(APP_NAME)
            lbl_t.setObjectName("AboutTitle")
            title_row.addWidget(lbl_t)
            lbl_v = QtWidgets.QLabel(f"v{APP_VERSION}")
            lbl_v.setObjectName("IosBadge")
            title_row.addWidget(lbl_v)
            title_row.addStretch(1)
            hero_txt.addLayout(title_row)

            lbl_sub = QtWidgets.QLabel("iOS & Android 60FPS 高清投屏控制台")
            lbl_sub.setObjectName("DevSub")
            lbl_sub.setWordWrap(True)
            hero_txt.addWidget(lbl_sub)

            lbl_ag = QtWidgets.QLabel(f"作者：{AUTHOR_NAME}  ·  配套越狱插件：mu_ios_agent v{APP_VERSION}")
            lbl_ag.setObjectName("HintLabel")
            hero_txt.addWidget(lbl_ag)
            hero.addLayout(hero_txt, 1)
            lay.addLayout(hero)

            # Grouped Apple Card with GitHub, Bilibili, WeChat
            card = QtWidgets.QFrame()
            card.setObjectName("Card")
            cl = QtWidgets.QVBoxLayout(card)
            cl.setContentsMargins(14, 10, 14, 10)
            cl.setSpacing(10)

            def _make_info_row(badge_text, badge_obj, primary_text, sub_text, btn_text, on_click):
                r = QtWidgets.QHBoxLayout()
                r.setSpacing(10)
                b = QtWidgets.QLabel(badge_text)
                b.setObjectName(badge_obj)
                b.setAlignment(_qt_enum(QtCore.Qt, "AlignmentFlag", "AlignCenter"))
                b.setFixedWidth(68)
                r.addWidget(b)

                col = QtWidgets.QVBoxLayout()
                col.setSpacing(1)
                t1 = QtWidgets.QLabel(primary_text)
                t1.setObjectName("CardTitle")
                t1.setTextInteractionFlags(_qt_enum(QtCore.Qt, "TextInteractionFlag", "TextSelectableByMouse"))
                t2 = QtWidgets.QLabel(sub_text)
                t2.setObjectName("HintLabel")
                col.addWidget(t1)
                col.addWidget(t2)
                r.addLayout(col, 1)

                btn = QtWidgets.QPushButton(btn_text)
                btn.setMinimumWidth(82)
                btn.clicked.connect(lambda _=False: on_click(btn))
                r.addWidget(btn)
                return r

            def _add_divider():
                div = QtWidgets.QFrame()
                div.setObjectName("Divider")
                cl.addWidget(div)

            def _open_url(url):
                try:
                    if not QtGui.QDesktopServices.openUrl(QtCore.QUrl(url)):
                        webbrowser.open(url)
                except Exception:
                    webbrowser.open(url)

            def _copy_wechat(btn):
                cb = QtWidgets.QApplication.clipboard()
                if cb is not None:
                    cb.setText(AUTHOR_WECHAT)
                btn.setText("✓ 已复制")
                QtCore.QTimer.singleShot(1800, lambda: btn.setText("复制微信号"))

            cl.addLayout(
                _make_info_row(
                    "GitHub",
                    "GitHubBadge",
                    AUTHOR_GITHUB_HANDLE,
                    "github.com/muyang520",
                    "访问主页",
                    lambda _b: _open_url(AUTHOR_GITHUB_URL),
                )
            )
            _add_divider()
            cl.addLayout(
                _make_info_row(
                    "哔哩哔哩",
                    "BiliBadge",
                    AUTHOR_BILIBILI_NAME,
                    "space.bilibili.com/439348342",
                    "打开空间",
                    lambda _b: _open_url(AUTHOR_BILIBILI_URL),
                )
            )
            _add_divider()
            cl.addLayout(
                _make_info_row(
                    "微信",
                    "WeChatBadge",
                    AUTHOR_WECHAT,
                    "逆向与 AI 交流联系",
                    "复制微信号",
                    _copy_wechat,
                )
            )
            lay.addWidget(card)

            # Bottom row: Repo link + Close
            foot = QtWidgets.QHBoxLayout()
            btn_repo = QtWidgets.QPushButton("打开开源仓库")
            btn_repo.clicked.connect(lambda _=False: _open_url(AUTHOR_REPO_URL))
            foot.addWidget(btn_repo)
            foot.addStretch(1)
            btn_close = QtWidgets.QPushButton("完成")
            btn_close.setObjectName("PrimaryBtn")
            btn_close.setMinimumWidth(76)
            btn_close.clicked.connect(self.accept)
            foot.addWidget(btn_close)
            lay.addLayout(foot)


    class EnvCheckDialog(QtWidgets.QDialog):
        """First-run & on-demand platform dependency checker (Windows / macOS / Linux)."""

        def __init__(self, report, parent=None, is_first_run=False, save_prefs=True):
            super().__init__(parent)
            self._report = report
            self._is_first_run = is_first_run
            self._save_prefs = save_prefs
            self.setWindowTitle(f"运行环境检查 · {report.get('platform_label', platform.system())}")
            self.setMinimumWidth(520)
            self.setMaximumWidth(580)

            self._root_lay = QtWidgets.QVBoxLayout(self)
            self._root_lay.setContentsMargins(20, 18, 20, 16)
            self._root_lay.setSpacing(12)

            # Header
            hdr = QtWidgets.QHBoxLayout()
            hdr.setSpacing(10)
            self._lbl_title = QtWidgets.QLabel()
            self._lbl_title.setObjectName("HeaderTitle")
            hdr.addWidget(self._lbl_title)
            self._lbl_summary = QtWidgets.QLabel()
            hdr.addWidget(self._lbl_summary)
            hdr.addStretch(1)
            self._root_lay.addLayout(hdr)

            self._lbl_sub = QtWidgets.QLabel()
            self._lbl_sub.setObjectName("SecLabel")
            self._lbl_sub.setWordWrap(True)
            self._root_lay.addWidget(self._lbl_sub)

            # Dynamic checklist card
            self._card = QtWidgets.QFrame()
            self._card.setObjectName("Card")
            self._card_lay = QtWidgets.QVBoxLayout(self._card)
            self._card_lay.setContentsMargins(14, 12, 14, 12)
            self._card_lay.setSpacing(10)
            self._root_lay.addWidget(self._card)

            # Mobile device quick tips card
            tips_card = QtWidgets.QFrame()
            tips_card.setObjectName("Card")
            self._tips_lay = QtWidgets.QVBoxLayout(tips_card)
            self._tips_lay.setContentsMargins(14, 10, 14, 10)
            self._tips_lay.setSpacing(5)
            self._root_lay.addWidget(tips_card)

            # Footer
            foot = QtWidgets.QHBoxLayout()
            foot.setSpacing(8)
            prefs = load_gui_prefs()
            already_dismissed = prefs.get("env_guide_dismissed_os") == platform.system()
            self.chk_dismiss = QtWidgets.QCheckBox("下次启动不再自动弹出")
            self.chk_dismiss.setChecked(True if is_first_run else already_dismissed)
            foot.addWidget(self.chk_dismiss)
            foot.addStretch(1)

            btn_recheck = QtWidgets.QPushButton("重新检测")
            btn_recheck.clicked.connect(self._on_recheck)
            foot.addWidget(btn_recheck)

            btn_ok = QtWidgets.QPushButton("知道了")
            btn_ok.setObjectName("PrimaryBtn")
            btn_ok.setDefault(True)
            btn_ok.setMinimumWidth(80)
            btn_ok.clicked.connect(self._on_close_ok)
            foot.addWidget(btn_ok)
            self._root_lay.addLayout(foot)

            self._populate(report)

        def _clear_layout(self, lay):
            while lay.count():
                item = lay.takeAt(0)
                w = item.widget()
                if w is not None:
                    w.deleteLater()
                elif item.layout() is not None:
                    self._clear_layout(item.layout())

        def _open_url(self, url):
            try:
                if not QtGui.QDesktopServices.openUrl(QtCore.QUrl(url)):
                    webbrowser.open(url)
            except Exception:
                webbrowser.open(url)

        def _copy_cmd(self, cmd, btn):
            cb = QtWidgets.QApplication.clipboard()
            if cb is not None:
                cb.setText(cmd)
            orig = btn.text()
            btn.setText("✓ 已复制")
            QtCore.QTimer.singleShot(1800, lambda b=btn, t=orig: b.setText(t))

        def _populate(self, report):
            self._report = report
            plat_lbl = report.get("platform_label", platform.system())
            self._lbl_title.setText(f"{plat_lbl} 端首次使用环境检查")
            m_cnt = report.get("missing_count", 0)
            o_cnt = report.get("optional_count", 0)
            if m_cnt == 0 and o_cnt == 0:
                self._lbl_summary.setText("✓ 全部就绪")
                self._lbl_summary.setObjectName("EnvOkBadge")
                self._lbl_sub.setText("当前电脑所需组件均已就绪，直接插线或添加无线设备即可开始投屏。")
            elif m_cnt > 0:
                self._lbl_summary.setText(f"{m_cnt} 项待安装")
                self._lbl_summary.setObjectName("EnvErrBadge")
                self._lbl_sub.setText("检测到以下组件缺失或需安装系统版，按提示执行命令后点「重新检测」即可生效。")
            else:
                self._lbl_summary.setText(f"{o_cnt} 项按需安装")
                self._lbl_summary.setObjectName("EnvWarnBadge")
                self._lbl_sub.setText("核心投屏功能已就绪；以下可选组件仅在对应场景（如 USB 插线连 iPhone / 投安卓）时才需要安装。")
            self._lbl_summary.style().unpolish(self._lbl_summary)
            self._lbl_summary.style().polish(self._lbl_summary)

            self._clear_layout(self._card_lay)
            items = report.get("items") or []
            for idx, it in enumerate(items):
                if idx > 0:
                    div = QtWidgets.QFrame()
                    div.setObjectName("Divider")
                    self._card_lay.addWidget(div)

                box = QtWidgets.QVBoxLayout()
                box.setSpacing(5)
                top = QtWidgets.QHBoxLayout()
                top.setSpacing(8)
                st = it.get("status", "ok")
                badge = QtWidgets.QLabel(it.get("status_text") or st)
                badge.setObjectName(
                    "EnvOkBadge" if st == "ok" else ("EnvErrBadge" if st == "missing" else "EnvWarnBadge")
                )
                badge.setAlignment(_qt_enum(QtCore.Qt, "AlignmentFlag", "AlignCenter"))
                top.addWidget(badge)

                nm = QtWidgets.QLabel(it.get("name", ""))
                nm.setObjectName("CardTitle")
                top.addWidget(nm, 1)

                if it.get("open_url"):
                    btn_url = QtWidgets.QPushButton(it.get("action_label") or "打开下载页")
                    btn_url.clicked.connect(lambda _=False, u=it["open_url"]: self._open_url(u))
                    top.addWidget(btn_url)
                if it.get("copy_cmd"):
                    lbl_btn = "复制命令" if it.get("open_url") else (it.get("action_label") or "复制命令")
                    btn_cp = QtWidgets.QPushButton(lbl_btn)
                    btn_cp.clicked.connect(lambda _=False, c=it["copy_cmd"], b=btn_cp: self._copy_cmd(c, b))
                    top.addWidget(btn_cp)
                box.addLayout(top)

                det = QtWidgets.QLabel(it.get("detail", ""))
                det.setObjectName("DevSub")
                det.setWordWrap(True)
                box.addWidget(det)

                if it.get("copy_cmd"):
                    cmd_lbl = QtWidgets.QLabel(it["copy_cmd"])
                    cmd_lbl.setObjectName("CmdPreview")
                    cmd_lbl.setWordWrap(True)
                    cmd_lbl.setTextInteractionFlags(_qt_enum(QtCore.Qt, "TextInteractionFlag", "TextSelectableByMouse"))
                    box.addWidget(cmd_lbl)

                self._card_lay.addLayout(box)

            self._clear_layout(self._tips_lay)
            t_hdr = QtWidgets.QLabel("手机端与平台提示")
            t_hdr.setObjectName("CardTitle")
            self._tips_lay.addWidget(t_hdr)
            for tip in report.get("mobile_tips") or []:
                tl = QtWidgets.QLabel(f"• {tip}")
                tl.setObjectName("HintLabel")
                tl.setWordWrap(True)
                tl.setTextInteractionFlags(_qt_enum(QtCore.Qt, "TextInteractionFlag", "TextSelectableByMouse"))
                self._tips_lay.addWidget(tl)
            self.adjustSize()

        def _on_recheck(self):
            ios_scrcpy._SCRCPY_PROBE_CACHE.clear()
            fresh = check_platform_environment()
            self._populate(fresh)
            if self.parent() is not None and hasattr(self.parent(), "_apply_env_report"):
                self.parent()._apply_env_report(fresh, allow_auto_popup=False)

        def _on_close_ok(self):
            self.accept()

        def done(self, result):
            if self._save_prefs:
                try:
                    prefs = load_gui_prefs()
                    if self.chk_dismiss.isChecked():
                        prefs["env_guide_dismissed_os"] = platform.system()
                    else:
                        prefs.pop("env_guide_dismissed_os", None)
                    save_gui_prefs(prefs)
                except Exception:
                    pass
            super().done(result)


    class AddDeviceDialog(QtWidgets.QDialog):
        """Clean Apple modal dialog to manually add a Wi-Fi iPhone or Android device."""

        def __init__(self, parent=None):
            super().__init__(parent)
            self.setWindowTitle("添加无线设备")
            self.setFixedWidth(400)
            self.result_payload = None

            lay = QtWidgets.QVBoxLayout(self)
            lay.setContentsMargins(18, 16, 18, 16)
            lay.setSpacing(12)

            lbl = QtWidgets.QLabel("手动添加已开启无线连接的设备")
            lbl.setObjectName("CardTitle")
            lay.addWidget(lbl)

            self.combo_plat = QtWidgets.QComboBox()
            self.combo_plat.addItem("iPhone (mu_ios_agent Wi-Fi)", "ios")
            self.combo_plat.addItem("Android (ADB Wi-Fi)", "android")
            self.combo_plat.currentIndexChanged.connect(self._on_plat_changed)
            lay.addWidget(self.combo_plat)

            self.edit_ip = QtWidgets.QLineEdit()
            self.edit_ip.setPlaceholderText("局域网 IP 或 IP:端口（例如 192.168.0.201:8099）")
            lay.addWidget(self.edit_ip)

            self.edit_tok = QtWidgets.QLineEdit()
            self.edit_tok.setPlaceholderText("X-Auth-Token（可选，新版免鉴权插件直接留空）")
            lay.addWidget(self.edit_tok)

            self.edit_alias = QtWidgets.QLineEdit()
            self.edit_alias.setPlaceholderText("设备备注名（可选）")
            lay.addWidget(self.edit_alias)

            self.lbl_note = QtWidgets.QLabel("提示：插着 USB 线的新设备可直接在设备卡片右侧「···」菜单中一键转为无线连接。")
            self.lbl_note.setObjectName("HintLabel")
            self.lbl_note.setWordWrap(True)
            lay.addWidget(self.lbl_note)

            btn_row = QtWidgets.QHBoxLayout()
            btn_row.addStretch(1)
            btn_cancel = QtWidgets.QPushButton("取消")
            btn_cancel.clicked.connect(self.reject)
            btn_ok = QtWidgets.QPushButton("添加并连接")
            btn_ok.setObjectName("PrimaryBtn")
            btn_ok.clicked.connect(self._on_submit)
            btn_row.addWidget(btn_cancel)
            btn_row.addWidget(btn_ok)
            lay.addLayout(btn_row)

        def _on_plat_changed(self):
            is_ios = self.combo_plat.currentData() == "ios"
            self.edit_tok.setVisible(is_ios)
            self.edit_ip.setPlaceholderText(
                "局域网 IP 或 IP:端口（例如 192.168.0.201:8099）" if is_ios else "局域网 IP:端口（例如 192.168.1.120:5555）"
            )

        def _on_submit(self):
            ip = self.edit_ip.text().strip()
            if not ip:
                self.edit_ip.setFocus()
                return
            plat = self.combo_plat.currentData()
            tok = self.edit_tok.text().strip()
            self.result_payload = {
                "platform": plat,
                "ip": ip,
                "token": tok,
                "alias": self.edit_alias.text().strip(),
            }
            self.accept()


    class ClickableDeviceCard(QtWidgets.QFrame):
        """Device row card supporting double-click to open Wi-Fi connection options."""

        doubleClicked = QtSignal()

        def mouseDoubleClickEvent(self, event):
            left_btn = _qt_enum(QtCore.Qt, "MouseButton", "LeftButton")
            if event.button() == left_btn:
                pos = event.position().toPoint() if hasattr(event, "position") else event.pos()
                w = self.childAt(pos)
                while w is not None and w is not self:
                    if isinstance(w, (QtWidgets.QAbstractButton, QtWidgets.QCheckBox)):
                        super().mouseDoubleClickEvent(event)
                        return
                    w = w.parentWidget()
                self.doubleClicked.emit()
                event.accept()
                return
            super().mouseDoubleClickEvent(event)


    class EditDeviceDialog(QtWidgets.QDialog):
        """Clean Apple modal dialog to edit a device's Wi-Fi IP/port/token/alias and reconnect."""

        def __init__(self, dev, parent=None, initial_ip=None, initial_token=None, initial_alias=None):
            super().__init__(parent)
            self._dev = dev
            is_ios = dev.get("platform") == "ios"
            base_name = dev.get("name") or dev.get("model") or dev.get("id", "")[:14]
            self.setWindowTitle(f"设备连接选项 · {base_name}")
            self.setFixedWidth(420)
            self.result_payload = None
            self.request_remove = False

            lay = QtWidgets.QVBoxLayout(self)
            lay.setContentsMargins(18, 16, 18, 16)
            lay.setSpacing(12)

            hdr = QtWidgets.QHBoxLayout()
            hdr.setSpacing(8)
            badge = QtWidgets.QLabel("iOS" if is_ios else "Android")
            badge.setObjectName("IosBadge" if is_ios else "AndroidBadge")
            badge.setFixedWidth(56)
            badge.setAlignment(_qt_enum(QtCore.Qt, "AlignmentFlag", "AlignCenter"))
            hdr.addWidget(badge)

            lbl = QtWidgets.QLabel(f"{base_name} · 修改 Wi-Fi 地址并重连")
            lbl.setObjectName("CardTitle")
            hdr.addWidget(lbl, 1)
            lay.addLayout(hdr)

            # Determine prefilled ip:port
            cur_addr = ""
            if initial_ip is not None:
                cur_addr = str(initial_ip).strip()
            else:
                def_port = 8099 if is_ios else 5555
                wip = str(dev.get("wifi_ip") or "").strip()
                wport = int(dev.get("wifi_port") or def_port)
                if wip:
                    cur_addr = f"{wip}:{wport}"
                else:
                    for ukey in ("wifi_url", "agent_url"):
                        u = str(dev.get(ukey) or "").strip()
                        if u and "127.0.0.1" not in u:
                            sp = urllib.parse.urlsplit(u)
                            if sp.hostname:
                                cur_addr = f"{sp.hostname}:{sp.port or def_port}"
                                break
                    if not cur_addr and not is_ios:
                        ser = str(dev.get("serial") or "").strip()
                        if ":" in ser and not ser.startswith("emulator-"):
                            cur_addr = ser

            lbl_ip = QtWidgets.QLabel("Wi-Fi 地址（IP 或 IP:端口）")
            lbl_ip.setObjectName("SecLabel")
            lay.addWidget(lbl_ip)

            self.edit_ip = QtWidgets.QLineEdit(cur_addr)
            self.edit_ip.setPlaceholderText(
                "例如 192.168.0.201:8099（默认端口 8099）" if is_ios else "例如 192.168.0.114:5555（默认端口 5555）"
            )
            self.edit_ip.returnPressed.connect(self._on_submit)
            lay.addWidget(self.edit_ip)

            self.edit_tok = QtWidgets.QLineEdit(
                str(dev.get("token") or "") if initial_token is None else str(initial_token)
            )
            self.edit_tok.setPlaceholderText("X-Auth-Token（可选，新版免鉴权插件直接留空）")
            self.edit_tok.returnPressed.connect(self._on_submit)
            if is_ios:
                lbl_tok = QtWidgets.QLabel("X-Auth-Token（可选）")
                lbl_tok.setObjectName("SecLabel")
                lay.addWidget(lbl_tok)
                lay.addWidget(self.edit_tok)
            else:
                self.edit_tok.setVisible(False)

            lbl_alias = QtWidgets.QLabel("设备备注（可选，留空清除）")
            lbl_alias.setObjectName("SecLabel")
            lay.addWidget(lbl_alias)

            self.edit_alias = QtWidgets.QLineEdit(
                str(dev.get("alias") or "") if initial_alias is None else str(initial_alias)
            )
            self.edit_alias.setPlaceholderText("设备备注名（可选）")
            self.edit_alias.returnPressed.connect(self._on_submit)
            lay.addWidget(self.edit_alias)

            note = QtWidgets.QLabel(
                "手机重启或切网导致局域网 IP 变化时，直接修改上方地址并点击「保存并重连」，旧地址记录会自动替换。"
            )
            note.setObjectName("HintLabel")
            note.setWordWrap(True)
            lay.addWidget(note)

            btn_row = QtWidgets.QHBoxLayout()
            btn_rm = QtWidgets.QPushButton("移除设备")
            btn_rm.setObjectName("DangerBtn")
            btn_rm.clicked.connect(self._on_remove)
            btn_row.addWidget(btn_rm)

            btn_row.addStretch(1)
            btn_cancel = QtWidgets.QPushButton("取消")
            btn_cancel.clicked.connect(self.reject)
            btn_ok = QtWidgets.QPushButton("保存并重连")
            btn_ok.setObjectName("PrimaryBtn")
            btn_ok.setDefault(True)
            btn_ok.clicked.connect(self._on_submit)
            btn_row.addWidget(btn_cancel)
            btn_row.addWidget(btn_ok)
            lay.addLayout(btn_row)

            self.edit_ip.setFocus()
            self.edit_ip.selectAll()

        def _on_remove(self):
            self.request_remove = True
            self.accept()

        def _on_submit(self):
            ip = self.edit_ip.text().strip()
            is_usb_only = self._dev.get("transport") == "usb" and not ip
            if not ip and not is_usb_only:
                self.edit_ip.setFocus()
                return
            self.result_payload = {
                "ip": ip,
                "token": self.edit_tok.text().strip(),
                "alias": self.edit_alias.text().strip(),
                "alias_only": is_usb_only,
            }
            self.accept()


    class MobileScrcpyWindow(QtWidgets.QMainWindow):
        DEFAULT_FOOTER_HINT = (
            "双击设备卡改 IP 重连 · 左键点击 / 实时长按 / 60Hz 跟手拖动 · 右键 Home · 拖入 .ipa / .apk 安装"
        )

        def __init__(self, app_ref=None, skip_startup_timers=False):
            super().__init__()
            self._app_ref = app_ref or QtWidgets.QApplication.instance()
            self.setWindowTitle(APP_NAME)
            self.resize(750, 500)
            self.setMinimumSize(690, 420)
            self.setAcceptDrops(True)

            self.fleet = fleet.FleetManager()
            self.devices = []
            self._checked_ids = set()
            self._mirror_procs = {}
            self._logs = []
            self._is_dark = detect_system_dark_mode(self._app_ref)

            self.bridge = _TaskBridge()
            self.bridge.done.connect(self._on_task_done)
            self.bridge.log.connect(self._append_log)

            self._apply_theme(force=True)
            icon_file = APP_ICON_ICO if (platform.system() == "Windows" and os.path.isfile(APP_ICON_ICO)) else APP_ICON_PNG
            if os.path.isfile(icon_file):
                app_icon = QtGui.QIcon(icon_file)
                self.setWindowIcon(app_icon)
                if self._app_ref is not None:
                    self._app_ref.setWindowIcon(app_icon)
            self._build_ui()
            self._record_log(
                f"控制台就绪 · 外观跟随系统 ({'深色' if self._is_dark else '浅色'}) · "
                f"usbmuxd={'可用' if usbmux.is_usbmux_available() else '无'} · "
                f"scrcpy={'可用' if shutil.which('scrcpy') else '无'}"
            )

            if not skip_startup_timers:
                QtCore.QTimer.singleShot(80, self.refresh_devices)
                QtCore.QTimer.singleShot(260, self._run_startup_env_check)

            self._reap_timer = QtCore.QTimer(self)
            self._reap_timer.timeout.connect(self._on_periodic_tick)
            if not skip_startup_timers:
                self._reap_timer.start(2200)

        # ---- Live System Theme Following ----
        def _apply_theme(self, force=False):
            new_dark = detect_system_dark_mode(self._app_ref)
            if force or new_dark != self._is_dark:
                self._is_dark = new_dark
                if self._app_ref is not None:
                    self._app_ref.setStyleSheet(build_apple_stylesheet(self._is_dark))

        def changeEvent(self, event):
            ev_pal = _qt_enum(QtCore.QEvent, "Type", "ApplicationPaletteChange")
            ev_p2 = _qt_enum(QtCore.QEvent, "Type", "PaletteChange")
            if event.type() in (ev_pal, ev_p2):
                self._apply_theme(force=False)
            super().changeEvent(event)

        def _run_bg(self, tag, fn):
            def _worker():
                try:
                    res = fn()
                except Exception as exc:
                    res = {"ok": False, "error": str(exc)}
                self.bridge.done.emit(tag, res)

            threading.Thread(target=_worker, name=f"gui-{tag}", daemon=True).start()

        # ---- Clean Apple HIG Single-Page UI ----
        def _build_ui(self):
            central = QtWidgets.QWidget(self)
            self.setCentralWidget(central)
            root = QtWidgets.QVBoxLayout(central)
            root.setContentsMargins(16, 14, 16, 14)
            root.setSpacing(12)

            # Native App Menu on macOS only (avoids extra menu bar strip on Windows)
            if platform.system() == "Darwin":
                try:
                    mb = self.menuBar()
                    app_menu = mb.addMenu(APP_NAME)
                    act_about = app_menu.addAction(f"关于 {APP_NAME}")
                    about_role = _qt_enum(QtWidgets.QAction, "MenuRole", "AboutRole") if hasattr(QtWidgets, "QAction") else _qt_enum(QtGui.QAction, "MenuRole", "AboutRole")
                    act_about.setMenuRole(about_role)
                    act_about.triggered.connect(self.action_open_about_dialog)
                except Exception:
                    pass

            # 1. Top Header (Avatar + Brand Title + Version + Status + Add + Refresh + About)
            hdr = QtWidgets.QHBoxLayout()
            hdr.setSpacing(8)

            if os.path.isfile(APP_ICON_PNG):
                btn_avatar = QtWidgets.QPushButton()
                btn_avatar.setObjectName("AvatarBtn")
                btn_avatar.setIcon(QtGui.QIcon(APP_ICON_PNG))
                btn_avatar.setIconSize(QtCore.QSize(28, 28))
                btn_avatar.setFixedSize(30, 30)
                btn_avatar.setToolTip(f"关于 {APP_NAME} · 作者：{AUTHOR_NAME}")
                btn_avatar.setCursor(_qt_enum(QtCore.Qt, "CursorShape", "PointingHandCursor"))
                btn_avatar.clicked.connect(self.action_open_about_dialog)
                hdr.addWidget(btn_avatar)

            lbl_brand = QtWidgets.QLabel(APP_NAME)
            lbl_brand.setObjectName("HeaderTitle")
            hdr.addWidget(lbl_brand)

            lbl_ver = QtWidgets.QLabel(f"v{APP_VERSION}")
            lbl_ver.setObjectName("IosBadge")
            hdr.addWidget(lbl_ver)

            hdr.addStretch(1)

            self.status_capsule = QtWidgets.QLabel("正在扫描...")
            self.status_capsule.setObjectName("StatusCapsule")
            hdr.addWidget(self.status_capsule)

            btn_add = QtWidgets.QPushButton("＋")
            btn_add.setObjectName("IconBtn")
            btn_add.setToolTip("手动添加无线 iOS / Android 设备")
            btn_add.clicked.connect(self.action_open_add_dialog)
            hdr.addWidget(btn_add)

            self.btn_refresh = QtWidgets.QPushButton("刷新")
            self.btn_refresh.clicked.connect(self.refresh_devices)
            hdr.addWidget(self.btn_refresh)

            self.btn_env = QtWidgets.QPushButton("环境")
            self.btn_env.setToolTip("检查当前系统所需依赖与安装指南")
            self.btn_env.clicked.connect(self.action_open_env_dialog)
            hdr.addWidget(self.btn_env)

            btn_about = QtWidgets.QPushButton("关于")
            btn_about.setToolTip(f"关于 {APP_NAME} · {AUTHOR_NAME} ({AUTHOR_GITHUB_HANDLE})")
            btn_about.clicked.connect(self.action_open_about_dialog)
            hdr.addWidget(btn_about)

            root.addLayout(hdr)

            # 2. Main Devices Page (single focused view, zero extra tabs)
            root.addWidget(self._build_devices_page(), 1)

        def _build_devices_page(self):
            page = QtWidgets.QWidget()
            lay = QtWidgets.QVBoxLayout(page)
            lay.setContentsMargins(0, 0, 0, 0)
            lay.setSpacing(10)

            # Clean single-row utility bar (generous spacing, zero overlapping or clipped widgets)
            bar = QtWidgets.QHBoxLayout()
            bar.setSpacing(8)

            self.btn_tile = QtWidgets.QPushButton("多开平铺")
            self.btn_tile.clicked.connect(self.action_tile_checked)
            bar.addWidget(self.btn_tile)

            self.btn_stop_all = QtWidgets.QPushButton("停止全部")
            self.btn_stop_all.setObjectName("DangerBtn")
            self.btn_stop_all.clicked.connect(self.action_stop_all_mirrors)
            bar.addWidget(self.btn_stop_all)

            btn_install = QtWidgets.QPushButton("安装 .ipa / .apk")
            btn_install.clicked.connect(self.action_pick_install_pkg)
            bar.addWidget(btn_install)

            bar.addStretch(1)

            lbl_q = QtWidgets.QLabel("画质")
            lbl_q.setObjectName("SecLabel")
            bar.addWidget(lbl_q)

            self.combo_quality = QtWidgets.QComboBox()
            self.combo_quality.setMinimumWidth(142)
            self.combo_quality.addItem("540p · 省流", (540, 3500000))
            self.combo_quality.addItem("720p · 流畅", (720, 4500000))
            self.combo_quality.addItem("900p · 超清", (900, 6000000))
            self.combo_quality.addItem("1080p · 蓝光", (1080, 10000000))
            self.combo_quality.addItem("原画 · 至高4K", (3840, 16000000))
            self.combo_quality.setCurrentIndex(4)
            self.combo_quality.view().setMinimumWidth(156)
            bar.addWidget(self.combo_quality)

            self.chk_top = QtWidgets.QCheckBox("窗口置顶")
            self.chk_top.setMinimumWidth(78)
            bar.addWidget(self.chk_top)

            lay.addLayout(bar)

            # Scrollable Apple Card List
            self.dev_scroll = QtWidgets.QScrollArea()
            self.dev_scroll.setWidgetResizable(True)
            self.dev_container = QtWidgets.QWidget()
            self.dev_list_lay = QtWidgets.QVBoxLayout(self.dev_container)
            self.dev_list_lay.setContentsMargins(0, 2, 0, 2)
            self.dev_list_lay.setSpacing(8)
            self.dev_list_lay.addStretch(1)
            self.dev_scroll.setWidget(self.dev_container)
            lay.addWidget(self.dev_scroll, 1)

            # Subtle Apple gesture & live status footer
            self.lbl_status_hint = QtWidgets.QLabel(self.DEFAULT_FOOTER_HINT)
            self.lbl_status_hint.setObjectName("HintLabel")
            self.lbl_status_hint.setWordWrap(True)
            lay.addWidget(self.lbl_status_hint)
            return page

        # ---- Logging & Device Helpers ----
        def _record_log(self, msg):
            ts = datetime.datetime.now().strftime("%H:%M:%S")
            self._logs.append(f"[{ts}] {msg}")
            if len(self._logs) > 200:
                self._logs = self._logs[-200:]

        def _append_log(self, msg):
            self._record_log(msg)
            if hasattr(self, "lbl_status_hint") and self.lbl_status_hint is not None:
                self.lbl_status_hint.setText(msg)

        def _get_checked_devices(self, online_only=True, include_usb_no_agent=False):
            return [
                d for d in self.devices
                if d["id"] in self._checked_ids
                and (not online_only or d.get("online") or (include_usb_no_agent and d.get("usb_connected")))
            ]

        def _get_primary_device(self, include_usb_no_agent=False):
            checked = self._get_checked_devices(online_only=True, include_usb_no_agent=include_usb_no_agent)
            if checked:
                return checked[0]
            for d in self.devices:
                if d.get("online") or (include_usb_no_agent and d.get("usb_connected")):
                    return d
            return self.devices[0] if self.devices else None

        def _current_quality(self):
            data = self.combo_quality.currentData()
            return data if isinstance(data, tuple) else (3840, 16000000)

        # ---- Discovery & Card List Rendering ----
        def refresh_devices(self):
            self.btn_refresh.setEnabled(False)
            self.status_capsule.setText("正在扫描...")
            self._run_bg("discover", self.fleet.discover_all_devices)

        def _clear_device_cards(self):
            while self.dev_list_lay.count():
                item = self.dev_list_lay.takeAt(0)
                w = item.widget()
                if w is not None:
                    w.deleteLater()

        def _render_devices(self, devs):
            self.devices = list(devs or [])
            if not self._checked_ids and self.devices:
                for d in self.devices:
                    if d.get("online"):
                        self._checked_ids.add(d["id"])

            on_cnt = sum(1 for d in self.devices if d.get("online") or d.get("usb_connected"))
            mir_cnt = len(self._mirror_procs)
            if mir_cnt > 0:
                self.status_capsule.setText(f"● {on_cnt} 台已连 · {mir_cnt} 路投屏")
            else:
                self.status_capsule.setText(f"● {on_cnt} 台已连" if on_cnt else "○ 暂无在线设备")

            self._clear_device_cards()

            if not self.devices:
                empty = QtWidgets.QFrame()
                empty.setObjectName("Card")
                el = QtWidgets.QVBoxLayout(empty)
                el.setContentsMargins(24, 32, 24, 32)
                el.setSpacing(6)
                t = QtWidgets.QLabel("未发现设备")
                t.setObjectName("CardTitle")
                t.setAlignment(_qt_enum(QtCore.Qt, "AlignmentFlag", "AlignCenter"))
                s = QtWidgets.QLabel("插入 iPhone / Android 数据线即可自动识别，或点击右上角「＋」添加无线设备")
                s.setObjectName("SecLabel")
                s.setAlignment(_qt_enum(QtCore.Qt, "AlignmentFlag", "AlignCenter"))
                el.addWidget(t)
                el.addWidget(s)
                self.dev_list_lay.addWidget(empty)
            else:
                for d in self.devices:
                    self.dev_list_lay.addWidget(self._build_device_card(d))

            self.dev_list_lay.addStretch(1)

        def _build_device_card(self, d):
            did = d["id"]
            is_ios = d["platform"] == "ios"
            online = bool(d.get("online"))
            usb_no_agent = is_ios and d.get("state") == "usb_no_agent" and bool(d.get("usb_connected"))
            running = did in self._mirror_procs and self._mirror_procs[did].poll() is None

            card = ClickableDeviceCard()
            card.setObjectName("DeviceRowCard")
            card.setToolTip("双击修改 Wi-Fi 地址并重新连接")
            card.doubleClicked.connect(lambda dev=d: self._open_edit_device_dialog(dev))
            row = QtWidgets.QHBoxLayout(card)
            row.setContentsMargins(14, 11, 14, 11)
            row.setSpacing(12)

            chk = QtWidgets.QCheckBox()
            chk.setChecked(did in self._checked_ids)
            chk.toggled.connect(lambda state, dev_id=did: self._on_check_toggled(dev_id, state))
            row.addWidget(chk)

            badge = QtWidgets.QLabel("iOS" if is_ios else "Android")
            badge.setObjectName("IosBadge" if is_ios else "AndroidBadge")
            badge.setFixedWidth(56)
            badge.setAlignment(_qt_enum(QtCore.Qt, "AlignmentFlag", "AlignCenter"))
            row.addWidget(badge)

            info_col = QtWidgets.QVBoxLayout()
            info_col.setSpacing(3)

            title_row = QtWidgets.QHBoxLayout()
            title_row.setContentsMargins(0, 0, 0, 0)
            title_row.setSpacing(6)

            base_model = d.get("name") or d.get("model") or did[:14]
            if is_ios and d.get("model") and d["model"] != "iPhone" and base_model == "iPhone":
                base_model = d["model"]
            remark = (d.get("alias") or "").strip()

            title = QtWidgets.QLabel(base_model)
            title.setObjectName("DevTitle")
            title_row.addWidget(title)

            if remark and remark != base_model:
                btn_rmk = QtWidgets.QPushButton(f"备注: {remark}")
                btn_rmk.setObjectName("RemarkTag")
                btn_rmk.setToolTip("点击修改或清空设备备注")
            else:
                btn_rmk = QtWidgets.QPushButton("＋ 备注")
                btn_rmk.setObjectName("RemarkAdd")
                btn_rmk.setToolTip("为这台机型添加自定义备注")
            btn_rmk.setCursor(_qt_enum(QtCore.Qt, "CursorShape", "PointingHandCursor"))
            btn_rmk.clicked.connect(lambda _=False, dev=d: self._rename_device(dev))
            title_row.addWidget(btn_rmk)
            title_row.addStretch(1)
            info_col.addLayout(title_row)

            tr = d.get("transport") or "-"
            tr_str = "USB 直连" if tr == "usb" else (f"Wi-Fi {d.get('wifi_ip') or ''}" if tr == "wifi" else tr)
            raw_model = d.get("model") or ""
            model_code = raw_model if (raw_model and raw_model != base_model and raw_model != "iPhone") else ""
            dev_host_name = d.get("device_name") or ""
            name_hint = dev_host_name if (dev_host_name and dev_host_name != base_model and dev_host_name != "iPhone") else ""
            parts = [p for p in (d.get("os_version"), name_hint, model_code, tr_str, f"v{d['agent_version']}" if d.get("agent_version") else "") if p]
            sub = QtWidgets.QLabel(" · ".join(parts))
            sub.setObjectName("DevSub")
            info_col.addWidget(sub)
            row.addLayout(info_col, 1)

            if running:
                st_lbl = QtWidgets.QLabel("● 投屏中")
                st_lbl.setObjectName("OnlineLabel")
            elif online:
                st_lbl = QtWidgets.QLabel("● 在线")
                st_lbl.setObjectName("OnlineLabel")
            elif usb_no_agent:
                st_lbl = QtWidgets.QLabel("● 未装插件")
                st_lbl.setObjectName("WarnLabel")
                st_lbl.setToolTip("USB 已连接！但该 iPhone 未安装 mu_ios_agent .deb（支持装包与 macOS 仅观看，安装 .deb 并 Respring 后解锁触控、打字与 Wi-Fi 投屏）")
            else:
                st_lbl = QtWidgets.QLabel("○ 离线")
                st_lbl.setObjectName("OfflineLabel")
            row.addWidget(st_lbl)

            can_watch_usb = usb_no_agent and platform.system() == "Darwin"
            btn_open = QtWidgets.QPushButton("重开" if running else ("仅观看" if can_watch_usb else "投屏"))
            btn_open.setObjectName("PrimaryBtn" if online else "")
            btn_open.setEnabled(online or can_watch_usb)
            btn_open.setMinimumWidth(68)
            if can_watch_usb:
                btn_open.setToolTip("该手机未装 .deb 插件，可通过 macOS 原生 USB 60FPS 仅观看画面；安装 .deb 后支持鼠标触控和键盘")
            btn_open.clicked.connect(lambda _=False, dev=d: self._launch_single_mirror(dev))
            row.addWidget(btn_open)

            btn_more = QtWidgets.QPushButton("···")
            btn_more.setObjectName("IconBtn")
            btn_more.setFixedWidth(36)
            btn_more.clicked.connect(lambda _=False, dev=d, b=btn_more: self._show_device_menu(dev, b))
            row.addWidget(btn_more)
            return card

        def _show_device_menu(self, dev, anchor_btn):
            menu = QtWidgets.QMenu(self)
            act_edit = menu.addAction("修改 Wi-Fi 地址 / 重新连接...")
            act_edit.triggered.connect(lambda _=False, d=dev: self._open_edit_device_dialog(d))
            if dev.get("transport") == "usb" and dev.get("online"):
                act_wifi = menu.addAction("转为无线连接（配对后可拔线）")
                act_wifi.triggered.connect(lambda _=False, d=dev: self._pair_device_wifi(d))
            if dev["platform"] == "ios" and dev.get("online") and platform.system() == "Darwin":
                act_c = menu.addAction("使用跨平台 C (SDL2) 引擎投屏")
                act_c.triggered.connect(lambda _=False, d=dev: self._launch_single_mirror(d, force_engine="native"))
            act_ren = menu.addAction("编辑机型备注...")
            act_ren.triggered.connect(lambda _=False, d=dev: self._rename_device(d))
            if dev.get("online") or dev.get("usb_connected"):
                act_inst = menu.addAction("安装 .ipa / .apk...")
                act_inst.triggered.connect(lambda _=False, d=dev: self.action_pick_install_pkg(single_device=d))
            if dev["platform"] == "ios" and dev.get("state") == "usb_no_agent":
                act_tip = menu.addAction("如何安装 mu_ios_agent .deb 插件...")
                act_tip.triggered.connect(lambda _=False, d=dev: self._show_agent_install_hint(d))
            menu.addSeparator()
            act_rm = menu.addAction("从列表移除")
            act_rm.triggered.connect(lambda _=False, d=dev: self._remove_saved_device(d))
            menu.exec_(anchor_btn.mapToGlobal(QtCore.QPoint(0, anchor_btn.height() + 4))) if hasattr(menu, "exec_") else menu.exec(
                anchor_btn.mapToGlobal(QtCore.QPoint(0, anchor_btn.height() + 4))
            )

        def _on_check_toggled(self, dev_id, checked):
            if checked:
                self._checked_ids.add(dev_id)
            else:
                self._checked_ids.discard(dev_id)

        def _rename_device(self, dev):
            base_name = dev.get("name") or dev.get("model") or dev["id"][:12]
            cur = (dev.get("alias") or "").strip()
            text, ok = QtWidgets.QInputDialog.getText(
                self,
                "设备备注",
                f"为「{base_name}」设置备注（留空可清除备注）：",
                text=cur,
            )
            if ok:
                new_rmk = text.strip()
                fleet.set_device_alias(dev["id"], new_rmk)
                dev["alias"] = new_rmk
                self._append_log(f"已更新备注: {base_name} -> {new_rmk or '(已清除)'}")
                self._render_devices(self.devices)

        def _open_edit_device_dialog(self, dev, initial_ip=None, initial_token=None, initial_alias=None):
            dlg = EditDeviceDialog(
                dev,
                self,
                initial_ip=initial_ip,
                initial_token=initial_token,
                initial_alias=initial_alias,
            )
            res = dlg.exec_() if hasattr(dlg, "exec_") else dlg.exec()
            if not res:
                return
            if dlg.request_remove:
                self._remove_saved_device(dev)
                return
            if not dlg.result_payload:
                return
            p = dlg.result_payload
            if p.get("alias_only"):
                fleet.set_device_alias(dev["id"], p["alias"])
                dev["alias"] = p["alias"]
                self._append_log(f"已更新备注: {dev.get('name') or dev['id']} -> {p['alias'] or '(已清除)'}")
                self._render_devices(self.devices)
                return
            self._append_log(f"正在更新地址并重连 {p['ip']} ...")
            self._run_bg(
                "update_wifi",
                lambda d=dict(dev), payload=dict(p): {
                    **self.fleet.update_device_wifi(d, payload["ip"], token=payload["token"], alias=payload["alias"]),
                    "_req_dev": d,
                    "_req_payload": payload,
                },
            )

        def _remove_saved_device(self, dev):
            d = dev if isinstance(dev, dict) else {"id": str(dev)}
            did = d["id"]
            self._stop_mirror_for(did)
            self._checked_ids.discard(did)
            self._append_log(f"正在移除设备: {d.get('alias') or d.get('name') or did} ...")
            self._run_bg("remove_dev", lambda target=dict(d): self.fleet.remove_device(target))

        def action_open_about_dialog(self):
            dlg = AboutDialog(self)
            dlg.exec_() if hasattr(dlg, "exec_") else dlg.exec()

        def _run_startup_env_check(self):
            self._run_bg("env_check_startup", check_platform_environment)

        def _apply_env_report(self, report, allow_auto_popup=False):
            if not isinstance(report, dict):
                return
            self._last_env_report = report
            m_cnt = int(report.get("missing_count") or 0)
            o_cnt = int(report.get("optional_count") or 0)
            if hasattr(self, "btn_env") and self.btn_env is not None:
                if m_cnt > 0:
                    self.btn_env.setText("环境 ●")
                    self.btn_env.setToolTip(f"检测到 {m_cnt} 项待安装依赖，点击查看一键安装指引")
                elif o_cnt > 0:
                    self.btn_env.setText("环境")
                    self.btn_env.setToolTip(f"核心就绪（另有 {o_cnt} 项按需可选依赖），点击查看详情")
                else:
                    self.btn_env.setText("环境")
                    self.btn_env.setToolTip("当前系统环境已全部就绪，点击可重新检测")
            if allow_auto_popup:
                prefs = load_gui_prefs()
                dismissed = prefs.get("env_guide_dismissed_os") == platform.system()
                if not dismissed:
                    dlg = EnvCheckDialog(report, self, is_first_run=True)
                    dlg.exec_() if hasattr(dlg, "exec_") else dlg.exec()

        def action_open_env_dialog(self):
            ios_scrcpy._SCRCPY_PROBE_CACHE.clear()
            report = check_platform_environment()
            self._apply_env_report(report, allow_auto_popup=False)
            dlg = EnvCheckDialog(report, self, is_first_run=False)
            dlg.exec_() if hasattr(dlg, "exec_") else dlg.exec()

        def action_open_add_dialog(self):
            dlg = AddDeviceDialog(self)
            res = dlg.exec_() if hasattr(dlg, "exec_") else dlg.exec()
            if res and dlg.result_payload:
                p = dlg.result_payload
                if p["platform"] == "ios":
                    self._append_log(f"正在连接 iOS Wi-Fi: {p['ip']} ...")
                    self._run_bg("add_wifi", lambda: self.fleet.add_manual_ios_wifi(p["ip"], p["token"], alias=p["alias"]))
                else:
                    raw = p["ip"]
                    ip, port = (raw.split(":", 1)[0], int(raw.split(":", 1)[1])) if ":" in raw else (raw, 5555)
                    self._append_log(f"正在连接 Android Wi-Fi: {ip}:{port} ...")
                    self._run_bg("add_wifi", lambda: self.fleet.connect_android_wifi(ip, port=port, alias=p["alias"]))

        # ---- Mirror Launching ----
        def _stop_mirror_for(self, did):
            old = self._mirror_procs.pop(did, None)
            if old and old.poll() is None:
                try:
                    old.terminate()
                except Exception:
                    pass

        def _show_agent_install_hint(self, dev):
            name = dev.get("name") or "iPhone"
            QtWidgets.QMessageBox.information(
                self,
                "需要安装 mu_ios_agent 插件",
                f"「{name}」已通过 USB 连接成功，但手机尚未安装 mu_ios_agent v{APP_VERSION} 插件（端口 8099 未响应）。\n\n"
                "请将对应越狱架构的 .deb 传到该手机并用 Sileo/Zebra 安装后 Respring：\n"
                f"• Rootless (Dopamine / palera1n): rootless-mu_ios_agent_{APP_VERSION}_iphoneos-arm64.deb\n"
                f"• Rootful (palera1n rootful / checkra1n): rootful-mu_ios_agent_{APP_VERSION}_iphoneos-arm.deb\n"
                f"• Roothide (arm64e): roothide-mu_ios_agent_{APP_VERSION}_iphoneos-arm64e.deb\n\n"
                "提示：未装插件前，你仍可直接对该 USB 设备使用「安装 .ipa」和 macOS「仅观看」投屏。",
            )

        def _launch_single_mirror(self, dev, pos_x=None, pos_y=None, max_height=780, force_engine=None):
            did = dev["id"]
            usb_watch_only = (
                dev["platform"] == "ios"
                and dev.get("state") == "usb_no_agent"
                and bool(dev.get("usb_connected"))
                and platform.system() == "Darwin"
            )
            if not dev.get("online") and not usb_watch_only:
                return
            self._stop_mirror_for(did)
            base_name = dev.get("name") or dev.get("model") or did[:10]
            rmk = (dev.get("alias") or "").strip()
            title = f"{rmk} ({base_name})" if (rmk and rmk != base_name) else base_name
            top = self.chk_top.isChecked()

            width, bitrate = self._current_quality()
            if dev["platform"] == "android":
                try:
                    # 原画 (>=2160) -> max_size=None (scrcpy native 100% original resolution up to 4K)
                    and_max_size = None if width >= 2160 else int(round(width * 1.78))
                    proc = ios_scrcpy.launch_android_scrcpy(
                        dev["serial"], title=title, pos_x=pos_x, pos_y=pos_y,
                        always_on_top=top, max_size=and_max_size,
                        video_bit_rate=bitrate, max_fps=60, wait=False,
                    )
                    self._mirror_procs[did] = proc
                    self._append_log(f"已打开 Android 投屏: {title}")
                    self._render_devices(self.devices)
                except Exception as exc:
                    self._append_log(f"[错误] Android scrcpy: {exc}")
                    QtWidgets.QMessageBox.warning(self, "Android 投屏失败", str(exc))
                return

            url = dev.get("agent_url") or dev.get("wifi_url")
            if not url:
                self._append_log(f"[错误] 设备无可用连接地址: {title}")
                return
            tok = "" if url.startswith("http://127.0.0.1:") else (dev.get("token") or None)
            eng = force_engine or ("macapp" if platform.system() == "Darwin" else "native")
            try:
                if eng == "macapp" and platform.system() == "Darwin":
                    bin_p = ios_scrcpy.ensure_built(force=False, quiet=True)
                    aargs = ios_scrcpy.build_app_args(
                        agent_url=url,
                        device_name=dev.get("device_name") or None,
                        mode="usb60" if usb_watch_only else ("h264" if dev.get("h264_stream_ready") else "auto"),
                        always_on_top=top, max_height=max_height, token=tok,
                        width=width, bitrate=bitrate, title=title,
                        pos_x=pos_x, pos_y=pos_y,
                    )
                    if usb_watch_only and not getattr(sys, "frozen", False):
                        app_dir = os.path.dirname(os.path.dirname(os.path.dirname(bin_p)))
                        if app_dir.endswith(".app") and os.path.isdir(app_dir):
                            proc = subprocess.Popen(["/usr/bin/open", "-n", "-a", app_dir, "--args"] + aargs)
                        else:
                            proc = subprocess.Popen([bin_p] + aargs)
                    else:
                        proc = subprocess.Popen([bin_p] + aargs)
                else:
                    bin_p = ios_scrcpy.ensure_native_built(force=False, quiet=True)
                    nargs = ios_scrcpy.build_native_args(
                        agent_url=url, token=tok, width=width, bitrate=bitrate, fps=60,
                        always_on_top=top, max_height=max_height, title=title,
                        pos_x=pos_x, pos_y=pos_y,
                    )
                    proc = subprocess.Popen(
                        [bin_p] + nargs,
                        env=ios_scrcpy.native_subprocess_env(bin_p),
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        **drivers.win_subprocess_kwargs(hide_window=False),
                    )
                self._mirror_procs[did] = proc
                self._append_log(f"已打开 iOS 投屏: {title} ({url})")
                self._render_devices(self.devices)
            except Exception as exc:
                self._append_log(f"[错误] iOS 投屏失败: {exc}")
                QtWidgets.QMessageBox.warning(self, "iOS 投屏失败", str(exc))

        def action_tile_checked(self):
            targets = self._get_checked_devices(online_only=True)
            if not targets:
                targets = [d for d in self.devices if d.get("online")]
            if not targets:
                self._append_log("没有可平铺的在线设备。")
                return
            scr = QtWidgets.QApplication.primaryScreen()
            geo = scr.availableGeometry() if scr else QtCore.QRect(0, 0, 1440, 900)
            win_w, win_h = 360, min(740, max(520, geo.height() - 80))
            positions = fleet.compute_tile_positions(
                len(targets), screen_w=geo.width(), screen_h=geo.height(),
                win_w=win_w, win_h=win_h, margin_x=geo.x() + 18, margin_y=geo.y() + 28,
            )
            for d, (px, py, _pw, ph) in zip(targets, positions):
                self._launch_single_mirror(d, pos_x=px, pos_y=py, max_height=ph)
            self._append_log(f"已平铺 {len(targets)} 台设备。")

        def action_stop_all_mirrors(self):
            cnt = 0
            for did in list(self._mirror_procs.keys()):
                proc = self._mirror_procs.pop(did, None)
                if proc and proc.poll() is None:
                    try:
                        proc.terminate()
                        cnt += 1
                    except Exception:
                        pass
            self._append_log(f"已停止 {cnt} 个投屏窗口。")
            self._render_devices(self.devices)

        def _on_periodic_tick(self):
            self._apply_theme(force=False)
            changed = False
            for did, proc in list(self._mirror_procs.items()):
                if proc.poll() is not None:
                    self._mirror_procs.pop(did, None)
                    changed = True
            if changed:
                self._render_devices(self.devices)

        def _pair_device_wifi(self, dev):
            self._append_log(f"正在为 {dev.get('alias') or dev['id']} 开启无线 Wi-Fi 配对...")
            if dev["platform"] == "ios":
                self._run_bg("pair_wifi", lambda: self.fleet.pair_ios_wifi(udid=dev.get("udid"), alias=dev.get("alias") or ""))
            else:
                self._run_bg("pair_wifi", lambda: self.fleet.pair_android_wifi(dev["serial"], alias=dev.get("alias") or ""))

        # ---- Drag & Drop Package Install ----
        def dragEnterEvent(self, event):
            if event.mimeData().hasUrls():
                for u in event.mimeData().urls():
                    if u.toLocalFile().lower().endswith((".ipa", ".apk")):
                        event.acceptProposedAction()
                        return
            event.ignore()

        def dropEvent(self, event):
            paths = [u.toLocalFile() for u in event.mimeData().urls() if u.toLocalFile().lower().endswith((".ipa", ".apk"))]
            if paths:
                self._install_files(paths)

        def action_pick_install_pkg(self, single_device=None):
            path, _ = QtWidgets.QFileDialog.getOpenFileName(self, "选择 .ipa 或 .apk", os.path.expanduser("~/Desktop"), "Packages (*.ipa *.apk)")
            if path:
                self._install_files([path], forced_targets=[single_device] if single_device else None)

        def _install_files(self, paths, forced_targets=None):
            targets = forced_targets if forced_targets else self._get_checked_devices(online_only=True, include_usb_no_agent=True)
            if not targets:
                d = self._get_primary_device(include_usb_no_agent=True)
                if d and (d.get("online") or d.get("usb_connected")):
                    targets = [d]
            if not targets:
                self._append_log("请先勾选在线设备。")
                return
            for p in paths:
                ext = os.path.splitext(p)[1].lower()
                matched = [d for d in targets if (ext == ".ipa" and d["platform"] == "ios") or (ext == ".apk" and d["platform"] == "android")]
                if not matched:
                    self._append_log(f"跳过 {os.path.basename(p)}：无匹配平台设备。")
                    continue
                self._append_log(f"正在安装 {os.path.basename(p)} -> {len(matched)} 台...")
                self._run_bg(
                    "install_pkg",
                    lambda pkg=p, devs=matched: {"file": os.path.basename(pkg), "results": {d["id"]: self.fleet.install_package(d, pkg) for d in devs}},
                )

        def _on_task_done(self, tag, res):
            if tag == "discover":
                self.btn_refresh.setEnabled(True)
                if isinstance(res, list):
                    self._render_devices(res)
            elif tag == "env_check_startup":
                self._apply_env_report(res, allow_auto_popup=True)
            elif tag == "remove_dev":
                if isinstance(res, dict) and res.get("ok"):
                    did = res.get("id", "")
                    if res.get("usb_still_attached"):
                        self._append_log("已清除保存记录（该设备仍插着 USB 数据线，拔线后将自动从列表消失）")
                    elif res.get("disconnected_adb"):
                        self._append_log(f"已断开并移除无线设备: {did}")
                    else:
                        self._append_log(f"已移除设备: {did}")
                self.refresh_devices()
            elif tag == "update_wifi":
                if isinstance(res, dict) and res.get("ok"):
                    old_id = res.get("old_id") or ""
                    dev = res.get("device") or {}
                    new_id = dev.get("id") or ""
                    if old_id and old_id != new_id:
                        self._stop_mirror_for(old_id)
                        self._checked_ids.discard(old_id)
                    if new_id:
                        self._checked_ids.add(new_id)
                    addr = dev.get("agent_url") or f"{dev.get('wifi_ip', '')}:{dev.get('wifi_port', '')}"
                    self._append_log(f"已更新地址并重连成功: {dev.get('alias') or dev.get('name') or new_id} ({addr})")
                    self.refresh_devices()
                else:
                    err = res.get("error") if isinstance(res, dict) else str(res)
                    self._append_log(f"[修改地址重连失败] {err}")
                    QtWidgets.QMessageBox.warning(self, "修改地址重连失败", str(err))
                    if isinstance(res, dict) and res.get("_req_dev") and res.get("_req_payload"):
                        req_p = res["_req_payload"]
                        self._open_edit_device_dialog(
                            res["_req_dev"],
                            initial_ip=req_p.get("ip"),
                            initial_token=req_p.get("token"),
                            initial_alias=req_p.get("alias"),
                        )
            elif tag in ("pair_wifi", "add_wifi"):
                if isinstance(res, dict) and res.get("ok"):
                    dev = res.get("device") or {}
                    if dev.get("id"):
                        self._checked_ids.add(dev["id"])
                    self._append_log(f"无线连接配置成功: {dev.get('alias') or dev.get('id')}")
                    self.refresh_devices()
                else:
                    err = res.get("error") if isinstance(res, dict) else str(res)
                    self._append_log(f"[无线配置失败] {err}")
                    QtWidgets.QMessageBox.warning(self, "无线连接失败", str(err))
            elif tag == "install_pkg" and isinstance(res, dict):
                fn = res.get("file", "")
                errors = []
                for did, r in (res.get("results") or {}).items():
                    if r.get("ok"):
                        self._append_log(f"安装 {fn} [{did[:10]}]: 成功")
                    else:
                        msg = r.get("error") or "安装失败"
                        self._append_log(f"安装 {fn} [{did[:10]}]: {msg}")
                        errors.append(f"{did[:14]}: {msg}")
                if errors:
                    QtWidgets.QMessageBox.warning(self, f"安装 {fn} 失败", "\n".join(errors))

        def closeEvent(self, event):
            try:
                self._reap_timer.stop()
                self.action_stop_all_mirrors()
                self.fleet.cleanup()
            finally:
                super().closeEvent(event)


def run_self_check():
    fm = fleet.FleetManager()
    hub = fleet.SyncHubServer(fm)
    try:
        positions = fleet.compute_tile_positions(4)
        env_rep = check_platform_environment()
        sc_st = ios_scrcpy.probe_scrcpy_status()
        # Validate both Light and Dark stylesheets unconditionally (catches QSS KeyError even without Qt)
        qss_light = build_apple_stylesheet(False)
        qss_dark = build_apple_stylesheet(True)
        ui_smoke_ok = False
        ui_smoke_err = ""
        if QT_BINDING is not None:
            try:
                os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
                app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])
                win = MobileScrcpyWindow(app_ref=app, skip_startup_timers=True)
                try:
                    sample_ios = {
                        "id": "wifi-192.168.0.201",
                        "platform": "ios",
                        "name": "iPhone",
                        "model": "iPhone 8 Plus",
                        "alias": "iPhone 8 Plus",
                        "transport": "wifi",
                        "wifi_ip": "192.168.0.201",
                        "wifi_port": 8099,
                        "agent_url": "http://192.168.0.201:8099",
                        "token": "",
                    }
                    sample_and = {
                        "id": "192.168.0.114:5555",
                        "platform": "android",
                        "serial": "192.168.0.114:5555",
                        "name": "Redmi Note 11T Pro",
                        "alias": "",
                        "transport": "wifi",
                        "wifi_ip": "192.168.0.114",
                        "wifi_port": 5555,
                    }
                    win._render_devices([sample_and, sample_ios])
                    for dlg in (
                        AboutDialog(win),
                        AddDeviceDialog(win),
                        EditDeviceDialog(sample_ios, win),
                        EditDeviceDialog(sample_and, win),
                        EnvCheckDialog(env_rep, win, is_first_run=False, save_prefs=False),
                    ):
                        dlg.close()
                        dlg.deleteLater()
                    ui_smoke_ok = True
                finally:
                    win._reap_timer.stop()
                    win.fleet.cleanup()
                    win.close()
                    win.deleteLater()
            except Exception as exc:
                ui_smoke_err = f"{type(exc).__name__}: {exc}"
        return {
            "ok": (
                QT_BINDING is not None
                and len(positions) == 4
                and hub.port > 0
                and bool(qss_light)
                and bool(qss_dark)
                and ui_smoke_ok
            ),
            "qt_binding": QT_BINDING,
            "ui_smoke_ok": ui_smoke_ok,
            "ui_smoke_error": ui_smoke_err,
            "system_dark_mode": detect_system_dark_mode(),
            "usbmux_available": usbmux.is_usbmux_available(),
            "adb_available": bool(shutil.which("adb")),
            "scrcpy_available": bool(sc_st.get("available")),
            "env_check": env_rep,
            "sync_hub_port": hub.port,
            "tile_sample_4": positions,
        }
    finally:
        hub.close()
        fm.cleanup()


def _warn_linux_qt_deps_if_missing():
    """Print actionable install command on Linux terminal if libxcb-cursor0 is absent before Qt aborts."""
    if platform.system() != "Linux":
        return
    qpa = (os.environ.get("QT_QPA_PLATFORM") or "").strip().lower()
    if qpa in ("offscreen", "minimal", "wayland"):
        return
    try:
        import ctypes

        ctypes.CDLL("libxcb-cursor.so.0")
    except OSError:
        print(
            "[MuScrcpy 提示] 若桌面界面启动报错缺少 Qt xcb 插件，请先执行：\n"
            "  sudo apt install -y libxcb-cursor0",
            file=sys.stderr,
            flush=True,
        )


def main():
    ap = argparse.ArgumentParser(description="MuScrcpy — Apple-style multi-iPhone & multi-Android GUI")
    ap.add_argument("--check", action="store_true", help="Run headless self-check and exit")
    ap.add_argument("--json", action="store_true", help="JSON output for --check")
    args = ap.parse_args()

    if args.check:
        res = run_self_check()
        print(json.dumps(res, ensure_ascii=False, indent=2) if args.json else res)
        sys.exit(0 if res.get("ok") else 1)

    if QT_BINDING is None:
        print("[ERROR] Install PySide6 or PyQt5: `pip install PySide6`", file=sys.stderr)
        sys.exit(1)

    _warn_linux_qt_deps_if_missing()

    if platform.system() == "Windows":
        try:
            import ctypes

            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("com.muyang.MuScrcpy")  # type: ignore[attr-defined]
        except Exception:
            pass

    app = QtWidgets.QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    icon_file = APP_ICON_ICO if (platform.system() == "Windows" and os.path.isfile(APP_ICON_ICO)) else APP_ICON_PNG
    if os.path.isfile(icon_file):
        app.setWindowIcon(QtGui.QIcon(icon_file))
    win = MobileScrcpyWindow(app_ref=app)
    win.show()
    rc = app.exec() if hasattr(app, "exec") else app.exec_()
    sys.exit(rc)


if __name__ == "__main__":
    main()
