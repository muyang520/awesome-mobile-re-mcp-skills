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
  python3 mcp_servers/MuScrcpy/mobile_scrcpy_gui.py
  python3 mcp_servers/MuScrcpy/mobile_scrcpy_gui.py --check --json
"""

import argparse
import base64
import binascii
import datetime
import hashlib
import hmac
import json
import os
import platform
import shutil
import subprocess
import sys
import threading
import time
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
            for _bn in ("scrcpy", "adb", "ios-scrcpy", "muproxy-core"):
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

import ai_workbench_ui  # noqa: E402
import drivers  # noqa: E402
import fleet  # noqa: E402
import ios_scrcpy  # noqa: E402
import mcp_bridge  # noqa: E402
import re_agent  # noqa: E402
import traffic_ui  # noqa: E402
import ui_theme  # noqa: E402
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
AUTHOR_REPO_URL = "https://github.com/muyang520/MuReverse-Mobile-AI-Agent"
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
            "mac_ios_app": bool(ios_scrcpy.find_native_binary() or (shutil.which("cmake") and shutil.which("clang"))),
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
        if probes.get("native_ios") or probes.get("mac_ios_app"):
            items.append({
                "id": "mac_ios_engine",
                "name": "iOS 60FPS 统一引擎 (ios-scrcpy · VideoToolbox + CoreMediaIO)",
                "status": "ok",
                "status_text": "已内置就绪",
                "detail": "已内置原生 SDL2 + Apple VideoToolbox 硬件零缓冲解码（支持 Wi-Fi/USB 控机及未越狱 USB 仅观看），开箱即用。",
                "copy_cmd": "",
                "open_url": "",
                "action_label": "",
            })
        else:
            items.append({
                "id": "mac_ios_engine",
                "name": "iOS 投屏引擎编译依赖 (CMake + SDL2)",
                "status": "missing",
                "status_text": "需安装",
                "detail": "源码运行未检测到 ios-scrcpy，请安装 cmake 与 sdl2 后自动编译，或直接运行独立打包版 MuScrcpy.app。",
                "copy_cmd": "brew install cmake sdl2",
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
    """Generate unified macOS Sonoma / OrbStack / Proxyman stylesheet for Light or Dark mode."""
    return ui_theme.build_master_stylesheet(dark)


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


    class ShortcutsDialog(QtWidgets.QDialog):
        """Apple-style keyboard & toolbar shortcuts cheatsheet for MuScrcpy."""

        def __init__(self, parent=None):
            super().__init__(parent)
            is_mac = platform.system() == "Darwin"
            mod_mir = "⌘" if is_mac else "Alt+"
            mod_app = "⌘" if is_mac else "Ctrl+"
            mod_edit = "⌘" if is_mac else "Ctrl+"
            shift_sym = "⇧" if is_mac else "Shift+"

            self.setWindowTitle(f"{APP_NAME} 快捷键一览")
            self.setFixedWidth(708)

            lay = QtWidgets.QVBoxLayout(self)
            lay.setContentsMargins(20, 18, 20, 16)
            lay.setSpacing(12)

            hdr = QtWidgets.QVBoxLayout()
            hdr.setSpacing(3)
            t = QtWidgets.QLabel("快捷键与投屏顶部快捷栏")
            t.setObjectName("HeaderTitle")
            hdr.addWidget(t)
            sub = QtWidgets.QLabel(
                f"iOS 投屏窗口顶部内置 10 个快捷图标（返回 / 主页 / 多任务 / 音量± / 截图 / 录屏 / 锁屏 / 置顶 / 重连），"
                f"按 {mod_mir}/ 可随时隐藏或恢复顶栏。"
            )
            sub.setObjectName("HintLabel")
            sub.setWordWrap(True)
            hdr.addWidget(sub)
            lay.addLayout(hdr)

            def _build_group(title_text, items):
                lbl = QtWidgets.QLabel(title_text)
                lbl.setObjectName("SecLabel")
                lay.addWidget(lbl)

                card = QtWidgets.QFrame()
                card.setObjectName("Card")
                grid = QtWidgets.QGridLayout(card)
                grid.setContentsMargins(14, 10, 14, 10)
                grid.setHorizontalSpacing(14)
                grid.setVerticalSpacing(7)

                half = (len(items) + 1) // 2
                for idx, (keys, desc) in enumerate(items):
                    col_grp = 0 if idx < half else 1
                    row_i = idx if idx < half else (idx - half)
                    base_c = col_grp * 3
                    if col_grp == 1:
                        sep = QtWidgets.QLabel("")
                        sep.setFixedWidth(6)
                        grid.addWidget(sep, row_i, 2)
                    k_lbl = QtWidgets.QLabel(keys)
                    k_lbl.setObjectName("KbdPill")
                    k_lbl.setAlignment(_qt_enum(QtCore.Qt, "AlignmentFlag", "AlignCenter"))
                    k_lbl.setMinimumWidth(102)
                    k_lbl.setSizePolicy(
                        _qt_enum(QtWidgets.QSizePolicy, "Policy", "Fixed"),
                        _qt_enum(QtWidgets.QSizePolicy, "Policy", "Preferred"),
                    )
                    d_lbl = QtWidgets.QLabel(desc)
                    d_lbl.setObjectName("DevSub")
                    grid.addWidget(k_lbl, row_i, base_c)
                    grid.addWidget(d_lbl, row_i, base_c + 1)

                grid.setColumnStretch(1, 1)
                grid.setColumnStretch(4, 1)
                lay.addWidget(card)

            mirror_items = [
                (f"{mod_mir}B / 侧键", "返回上一页（左边缘右滑）"),
                (f"{mod_mir}H / 右键", "回到主屏幕 (Home)"),
                (f"{mod_mir}M", "多任务后台切换"),
                (f"{mod_mir}N", "下拉通知中心"),
                (f"{mod_mir}K", "下拉控制中心"),
                (f"{mod_mir}= / {mod_mir}-", "音量加 / 音量减"),
                (f"{mod_mir}S", "高清截图保存到桌面 (PNG)"),
                (f"{mod_mir}E", "开始 / 停止无损录屏 (MP4)"),
                (f"{mod_mir}L / {mod_mir}U", "锁屏 / 唤醒亮屏"),
                (f"{mod_mir}T", "投屏窗口置顶开关"),
                (f"{mod_mir}1", "恢复默认 1:1 窗口大小"),
                (f"{mod_mir}2~5", "切换 540p / 720p / 900p / 原画"),
                (f"{mod_mir}/", "显示 / 隐藏顶部快捷栏"),
                (f"{mod_mir}R", "强制重连视频流"),
                (f"{mod_edit}C / {mod_edit}V", "双向剪贴板复制 / 粘贴"),
                ("Alt+拖拽", "双指捏合缩放（也支持 Ctrl+滚轮）"),
            ]
            _build_group("iOS 投屏窗口快捷键（支持中文输入法直接打字）", mirror_items)

            console_items = [
                (f"{mod_app}B", "收起 / 展开左侧导航边栏 (ProxyPin 极简模式)"),
                (f"{mod_app}R / F5", "刷新扫描 USB 与 Wi-Fi 设备"),
                (f"{mod_app}N", "手动添加无线 iOS / Android 设备"),
                (f"{mod_app}G", "切换到 MuProxy 实时抓包工作台"),
                (f"{mod_app}E", "切换到 逆向编码 / 加解密工具箱"),
                (f"{mod_app}K", "展开 / 收起右侧 AI 逆向工作台"),
                (f"{mod_app},", "打开 AI 多模型供应商管理 (自动同步 CC-Switch)"),
                (f"{mod_app}M", "打开 MCP 服务接入面板 (Claude / Codex / Cursor)"),
                ("F11", "切换沉浸式全屏 / 最大化窗口"),
                (f"{mod_app}T", "一键多开平铺勾选设备"),
                (f"{mod_app}{shift_sym}S", "停止全部投屏窗口"),
                (f"{mod_app}/", "打开本快捷键一览"),
            ]
            _build_group("MuScrcpy 主控制台快捷键", console_items)

            btn_row = QtWidgets.QHBoxLayout()
            btn_row.addStretch(1)
            btn_ok = QtWidgets.QPushButton("知道了")
            btn_ok.setObjectName("PrimaryBtn")
            btn_ok.setMinimumWidth(88)
            btn_ok.clicked.connect(self.accept)
            btn_row.addWidget(btn_ok)
            lay.addLayout(btn_row)


    class McpServerDialog(QtWidgets.QDialog):
        """1-Click MCP Server integration dialog exposing live MuScrcpy + MuProxy to external AI IDEs."""

        def __init__(self, mcp_url="", parent=None, on_log=None):
            super().__init__(parent)
            self._mcp_url = mcp_url or f"http://127.0.0.1:{mcp_bridge.DEFAULT_MCP_HTTP_PORT}/mcp"
            parsed_u = urllib.parse.urlsplit(self._mcp_url)
            self._live_port = int(parsed_u.port or mcp_bridge.DEFAULT_MCP_HTTP_PORT)
            self._on_log = on_log
            raw_info = mcp_bridge.resolve_stdio_command(self._live_port)
            self._snippets = {
                "mcp_json_http": raw_info.get("http_json", ""),
                "claude_code_cli": raw_info.get("claude_cli_cmd", ""),
                "codex_toml": raw_info.get("codex_toml", ""),
                "mcp_json_stdio": raw_info.get("stdio_json", ""),
            }
            self.setWindowTitle("MCP 服务开放 · 让外部 AI 操控真机与抓包")
            self.resize(650, 500)
            self.setMinimumWidth(610)

            hand = _qt_enum(QtCore.Qt, "CursorShape", "PointingHandCursor")
            lay = QtWidgets.QVBoxLayout(self)
            lay.setContentsMargins(22, 18, 22, 16)
            lay.setSpacing(12)

            hdr = QtWidgets.QHBoxLayout()
            hdr.setSpacing(10)
            lbl_t = QtWidgets.QLabel("MuScrcpy 实时 MCP 服务")
            lbl_t.setObjectName("PageTitle")
            hdr.addWidget(lbl_t)
            lbl_st = QtWidgets.QLabel(f"● 运行中 · {len(mcp_bridge.MCP_TOOLS)} 个工具")
            lbl_st.setObjectName("EnvOkBadge")
            hdr.addWidget(lbl_st)
            hdr.addStretch(1)
            lay.addLayout(hdr)

            lbl_sub = QtWidgets.QLabel(
                "已将当前控制台连接的 Android / iOS 真机、MuProxy 实时抓包 (HTTPS / WebSocket 单帧 / SOCKS5 / H3)、"
                "改包重放、一键系统证书与清缓存能力通过标准 MCP 协议实时暴露给 Claude Code、Codex、Cursor、Antigravity 等 AI。"
            )
            lbl_sub.setObjectName("SecLabel")
            lbl_sub.setWordWrap(True)
            lay.addWidget(lbl_sub)

            # Endpoint + 1-click Claude Code registration card
            ep_card = QtWidgets.QFrame()
            ep_card.setObjectName("Card")
            el = QtWidgets.QVBoxLayout(ep_card)
            el.setContentsMargins(14, 12, 14, 12)
            el.setSpacing(8)

            ep_row = QtWidgets.QHBoxLayout()
            ep_row.setSpacing(8)
            lbl_ep_k = QtWidgets.QLabel("Streamable HTTP 地址")
            lbl_ep_k.setObjectName("CardTitle")
            ep_row.addWidget(lbl_ep_k)
            self.edit_url = QtWidgets.QLineEdit(self._mcp_url)
            self.edit_url.setReadOnly(True)
            ep_row.addWidget(self.edit_url, 1)
            btn_cp_url = QtWidgets.QPushButton("复制 URL")
            btn_cp_url.setObjectName("GhostBtn")
            btn_cp_url.setCursor(hand)
            btn_cp_url.clicked.connect(lambda: self._copy_str(self._mcp_url, btn_cp_url, "已复制 MCP URL"))
            ep_row.addWidget(btn_cp_url)
            el.addLayout(ep_row)

            cc_row = QtWidgets.QHBoxLayout()
            cc_row.setSpacing(8)
            lbl_tools = QtWidgets.QLabel(
                "能力清单：看屏截图 · 点击/滑动/输入 · 实时流量检索/详情/差分 · WebSocket单帧拆解 · 重放/改包 · 安卓系统配证 · 清缓存"
            )
            lbl_tools.setObjectName("HintLabel")
            lbl_tools.setWordWrap(True)
            cc_row.addWidget(lbl_tools, 1)
            self.btn_oneclick_claude = QtWidgets.QPushButton("⚡ 一键写入 Claude Code")
            self.btn_oneclick_claude.setObjectName("PrimaryBtn")
            self.btn_oneclick_claude.setCursor(hand)
            self.btn_oneclick_claude.clicked.connect(self._on_register_claude)
            cc_row.addWidget(self.btn_oneclick_claude)
            el.addLayout(cc_row)
            lay.addWidget(ep_card)

            # Client config tabs
            cfg_hdr = QtWidgets.QHBoxLayout()
            lbl_cfg = QtWidgets.QLabel("外部 AI 客户端接入配置")
            lbl_cfg.setObjectName("CardTitle")
            cfg_hdr.addWidget(lbl_cfg)
            cfg_hdr.addStretch(1)
            self.combo_client = QtWidgets.QComboBox()
            self.combo_client.addItem("Cursor / Antigravity / Claude Desktop (HTTP JSON)", "mcp_json_http")
            self.combo_client.addItem("Claude Code 终端一键命令", "claude_code_cli")
            self.combo_client.addItem("Codex CLI (~/.codex/config.toml)", "codex_toml")
            self.combo_client.addItem("通用 Stdio 桥接模式 (mcpServers JSON)", "mcp_json_stdio")
            self.combo_client.currentIndexChanged.connect(self._refresh_snippet)
            cfg_hdr.addWidget(self.combo_client)
            self.btn_copy_cfg = QtWidgets.QPushButton("复制配置")
            self.btn_copy_cfg.setObjectName("GhostBtn")
            self.btn_copy_cfg.setCursor(hand)
            self.btn_copy_cfg.clicked.connect(
                lambda: self._copy_str(self.view_snippet.toPlainText(), self.btn_copy_cfg, "已复制接入配置")
            )
            cfg_hdr.addWidget(self.btn_copy_cfg)
            lay.addLayout(cfg_hdr)

            self.view_snippet = QtWidgets.QPlainTextEdit()
            self.view_snippet.setObjectName("TrafficBodyView")
            self.view_snippet.setReadOnly(True)
            lay.addWidget(self.view_snippet, 1)

            foot = QtWidgets.QHBoxLayout()
            self.lbl_feedback = QtWidgets.QLabel("保持 MuScrcpy 打开，外部 AI 即可随时实时读取当前抓包与操控真机。")
            self.lbl_feedback.setObjectName("HintLabel")
            foot.addWidget(self.lbl_feedback, 1)
            btn_ok = QtWidgets.QPushButton("完成")
            btn_ok.setObjectName("PrimaryBtn")
            btn_ok.setMinimumWidth(84)
            btn_ok.clicked.connect(self.accept)
            foot.addWidget(btn_ok)
            lay.addLayout(foot)

            self._refresh_snippet()

        def _refresh_snippet(self):
            key = self.combo_client.currentData() or "mcp_json_http"
            self.view_snippet.setPlainText(str(self._snippets.get(key) or ""))

        def _copy_str(self, text, btn, msg):
            cb = QtWidgets.QApplication.clipboard()
            if cb is not None:
                cb.setText(text or "")
            orig = btn.text()
            btn.setText("✓ 已复制")
            self.lbl_feedback.setText(f"✅ {msg}")
            QtCore.QTimer.singleShot(1600, lambda b=btn, t=orig: b.setText(t))

        def _on_register_claude(self):
            res = mcp_bridge.register_mcp_into_claude_code(live_port=self._live_port)
            if res.get("ok"):
                self.lbl_feedback.setText(f"✅ 已写入 {res.get('path')}（服务名：muscrcpy），重启或新开 Claude Code 即刻生效！")
                if self._on_log:
                    self._on_log(f"已一键将 MuScrcpy MCP 服务写入 Claude Code ({self._mcp_url})")
            else:
                self.lbl_feedback.setText(f"❌ 写入失败：{res.get('error')}")


    class CacheCleanDialog(QtWidgets.QDialog):
        """Apple Settings-inspired Cache & Capture Log Cleaner (zero-residue local log purge + Android app cache)."""

        def __init__(self, mitm_mgr, traffic_panel=None, android_devices=None, parent=None, on_log=None, save_prefs=True):
            super().__init__(parent)
            self._mitm = mitm_mgr
            self._traffic_panel = traffic_panel
            self._android_devices = list(android_devices or [])
            self._on_log = on_log
            self._save_prefs = bool(save_prefs)

            self.setWindowTitle("缓存与抓包日志清理")
            self.setMinimumWidth(560)
            self.setMaximumWidth(620)
            hand = _qt_enum(QtCore.Qt, "CursorShape", "PointingHandCursor")

            lay = QtWidgets.QVBoxLayout(self)
            lay.setContentsMargins(22, 18, 22, 16)
            lay.setSpacing(12)

            # Header
            hdr = QtWidgets.QHBoxLayout()
            hdr.setSpacing(10)
            lbl_t = QtWidgets.QLabel("缓存与抓包日志清理")
            lbl_t.setObjectName("PageTitle")
            hdr.addWidget(lbl_t)
            self.lbl_total_badge = QtWidgets.QLabel("正在统计...")
            self.lbl_total_badge.setObjectName("IosBadge")
            hdr.addWidget(self.lbl_total_badge)
            hdr.addStretch(1)
            lay.addLayout(hdr)

            lbl_sub = QtWidgets.QLabel(
                "抓包列表点击「删除 / 清空」会同步销毁本地原始报文文件；也可在此一键彻底清空所有本机抓包缓存、AI 临时截图或手机端 App 缓存。"
            )
            lbl_sub.setObjectName("SecLabel")
            lbl_sub.setWordWrap(True)
            lay.addWidget(lbl_sub)

            # Local storage card
            local_card = QtWidgets.QFrame()
            local_card.setObjectName("Card")
            cl = QtWidgets.QVBoxLayout(local_card)
            cl.setContentsMargins(16, 12, 16, 12)
            cl.setSpacing(10)

            # Row 1: Traffic Capture Logs (~/.muscrcpy_captures)
            r_cap = QtWidgets.QHBoxLayout()
            r_cap.setSpacing(10)
            c_cap = QtWidgets.QVBoxLayout()
            c_cap.setSpacing(2)
            t_cap = QtWidgets.QLabel("本机抓包日志缓存 (~/.muscrcpy_captures)")
            t_cap.setObjectName("CardTitle")
            self.lbl_cap_stat = QtWidgets.QLabel("计算中...")
            self.lbl_cap_stat.setObjectName("HintLabel")
            c_cap.addWidget(t_cap)
            c_cap.addWidget(self.lbl_cap_stat)
            r_cap.addLayout(c_cap, 1)
            self.btn_clean_cap = QtWidgets.QPushButton("清除抓包日志")
            self.btn_clean_cap.setObjectName("GhostDangerBtn")
            self.btn_clean_cap.setCursor(hand)
            self.btn_clean_cap.clicked.connect(self._on_clean_captures)
            r_cap.addWidget(self.btn_clean_cap)
            cl.addLayout(r_cap)

            div1 = QtWidgets.QFrame()
            div1.setObjectName("Divider")
            cl.addWidget(div1)

            # Row 2: AI Workbench Temp Sessions & Screenshots (~/.muscrcpy_sessions)
            r_sess = QtWidgets.QHBoxLayout()
            r_sess.setSpacing(10)
            c_sess = QtWidgets.QVBoxLayout()
            c_sess.setSpacing(2)
            t_sess = QtWidgets.QLabel("AI 逆向临时截图与校验缓存 (~/.muscrcpy_sessions)")
            t_sess.setObjectName("CardTitle")
            self.lbl_sess_stat = QtWidgets.QLabel("计算中...")
            self.lbl_sess_stat.setObjectName("HintLabel")
            c_sess.addWidget(t_sess)
            c_sess.addWidget(self.lbl_sess_stat)
            r_sess.addLayout(c_sess, 1)
            self.btn_clean_sess = QtWidgets.QPushButton("清除 AI 缓存")
            self.btn_clean_sess.setObjectName("GhostBtn")
            self.btn_clean_sess.setCursor(hand)
            self.btn_clean_sess.clicked.connect(self._on_clean_sessions)
            r_sess.addWidget(self.btn_clean_sess)
            cl.addLayout(r_sess)

            div2 = QtWidgets.QFrame()
            div2.setObjectName("Divider")
            cl.addWidget(div2)

            # Row 3: Zero-retention on exit preference (Default ON per user preference!)
            prefs = load_gui_prefs()
            auto_purge = bool(prefs.get("auto_purge_captures_on_exit", True))
            self.chk_auto_purge = ui_theme.MacToggleSwitch("退出软件时自动销毁本机抓包日志（不留存历史抓包文件）")
            self.chk_auto_purge.setChecked(auto_purge)
            self.chk_auto_purge.toggled.connect(self._on_toggle_auto_purge)
            cl.addWidget(self.chk_auto_purge)
            lay.addWidget(local_card)

            # Mobile Android App Cache Card
            mob_card = QtWidgets.QFrame()
            mob_card.setObjectName("Card")
            ml = QtWidgets.QVBoxLayout(mob_card)
            ml.setContentsMargins(16, 12, 16, 12)
            ml.setSpacing(8)
            r_mob = QtWidgets.QHBoxLayout()
            r_mob.setSpacing(8)
            t_mob = QtWidgets.QLabel("手机端前台 App 缓存清理 (Android)")
            t_mob.setObjectName("CardTitle")
            r_mob.addWidget(t_mob, 1)
            if self._android_devices:
                d0 = self._android_devices[0]
                dname = d0.get("alias") or d0.get("name") or d0.get("serial") or "Android"
                lbl_d = QtWidgets.QLabel(f"● {dname}")
                lbl_d.setObjectName("OnlineLabel")
                r_mob.addWidget(lbl_d)
            else:
                lbl_d = QtWidgets.QLabel("○ 未连接 Android 设备")
                lbl_d.setObjectName("OfflineLabel")
                r_mob.addWidget(lbl_d)
            ml.addLayout(r_mob)

            mob_btns = QtWidgets.QHBoxLayout()
            mob_btns.setSpacing(8)
            self.btn_and_cache = QtWidgets.QPushButton("清前台 App 缓存（保留登录态）")
            self.btn_and_cache.setObjectName("GhostBtn")
            self.btn_and_cache.setCursor(hand)
            self.btn_and_cache.setEnabled(bool(self._android_devices))
            self.btn_and_cache.clicked.connect(lambda: self._on_clean_android(full_reset=False))
            self.btn_and_reset = QtWidgets.QPushButton("彻底重置前台 App 数据 (pm clear)")
            self.btn_and_reset.setObjectName("GhostDangerBtn")
            self.btn_and_reset.setCursor(hand)
            self.btn_and_reset.setEnabled(bool(self._android_devices))
            self.btn_and_reset.clicked.connect(lambda: self._on_clean_android(full_reset=True))
            mob_btns.addWidget(self.btn_and_cache, 1)
            mob_btns.addWidget(self.btn_and_reset, 1)
            ml.addLayout(mob_btns)
            lay.addWidget(mob_card)

            self.lbl_feedback = QtWidgets.QLabel("提示：AI 供应商 API Key 与设备备注等核心设置均独立保存，清理缓存不会丢失配置。")
            self.lbl_feedback.setObjectName("HintLabel")
            self.lbl_feedback.setWordWrap(True)
            lay.addWidget(self.lbl_feedback)

            # Footer
            foot = QtWidgets.QHBoxLayout()
            foot.setSpacing(8)
            self.btn_purge_all = QtWidgets.QPushButton("⚡ 一键彻底清空全部本机缓存与抓包日志")
            self.btn_purge_all.setObjectName("PrimaryBtn")
            self.btn_purge_all.setCursor(hand)
            self.btn_purge_all.clicked.connect(self._on_purge_all_local)
            foot.addWidget(self.btn_purge_all)
            foot.addStretch(1)
            btn_close = QtWidgets.QPushButton("完成")
            btn_close.setMinimumWidth(80)
            btn_close.clicked.connect(self.accept)
            foot.addWidget(btn_close)
            lay.addLayout(foot)

            self._refresh_stats()

        @staticmethod
        def _fmt_bytes(num):
            n = int(num or 0)
            if n <= 0:
                return "0 B"
            if n < 1024:
                return f"{n} B"
            if n < 1024 * 1024:
                return f"{n / 1024.0:.1f} KB"
            return f"{n / (1024.0 * 1024.0):.2f} MB"

        def _refresh_stats(self):
            st = drivers.inspect_local_muscrcpy_cache()
            cap = st.get("captures") or {}
            sess = st.get("sessions") or {}
            tot = int(st.get("total_bytes") or 0)
            self.lbl_total_badge.setText(f"本机占用 {self._fmt_bytes(tot)}" if tot > 0 else "✓ 磁盘零残留 (0 B)")
            self.lbl_total_badge.setObjectName("IosBadge" if tot > 0 else "EnvOkBadge")
            self.lbl_total_badge.style().unpolish(self.lbl_total_badge)
            self.lbl_total_badge.style().polish(self.lbl_total_badge)
            self.lbl_cap_stat.setText(
                f"{cap.get('files', 0)} 个报文文件 · {self._fmt_bytes(cap.get('bytes', 0))}（含请求/响应与 WS 单帧）"
            )
            self.lbl_sess_stat.setText(
                f"{sess.get('files', 0)} 个临时文件 · {self._fmt_bytes(sess.get('bytes', 0))}（不影响已配置的 AI 模型与 Key）"
            )
            self.btn_clean_cap.setEnabled(int(cap.get("bytes") or 0) > 0 or int(cap.get("dirs") or 0) > 0)
            self.btn_clean_sess.setEnabled(int(sess.get("bytes") or 0) > 0 or int(sess.get("dirs") or 0) > 0)

        def _on_toggle_auto_purge(self, checked):
            if not self._save_prefs:
                return
            prefs = load_gui_prefs()
            prefs["auto_purge_captures_on_exit"] = bool(checked)
            save_gui_prefs(prefs)

        def _on_clean_captures(self):
            if self._traffic_panel is not None:
                self._traffic_panel.action_clear_flows()
            r = drivers.clear_local_muscrcpy_cache(target="captures", mitm_mgr=self._mitm)
            msg = f"✓ 已彻底清空本机抓包日志（释放 {self._fmt_bytes(r.get('freed_bytes', 0))}，磁盘零留存）"
            self.lbl_feedback.setText(msg)
            if self._on_log:
                self._on_log(msg)
            self._refresh_stats()

        def _on_clean_sessions(self):
            r = drivers.clear_local_muscrcpy_cache(target="sessions", mitm_mgr=self._mitm)
            msg = f"✓ 已清理 AI 临时截图与校验缓存（释放 {self._fmt_bytes(r.get('freed_bytes', 0))}）"
            self.lbl_feedback.setText(msg)
            if self._on_log:
                self._on_log(msg)
            self._refresh_stats()

        def _on_purge_all_local(self):
            if self._traffic_panel is not None:
                self._traffic_panel.action_clear_flows()
            r = drivers.clear_local_muscrcpy_cache(target="all", mitm_mgr=self._mitm)
            msg = f"✓ 已彻底清空全部抓包日志与本机缓存（共释放 {self._fmt_bytes(r.get('freed_bytes', 0))}，磁盘零残留）"
            self.lbl_feedback.setText(msg)
            if self._on_log:
                self._on_log(msg)
            self._refresh_stats()

        def _on_clean_android(self, full_reset=False):
            if not self._android_devices:
                return
            d0 = self._android_devices[0]
            serial = d0.get("serial") or d0.get("id")
            if full_reset:
                ans = QtWidgets.QMessageBox.question(
                    self,
                    "确认重置前台 App 数据",
                    "将对手机当前前台 App 执行 `pm clear`（会退出登录并清空本地数据），是否继续？",
                )
                yes_btn = _qt_enum(QtWidgets.QMessageBox, "StandardButton", "Yes")
                if ans != yes_btn:
                    return
            self.lbl_feedback.setText("⏳ 正在清理手机前台 App 缓存...")
            QtWidgets.QApplication.processEvents()
            res = drivers.clear_android_app_cache(serial, full_reset=full_reset, relaunch=True)
            if res.get("ok"):
                msg = f"✓ {res.get('message')}"
            else:
                msg = f"✕ {res.get('error')}"
            self.lbl_feedback.setText(msg)
            if self._on_log:
                self._on_log(msg)


    class ToolboxPanel(QtWidgets.QWidget):
        """ProxyPin-style Reverse Engineering Codec / Crypto / JWT / Timestamp Toolbox."""

        def __init__(self, parent=None, on_log=None):
            super().__init__(parent)
            self.setObjectName("TransparentBox")
            self._on_log = on_log
            self._build_ui()

        def _build_ui(self):
            hand = _qt_enum(QtCore.Qt, "CursorShape", "PointingHandCursor")
            lay = QtWidgets.QVBoxLayout(self)
            lay.setContentsMargins(22, 16, 22, 14)
            lay.setSpacing(10)

            hdr = QtWidgets.QHBoxLayout()
            hdr.setSpacing(8)
            title_col = QtWidgets.QVBoxLayout()
            title_col.setSpacing(2)
            lbl_t = QtWidgets.QLabel("逆向编码工具箱")
            lbl_t.setObjectName("PageTitle")
            lbl_s = QtWidgets.QLabel("常用编码转换 · JWT 拆解 · 时间戳 · 哈希与 HMAC")
            lbl_s.setObjectName("SecLabel")
            title_col.addWidget(lbl_t)
            title_col.addWidget(lbl_s)
            hdr.addLayout(title_col, 1)

            btn_now = QtWidgets.QPushButton("当前时间戳")
            btn_now.setObjectName("GhostBtn")
            btn_now.setCursor(hand)
            btn_now.setToolTip("填入当前 Unix 秒 / 毫秒时间戳")
            btn_now.clicked.connect(self._insert_now_timestamp)
            hdr.addWidget(btn_now)

            btn_swap = QtWidgets.QPushButton("结果回填输入 ⇅")
            btn_swap.setObjectName("GhostBtn")
            btn_swap.setCursor(hand)
            btn_swap.clicked.connect(self._swap_io)
            hdr.addWidget(btn_swap)

            btn_copy = QtWidgets.QPushButton("复制结果")
            btn_copy.setObjectName("PrimaryBtn")
            btn_copy.setCursor(hand)
            btn_copy.clicked.connect(self._copy_output)
            hdr.addWidget(btn_copy)

            btn_clear = QtWidgets.QPushButton("清空")
            btn_clear.setObjectName("GhostDangerBtn")
            btn_clear.setCursor(hand)
            btn_clear.clicked.connect(self._clear_all)
            hdr.addWidget(btn_clear)
            lay.addLayout(hdr)

            # Action buttons strip (clean 4-column responsive grid so buttons NEVER clip!)
            strip = QtWidgets.QFrame()
            strip.setObjectName("SubtleStrip")
            grid = QtWidgets.QGridLayout(strip)
            grid.setContentsMargins(12, 10, 12, 10)
            grid.setHorizontalSpacing(8)
            grid.setVerticalSpacing(7)

            ops = [
                ("URL 编码", "url_enc"),
                ("URL 解码", "url_dec"),
                ("Base64 编码", "b64_enc"),
                ("Base64 解码", "b64_dec"),
                ("Hex 编码", "hex_enc"),
                ("Hex 解码", "hex_dec"),
                ("Unicode → 中文", "uni_dec"),
                ("中文 → Unicode", "uni_enc"),
                ("JWT 拆解", "jwt"),
                ("时间戳 ⇄ 日期", "ts"),
                ("JSON 格式化", "json_fmt"),
                ("JSON 压缩", "json_min"),
                ("MD5", "md5"),
                ("SHA1", "sha1"),
                ("SHA256", "sha256"),
                ("HMAC-SHA256", "hmac_sha256"),
            ]
            cols = 4
            for i, (label, op) in enumerate(ops):
                b = QtWidgets.QPushButton(label)
                b.setObjectName("SmallActionBtn")
                b.setMinimumHeight(28)
                b.setCursor(hand)
                b.clicked.connect(lambda _=False, k=op: self.run_transform(k))
                grid.addWidget(b, i // cols, i % cols)
            for c in range(cols):
                grid.setColumnStretch(c, 1)

            hmac_row = QtWidgets.QHBoxLayout()
            hmac_row.setSpacing(8)
            lbl_hk = QtWidgets.QLabel("HMAC 密钥 (可选)：")
            lbl_hk.setObjectName("HintLabel")
            self.edit_hmac_key = QtWidgets.QLineEdit()
            self.edit_hmac_key.setPlaceholderText("计算 HMAC-SHA256 时输入密钥，其余操作无需填写")
            hmac_row.addWidget(lbl_hk)
            hmac_row.addWidget(self.edit_hmac_key, 1)
            grid.addLayout(hmac_row, (len(ops) + cols - 1) // cols, 0, 1, cols)
            lay.addWidget(strip)

            # Side-by-side Input & Output cards
            orient_v = _qt_enum(QtCore.Qt, "Orientation", "Vertical")
            splitter = QtWidgets.QSplitter(orient_v)
            splitter.setChildrenCollapsible(False)

            in_card = QtWidgets.QFrame()
            in_card.setObjectName("Card")
            il = QtWidgets.QVBoxLayout(in_card)
            il.setContentsMargins(12, 10, 12, 10)
            il.setSpacing(6)
            ihdr = QtWidgets.QHBoxLayout()
            lbl_in = QtWidgets.QLabel("输入内容 (Input)")
            lbl_in.setObjectName("CardTitle")
            self.lbl_in_meta = QtWidgets.QLabel("0 字符 · 0 字节")
            self.lbl_in_meta.setObjectName("HintLabel")
            ihdr.addWidget(lbl_in)
            ihdr.addStretch(1)
            ihdr.addWidget(self.lbl_in_meta)
            il.addLayout(ihdr)
            self.edit_in = QtWidgets.QPlainTextEdit()
            self.edit_in.setObjectName("TrafficBodyView")
            self.edit_in.setPlaceholderText("在此粘贴抓包中的 sign 入参、Base64 密文、JWT Token、时间戳或 JSON 报文...")
            self.edit_in.textChanged.connect(self._update_in_meta)
            il.addWidget(self.edit_in, 1)

            out_card = QtWidgets.QFrame()
            out_card.setObjectName("Card")
            ol = QtWidgets.QVBoxLayout(out_card)
            ol.setContentsMargins(12, 10, 12, 10)
            ol.setSpacing(6)
            ohdr = QtWidgets.QHBoxLayout()
            lbl_out = QtWidgets.QLabel("转换结果 (Output)")
            lbl_out.setObjectName("CardTitle")
            self.lbl_out_status = QtWidgets.QLabel("点击上方任一功能按钮即可即时转换")
            self.lbl_out_status.setObjectName("HintLabel")
            ohdr.addWidget(lbl_out)
            ohdr.addStretch(1)
            ohdr.addWidget(self.lbl_out_status)
            ol.addLayout(ohdr)
            self.edit_out = QtWidgets.QPlainTextEdit()
            self.edit_out.setObjectName("TrafficBodyView")
            self.edit_out.setReadOnly(True)
            ol.addWidget(self.edit_out, 1)

            splitter.addWidget(in_card)
            splitter.addWidget(out_card)
            splitter.setStretchFactor(0, 1)
            splitter.setStretchFactor(1, 1)
            lay.addWidget(splitter, 1)

        def _update_in_meta(self):
            txt = self.edit_in.toPlainText()
            self.lbl_in_meta.setText(f"{len(txt)} 字符 · {len(txt.encode('utf-8'))} 字节")

        def _insert_now_timestamp(self):
            now_ms = int(time.time() * 1000)
            self.edit_in.setPlainText(str(now_ms))
            self.run_transform("ts")

        def _swap_io(self):
            out = self.edit_out.toPlainText()
            if out:
                self.edit_in.setPlainText(out)

        def _copy_output(self):
            cb = QtWidgets.QApplication.clipboard()
            if cb is not None:
                cb.setText(self.edit_out.toPlainText())
            self.lbl_out_status.setText("✓ 已复制转换结果到剪贴板")

        def _clear_all(self):
            self.edit_in.clear()
            self.edit_out.clear()
            self.lbl_out_status.setText("已清空")

        @staticmethod
        def _b64url_decode(seg):
            pad = "=" * ((4 - len(seg) % 4) % 4)
            return base64.urlsafe_b64decode((seg + pad).encode("ascii"))

        def run_transform(self, op):
            raw = self.edit_in.toPlainText()
            stripped = raw.strip()
            try:
                if op == "url_enc":
                    out = urllib.parse.quote(raw, safe="")
                    label = "URL 编码完成"
                elif op == "url_dec":
                    out = urllib.parse.unquote_plus(raw) if "+" in raw and "%" in raw else urllib.parse.unquote(raw)
                    label = "URL 解码完成"
                elif op == "b64_enc":
                    out = base64.b64encode(raw.encode("utf-8")).decode("ascii")
                    label = "Base64 编码完成"
                elif op == "b64_dec":
                    clean = "".join(stripped.split())
                    pad = "=" * ((4 - len(clean) % 4) % 4)
                    b_fn = base64.urlsafe_b64decode if ("-" in clean or "_" in clean) else base64.b64decode
                    dec = b_fn((clean + pad).encode("ascii"))
                    try:
                        out = dec.decode("utf-8")
                        label = f"Base64 解码完成 (UTF-8 · {len(dec)} 字节)"
                    except UnicodeDecodeError:
                        out = f"[二进制数据 {len(dec)} 字节 · Hex 预览]\n{dec.hex()}"
                        label = f"Base64 解码为二进制 ({len(dec)} 字节)"
                elif op == "hex_enc":
                    out = raw.encode("utf-8").hex()
                    label = "Hex 编码完成"
                elif op == "hex_dec":
                    clean_hex = "".join(stripped.replace("0x", "").replace(":", "").split())
                    dec = binascii.unhexlify(clean_hex)
                    try:
                        out = dec.decode("utf-8")
                    except UnicodeDecodeError:
                        out = dec.decode("latin-1", errors="replace")
                    label = f"Hex 解码完成 ({len(dec)} 字节)"
                elif op == "uni_dec":
                    out = raw.encode("utf-8").decode("unicode_escape").encode("latin-1", errors="backslashreplace").decode("utf-8", errors="replace") if "\\u" in raw else raw
                    if "\\u" in raw:
                        try:
                            out = json.loads(f'"{raw.replace(chr(34), chr(92) + chr(34))}"')
                        except Exception:
                            pass
                    label = "Unicode 转中文完成"
                elif op == "uni_enc":
                    out = "".join(f"\\u{ord(ch):04x}" if ord(ch) > 127 else ch for ch in raw)
                    label = "中文转 Unicode 完成"
                elif op == "jwt":
                    parts = stripped.split(".")
                    if len(parts) < 2:
                        raise ValueError("不是有效的 JWT 格式（至少包含 Header.Payload 两段）")
                    hdr_obj = json.loads(self._b64url_decode(parts[0]).decode("utf-8", errors="replace"))
                    pay_obj = json.loads(self._b64url_decode(parts[1]).decode("utf-8", errors="replace"))
                    sig_hex = self._b64url_decode(parts[2]).hex() if len(parts) > 2 and parts[2] else "(无签名)"
                    lines = [
                        "// Header",
                        json.dumps(hdr_obj, ensure_ascii=False, indent=2),
                        "\n// Payload",
                        json.dumps(pay_obj, ensure_ascii=False, indent=2),
                        f"\n// Signature (Hex)\n{sig_hex}",
                    ]
                    for tk in ("exp", "iat", "nbf"):
                        if isinstance(pay_obj.get(tk), (int, float)):
                            dt_s = datetime.datetime.fromtimestamp(pay_obj[tk]).strftime("%Y-%m-%d %H:%M:%S")
                            lines.append(f"// {tk} = {pay_obj[tk]} ({dt_s})")
                    out = "\n".join(lines)
                    label = "JWT 拆解完成"
                elif op == "ts":
                    if stripped.isdigit() or (stripped.startswith("-") and stripped[1:].isdigit()):
                        val = int(stripped)
                        sec = val / 1000.0 if abs(val) >= 10_000_000_000 else float(val)
                        dt_local = datetime.datetime.fromtimestamp(sec)
                        dt_utc = datetime.datetime.fromtimestamp(sec, tz=datetime.timezone.utc)
                        out = (
                            f"本地时间: {dt_local.strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]}\n"
                            f"UTC 时间: {dt_utc.strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]}Z\n"
                            f"秒级 (10位): {int(sec)}\n"
                            f"毫秒 (13位): {int(sec * 1000)}"
                        )
                        label = "时间戳 → 日期解析完成"
                    else:
                        dt = None
                        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y/%m/%d %H:%M:%S", "%Y-%m-%d", "%Y-%m-%dT%H:%M:%S"):
                            try:
                                dt = datetime.datetime.strptime(stripped.rstrip("Z"), fmt)
                                break
                            except ValueError:
                                continue
                        if dt is None:
                            raise ValueError("请输入 10/13 位时间戳，或 YYYY-MM-DD HH:MM:SS 格式日期")
                        ts_s = int(dt.timestamp())
                        out = f"秒级 (10位): {ts_s}\n毫秒 (13位): {ts_s * 1000}\n格式化时间: {dt.strftime('%Y-%m-%d %H:%M:%S')}"
                        label = "日期 → 时间戳转换完成"
                elif op == "json_fmt":
                    parsed = json.loads(stripped)
                    out = json.dumps(parsed, ensure_ascii=False, indent=2)
                    label = "JSON 格式化完成"
                elif op == "json_min":
                    parsed = json.loads(stripped)
                    out = json.dumps(parsed, ensure_ascii=False, separators=(",", ":"))
                    label = "JSON 压缩完成"
                elif op in ("md5", "sha1", "sha256"):
                    data = raw.encode("utf-8")
                    h = getattr(hashlib, op)(data).hexdigest()
                    h_b64 = base64.b64encode(bytes.fromhex(h)).decode("ascii")
                    out = f"小写 Hex: {h}\n大写 Hex: {h.upper()}\nBase64:   {h_b64}"
                    label = f"{op.upper()} 摘要计算完成 ({len(data)} 字节)"
                elif op == "hmac_sha256":
                    key_s = self.edit_hmac_key.text()
                    digest = hmac.new(key_s.encode("utf-8"), raw.encode("utf-8"), hashlib.sha256).digest()
                    out = (
                        f"HMAC Key: {key_s or '(空密钥)'}\n"
                        f"小写 Hex: {digest.hex()}\n"
                        f"大写 Hex: {digest.hex().upper()}\n"
                        f"Base64:   {base64.b64encode(digest).decode('ascii')}"
                    )
                    label = "HMAC-SHA256 计算完成"
                else:
                    out = raw
                    label = "完成"
                self.edit_out.setPlainText(out)
                self.lbl_out_status.setText(f"✓ {label}")
            except Exception as exc:
                self.edit_out.setPlainText(f"转换失败：{exc}")
                self.lbl_out_status.setText(f"✕ 转换失败：{exc}")


    class MobileScrcpyWindow(QtWidgets.QMainWindow):
        DEFAULT_FOOTER_HINT = (
            "双击设备卡改 IP · 左键点击 / 长按 / 60Hz 跟手拖动 · 右键 Home · 拖入 .ipa / .apk 安装"
        )

        def __init__(self, app_ref=None, skip_startup_timers=False):
            super().__init__()
            self._app_ref = app_ref or QtWidgets.QApplication.instance()
            self._skip_startup_timers = bool(skip_startup_timers)
            self.setWindowTitle(APP_NAME)
            self.resize(1380, 860)
            self.setMinimumSize(920, 560)
            self.setAcceptDrops(True)
            self._collapsed_size = QtCore.QSize(1380, 860)
            self._ai_expanded = False
            self._traffic_open = False
            self._active_page_idx = 0
            self._sidebar_collapsed = False
            mod_hint = "⌘" if platform.system() == "Darwin" else "Ctrl+"
            self._nav_labels = {
                "devices": "  设备管理",
                "traffic": "  抓包日志",
                "toolbox": "  编码工具",
                "ai": "  AI 逆向",
                "mcp": "  MCP 服务 ●",
                "cache": "  清理缓存",
                "keys": f"  快捷键  {mod_hint}/",
                "env": "  环境检测",
                "about": "  关于作者",
            }

            self.fleet = fleet.FleetManager()
            self.mitm = drivers.MitmCaptureManager()
            self.mcp_http = None
            self._mcp_url = f"http://127.0.0.1:{mcp_bridge.DEFAULT_MCP_HTTP_PORT}/mcp"
            if not skip_startup_timers:
                try:
                    mcp_disp = mcp_bridge.MuScrcpyMcpDispatcher(
                        fleet_mgr=self.fleet,
                        mitm_mgr=self.mitm,
                    )
                    self.mcp_http = mcp_bridge.LiveMcpHttpServer(
                        mcp_disp,
                        host="127.0.0.1",
                        port=mcp_bridge.DEFAULT_MCP_HTTP_PORT,
                    )
                    self.mcp_http.start()
                    self._mcp_url = self.mcp_http.endpoint_url()
                except Exception:
                    self.mcp_http = None
            self.devices = []
            self._checked_ids = set()
            self._mirror_procs = {}
            self._logs = []
            self._theme_override = None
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
            if not skip_startup_timers:
                prefs = load_gui_prefs()
                if prefs.get("sidebar_collapsed"):
                    self.action_toggle_sidebar_collapse(True, persist=False)
            self._refresh_theme_icons()
            self._record_log(
                f"控制台就绪 · 外观跟随系统 ({'深色' if self._is_dark else '浅色'}) · "
                f"MCP={self._mcp_url} · "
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
        def _apply_theme(self, force=False, override_dark=None):
            if override_dark is not None:
                self._theme_override = bool(override_dark)
            new_dark = self._theme_override if self._theme_override is not None else detect_system_dark_mode(self._app_ref)
            if force or new_dark != self._is_dark:
                self._is_dark = new_dark
                if self._app_ref is not None:
                    self._app_ref.setStyleSheet(build_apple_stylesheet(self._is_dark))
                if hasattr(self, "nav_devices"):
                    self._refresh_theme_icons()
                if getattr(self, "devices", None):
                    self._render_devices(self.devices)

        def _refresh_theme_icons(self):
            p = ui_theme.get_palette(self._is_dark)
            fg = p["icon_fg"]
            muted = p["icon_muted"]
            acc = p["sidebar_active_fg"]
            dng = p["danger_text"]
            if hasattr(self, "btn_collapse_sb"):
                col_ico = "sidebar_expand" if self._sidebar_collapsed else "sidebar_collapse"
                self.btn_collapse_sb.setIcon(ui_theme.make_vector_icon(col_ico, fg, 16))
            self.nav_devices.setIcon(ui_theme.make_vector_icon("smartphone", acc if self.nav_devices.isChecked() else fg, 16))
            self.nav_traffic.setIcon(ui_theme.make_vector_icon("activity", acc if self.nav_traffic.isChecked() else fg, 16))
            if hasattr(self, "nav_toolbox"):
                self.nav_toolbox.setIcon(ui_theme.make_vector_icon("toolbox", acc if self.nav_toolbox.isChecked() else fg, 16))
            self.nav_ai.setIcon(ui_theme.make_vector_icon("sparkles", acc if self.nav_ai.isChecked() else fg, 16))
            if hasattr(self, "btn_nav_mcp"):
                mcp_col = p["online_fg"] if self.mcp_http is not None else muted
                self.btn_nav_mcp.setIcon(ui_theme.make_vector_icon("mcp", mcp_col, 15))
            if hasattr(self, "btn_nav_cache"):
                self.btn_nav_cache.setIcon(ui_theme.make_vector_icon("broom", muted, 15))
            self.btn_nav_keys.setIcon(ui_theme.make_vector_icon("keyboard", muted, 15))
            self.btn_env.setIcon(ui_theme.make_vector_icon("shield", muted, 15))
            self.btn_nav_about.setIcon(ui_theme.make_vector_icon("info", muted, 15))
            self.btn_add.setIcon(ui_theme.make_vector_icon("plus", fg, 15))
            self.btn_refresh.setIcon(ui_theme.make_vector_icon("refresh", fg, 15))
            self.btn_tile.setIcon(ui_theme.make_vector_icon("grid", fg, 15))
            self.btn_stop_all.setIcon(ui_theme.make_vector_icon("stop", dng, 14))
            self.btn_install.setIcon(ui_theme.make_vector_icon("package", fg, 15))
            if hasattr(self, "btn_dev_clear_cache"):
                self.btn_dev_clear_cache.setIcon(ui_theme.make_vector_icon("broom", fg, 15))
            if hasattr(self, "traffic_panel") and hasattr(self.traffic_panel, "refresh_theme_icons"):
                self.traffic_panel.refresh_theme_icons(self._is_dark)
            if hasattr(self, "ai_panel") and hasattr(self.ai_panel, "refresh_theme_icons"):
                self.ai_panel.refresh_theme_icons(self._is_dark)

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

        # ---- Modern macOS OrbStack / Proxyman Sidebar Layout ----
        def _build_ui(self):
            central = QtWidgets.QWidget(self)
            self.setCentralWidget(central)
            shell = QtWidgets.QHBoxLayout(central)
            shell.setContentsMargins(0, 0, 0, 0)
            shell.setSpacing(0)

            # Native App Menu on macOS only
            if platform.system() == "Darwin":
                try:
                    mb = self.menuBar()
                    app_menu = mb.addMenu(APP_NAME)
                    act_about = app_menu.addAction(f"关于 {APP_NAME}")
                    about_role = _qt_enum(QtWidgets.QAction, "MenuRole", "AboutRole") if hasattr(QtWidgets, "QAction") else _qt_enum(QtGui.QAction, "MenuRole", "AboutRole")
                    act_about.setMenuRole(about_role)
                    act_about.triggered.connect(self.action_open_about_dialog)
                    act_keys = app_menu.addAction("快捷键一览...")
                    act_keys.triggered.connect(self.action_open_shortcuts_dialog)
                except Exception:
                    pass

            mod_hint = "⌘" if platform.system() == "Darwin" else "Ctrl+"
            cursor_hand = _qt_enum(QtCore.Qt, "CursorShape", "PointingHandCursor")

            # 1. Collapsible Left macOS / ProxyPin Navigation Sidebar (192px <-> 58px Icon Rail)
            self.sidebar = QtWidgets.QFrame()
            self.sidebar.setObjectName("Sidebar")
            self.sidebar.setFixedWidth(192)
            self._sb_lay = QtWidgets.QVBoxLayout(self.sidebar)
            self._sb_lay.setContentsMargins(12, 14, 12, 12)
            self._sb_lay.setSpacing(4)

            # Brand header + Collapsible Sidebar Button
            brand_row = QtWidgets.QHBoxLayout()
            brand_row.setContentsMargins(4, 0, 2, 8)
            brand_row.setSpacing(8)
            self.btn_avatar = None
            if os.path.isfile(APP_ICON_PNG):
                self.btn_avatar = QtWidgets.QPushButton()
                self.btn_avatar.setObjectName("AvatarBtn")
                self.btn_avatar.setIcon(QtGui.QIcon(APP_ICON_PNG))
                self.btn_avatar.setIconSize(QtCore.QSize(30, 30))
                self.btn_avatar.setFixedSize(32, 32)
                self.btn_avatar.setToolTip(f"关于 {APP_NAME} · 作者：{AUTHOR_NAME}")
                self.btn_avatar.setCursor(cursor_hand)
                self.btn_avatar.clicked.connect(self.action_open_about_dialog)
                brand_row.addWidget(self.btn_avatar)

            self.brand_txt_box = QtWidgets.QWidget()
            self.brand_txt_box.setObjectName("TransparentBox")
            brand_txt = QtWidgets.QVBoxLayout(self.brand_txt_box)
            brand_txt.setContentsMargins(0, 0, 0, 0)
            brand_txt.setSpacing(0)
            lbl_brand = QtWidgets.QLabel(APP_NAME)
            lbl_brand.setObjectName("SidebarBrand")
            lbl_ver = QtWidgets.QLabel(f"v{APP_VERSION}")
            lbl_ver.setObjectName("SidebarVer")
            brand_txt.addWidget(lbl_brand)
            brand_txt.addWidget(lbl_ver)
            brand_row.addWidget(self.brand_txt_box, 1)

            self.btn_collapse_sb = QtWidgets.QPushButton()
            self.btn_collapse_sb.setObjectName("IconBtn")
            self.btn_collapse_sb.setFixedSize(30, 30)
            self.btn_collapse_sb.setIconSize(QtCore.QSize(16, 16))
            self.btn_collapse_sb.setCursor(cursor_hand)
            self.btn_collapse_sb.setToolTip(f"收起 / 展开左侧导航栏 ({mod_hint}B)")
            self.btn_collapse_sb.clicked.connect(lambda: self.action_toggle_sidebar_collapse())
            brand_row.addWidget(self.btn_collapse_sb)
            self._sb_lay.addLayout(brand_row)

            self.lbl_sb_sec = QtWidgets.QLabel("工作台")
            self.lbl_sb_sec.setObjectName("SidebarSection")
            self._sb_lay.addWidget(self.lbl_sb_sec)

            self.nav_devices = QtWidgets.QPushButton(self._nav_labels["devices"])
            self.nav_devices.setObjectName("NavBtn")
            self.nav_devices.setCheckable(True)
            self.nav_devices.setChecked(True)
            self.nav_devices.setIconSize(QtCore.QSize(16, 16))
            self.nav_devices.setToolTip("设备管理与多机 60FPS 投屏")
            self.nav_devices.setCursor(cursor_hand)
            self.nav_devices.clicked.connect(lambda: self.switch_workspace_page(0))
            self._sb_lay.addWidget(self.nav_devices)

            self.nav_traffic = QtWidgets.QPushButton(self._nav_labels["traffic"])
            self.nav_traffic.setObjectName("NavBtn")
            self.nav_traffic.setCheckable(True)
            self.nav_traffic.setIconSize(QtCore.QSize(16, 16))
            self.nav_traffic.setToolTip(f"MuProxy 抓包工作台 · HTTPS / WebSocket单帧 / SOCKS5 / H3 ({mod_hint}G)")
            self.nav_traffic.setCursor(cursor_hand)
            self.nav_traffic.clicked.connect(lambda: self.switch_workspace_page(1))
            self._sb_lay.addWidget(self.nav_traffic)
            self.btn_traffic = self.nav_traffic

            self.nav_toolbox = QtWidgets.QPushButton(self._nav_labels["toolbox"])
            self.nav_toolbox.setObjectName("NavBtn")
            self.nav_toolbox.setCheckable(True)
            self.nav_toolbox.setIconSize(QtCore.QSize(16, 16))
            self.nav_toolbox.setToolTip(f"逆向编码与哈希工具箱 · URL / Base64 / Hex / JWT / 时间戳 ({mod_hint}E)")
            self.nav_toolbox.setCursor(cursor_hand)
            self.nav_toolbox.clicked.connect(lambda: self.switch_workspace_page(2))
            self._sb_lay.addWidget(self.nav_toolbox)

            self.nav_ai = QtWidgets.QPushButton(self._nav_labels["ai"])
            self.nav_ai.setObjectName("NavBtn")
            self.nav_ai.setCheckable(True)
            self.nav_ai.setIconSize(QtCore.QSize(16, 16))
            self.nav_ai.setToolTip(f"展开 / 收起右侧 AI 逆向工作台 · 自动同步 CC-Switch ({mod_hint}K)")
            self.nav_ai.setCursor(cursor_hand)
            self.nav_ai.clicked.connect(lambda checked: self.action_toggle_ai_drawer(checked))
            self._sb_lay.addWidget(self.nav_ai)
            self.btn_ai_workbench = self.nav_ai

            self._sb_lay.addStretch(1)

            # Sidebar mini live status card
            self.sidebar_mini_card = QtWidgets.QFrame()
            self.sidebar_mini_card.setObjectName("SidebarMiniCard")
            ml = QtWidgets.QVBoxLayout(self.sidebar_mini_card)
            ml.setContentsMargins(10, 8, 10, 8)
            ml.setSpacing(2)
            self.lbl_sb_status = QtWidgets.QLabel("正在扫描设备...")
            self.lbl_sb_status.setObjectName("SecLabel")
            self.lbl_sb_proxy = QtWidgets.QLabel("MuProxy · 待机")
            self.lbl_sb_proxy.setObjectName("HintLabel")
            ml.addWidget(self.lbl_sb_status)
            ml.addWidget(self.lbl_sb_proxy)
            self._sb_lay.addWidget(self.sidebar_mini_card)
            self._sb_lay.addSpacing(4)

            div = QtWidgets.QFrame()
            div.setObjectName("Divider")
            self._sb_lay.addWidget(div)
            self._sb_lay.addSpacing(2)

            self.btn_nav_mcp = QtWidgets.QPushButton(self._nav_labels["mcp"])
            self.btn_nav_mcp.setObjectName("NavFooterBtn")
            self.btn_nav_mcp.setIconSize(QtCore.QSize(15, 15))
            self.btn_nav_mcp.setToolTip(f"开放 MCP 服务给 Claude Code / Codex / Cursor / Antigravity ({mod_hint}M)\n当前地址：{self._mcp_url}")
            self.btn_nav_mcp.setCursor(cursor_hand)
            self.btn_nav_mcp.clicked.connect(self.action_open_mcp_dialog)
            self._sb_lay.addWidget(self.btn_nav_mcp)

            self.btn_nav_cache = QtWidgets.QPushButton(self._nav_labels["cache"])
            self.btn_nav_cache.setObjectName("NavFooterBtn")
            self.btn_nav_cache.setIconSize(QtCore.QSize(15, 15))
            self.btn_nav_cache.setToolTip("打开缓存与抓包日志清理面板（彻底清除抓包留存文件 / 手机前台 App 缓存）")
            self.btn_nav_cache.setCursor(cursor_hand)
            self.btn_nav_cache.clicked.connect(self.action_open_cache_dialog)
            self._sb_lay.addWidget(self.btn_nav_cache)

            self.btn_nav_keys = QtWidgets.QPushButton(self._nav_labels["keys"])
            self.btn_nav_keys.setObjectName("NavFooterBtn")
            self.btn_nav_keys.setIconSize(QtCore.QSize(15, 15))
            self.btn_nav_keys.setToolTip(f"快捷键一览 ({mod_hint}/)")
            self.btn_nav_keys.setCursor(cursor_hand)
            self.btn_nav_keys.clicked.connect(self.action_open_shortcuts_dialog)
            self._sb_lay.addWidget(self.btn_nav_keys)

            self.btn_env = QtWidgets.QPushButton(self._nav_labels["env"])
            self.btn_env.setObjectName("NavFooterBtn")
            self.btn_env.setIconSize(QtCore.QSize(15, 15))
            self.btn_env.setToolTip("检查当前系统所需依赖与安装指南")
            self.btn_env.setCursor(cursor_hand)
            self.btn_env.clicked.connect(self.action_open_env_dialog)
            self._sb_lay.addWidget(self.btn_env)

            self.btn_nav_about = QtWidgets.QPushButton(self._nav_labels["about"])
            self.btn_nav_about.setObjectName("NavFooterBtn")
            self.btn_nav_about.setIconSize(QtCore.QSize(15, 15))
            self.btn_nav_about.setToolTip(f"关于 {APP_NAME} · {AUTHOR_NAME} ({AUTHOR_GITHUB_HANDLE})")
            self.btn_nav_about.setCursor(cursor_hand)
            self.btn_nav_about.clicked.connect(self.action_open_about_dialog)
            self._sb_lay.addWidget(self.btn_nav_about)

            shell.addWidget(self.sidebar)

            # 2. Main Split Workspace: Center Canvas (Devices / Live Traffic / Codec Toolbox) + Right AI Drawer
            orient_h = _qt_enum(QtCore.Qt, "Orientation", "Horizontal")
            self.main_splitter = QtWidgets.QSplitter(orient_h)
            self.main_splitter.setChildrenCollapsible(False)
            self.left_stack = QtWidgets.QStackedWidget()
            self.left_stack.setMinimumWidth(580)
            self._devices_page = self._build_devices_page()
            self.traffic_panel = traffic_ui.TrafficCapturePanel(
                mitm_mgr=self.mitm,
                parent=self,
                on_log=self._append_log,
                on_send_to_ai=self._send_flow_prompt_to_ai,
                on_state_changed=self._on_traffic_state_changed,
                get_devices_fn=lambda: self.devices,
                on_open_cache_dialog=self.action_open_cache_dialog,
                skip_startup_timers=self._skip_startup_timers,
            )
            self.toolbox_panel = ToolboxPanel(parent=self, on_log=self._append_log)
            self.left_stack.addWidget(self._devices_page)
            self.left_stack.addWidget(self.traffic_panel)
            self.left_stack.addWidget(self.toolbox_panel)
            self.ai_panel = ai_workbench_ui.AIWorkbenchPanel(
                fleet_mgr=self.fleet,
                parent=self,
                on_log=self._append_log,
                mitm_mgr=self.mitm,
            )
            self.ai_panel.hide()
            self.main_splitter.addWidget(self.left_stack)
            self.main_splitter.addWidget(self.ai_panel)
            self.main_splitter.setStretchFactor(0, 6)
            self.main_splitter.setStretchFactor(1, 4)
            shell.addWidget(self.main_splitter, 1)
            self._bind_global_shortcuts()

        def _bind_global_shortcuts(self):
            ShortcutCls = getattr(QtGui, "QShortcut", None) or getattr(QtWidgets, "QShortcut", None)
            if ShortcutCls is None:
                return
            self._shortcuts = []
            bindings = [
                ("Ctrl+B", lambda: self.action_toggle_sidebar_collapse()),
                ("Ctrl+R", self.refresh_devices),
                ("F5", self.refresh_devices),
                ("Ctrl+N", self.action_open_add_dialog),
                ("Ctrl+G", lambda: self.action_toggle_traffic_view()),
                ("Ctrl+E", lambda: self.switch_workspace_page(2 if self._active_page_idx != 2 else 0)),
                ("Ctrl+K", lambda: self.action_toggle_ai_drawer()),
                ("Ctrl+,", self.action_open_ai_model_config),
                ("Ctrl+M", self.action_open_mcp_dialog),
                ("F11", self.action_toggle_fullscreen),
                ("Ctrl+T", self.action_tile_checked),
                ("Ctrl+Shift+S", self.action_stop_all_mirrors),
                ("Ctrl+/", self.action_open_shortcuts_dialog),
            ]
            win_ctx = _qt_enum(QtCore.Qt, "ShortcutContext", "WindowShortcut")
            for seq, handler in bindings:
                sc = ShortcutCls(QtGui.QKeySequence(seq), self)
                sc.setContext(win_ctx)
                sc.activated.connect(handler)
                self._shortcuts.append(sc)

        def _sync_sidebar_labels(self):
            collapsed = self._sidebar_collapsed
            pairs = [
                (self.nav_devices, "devices", "NavBtn"),
                (self.nav_traffic, "traffic", "NavBtn"),
                (self.nav_toolbox, "toolbox", "NavBtn"),
                (self.nav_ai, "ai", "NavBtn"),
                (self.btn_nav_mcp, "mcp", "NavFooterBtn"),
                (self.btn_nav_cache, "cache", "NavFooterBtn"),
                (self.btn_nav_keys, "keys", "NavFooterBtn"),
                (self.btn_env, "env", "NavFooterBtn"),
                (self.btn_nav_about, "about", "NavFooterBtn"),
            ]
            for btn, key, expanded_obj in pairs:
                btn.setText("" if collapsed else self._nav_labels.get(key, ""))
                target_obj = "NavRailBtn" if collapsed else expanded_obj
                if btn.objectName() != target_obj:
                    btn.setObjectName(target_obj)
                    if collapsed:
                        btn.setFixedSize(40, 36)
                    else:
                        btn.setMinimumSize(0, 0)
                        btn.setMaximumSize(16777215, 16777215)
                    btn.style().unpolish(btn)
                    btn.style().polish(btn)

        def action_toggle_sidebar_collapse(self, collapsed=None, persist=True):
            target = (not self._sidebar_collapsed) if collapsed is None else bool(collapsed)
            self._sidebar_collapsed = target
            if target:
                self.sidebar.setFixedWidth(58)
                self._sb_lay.setContentsMargins(9, 14, 9, 12)
                if self.btn_avatar is not None:
                    self.btn_avatar.hide()
                self.brand_txt_box.hide()
                self.lbl_sb_sec.hide()
                self.sidebar_mini_card.hide()
                self.btn_collapse_sb.setFixedSize(40, 34)
            else:
                self.sidebar.setFixedWidth(192)
                self._sb_lay.setContentsMargins(12, 14, 12, 12)
                if self.btn_avatar is not None:
                    self.btn_avatar.show()
                self.brand_txt_box.show()
                self.lbl_sb_sec.show()
                self.sidebar_mini_card.show()
                self.btn_collapse_sb.setFixedSize(30, 30)
            self._sync_sidebar_labels()
            self._refresh_theme_icons()
            if persist and not self._skip_startup_timers:
                prefs = load_gui_prefs()
                prefs["sidebar_collapsed"] = bool(target)
                save_gui_prefs(prefs)

        def action_toggle_fullscreen(self):
            if self.isFullScreen():
                self.showMaximized()
            else:
                self.showFullScreen()

        def switch_workspace_page(self, page_idx):
            idx = max(0, min(2, int(page_idx)))
            self._active_page_idx = idx
            self._traffic_open = idx == 1
            for i, btn in enumerate((self.nav_devices, self.nav_traffic, self.nav_toolbox)):
                btn.blockSignals(True)
                btn.setChecked(i == idx)
                btn.blockSignals(False)
            self.left_stack.setCurrentIndex(idx)
            self._refresh_theme_icons()
            if idx in (1, 2) and not (self.isMaximized() or self.isFullScreen()):
                if not self._ai_expanded and (self.width() < 1100 or self.height() < 680):
                    self.resize(max(self.width(), 1160), max(self.height(), 720))

        def action_toggle_traffic_view(self, show=None):
            if show is None:
                target_idx = 0 if self._active_page_idx == 1 else 1
            else:
                target_idx = 1 if bool(show) else 0
            self.switch_workspace_page(target_idx)

        def _on_traffic_state_changed(self, running, count):
            if running:
                self._nav_labels["traffic"] = f"  抓包日志  ● {count}" if count > 0 else "  抓包日志  ●"
                self.lbl_sb_proxy.setText(f"MuProxy · 捕获 {count} 条")
            else:
                self._nav_labels["traffic"] = f"  抓包日志  ({count})" if count > 0 else "  抓包日志"
                self.lbl_sb_proxy.setText(f"MuProxy · 待机 ({count})" if count > 0 else "MuProxy · 待机")
            self._sync_sidebar_labels()

        def _send_flow_prompt_to_ai(self, prompt_text):
            self.action_toggle_ai_drawer(True)
            if hasattr(self, "ai_panel") and self.ai_panel is not None:
                self.ai_panel.prefill_prompt(prompt_text)
                self._append_log("已将该条流量上下文发送到右侧 AI 逆向工作台，点击发送即可开始分析。")

        def action_open_mcp_dialog(self):
            dlg = McpServerDialog(mcp_url=self._mcp_url, parent=self, on_log=self._append_log)
            dlg.exec_() if hasattr(dlg, "exec_") else dlg.exec()

        def action_open_cache_dialog(self):
            and_devs = [d for d in self.devices if d.get("platform") == "android" and d.get("online")]
            dlg = CacheCleanDialog(
                mitm_mgr=self.mitm,
                traffic_panel=getattr(self, "traffic_panel", None),
                android_devices=and_devs,
                parent=self,
                on_log=self._append_log,
            )
            dlg.exec_() if hasattr(dlg, "exec_") else dlg.exec()

        def action_open_cache_menu(self):
            self.action_open_cache_dialog()

        def _clear_local_caches(self):
            if hasattr(self, "traffic_panel") and self.traffic_panel is not None:
                self.traffic_panel.action_clear_flows()
            res = drivers.clear_local_muscrcpy_cache(target="all", mitm_mgr=self.mitm)
            mb = res.get("freed_mb", 0)
            self._append_log(f"已彻底清理本机抓包日志与 AI 临时缓存（释放 {mb} MB，磁盘零留存）。")

        def _install_android_ca_for_device(self, dev):
            serial = dev.get("serial") or dev.get("id")
            name = dev.get("alias") or dev.get("name") or serial
            self._append_log(f"正在为 {name} 安装并移入系统受信任证书目录...")
            self._run_bg("android_ca", lambda s=serial, nm=name: {**drivers.install_android_system_ca(s), "_name": nm})

        def _clear_android_cache_for_device(self, dev, full_reset=False):
            serial = dev.get("serial") or dev.get("id")
            name = dev.get("alias") or dev.get("name") or serial
            mode_s = "彻底重置数据" if full_reset else "清除网络/页面缓存"
            self._append_log(f"正在为 {name} 前台 App 执行{mode_s}...")
            self._run_bg(
                "android_cache",
                lambda s=serial, nm=name, fr=full_reset: {
                    **drivers.clear_android_app_cache(s, full_reset=fr, relaunch=True),
                    "_name": nm,
                },
            )

        def action_open_shortcuts_dialog(self):
            dlg = ShortcutsDialog(self)
            dlg.exec_() if hasattr(dlg, "exec_") else dlg.exec()

        def action_open_ai_model_config(self):
            if hasattr(self, "ai_panel") and self.ai_panel is not None:
                self.ai_panel.open_model_config()

        def action_toggle_ai_drawer(self, expand=None, focus_device_id=None):
            target = (not self._ai_expanded) if expand is None else bool(expand)
            if target == self._ai_expanded:
                if target and focus_device_id and hasattr(self, "ai_panel"):
                    self.ai_panel.set_devices(self.devices, primary_id=focus_device_id)
                    idx = self.ai_panel.combo_dev.findData(focus_device_id)
                    if idx >= 0:
                        self.ai_panel.combo_dev.setCurrentIndex(idx)
                return

            self._ai_expanded = target
            self.nav_ai.blockSignals(True)
            self.nav_ai.setChecked(target)
            self.nav_ai.blockSignals(False)
            self._refresh_theme_icons()

            is_max_or_fs = bool(self.isMaximized() or self.isFullScreen())
            sb_w = self.sidebar.width() if hasattr(self, "sidebar") else 192

            if target:
                if not is_max_or_fs:
                    self._collapsed_size = QtCore.QSize(self.width(), self.height())
                self.ai_panel.show()
                primary = self._get_primary_device()
                self.ai_panel.set_devices(self.devices, primary_id=focus_device_id or (primary["id"] if primary else None))
                if focus_device_id:
                    idx = self.ai_panel.combo_dev.findData(focus_device_id)
                    if idx >= 0:
                        self.ai_panel.combo_dev.setCurrentIndex(idx)
                if not is_max_or_fs:
                    avail_w, avail_h = 1440, 900
                    try:
                        scr = self.screen() or (self._app_ref.primaryScreen() if self._app_ref else None)
                        if scr is not None:
                            geo = scr.availableGeometry()
                            avail_w, avail_h = geo.width(), geo.height()
                    except Exception:
                        pass
                    new_w = max(self.width(), min(max(self.width() + 420, 1420), max(1280, avail_w - 24)))
                    new_h = max(self.height(), min(max(self.height(), 760), max(620, avail_h - 48)))
                    self.resize(new_w, new_h)
                total_w = max(1080, self.width() - sb_w)
                left_w = max(650, int(total_w * 0.65))
                self.main_splitter.setSizes([left_w, max(420, total_w - left_w)])
            else:
                self.ai_panel.hide()
                if not is_max_or_fs and self._collapsed_size.isValid():
                    self.resize(self._collapsed_size.width(), self._collapsed_size.height())

        def _build_devices_page(self):
            page = QtWidgets.QWidget()
            page.setObjectName("TransparentBox")
            lay = QtWidgets.QVBoxLayout(page)
            lay.setContentsMargins(24, 18, 24, 14)
            lay.setSpacing(14)

            mod_hint = "⌘" if platform.system() == "Darwin" else "Ctrl+"
            shift_hint = "⇧" if platform.system() == "Darwin" else "Shift+"
            cursor_hand = _qt_enum(QtCore.Qt, "CursorShape", "PointingHandCursor")

            # Spacious Page Header (Title + Clean Borderless Ghost Actions)
            hdr = QtWidgets.QHBoxLayout()
            hdr.setSpacing(6)

            title_col = QtWidgets.QVBoxLayout()
            title_col.setSpacing(2)
            lbl_pt = QtWidgets.QLabel("设备管理")
            lbl_pt.setObjectName("PageTitle")
            self.status_capsule = QtWidgets.QLabel("正在扫描 USB 与局域网设备...")
            self.status_capsule.setObjectName("SecLabel")
            title_col.addWidget(lbl_pt)
            title_col.addWidget(self.status_capsule)
            hdr.addLayout(title_col, 1)

            self.btn_add = QtWidgets.QPushButton(" 添加无线")
            self.btn_add.setObjectName("GhostBtn")
            self.btn_add.setIconSize(QtCore.QSize(15, 15))
            self.btn_add.setToolTip(f"手动添加无线 iOS / Android 设备 ({mod_hint}N)")
            self.btn_add.setCursor(cursor_hand)
            self.btn_add.clicked.connect(self.action_open_add_dialog)
            hdr.addWidget(self.btn_add)

            self.btn_refresh = QtWidgets.QPushButton(" 刷新")
            self.btn_refresh.setObjectName("GhostBtn")
            self.btn_refresh.setIconSize(QtCore.QSize(15, 15))
            self.btn_refresh.setToolTip(f"重新扫描 USB 与 Wi-Fi 设备 ({mod_hint}R / F5)")
            self.btn_refresh.setCursor(cursor_hand)
            self.btn_refresh.clicked.connect(self.refresh_devices)
            hdr.addWidget(self.btn_refresh)

            self.btn_tile = QtWidgets.QPushButton(" 平铺投屏")
            self.btn_tile.setObjectName("GhostBtn")
            self.btn_tile.setIconSize(QtCore.QSize(15, 15))
            self.btn_tile.setToolTip(f"将所有已勾选在线设备一键平铺投屏 ({mod_hint}T)")
            self.btn_tile.setCursor(cursor_hand)
            self.btn_tile.clicked.connect(self.action_tile_checked)
            hdr.addWidget(self.btn_tile)

            self.btn_stop_all = QtWidgets.QPushButton(" 停止全部")
            self.btn_stop_all.setObjectName("GhostDangerBtn")
            self.btn_stop_all.setIconSize(QtCore.QSize(14, 14))
            self.btn_stop_all.setToolTip(f"关闭所有已打开的投屏窗口 ({mod_hint}{shift_hint}S)")
            self.btn_stop_all.setCursor(cursor_hand)
            self.btn_stop_all.clicked.connect(self.action_stop_all_mirrors)
            hdr.addWidget(self.btn_stop_all)

            lay.addLayout(hdr)

            # Subtle Capsule Controls Strip (zero harsh box soup!)
            strip = QtWidgets.QFrame()
            strip.setObjectName("SubtleStrip")
            sl = QtWidgets.QHBoxLayout(strip)
            sl.setContentsMargins(10, 6, 12, 6)
            sl.setSpacing(10)

            self.btn_install = QtWidgets.QPushButton(" 安装 .ipa / .apk")
            self.btn_install.setObjectName("GhostBtn")
            self.btn_install.setIconSize(QtCore.QSize(15, 15))
            self.btn_install.setCursor(cursor_hand)
            self.btn_install.clicked.connect(self.action_pick_install_pkg)
            sl.addWidget(self.btn_install)

            self.btn_dev_clear_cache = QtWidgets.QPushButton(" 清除缓存")
            self.btn_dev_clear_cache.setObjectName("GhostBtn")
            self.btn_dev_clear_cache.setIconSize(QtCore.QSize(15, 15))
            self.btn_dev_clear_cache.setToolTip("查看并一键清空本机抓包日志缓存、AI 临时截图与手机前台 App 缓存")
            self.btn_dev_clear_cache.setCursor(cursor_hand)
            self.btn_dev_clear_cache.clicked.connect(self.action_open_cache_dialog)
            sl.addWidget(self.btn_dev_clear_cache)

            sl.addStretch(1)

            lbl_q = QtWidgets.QLabel("画质")
            lbl_q.setObjectName("SecLabel")
            sl.addWidget(lbl_q)

            self.combo_quality = QtWidgets.QComboBox()
            self.combo_quality.setMinimumWidth(138)
            self.combo_quality.addItem("540p · 省流", (540, 3500000))
            self.combo_quality.addItem("720p · 流畅", (720, 4500000))
            self.combo_quality.addItem("900p · 超清", (900, 6000000))
            self.combo_quality.addItem("1080p · 蓝光", (1080, 10000000))
            self.combo_quality.addItem("原画 · 至高4K", (3840, 16000000))
            self.combo_quality.setCurrentIndex(4)
            self.combo_quality.view().setMinimumWidth(156)
            sl.addWidget(self.combo_quality)

            sl.addSpacing(4)
            self.chk_top = ui_theme.MacToggleSwitch("窗口置顶")
            sl.addWidget(self.chk_top)

            lay.addWidget(strip)

            # Scrollable OrbStack-Style Device Cards
            self.dev_scroll = QtWidgets.QScrollArea()
            self.dev_scroll.setWidgetResizable(True)
            self.dev_container = QtWidgets.QWidget()
            self.dev_container.setObjectName("TransparentBox")
            self.dev_list_lay = QtWidgets.QVBoxLayout(self.dev_container)
            self.dev_list_lay.setContentsMargins(0, 2, 2, 2)
            self.dev_list_lay.setSpacing(10)
            self.dev_list_lay.addStretch(1)
            self.dev_scroll.setWidget(self.dev_container)
            lay.addWidget(self.dev_scroll, 1)

            # Clean single-line bottom gesture & status footer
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
                status_txt = f"{on_cnt} 台已连 · {mir_cnt} 路投屏中 · 原画 60FPS"
                sb_txt = f"● {on_cnt} 台在线 · {mir_cnt} 路投屏"
            elif on_cnt > 0:
                status_txt = f"{on_cnt} 台在线就绪 · 双击卡片修改连接"
                sb_txt = f"● {on_cnt} 台设备在线"
            else:
                status_txt = "暂无在线设备 · 插入 USB 或点击右上角添加无线"
                sb_txt = "○ 暂无在线设备"
            self.status_capsule.setText(status_txt)
            if hasattr(self, "lbl_sb_status"):
                self.lbl_sb_status.setText(sb_txt)
                self.lbl_sb_status.setObjectName("OnlineLabel" if on_cnt > 0 else "OfflineLabel")
                self.lbl_sb_status.style().unpolish(self.lbl_sb_status)
                self.lbl_sb_status.style().polish(self.lbl_sb_status)
            if hasattr(self, "nav_devices"):
                self._nav_labels["devices"] = f"  设备管理  ({on_cnt})" if on_cnt > 0 else "  设备管理"
                self._sync_sidebar_labels()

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
                s = QtWidgets.QLabel("插入 iPhone / Android 数据线即可自动识别，或点击右上角「添加无线」配对设备")
                s.setObjectName("SecLabel")
                s.setAlignment(_qt_enum(QtCore.Qt, "AlignmentFlag", "AlignCenter"))
                el.addWidget(t)
                el.addWidget(s)
                self.dev_list_lay.addWidget(empty)
            else:
                for d in self.devices:
                    self.dev_list_lay.addWidget(self._build_device_card(d))

            self.dev_list_lay.addStretch(1)
            if hasattr(self, "ai_panel") and self.ai_panel is not None:
                primary = self._get_primary_device()
                self.ai_panel.set_devices(self.devices, primary_id=primary["id"] if primary else None)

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
            row.setContentsMargins(16, 14, 16, 14)
            row.setSpacing(14)

            chk = QtWidgets.QCheckBox()
            chk.setChecked(did in self._checked_ids)
            chk.toggled.connect(lambda state, dev_id=did: self._on_check_toggled(dev_id, state))
            row.addWidget(chk)

            # Crisp OrbStack-style tinted squircle icon tile (Retina vector smartphone / android)
            p = ui_theme.get_palette(self._is_dark)
            icon_tile = QtWidgets.QLabel()
            icon_tile.setObjectName("IosIconTile" if is_ios else "AndIconTile")
            icon_tile.setFixedSize(40, 40)
            icon_tile.setAlignment(_qt_enum(QtCore.Qt, "AlignmentFlag", "AlignCenter"))
            ico = ui_theme.make_vector_icon(
                "smartphone" if is_ios else "android",
                p["ios_pill_fg"] if is_ios else p["and_pill_fg"],
                20,
                stroke=1.8,
            )
            if ico is not None:
                icon_tile.setPixmap(ico.pixmap(20, 20))
            row.addWidget(icon_tile)

            info_col = QtWidgets.QVBoxLayout()
            info_col.setSpacing(4)

            title_row = QtWidgets.QHBoxLayout()
            title_row.setContentsMargins(0, 0, 0, 0)
            title_row.setSpacing(8)

            base_model = d.get("name") or d.get("model") or did[:14]
            if is_ios and d.get("model") and d["model"] != "iPhone" and base_model == "iPhone":
                base_model = d["model"]
            remark = (d.get("alias") or "").strip()

            title = QtWidgets.QLabel(base_model)
            title.setObjectName("DevName")
            title_row.addWidget(title)

            if remark and remark != base_model:
                btn_rmk = QtWidgets.QPushButton(remark)
                btn_rmk.setObjectName("RemarkTag")
                btn_rmk.setToolTip("点击修改或清空设备备注")
            else:
                btn_rmk = QtWidgets.QPushButton("添加备注")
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
            parts = [p_item for p_item in (d.get("os_version"), name_hint, model_code, tr_str, f"v{d['agent_version']}" if d.get("agent_version") else "") if p_item]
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
            btn_open.setMinimumWidth(72)
            btn_open.setCursor(_qt_enum(QtCore.Qt, "CursorShape", "PointingHandCursor"))
            if can_watch_usb:
                btn_open.setToolTip("该手机未装 .deb 插件，可通过 macOS 原生 USB 60FPS 仅观看画面；安装 .deb 后支持鼠标触控和键盘")
            btn_open.clicked.connect(lambda _=False, dev=d: self._launch_single_mirror(dev))
            row.addWidget(btn_open)

            btn_more = QtWidgets.QPushButton()
            btn_more.setObjectName("IconBtn")
            btn_more.setIcon(ui_theme.make_vector_icon("more", p["icon_fg"], 16))
            btn_more.setIconSize(QtCore.QSize(16, 16))
            btn_more.setFixedSize(32, 32)
            btn_more.setCursor(_qt_enum(QtCore.Qt, "CursorShape", "PointingHandCursor"))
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
            act_ren = menu.addAction("编辑机型备注...")
            act_ren.triggered.connect(lambda _=False, d=dev: self._rename_device(d))
            if dev.get("online") or dev.get("usb_connected"):
                act_inst = menu.addAction("安装 .ipa / .apk...")
                act_inst.triggered.connect(lambda _=False, d=dev: self.action_pick_install_pkg(single_device=d))
            if dev.get("online") and dev.get("platform") == "android":
                act_ca = menu.addAction("🛡 一键安装抓包证书并移入系统受信任目录")
                act_ca.triggered.connect(lambda _=False, d=dev: self._install_android_ca_for_device(d))
                act_cc = menu.addAction("🧹 清除当前前台 App 缓存 (保留登录)")
                act_cc.triggered.connect(lambda _=False, d=dev: self._clear_android_cache_for_device(d, full_reset=False))
            if dev.get("online"):
                act_ai = menu.addAction("✨ 在 AI 工作台中逆向分析此设备")
                act_ai.triggered.connect(lambda _=False, did=dev["id"]: self.action_toggle_ai_drawer(True, focus_device_id=did))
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
                    self._nav_labels["env"] = "  环境检测 ●"
                    self.btn_env.setToolTip(f"检测到 {m_cnt} 项待安装依赖，点击查看一键安装指引")
                elif o_cnt > 0:
                    self._nav_labels["env"] = "  环境检测"
                    self.btn_env.setToolTip(f"核心就绪（另有 {o_cnt} 项按需可选依赖），点击查看详情")
                else:
                    self._nav_labels["env"] = "  环境检测"
                    self.btn_env.setToolTip("当前系统环境已全部就绪，点击可重新检测")
                self._sync_sidebar_labels()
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
            if not usb_watch_only and not url:
                self._append_log(f"[错误] 设备无可用连接地址: {title}")
                return
            tok = "" if (not url or url.startswith("http://127.0.0.1:")) else (dev.get("token") or None)
            try:
                bin_p = ios_scrcpy.ensure_native_built(force=False, quiet=True)
                nargs = ios_scrcpy.build_native_args(
                    agent_url=None if usb_watch_only else url,
                    token=None if usb_watch_only else tok,
                    width=width,
                    bitrate=bitrate,
                    fps=60,
                    always_on_top=top,
                    max_height=max_height,
                    title=title,
                    pos_x=pos_x,
                    pos_y=pos_y,
                    usb_watch=usb_watch_only,
                    device_name=dev.get("device_name") or dev.get("name") or None,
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
                if usb_watch_only:
                    self._append_log(f"已打开 iOS USB 原生仅观看: {title} (ios-scrcpy)")
                else:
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
            elif tag == "android_ca" and isinstance(res, dict):
                nm = res.get("_name") or "Android"
                if res.get("ok"):
                    self._append_log(f"✓ [{nm}] {res.get('message') or '证书安装完成'}")
                else:
                    self._append_log(f"✕ [{nm}] 证书安装失败：{res.get('error')}")
                    QtWidgets.QMessageBox.warning(self, "安卓证书安装失败", str(res.get("error")))
            elif tag == "android_cache" and isinstance(res, dict):
                nm = res.get("_name") or "Android"
                if res.get("ok"):
                    self._append_log(f"✓ [{nm}] {res.get('message') or '缓存已清理'}")
                else:
                    self._append_log(f"✕ [{nm}] 清理缓存失败：{res.get('error')}")

        def closeEvent(self, event):
            try:
                self._reap_timer.stop()
                if getattr(self, "mcp_http", None) is not None:
                    self.mcp_http.stop()
                if hasattr(self, "traffic_panel") and self.traffic_panel is not None:
                    self.traffic_panel.shutdown()
                if hasattr(self, "ai_panel") and self.ai_panel is not None:
                    self.ai_panel.shutdown()
                self.mitm.stop()
                if not self._skip_startup_timers:
                    prefs = load_gui_prefs()
                    if bool(prefs.get("auto_purge_captures_on_exit", True)):
                        drivers.clear_local_muscrcpy_cache(target="captures")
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
                    win.action_toggle_traffic_view(True)
                    win.switch_workspace_page(2)
                    win.toolbox_panel.edit_in.setPlainText("hello muyang")
                    win.toolbox_panel.run_transform("b64_enc")
                    win.action_toggle_sidebar_collapse(True, persist=False)
                    win.action_toggle_sidebar_collapse(False, persist=False)
                    win.action_toggle_traffic_view(False)
                    win.action_toggle_ai_drawer(True)
                    win.action_toggle_ai_drawer(False)
                    for dlg in (
                        AboutDialog(win),
                        ShortcutsDialog(win),
                        McpServerDialog(mcp_url="http://127.0.0.1:18099/mcp", parent=win),
                        CacheCleanDialog(win.mitm, traffic_panel=win.traffic_panel, android_devices=[sample_and], parent=win, save_prefs=False),
                        AddDeviceDialog(win),
                        EditDeviceDialog(sample_ios, win),
                        EditDeviceDialog(sample_and, win),
                        EnvCheckDialog(env_rep, win, is_first_run=False, save_prefs=False),
                        traffic_ui.ProxySetupDialog("192.168.0.100", 8080, True, [sample_and], win.mitm.get_ca_info(8080), win),
                        traffic_ui.ReplayDialog(win.mitm, parent=win),
                        traffic_ui.RewriteRulesDialog(win.mitm, parent=win),
                        traffic_ui.BreakpointRulesDialog(win.mitm, parent=win),
                        traffic_ui.BreakpointHitDialog({"id": "bp1", "phase": "request", "method": "POST", "url": "https://api.example.com/v1", "headers": {"X-Sign": "abc"}, "body": "{}"}, parent=win),
                        ai_workbench_ui.AIModelConfigDialog(win),
                    ):
                        dlg.close()
                        dlg.deleteLater()
                    ui_smoke_ok = True
                finally:
                    win._reap_timer.stop()
                    win.traffic_panel.shutdown()
                    win.ai_panel.shutdown()
                    win.mitm.stop()
                    win.fleet.cleanup()
                    win.close()
                    win.deleteLater()
            except Exception as exc:
                ui_smoke_err = f"{type(exc).__name__}: {exc}"
        ai_skills = re_agent.list_available_skills()
        return {
            "ok": (
                QT_BINDING is not None
                and len(positions) == 4
                and hub.port > 0
                and bool(qss_light)
                and bool(qss_dark)
                and ui_smoke_ok
                and len(re_agent.TOOL_SPECS) >= 10
            ),
            "qt_binding": QT_BINDING,
            "ui_smoke_ok": ui_smoke_ok,
            "ui_smoke_error": ui_smoke_err,
            "ai_workbench_tools": len(re_agent.TOOL_SPECS),
            "ai_bundled_skills": len(ai_skills),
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
    ap.add_argument("--traffic", action="store_true", help="Open directly on the MuProxy Traffic Capture page")
    ap.add_argument("--auto-capture", action="store_true", help="Automatically start MuProxy capture on launch")
    ap.add_argument("--port", type=int, default=8080, help="Initial MuProxy capture port (default: 8080)")
    ap.add_argument("--windowed", action="store_true", help="Launch in normal windowed mode instead of maximized")
    ap.add_argument("--fullscreen", action="store_true", help="Launch in native borderless fullscreen mode")
    args, _unknown = ap.parse_known_args()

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
    if args.port and 1024 <= args.port <= 65535 and hasattr(win, "traffic_panel"):
        win.traffic_panel.spin_port.setValue(args.port)
    if args.traffic or args.auto_capture:
        win.action_toggle_traffic_view(True)
    if args.fullscreen:
        win.showFullScreen()
    elif args.windowed:
        win.show()
    else:
        win.showMaximized()
    win.raise_()
    win.activateWindow()
    if args.auto_capture and hasattr(win, "traffic_panel"):
        QtCore.QTimer.singleShot(250, win.traffic_panel.action_toggle_capture)
    rc = app.exec() if hasattr(app, "exec") else app.exec_()
    sys.exit(rc)


if __name__ == "__main__":
    main()
