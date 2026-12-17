#!/usr/bin/env python3
"""MuScrcpy — Apple-style native-feeling multi-iPhone & multi-Android control center.

Automatically follows macOS / Windows / Linux system Light & Dark appearance in real time.
Supports PySide6, PyQt6, and PyQt5.
Features:
- Clean Apple Settings-inspired grouped card layout with zero-clutter segmented navigation (`设备` / `群控与录屏` / `砸壳与工具`)
- Multi-iPhone (zero-iproxy native usbmuxd USB + Wi-Fi 60 FPS H.264 via `mu_ios_agent`) & Multi-Android (ADB USB + Wi-Fi scrcpy)
- 1-click grid-tiled multi-window launch, per-device `···` action menu (USB->Wi-Fi pairing, rename, engine choice, install, remove)
- Multi-device normalized Sync Control broadcast + lossless `-c:v copy` MP4 recording + AI/MCP automation bridge
- Drag-and-drop `.ipa`/`.apk` installation + Frida 16/17 selectable 1-click `.ipa` dump (USB or Wi-Fi remote `frida-server`)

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
import webbrowser

SCRIPT_DIR = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

# Prepend bundled scrcpy/adb/native tool dirs on ALL platforms so zero-dependency standalone builds find them automatically
_bundled_paths = [
    os.path.join(SCRIPT_DIR, "bundled_scrcpy"),
    os.path.join(SCRIPT_DIR, "bundled_bin"),
]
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
    QFrame#SegTrack {{
        background-color: {p['seg_track']};
        border-radius: 9px;
        padding: 2px;
    }}
    QPushButton#SegBtn {{
        background-color: transparent;
        color: {p['text_sec']};
        border: none;
        border-radius: 7px;
        padding: 5px 14px;
        font-size: 12.5px;
        font-weight: 500;
    }}
    QPushButton#SegBtn:hover {{
        color: {p['text']};
    }}
    QPushButton#SegBtn[active="true"] {{
        background-color: {p['seg_active']};
        color: {p['text']};
        border: 1px solid {p['seg_active_border']};
        font-weight: 600;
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
    QPlainTextEdit {{
        background-color: {p['log_bg']};
        color: {p['text']};
        border: 1px solid {p['card_border']};
        border-radius: 8px;
        padding: 6px;
        font-family: Menlo, Monaco, monospace;
        font-size: 11.5px;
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


def _open_folder_in_os(path):
    target = path if os.path.isdir(path) else os.path.dirname(os.path.abspath(path))
    os.makedirs(target, exist_ok=True)
    sys_name = platform.system()
    try:
        if sys_name == "Darwin":
            subprocess.Popen(["open", target])
        elif sys_name == "Windows":
            os.startfile(target)  # type: ignore[attr-defined]
        else:
            subprocess.Popen(["xdg-open", target])
    except Exception:
        pass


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

            lbl_sub = QtWidgets.QLabel("iOS & Android 60FPS 投屏 · 群控 · AI / MCP 控制")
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
            self.edit_ip.setPlaceholderText("局域网 IP（例如 192.168.1.100）")
            lay.addWidget(self.edit_ip)

            self.edit_tok = QtWidgets.QLineEdit()
            self.edit_tok.setPlaceholderText("X-Auth-Token（配对时生成）")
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
                "局域网 IP（例如 192.168.1.100）" if is_ios else "局域网 IP:端口（例如 192.168.1.120:5555）"
            )

        def _on_submit(self):
            ip = self.edit_ip.text().strip()
            if not ip:
                self.edit_ip.setFocus()
                return
            plat = self.combo_plat.currentData()
            tok = self.edit_tok.text().strip()
            if plat == "ios" and not tok:
                self.edit_tok.setFocus()
                return
            self.result_payload = {
                "platform": plat,
                "ip": ip,
                "token": tok,
                "alias": self.edit_alias.text().strip(),
            }
            self.accept()


    class MobileScrcpyWindow(QtWidgets.QMainWindow):
        def __init__(self, app_ref=None):
            super().__init__()
            self._app_ref = app_ref or QtWidgets.QApplication.instance()
            self.setWindowTitle(APP_NAME)
            self.resize(750, 520)
            self.setMinimumSize(690, 460)
            self.setAcceptDrops(True)

            self.fleet = fleet.FleetManager()
            self.devices = []
            self._checked_ids = set()
            self._mirror_procs = {}
            self._recorders = {}
            self._last_dump_dir = os.path.expanduser("~/Desktop/ios_re_dumps")
            self._is_dark = detect_system_dark_mode(self._app_ref)
            self._frida_envs = []

            self.bridge = _TaskBridge()
            self.bridge.done.connect(self._on_task_done)
            self.bridge.log.connect(self._append_log)

            self.sync_hub = fleet.SyncHubServer(
                self.fleet,
                on_log=lambda msg: self.bridge.log.emit(msg),
            )

            self._apply_theme(force=True)
            icon_file = APP_ICON_ICO if (platform.system() == "Windows" and os.path.isfile(APP_ICON_ICO)) else APP_ICON_PNG
            if os.path.isfile(icon_file):
                app_icon = QtGui.QIcon(icon_file)
                self.setWindowIcon(app_icon)
                if self._app_ref is not None:
                    self._app_ref.setWindowIcon(app_icon)
            self._build_ui()
            self._append_log(
                f"控制台就绪 · 外观跟随系统 ({'深色' if self._is_dark else '浅色'}) · "
                f"usbmuxd={'可用' if usbmux.is_usbmux_available() else '无'} · "
                f"scrcpy={'可用' if shutil.which('scrcpy') else '无'}"
            )

            QtCore.QTimer.singleShot(80, self.refresh_devices)
            QtCore.QTimer.singleShot(150, self._load_frida_envs_async)

            self._reap_timer = QtCore.QTimer(self)
            self._reap_timer.timeout.connect(self._on_periodic_tick)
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

        # ---- Clean Apple HIG UI ----
        def _build_ui(self):
            central = QtWidgets.QWidget(self)
            self.setCentralWidget(central)
            root = QtWidgets.QVBoxLayout(central)
            root.setContentsMargins(16, 14, 16, 14)
            root.setSpacing(12)

            # Native App Menu (so macOS Menu Bar -> MuScrcpy -> 关于 MuScrcpy works natively)
            try:
                mb = self.menuBar()
                app_menu = mb.addMenu(APP_NAME)
                act_about = app_menu.addAction(f"关于 {APP_NAME}")
                about_role = _qt_enum(QtWidgets.QAction, "MenuRole", "AboutRole") if hasattr(QtWidgets, "QAction") else _qt_enum(QtGui.QAction, "MenuRole", "AboutRole")
                act_about.setMenuRole(about_role)
                act_about.triggered.connect(self.action_open_about_dialog)
            except Exception:
                pass

            # 1. Top Navigation Header (Avatar Button + Apple Segmented Control + Status + Add + Refresh + About)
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

            seg_track = QtWidgets.QFrame()
            seg_track.setObjectName("SegTrack")
            seg_l = QtWidgets.QHBoxLayout(seg_track)
            seg_l.setContentsMargins(3, 3, 3, 3)
            seg_l.setSpacing(2)
            self._seg_btns = []
            for idx, label in enumerate(("设备", "群控与录屏", "砸壳与工具")):
                b = QtWidgets.QPushButton(label)
                b.setObjectName("SegBtn")
                b.setProperty("active", idx == 0)
                b.clicked.connect(lambda _=False, i=idx: self._switch_page(i))
                seg_l.addWidget(b)
                self._seg_btns.append(b)
            hdr.addWidget(seg_track)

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

            btn_about = QtWidgets.QPushButton("关于")
            btn_about.setToolTip(f"关于 {APP_NAME} · {AUTHOR_NAME} ({AUTHOR_GITHUB_HANDLE})")
            btn_about.clicked.connect(self.action_open_about_dialog)
            hdr.addWidget(btn_about)

            root.addLayout(hdr)

            # 2. Stacked Pages
            self.stack = QtWidgets.QStackedWidget()
            self.stack.addWidget(self._build_devices_page())
            self.stack.addWidget(self._build_sync_page())
            self.stack.addWidget(self._build_tools_page())
            root.addWidget(self.stack, 1)

        def _switch_page(self, idx):
            self.stack.setCurrentIndex(idx)
            for i, b in enumerate(self._seg_btns):
                b.setProperty("active", i == idx)
                b.style().unpolish(b)
                b.style().polish(b)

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

            # Subtle Apple gesture footer
            foot = QtWidgets.QLabel(
                "手势：左键点击 / 实时长按 / 60Hz 跟手拖动 · 触控板双指捏合或 Option+拖动缩放 · 右键 Home · 拖入 .ipa / .apk 直接安装"
            )
            foot.setObjectName("HintLabel")
            foot.setWordWrap(True)
            lay.addWidget(foot)
            return page

        def _make_card(self, title_text):
            card = QtWidgets.QFrame()
            card.setObjectName("Card")
            cl = QtWidgets.QVBoxLayout(card)
            cl.setContentsMargins(14, 12, 14, 12)
            cl.setSpacing(10)
            if title_text:
                lbl = QtWidgets.QLabel(title_text)
                lbl.setObjectName("CardTitle")
                cl.addWidget(lbl)
            return card, cl

        def _build_sync_page(self):
            page = QtWidgets.QWidget()
            lay = QtWidgets.QVBoxLayout(page)
            lay.setContentsMargins(0, 0, 0, 0)
            lay.setSpacing(10)

            # Card 1: Multi-device Sync Control + Quick Keys
            c1, l1 = self._make_card("多机同步群控")
            r1 = QtWidgets.QHBoxLayout()
            r1.setSpacing(10)
            self.chk_sync = QtWidgets.QCheckBox("开启同步群控")
            self.chk_sync.setMinimumWidth(110)
            self.chk_sync.toggled.connect(self._update_sync_config)
            r1.addWidget(self.chk_sync)

            lbl_m = QtWidgets.QLabel("主控设备")
            lbl_m.setObjectName("SecLabel")
            r1.addWidget(lbl_m)

            self.combo_master = QtWidgets.QComboBox()
            self.combo_master.setMinimumWidth(160)
            self.combo_master.view().setMinimumWidth(180)
            self.combo_master.currentIndexChanged.connect(self._update_sync_config)
            r1.addWidget(self.combo_master)

            self.lbl_sync_hint = QtWidgets.QLabel("在主控窗口的操作会按比例同步到所有勾选设备")
            self.lbl_sync_hint.setObjectName("HintLabel")
            r1.addWidget(self.lbl_sync_hint, 1)
            l1.addLayout(r1)

            r2 = QtWidgets.QHBoxLayout()
            r2.setSpacing(8)
            for label, ev in (
                ("Home", {"action": "press", "key": "home"}),
                ("亮屏唤醒", {"action": "wake"}),
                ("锁屏", {"action": "press", "key": "lock"}),
            ):
                b = QtWidgets.QPushButton(label)
                b.clicked.connect(lambda _=False, e=ev: self.action_broadcast_event(e))
                r2.addWidget(b)
            btn_pull = QtWidgets.QPushButton("拉取手机剪贴板")
            btn_pull.clicked.connect(self.action_pull_ios_clipboard)
            btn_push = QtWidgets.QPushButton("推送电脑剪贴板")
            btn_push.clicked.connect(self.action_push_ios_clipboard)
            r2.addWidget(btn_pull)
            r2.addWidget(btn_push)
            r2.addStretch(1)
            l1.addLayout(r2)
            lay.addWidget(c1)

            # Card 2: Batch Text Input & App Launch
            c2, l2 = self._make_card("批量输入与启动")
            t_row = QtWidgets.QHBoxLayout()
            t_row.setSpacing(8)
            self.edit_batch_text = QtWidgets.QLineEdit()
            self.edit_batch_text.setPlaceholderText("同步输入中/英文文字到勾选设备...")
            self.edit_batch_text.returnPressed.connect(lambda: self.action_batch_type(submit=False))
            btn_send = QtWidgets.QPushButton("发送")
            btn_send.clicked.connect(lambda: self.action_batch_type(submit=False))
            btn_send_go = QtWidgets.QPushButton("发送并回车")
            btn_send_go.clicked.connect(lambda: self.action_batch_type(submit=True))
            t_row.addWidget(self.edit_batch_text, 1)
            t_row.addWidget(btn_send)
            t_row.addWidget(btn_send_go)
            l2.addLayout(t_row)

            a_row = QtWidgets.QHBoxLayout()
            a_row.setSpacing(8)
            self.edit_batch_app = QtWidgets.QLineEdit()
            self.edit_batch_app.setPlaceholderText("Bundle ID 或 Android 包名（例如 com.netease.news）")
            btn_launch = QtWidgets.QPushButton("同步启动 App")
            btn_launch.clicked.connect(self.action_batch_launch)
            a_row.addWidget(self.edit_batch_app, 1)
            a_row.addWidget(btn_launch)
            l2.addLayout(a_row)
            lay.addWidget(c2)

            # Card 3: Lossless MP4 Recording
            c3, l3 = self._make_card("无损 MP4 录屏")
            rec_row = QtWidgets.QHBoxLayout()
            rec_row.setSpacing(8)
            lbl_rec = QtWidgets.QLabel("原画流复制 (-c:v copy · 保存至桌面)")
            lbl_rec.setObjectName("SecLabel")
            rec_row.addWidget(lbl_rec)
            rec_row.addStretch(1)
            self.btn_mp4_start = QtWidgets.QPushButton("开始录屏")
            self.btn_mp4_start.clicked.connect(self.action_start_mp4_record)
            self.btn_mp4_stop = QtWidgets.QPushButton("停止并封装")
            self.btn_mp4_stop.setEnabled(False)
            self.btn_mp4_stop.clicked.connect(self.action_stop_mp4_record)
            rec_row.addWidget(self.btn_mp4_start)
            rec_row.addWidget(self.btn_mp4_stop)
            l3.addLayout(rec_row)
            lay.addWidget(c3)

            lay.addStretch(1)
            return page

        def _build_tools_page(self):
            page = QtWidgets.QWidget()
            lay = QtWidgets.QVBoxLayout(page)
            lay.setContentsMargins(0, 0, 0, 0)
            lay.setSpacing(10)

            # Card 1: Frida 1-click FairPlay IPA Dump with Frida 16 / 17 Version Selector
            c1, l1 = self._make_card("Frida 一键砸壳 (.ipa)")

            r1 = QtWidgets.QHBoxLayout()
            r1.setSpacing(8)
            lbl_fv = QtWidgets.QLabel("本机 Frida 版本")
            lbl_fv.setObjectName("SecLabel")
            r1.addWidget(lbl_fv)

            self.combo_frida = QtWidgets.QComboBox()
            self.combo_frida.setMinimumWidth(210)
            self.combo_frida.view().setMinimumWidth(230)
            self.combo_frida.addItem("正在检测本机 Frida...", "")
            r1.addWidget(self.combo_frida)

            r1.addStretch(1)

            btn_dir = QtWidgets.QPushButton("打开输出目录")
            btn_dir.clicked.connect(lambda: _open_folder_in_os(self._last_dump_dir))
            r1.addWidget(btn_dir)
            l1.addLayout(r1)

            r2 = QtWidgets.QHBoxLayout()
            r2.setSpacing(8)
            self.edit_dump_bid = QtWidgets.QLineEdit()
            self.edit_dump_bid.setPlaceholderText("目标 Bundle ID（留空则自动砸壳前台 App）")
            self.edit_frida_host = QtWidgets.QLineEdit()
            self.edit_frida_host.setPlaceholderText("无线 Frida 地址（选填，如 192.168.1.100:27042）")
            self.btn_re_dump = QtWidgets.QPushButton("开始砸壳")
            self.btn_re_dump.setObjectName("PrimaryBtn")
            self.btn_re_dump.clicked.connect(self.action_re_dump)
            r2.addWidget(self.edit_dump_bid, 2)
            r2.addWidget(self.edit_frida_host, 2)
            r2.addWidget(self.btn_re_dump)
            l1.addLayout(r2)

            note = QtWidgets.QLabel(
                "说明：手机 frida-server 默认仅走 USB；默认优先匹配 Frida 16（支持自动切换）。无线砸壳请在手机终端执行 frida-server -l 0.0.0.0:27042"
            )
            note.setObjectName("HintLabel")
            note.setWordWrap(True)
            l1.addWidget(note)
            lay.addWidget(c1)

            # Card 2: Live Log
            c2, l2 = self._make_card("")
            lh = QtWidgets.QHBoxLayout()
            lbl_log = QtWidgets.QLabel("运行日志")
            lbl_log.setObjectName("CardTitle")
            lh.addWidget(lbl_log)
            lh.addStretch(1)
            btn_clr = QtWidgets.QPushButton("清空")
            lh.addWidget(btn_clr)
            l2.addLayout(lh)

            self.log_box = QtWidgets.QPlainTextEdit()
            self.log_box.setReadOnly(True)
            btn_clr.clicked.connect(self.log_box.clear)
            l2.addWidget(self.log_box, 1)
            lay.addWidget(c2, 1)
            return page

        # ---- Logging & Device Helpers ----
        def _append_log(self, msg):
            ts = datetime.datetime.now().strftime("%H:%M:%S")
            self.log_box.appendPlainText(f"[{ts}] {msg}")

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

        def _load_frida_envs_async(self):
            self._run_bg("frida_envs", lambda: drivers.list_frida_pythons(force_refresh=True))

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
            self._refresh_master_combo()
            self._update_sync_config()

        def _build_device_card(self, d):
            did = d["id"]
            is_ios = d["platform"] == "ios"
            online = bool(d.get("online"))
            usb_no_agent = is_ios and d.get("state") == "usb_no_agent" and bool(d.get("usb_connected"))
            running = did in self._mirror_procs and self._mirror_procs[did].poll() is None

            card = QtWidgets.QFrame()
            card.setObjectName("DeviceRowCard")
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
                st_lbl.setToolTip("USB 已连接！但该 iPhone 未安装 mu_ios_agent .deb（支持装包/砸壳/仅观看，安装 .deb 并 Respring 后解锁触控、打字、Wi-Fi 与 AI 控制）")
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
            did = dev["id"]
            menu = QtWidgets.QMenu(self)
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
            act_rm.triggered.connect(lambda _=False, dev_id=did: self._remove_saved_device(dev_id))
            menu.exec_(anchor_btn.mapToGlobal(QtCore.QPoint(0, anchor_btn.height() + 4))) if hasattr(menu, "exec_") else menu.exec(
                anchor_btn.mapToGlobal(QtCore.QPoint(0, anchor_btn.height() + 4))
            )

        def _on_check_toggled(self, dev_id, checked):
            if checked:
                self._checked_ids.add(dev_id)
            else:
                self._checked_ids.discard(dev_id)
            self._update_sync_config()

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

        def _refresh_master_combo(self):
            prev = self.combo_master.currentData()
            self.combo_master.blockSignals(True)
            self.combo_master.clear()
            for d in self.devices:
                if d.get("online"):
                    self.combo_master.addItem(d.get("alias") or d["id"][:12], d["id"])
            if prev:
                idx = self.combo_master.findData(prev)
                if idx >= 0:
                    self.combo_master.setCurrentIndex(idx)
            self.combo_master.blockSignals(False)

        def _update_sync_config(self):
            followers = self._get_checked_devices(online_only=True)
            master_id = self.combo_master.currentData() or ""
            self.sync_hub.configure_sync(enabled=self.chk_sync.isChecked(), master_id=master_id, followers=followers)
            f_cnt = sum(1 for d in followers if d["id"] != master_id)
            self.lbl_sync_hint.setText(f"已选 {f_cnt} 台从机跟随主控窗口" if self.chk_sync.isChecked() else "开启后，主控窗口的手势会按比例广播到勾选设备")

        def _remove_saved_device(self, dev_id):
            fleet.remove_saved_device(dev_id)
            self._checked_ids.discard(dev_id)
            self._append_log(f"已移除设备: {dev_id}")
            self.refresh_devices()

        def action_open_about_dialog(self):
            dlg = AboutDialog(self)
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
                "提示：未装插件前，你仍可直接对该 USB 设备使用「安装 .ipa」、「Frida 砸壳」和 macOS「仅观看」投屏。",
            )

        def _launch_single_mirror(self, dev, pos_x=None, pos_y=None, max_height=780, attach_sync=None, force_engine=None):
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
            if attach_sync is None:
                attach_sync = self.chk_sync.isChecked() and (
                    did == (self.combo_master.currentData() or did)
                )
            sync_url = self.sync_hub.url if attach_sync else None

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
                        pos_x=pos_x, pos_y=pos_y, sync_hub=sync_url,
                    )
                    if usb_watch_only and not getattr(sys, "frozen", False):
                        # When launched from raw python3/Terminal, LaunchServices (`open -n -a`)
                        # makes IosScrcpy.app its own TCC responsible process so NSCameraUsageDescription applies.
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
                        pos_x=pos_x, pos_y=pos_y, sync_hub=sync_url,
                    )
                    proc = subprocess.Popen(
                        [bin_p] + nargs,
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
            master_id = self.combo_master.currentData() or targets[0]["id"]
            for d, (px, py, _pw, ph) in zip(targets, positions):
                self._launch_single_mirror(d, pos_x=px, pos_y=py, max_height=ph, attach_sync=(d["id"] == master_id))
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

        # ---- Batch Actions, Clipboard, Macro, MP4, Install, Dump ----
        def action_broadcast_event(self, ev):
            targets = self._get_checked_devices(online_only=True)
            if not targets:
                self._append_log("请先在「设备」页勾选至少一台在线设备。")
                return
            self._run_bg("batch_op", lambda: self.fleet.broadcast_action(targets, ev))

        def action_batch_type(self, submit=False):
            txt = self.edit_batch_text.text()
            if not txt:
                return
            self.edit_batch_text.clear()
            self.action_broadcast_event({"action": "type", "text": txt, "method": "auto", "submit": submit})

        def action_batch_launch(self):
            bid = self.edit_batch_app.text().strip()
            if bid:
                self.action_broadcast_event({"action": "launch", "bundle_id": bid})

        def action_pull_ios_clipboard(self):
            d = self._get_primary_device()
            if not d or d["platform"] != "ios":
                self._append_log("请先确保有一台在线 iPhone。")
                return
            self._run_bg("pull_clip", lambda: self.fleet.ios_api_get(d, "/clipboard"))

        def action_push_ios_clipboard(self):
            txt = QtWidgets.QApplication.clipboard().text()
            if not txt:
                self._append_log("电脑剪贴板当前为空。")
                return
            ios_devs = [d for d in self._get_checked_devices(online_only=True) if d["platform"] == "ios"]
            if not ios_devs:
                self._append_log("请先勾选在线 iPhone。")
                return
            self._run_bg("batch_op", lambda: {d["id"]: self.fleet.ios_api_post(d, "/clipboard", {"text": txt}) for d in ios_devs})

        def action_start_mp4_record(self):
            targets = self._get_checked_devices(online_only=True)
            if not targets:
                d = self._get_primary_device()
                if d and d.get("online"):
                    targets = [d]
            if not targets:
                self._append_log("请先勾选在线设备。")
                return
            ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            width, bitrate = self._current_quality()
            started = 0
            for d in targets:
                did = d["id"]
                if did in self._recorders:
                    continue
                safe = "".join(c if c.isalnum() or c in "-_" else "_" for c in (d.get("alias") or did[:8]))
                out_mp4 = os.path.join(os.path.expanduser("~/Desktop"), f"rec_{safe}_{ts}.mp4")
                rec = fleet.Mp4StreamRecorder(d, out_mp4, width=width, bitrate=bitrate)
                rec.start()
                self._recorders[did] = rec
                started += 1
                self._append_log(f"开始录屏 -> {out_mp4}")
            if started:
                self.btn_mp4_start.setEnabled(False)
                self.btn_mp4_stop.setEnabled(True)

        def action_stop_mp4_record(self):
            recs = list(self._recorders.items())
            self._recorders.clear()
            self.btn_mp4_start.setEnabled(True)
            self.btn_mp4_stop.setEnabled(False)
            if recs:
                self._run_bg("mp4_stop", lambda: {did: rec.stop() for did, rec in recs})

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

        def action_re_dump(self):
            d = self._get_primary_device(include_usb_no_agent=True)
            if not d or d["platform"] != "ios":
                self._append_log("请先确保有一台已连接的 iPhone。")
                return
            bid = self.edit_dump_bid.text().strip() or None
            fhost = self.edit_frida_host.text().strip() or None
            fpy = self.combo_frida.currentData() or None
            flbl = self.combo_frida.currentText()
            self.btn_re_dump.setEnabled(False)
            self._append_log(f"开始 Frida 砸壳 ({bid or '当前前台 App'}) · 使用 {flbl} ...")
            self._run_bg("re_dump", lambda: self.fleet.re_dump_ios_ipa(d, bundle_id=bid, frida_host=fhost, frida_python=fpy))

        def _on_task_done(self, tag, res):
            if tag == "discover":
                self.btn_refresh.setEnabled(True)
                if isinstance(res, list):
                    self._render_devices(res)
            elif tag == "frida_envs":
                self._frida_envs = list(res or []) if isinstance(res, list) else []
                self.combo_frida.clear()
                if self._frida_envs:
                    for env in self._frida_envs:
                        self.combo_frida.addItem(env["label"], env["python"])
                    self._append_log(f"已检测到 {len(self._frida_envs)} 个本机 Frida 环境，默认使用 {self._frida_envs[0]['label']}")
                else:
                    self.combo_frida.addItem("未检测到本机 Frida (pip install frida)", "")
            elif tag in ("pair_wifi", "add_wifi"):
                if isinstance(res, dict) and res.get("ok"):
                    dev = res.get("device") or {}
                    self._append_log(f"无线连接配置成功: {dev.get('alias') or dev.get('id')}")
                    self.refresh_devices()
                else:
                    self._append_log(f"[无线配置失败] {res.get('error') if isinstance(res, dict) else res}")
            elif tag == "pull_clip":
                if isinstance(res, dict) and res.get("ok"):
                    txt = str(res.get("text") or "")
                    QtWidgets.QApplication.clipboard().setText(txt)
                    self._append_log(f"已拉取手机剪贴板 ({len(txt)} 字): {txt[:60]}")
                else:
                    self._append_log("读取剪贴板失败（需手机端 v1.3.0+）。")
            elif tag == "mp4_stop" and isinstance(res, dict):
                for did, r in res.items():
                    self._append_log(f"录屏保存 [{did[:10]}]: {r.get('path') if r.get('ok') else r.get('error')}")
            elif tag == "install_pkg" and isinstance(res, dict):
                fn = res.get("file", "")
                for did, r in (res.get("results") or {}).items():
                    self._append_log(f"安装 {fn} [{did[:10]}]: {'成功' if r.get('ok') else r.get('error')}")
            elif tag == "re_dump":
                self.btn_re_dump.setEnabled(True)
                if isinstance(res, dict) and res.get("ok"):
                    out_p = res.get("output_path", "")
                    self._last_dump_dir = os.path.dirname(out_p) if out_p else self._last_dump_dir
                    fver = res.get("frida_version") or ""
                    self._append_log(f"砸壳成功 ({fver}) -> {out_p}")
                else:
                    self._append_log(f"[砸壳提示] {res.get('error') if isinstance(res, dict) else res}")

        def closeEvent(self, event):
            try:
                self._reap_timer.stop()
                for _did, rec in list(self._recorders.items()):
                    try:
                        rec.stop()
                    except Exception:
                        pass
                self._recorders.clear()
                self.action_stop_all_mirrors()
                self.sync_hub.close()
                self.fleet.cleanup()
            finally:
                super().closeEvent(event)


def run_self_check():
    fm = fleet.FleetManager()
    hub = fleet.SyncHubServer(fm)
    try:
        positions = fleet.compute_tile_positions(4)
        frida_envs = drivers.list_frida_pythons()
        return {
            "ok": QT_BINDING is not None and len(positions) == 4 and hub.port > 0,
            "qt_binding": QT_BINDING,
            "system_dark_mode": detect_system_dark_mode(),
            "frida_envs": [e["label"] for e in frida_envs],
            "default_frida_major": frida_envs[0]["major"] if frida_envs else None,
            "usbmux_available": usbmux.is_usbmux_available(),
            "adb_available": bool(shutil.which("adb")),
            "scrcpy_available": bool(shutil.which("scrcpy")),
            "sync_hub_port": hub.port,
            "tile_sample_4": positions,
        }
    finally:
        hub.close()
        fm.cleanup()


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
