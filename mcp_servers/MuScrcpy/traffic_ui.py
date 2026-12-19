#!/usr/bin/env python3
"""Apple HIG Self-Developed Live HTTP/HTTPS Traffic Capture & RE Workbench UI (`MuProxy`).

Supports PySide6, PyQt6, and PyQt5 with zero extra third-party dependencies.
Features:
- Powered by self-developed Go `muproxy-core` HTTPS MITM engine (zero mitmproxy dependency!)
- Scannable ISO QR Code certificate portal (`http://<LAN_IP>:<PORT>/cert` & iOS `.mobileconfig`)
- Live traffic table with color-coded methods, status codes, SSL Pinning (`TLS_PIN`) detection
- Schemaless Protobuf + Pretty JSON + Hex inspector
- Request Replay / Composer, Rewrite / Map Local Rules, Interactive Breakpoints, 2-Flow Diff
- Tight 1-click handoff to MuScrcpy's AI Reverse Engineering Workbench
"""
import datetime
import json
import os
import platform
import subprocess
import sys
import threading
import urllib.parse

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import drivers  # noqa: E402
import muproxy_utils  # noqa: E402
import ui_theme  # noqa: E402

QT_BINDING = None
QtCore = QtGui = QtWidgets = None
for _mod in ("PySide6", "PyQt6", "PyQt5"):
    try:
        _pkg = __import__(_mod, fromlist=["QtCore", "QtGui", "QtWidgets"])
        QtCore, QtGui, QtWidgets = _pkg.QtCore, _pkg.QtGui, _pkg.QtWidgets
        QT_BINDING = _mod
        break
    except Exception:
        continue

QtSignal = (getattr(QtCore, "Signal", None) or getattr(QtCore, "pyqtSignal", None)) if QtCore else None

TRAFFIC_CAPTURE_ROOT = os.path.join(os.path.expanduser("~"), ".muscrcpy_captures")


def _qt_enum(owner, group_name, member_name):
    grp = getattr(owner, group_name, None)
    if grp is not None and hasattr(grp, member_name):
        return getattr(grp, member_name)
    return getattr(owner, member_name)


def _exec_dialog(dlg):
    return dlg.exec() if hasattr(dlg, "exec") else dlg.exec_()


def _format_bytes(num):
    try:
        n = int(num or 0)
    except (TypeError, ValueError):
        return "0 B"
    if n < 1024:
        return f"{n} B"
    if n < 1024 * 1024:
        return f"{n / 1024.0:.1f} KB"
    return f"{n / (1024.0 * 1024.0):.2f} MB"


def _format_time_hhmmss(rec):
    ep = rec.get("epoch") or rec.get("ts")
    if ep:
        try:
            return datetime.datetime.fromtimestamp(float(ep)).strftime("%H:%M:%S")
        except Exception:
            pass
    ts = str(rec.get("captured_at") or "")
    if "T" in ts:
        return ts.split("T", 1)[1][:8]
    return "--:--:--"


def _headers_to_text(hdrs):
    return "\n".join(f"{k}: {v}" for k, v in (hdrs or {}).items())


def _text_to_headers(txt):
    out = {}
    for ln in (txt or "").splitlines():
        if ":" in ln:
            k, v = ln.split(":", 1)
            k = k.strip()
            if k:
                out[k] = v.strip()
    return out


def _open_in_file_manager(path):
    if not path:
        return
    target = path if os.path.exists(path) else os.path.dirname(path)
    if not target or not os.path.exists(target):
        return
    try:
        sys_name = platform.system()
        if sys_name == "Darwin":
            if os.path.isfile(target):
                subprocess.Popen(["open", "-R", target])
            else:
                subprocess.Popen(["open", target])
        elif sys_name == "Windows":
            if os.path.isfile(target):
                subprocess.Popen(["explorer", "/select,", os.path.normpath(target)])
            else:
                os.startfile(os.path.normpath(target))  # type: ignore[attr-defined]
        else:
            folder = os.path.dirname(target) if os.path.isfile(target) else target
            subprocess.Popen(["xdg-open", folder])
    except Exception:
        pass


def build_traffic_qss(p):
    """Compatibility hook (unified macOS stylesheet is now provided by ui_theme.build_master_stylesheet)."""
    return ""


def _header_priority_key(kv):
    k = str(kv[0] or "").lower()
    high_tokens = ("sign", "sig", "token", "auth", "argus", "ladon", "gorgon", "khronos", "nonce", "millis", "ts", "timestamp", "trace", "cookie")
    if any(t in k for t in high_tokens):
        return (0, k)
    if k.startswith(("x-", "user-", "sec-")) and not k.startswith("sec-ch-"):
        return (1, k)
    if k in ("user-agent", "content-type", "host"):
        return (2, k)
    return (3, k)


def format_flow_for_ai_prompt(flow_rec, detail):
    """Build a crisp, evidence-rich prompt for sending a captured flow to the AI RE Workbench."""
    method = flow_rec.get("method") or "GET"
    url = flow_rec.get("url") or f"{flow_rec.get('scheme') or 'https'}://{flow_rec.get('host') or ''}{flow_rec.get('full_path') or '/'}"
    status = flow_rec.get("status_code")
    dur = flow_rec.get("duration_ms")
    flow_id = flow_rec.get("flow_id") or ""
    proto = flow_rec.get("proto") or ""
    flags = []
    if proto:
        flags.append(proto)
    if flow_rec.get("via_socks5"):
        flags.append("SOCKS5")
    if flow_rec.get("h3_downgraded"):
        flags.append("H3→TLS降级")
    meta_tail = (f" · 耗时 `{dur} ms`" if dur is not None else "") + (f" · 协议 `{' / '.join(flags)}`" if flags else "")
    lines = [
        "请帮我逆向分析以下刚刚通过 MuProxy 抓包捕获的接口请求，重点定位其中的签名/加密/鉴权与设备指纹请求头（区分固定设备指纹字段与每次请求动态变化的签名/时间戳/Trace 字段），必要时结合 `traffic_inspect` / `traffic_diff` 对比同域名多条请求并给出可校验的还原思路：",
        "",
        f"- **接口**: `{method} {url}`" + (f" (`{flow_id}`)" if flow_id else ""),
        f"- **状态**: `{status}`{meta_tail}",
    ]
    raw_http = flow_rec.get("raw_http_path")
    if raw_http:
        lines.append(f"- **原始请求文件**: `{raw_http}`")
    req_hdrs = detail.get("request_headers") or flow_rec.get("request_headers") or {}
    if req_hdrs:
        ordered_hdrs = sorted(req_hdrs.items(), key=_header_priority_key)
        lines.append("")
        lines.append(f"### 请求 Headers（共 {len(ordered_hdrs)} 项）")
        lines.append("```http")
        for k, v in ordered_hdrs[:50]:
            lines.append(f"{k}: {str(v)[:300]}")
        lines.append("```")
    req_body = (detail.get("request_body") or "").strip()
    if req_body:
        lines.append("")
        lines.append("### 请求 Body")
        lines.append("```")
        lines.append(req_body[:1800])
        lines.append("```")
    resp_body = (detail.get("response_body") or "").strip()
    if resp_body:
        lines.append("")
        lines.append("### 响应 Body（节选）")
        lines.append("```")
        lines.append(resp_body[:1000])
        lines.append("```")
    ws_frames = detail.get("ws_frames") or []
    if ws_frames:
        lines.append("")
        lines.append(f"### WebSocket 单帧消息（共 {len(ws_frames)} 帧，节选前 10 帧）")
        lines.append("```")
        for fr in ws_frames[:10]:
            arrow = "↑ 发送" if fr.get("dir") == "send" else "↓ 接收"
            lines.append(f"[#{fr.get('seq')} {fr.get('ts')} {arrow} {fr.get('type')} {fr.get('size')}B] {(fr.get('decoded_body') or '')[:260]}")
        lines.append("```")
    return "\n".join(lines)


if QT_BINDING is not None:

    def render_qr_pixmap(text, target_px=132):
        """Render a crisp, scannable ISO QR code QPixmap using zero third-party deps."""
        mat = muproxy_utils.generate_qr_matrix(text)
        n = len(mat)
        quiet = 3
        total = n + quiet * 2
        scale = max(3, target_px // total)
        dim = total * scale
        fmt = _qt_enum(QtGui.QImage, "Format", "Format_RGB32")
        img = QtGui.QImage(dim, dim, fmt)
        img.fill(QtGui.QColor(255, 255, 255))
        painter = QtGui.QPainter(img)
        dark = QtGui.QColor(18, 18, 22)
        painter.setPen(dark)
        painter.setBrush(dark)
        for r in range(n):
            for c in range(n):
                if mat[r][c]:
                    painter.drawRect((c + quiet) * scale, (r + quiet) * scale, scale, scale)
        painter.end()
        return QtGui.QPixmap.fromImage(img)


    class _TrafficBridge(QtCore.QObject):
        android_proxy_done = QtSignal(dict)
        replay_done = QtSignal(dict)
        quick_op_done = QtSignal(dict)


    class _InlinePortEdit(QtWidgets.QLineEdit):
        """Clean monospace port input without clunky Qt spinbox arrows (exposes QSpinBox-like .value()/.setValue())."""

        valueChanged = QtSignal(int)

        def __init__(self, initial=8080, parent=None):
            super().__init__(str(int(initial)), parent)
            self._port_val = int(initial)
            self.setObjectName("InlinePortInput")
            self.setValidator(QtGui.QIntValidator(1024, 65535, self))
            self.setMaxLength(5)
            self.setFixedSize(54, 26)
            self.setAlignment(_qt_enum(QtCore.Qt, "AlignmentFlag", "AlignCenter"))
            self.setToolTip("代理监听端口 (1024 - 65535)")
            self.textChanged.connect(self._on_text_changed)

        def _on_text_changed(self, txt):
            try:
                v = int(txt)
                if 1024 <= v <= 65535:
                    self._port_val = v
                    self.valueChanged.emit(v)
            except (TypeError, ValueError):
                pass

        def value(self):
            try:
                v = int(self.text().strip())
                if 1024 <= v <= 65535:
                    self._port_val = v
            except (TypeError, ValueError):
                pass
            return self._port_val

        def setValue(self, val):
            v = max(1024, min(65535, int(val)))
            self._port_val = v
            self.setText(str(v))


    class ProxySetupDialog(QtWidgets.QDialog):
        """Apple HIG phone proxy & QR CA certificate install assistant (MuProxy Root CA)."""

        def __init__(self, lan_ip, port, muproxy_ok=True, android_devices=None, ca_info=None, parent=None, on_log=None):
            super().__init__(parent)
            self._lan_ip = lan_ip
            self._port = int(port)
            self._android_devices = list(android_devices or [])
            self._ca_info = dict(ca_info or {})
            self._on_log = on_log
            self._bridge = _TrafficBridge(self)
            self._bridge.android_proxy_done.connect(self._on_android_proxy_done)

            portal_url = self._ca_info.get("portal_url") or f"http://{lan_ip}:{int(port)}/cert"
            fp = self._ca_info.get("fingerprint") or ""

            self.setWindowTitle("MuProxy 证书扫码安装与手机代理配置")
            self.setFixedWidth(660)

            lay = QtWidgets.QVBoxLayout(self)
            lay.setContentsMargins(22, 20, 22, 18)
            lay.setSpacing(14)

            hdr = QtWidgets.QHBoxLayout()
            t = QtWidgets.QLabel("手机扫码装证书 & 代理配置")
            t.setObjectName("HeaderTitle")
            hdr.addWidget(t)
            hdr.addStretch(1)
            eng_lbl = QtWidgets.QLabel("● MuProxy 自研内核 · HTTPS / WS帧 / SOCKS5 / H3降级" if muproxy_ok else "内置 HTTP 代理模式")
            eng_lbl.setObjectName("TrafficEngineBadge" if muproxy_ok else "TrafficFallbackBadge")
            hdr.addWidget(eng_lbl)
            lay.addLayout(hdr)

            # Card 1: Scannable QR Code + Proxy Info + Direct Portal Link
            card_qr = QtWidgets.QFrame()
            card_qr.setObjectName("Card")
            ql = QtWidgets.QHBoxLayout(card_qr)
            ql.setContentsMargins(14, 12, 14, 12)
            ql.setSpacing(14)

            qr_box = QtWidgets.QFrame()
            qr_box.setObjectName("QRFrame")
            qr_box.setFixedSize(142, 142)
            qbl = QtWidgets.QVBoxLayout(qr_box)
            qbl.setContentsMargins(6, 6, 6, 6)
            lbl_qr = QtWidgets.QLabel()
            lbl_qr.setAlignment(_qt_enum(QtCore.Qt, "AlignmentFlag", "AlignCenter"))
            lbl_qr.setPixmap(render_qr_pixmap(portal_url, target_px=126))
            qbl.addWidget(lbl_qr)
            ql.addWidget(qr_box, 0, _qt_enum(QtCore.Qt, "AlignmentFlag", "AlignTop"))

            info_col = QtWidgets.QVBoxLayout()
            info_col.setSpacing(7)
            lbl_qt = QtWidgets.QLabel("手机相机扫码直接下载 MuProxy Root CA")
            lbl_qt.setObjectName("CardTitle")
            info_col.addWidget(lbl_qt)

            lbl_url = QtWidgets.QLabel(f"证书安装页：{portal_url}")
            lbl_url.setObjectName("CmdPreview")
            lbl_url.setTextInteractionFlags(_qt_enum(QtCore.Qt, "TextInteractionFlag", "TextSelectableByMouse"))
            info_col.addWidget(lbl_url)

            addr_r = QtWidgets.QHBoxLayout()
            addr_text = f"{lan_ip}:{int(port)}"
            lbl_ip = QtWidgets.QLabel(f"代理地址：{lan_ip}:{int(port)}  （同端口自动支持 HTTP / HTTPS / SOCKS5）")
            lbl_ip.setObjectName("DevSub")
            lbl_ip.setTextInteractionFlags(_qt_enum(QtCore.Qt, "TextInteractionFlag", "TextSelectableByMouse"))
            addr_r.addWidget(lbl_ip, 1)
            btn_cp = QtWidgets.QPushButton("复制代理")
            btn_cp.clicked.connect(lambda: self._copy(addr_text, btn_cp, "✓ 已复制"))
            addr_r.addWidget(btn_cp)
            info_col.addLayout(addr_r)

            if fp:
                lbl_fp = QtWidgets.QLabel(f"CA SHA-256：{fp[:28]}...")
                lbl_fp.setObjectName("HintLabel")
                lbl_fp.setToolTip(fp)
                info_col.addWidget(lbl_fp)
            else:
                lbl_fp = QtWidgets.QLabel("提示：请先点击「开始抓包」再扫码访问证书安装页（无需依赖 mitmproxy）。")
                lbl_fp.setObjectName("HintLabel")
                lbl_fp.setWordWrap(True)
                lbl_fp.setMinimumHeight(36)
                info_col.addWidget(lbl_fp)
            ql.addLayout(info_col, 1)
            lay.addWidget(card_qr)

            # Card 2: iPhone Steps
            card_ios = QtWidgets.QFrame()
            card_ios.setObjectName("Card")
            il = QtWidgets.QVBoxLayout(card_ios)
            il.setContentsMargins(14, 10, 14, 12)
            il.setSpacing(6)
            lbl_it = QtWidgets.QLabel("iPhone / iPad 配置步骤（约 20 秒）")
            lbl_it.setObjectName("CardTitle")
            il.addWidget(lbl_it)
            lbl_is = QtWidgets.QLabel(
                f"1. 手机相机扫上方二维码（或访问 <b>http://muproxy.ca</b>）安装 <b>MuProxy 描述文件</b><br>"
                f"2. 打开「设置 → 通用 → 关于本机 → 证书信任设置」开启 <b>MuProxy Root CA</b> 完全信任<br>"
                f"3. 打开「设置 → 无线局域网 → Wi-Fi ⓘ → 配置代理 → 手动」填 <b>{lan_ip}</b> 端口 <b>{int(port)}</b>"
            )
            lbl_is.setObjectName("DevSub")
            lbl_is.setTextFormat(_qt_enum(QtCore.Qt, "TextFormat", "RichText"))
            lbl_is.setWordWrap(True)
            lbl_is.setMinimumHeight(68)
            il.addWidget(lbl_is)
            lay.addWidget(card_ios)

            # Card 3: Android 1-click System Trusted CA + ADB Proxy + App Cache Clear
            card_and = QtWidgets.QFrame()
            card_and.setObjectName("Card")
            anl = QtWidgets.QVBoxLayout(card_and)
            anl.setContentsMargins(14, 10, 14, 12)
            anl.setSpacing(8)
            lbl_at = QtWidgets.QLabel("Android 一键装证书入系统信任目录 · 配代理 · 清缓存（ADB）")
            lbl_at.setObjectName("CardTitle")
            anl.addWidget(lbl_at)

            arow = QtWidgets.QHBoxLayout()
            arow.setSpacing(8)
            self.combo_and = QtWidgets.QComboBox()
            self.combo_and.setMinimumHeight(30)
            if self._android_devices:
                for d in self._android_devices:
                    nm = d.get("alias") or d.get("name") or d.get("serial") or d["id"]
                    self.combo_and.addItem(f"{nm} ({d.get('serial') or d['id']})", d.get("serial") or "")
            else:
                self.combo_and.addItem("未检测到已连接 Android 设备（也可手动设置 Wi-Fi / SOCKS5 代理）", "")
            arow.addWidget(self.combo_and, 1)
            anl.addLayout(arow)

            abtn_row = QtWidgets.QHBoxLayout()
            abtn_row.setSpacing(8)
            has_and = bool(self._android_devices)

            self.btn_oneclick_ca_proxy = QtWidgets.QPushButton("一键装入系统信任证书 + 配代理")
            self.btn_oneclick_ca_proxy.setObjectName("PrimaryBtn")
            self.btn_oneclick_ca_proxy.setEnabled(has_and)
            self.btn_oneclick_ca_proxy.setToolTip("自动推送 MuProxy Root CA 并移入 Android 系统受信任目录 (/apex/.../cacerts 或 /system/etc/security/cacerts)，同时开启全局代理")
            self.btn_oneclick_ca_proxy.clicked.connect(self._on_install_ca_and_proxy)
            abtn_row.addWidget(self.btn_oneclick_ca_proxy)

            self.btn_sys_ca = QtWidgets.QPushButton("仅装系统证书")
            self.btn_sys_ca.setEnabled(has_and)
            self.btn_sys_ca.clicked.connect(self._on_install_system_ca)
            abtn_row.addWidget(self.btn_sys_ca)

            self.btn_set_and = QtWidgets.QPushButton("仅设代理")
            self.btn_set_and.setEnabled(has_and)
            self.btn_set_and.clicked.connect(self._on_set_android_proxy)
            abtn_row.addWidget(self.btn_set_and)

            self.btn_clr_cache = QtWidgets.QPushButton("清前台 App 缓存")
            self.btn_clr_cache.setEnabled(has_and)
            self.btn_clr_cache.setToolTip("清除手机当前前台 App 的网络/QUIC/WebView 缓存（保留登录态）并冷启动重抓")
            self.btn_clr_cache.clicked.connect(self._on_clear_android_cache)
            abtn_row.addWidget(self.btn_clr_cache)

            self.btn_clr_and = QtWidgets.QPushButton("清除代理")
            self.btn_clr_and.setObjectName("GhostDangerBtn")
            self.btn_clr_and.setEnabled(has_and)
            self.btn_clr_and.clicked.connect(self._on_clear_android_proxy)
            abtn_row.addWidget(self.btn_clr_and)
            anl.addLayout(abtn_row)

            self.lbl_and_status = QtWidgets.QLabel(
                "支持 Root / Magisk / KernelSU 一键自动移入 Android 7–15 系统级受信任目录；无 Root 自动弹出系统证书安装器。"
            )
            self.lbl_and_status.setObjectName("HintLabel")
            self.lbl_and_status.setWordWrap(True)
            anl.addWidget(self.lbl_and_status)
            lay.addWidget(card_and)

            btn_row = QtWidgets.QHBoxLayout()
            ca_path = self._ca_info.get("ca_cert") or ""
            if ca_path and os.path.exists(ca_path):
                btn_open_ca = QtWidgets.QPushButton("定位 CA 证书文件")
                btn_open_ca.clicked.connect(lambda: _open_in_file_manager(ca_path))
                btn_row.addWidget(btn_open_ca)
            btn_row.addStretch(1)
            btn_ok = QtWidgets.QPushButton("完成")
            btn_ok.setObjectName("PrimaryBtn")
            btn_ok.setMinimumWidth(88)
            btn_ok.clicked.connect(self.accept)
            btn_row.addWidget(btn_ok)
            lay.addLayout(btn_row)

        def _copy(self, text, btn, done_label):
            cb = QtWidgets.QApplication.clipboard()
            if cb is not None:
                cb.setText(text)
            orig = btn.text()
            btn.setText(done_label)
            QtCore.QTimer.singleShot(1500, lambda: btn.setText(orig))

        def _set_and_btns_enabled(self, enabled):
            for b in (self.btn_oneclick_ca_proxy, self.btn_sys_ca, self.btn_set_and, self.btn_clr_cache, self.btn_clr_and):
                b.setEnabled(enabled and bool(self._android_devices))

        def _on_install_system_ca(self):
            serial = self.combo_and.currentData() or ""
            ca_p = self._ca_info.get("ca_cert") or ""
            self._set_and_btns_enabled(False)
            self.lbl_and_status.setText("正在安装 MuProxy Root CA 并移入 Android 系统受信任目录...")

            def _worker():
                res = drivers.install_android_system_ca(serial, ca_cert_path=ca_p or None)
                res["op"] = "install_ca"
                self._bridge.android_proxy_done.emit(res)

            threading.Thread(target=_worker, daemon=True).start()

        def _on_install_ca_and_proxy(self):
            serial = self.combo_and.currentData() or ""
            ca_p = self._ca_info.get("ca_cert") or ""
            self._set_and_btns_enabled(False)
            self.lbl_and_status.setText(f"正在一键安装系统信任根证书并设置代理 {self._lan_ip}:{self._port} ...")

            def _worker():
                r_ca = drivers.install_android_system_ca(serial, ca_cert_path=ca_p or None)
                r_px = drivers.set_android_http_proxy(serial, self._lan_ip, self._port)
                ok = bool(r_ca.get("ok") and r_px.get("ok"))
                msg = f"{r_ca.get('message') or ''} · 代理已设为 {self._lan_ip}:{self._port}".strip(" ·")
                if not ok:
                    msg = r_ca.get("error") or r_px.get("error") or "操作失败"
                self._bridge.android_proxy_done.emit({"ok": ok, "op": "ca_and_proxy", "message": msg, "error": msg})

            threading.Thread(target=_worker, daemon=True).start()

        def _on_clear_android_cache(self):
            serial = self.combo_and.currentData() or ""
            self._set_and_btns_enabled(False)
            self.lbl_and_status.setText("正在清除手机当前前台 App 缓存并重新冷启动...")

            def _worker():
                res = drivers.clear_android_app_cache(serial, relaunch=True)
                res["op"] = "clear_cache"
                self._bridge.android_proxy_done.emit(res)

            threading.Thread(target=_worker, daemon=True).start()

        def _on_set_android_proxy(self):
            serial = self.combo_and.currentData() or ""
            self._set_and_btns_enabled(False)
            self.lbl_and_status.setText(f"正在通过 ADB 设置全局代理 {self._lan_ip}:{self._port} ...")

            def _worker():
                res = drivers.set_android_http_proxy(serial, self._lan_ip, self._port)
                res["op"] = "set"
                self._bridge.android_proxy_done.emit(res)

            threading.Thread(target=_worker, daemon=True).start()

        def _on_clear_android_proxy(self):
            serial = self.combo_and.currentData() or ""
            self._set_and_btns_enabled(False)
            self.lbl_and_status.setText("正在清除 Android 全局代理...")

            def _worker():
                res = drivers.clear_android_http_proxy(serial)
                res["op"] = "clear"
                self._bridge.android_proxy_done.emit(res)

            threading.Thread(target=_worker, daemon=True).start()

        def _on_android_proxy_done(self, res):
            self._set_and_btns_enabled(True)
            if res.get("ok"):
                op = res.get("op")
                if op == "set":
                    msg = f"✓ 已设置 Android 代理为 {self._lan_ip}:{self._port}"
                elif op == "clear":
                    msg = "✓ 已清除 Android 全局代理，恢复直连。"
                else:
                    msg = f"✓ {res.get('message') or '操作成功'}"
            else:
                msg = f"✕ 操作失败：{res.get('error') or '未知错误'}"
            self.lbl_and_status.setText(msg)
            if self._on_log:
                self._on_log(msg)


    class ReplayDialog(QtWidgets.QDialog):
        """Interactive HTTP/HTTPS Request Replay & Composer dialog."""

        def __init__(self, mitm_mgr, flow_rec=None, detail=None, parent=None, on_log=None):
            super().__init__(parent)
            self.mitm = mitm_mgr
            self._on_log = on_log
            self._bridge = _TrafficBridge(self)
            self._bridge.replay_done.connect(self._on_replay_done)

            flow_rec = flow_rec or {}
            detail = detail or {}
            method = str(flow_rec.get("method") or "GET").upper()
            url = flow_rec.get("url") or (
                f"{flow_rec.get('scheme') or 'https'}://{flow_rec.get('host') or ''}{flow_rec.get('full_path') or '/'}"
                if flow_rec.get("host") else ""
            )
            hdrs = detail.get("request_headers") or flow_rec.get("request_headers") or {}
            body = detail.get("request_body_raw") or detail.get("request_body") or ""

            self.setWindowTitle("请求重放 / 改包发包 (MuProxy Composer)")
            self.resize(720, 560)

            lay = QtWidgets.QVBoxLayout(self)
            lay.setContentsMargins(18, 16, 18, 14)
            lay.setSpacing(10)

            # Method + URL + Send button
            top = QtWidgets.QHBoxLayout()
            top.setSpacing(8)
            self.combo_method = QtWidgets.QComboBox()
            self.combo_method.setMinimumHeight(32)
            self.combo_method.setFixedWidth(96)
            for m in ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"):
                self.combo_method.addItem(m)
            idx = self.combo_method.findText(method)
            if idx >= 0:
                self.combo_method.setCurrentIndex(idx)
            top.addWidget(self.combo_method)

            self.edit_url = QtWidgets.QLineEdit(url)
            self.edit_url.setMinimumHeight(32)
            self.edit_url.setPlaceholderText("输入完整请求 URL（如 https://api.example.com/v1/login?sign=...）")
            top.addWidget(self.edit_url, 1)

            self.btn_send = QtWidgets.QPushButton("▶ 发送重放")
            self.btn_send.setObjectName("PrimaryBtn")
            self.btn_send.setMinimumWidth(100)
            self.btn_send.clicked.connect(self._on_send)
            top.addWidget(self.btn_send)
            lay.addLayout(top)

            # Request Headers & Body editors
            orient_v = _qt_enum(QtCore.Qt, "Orientation", "Vertical")
            sp = QtWidgets.QSplitter(orient_v)

            req_box = QtWidgets.QWidget()
            rl = QtWidgets.QVBoxLayout(req_box)
            rl.setContentsMargins(0, 0, 0, 0)
            rl.setSpacing(6)
            l_rh = QtWidgets.QLabel("请求 Headers（每行 Key: Value）")
            l_rh.setObjectName("SecLabel")
            rl.addWidget(l_rh)
            self.edit_headers = QtWidgets.QPlainTextEdit(_headers_to_text(hdrs))
            self.edit_headers.setObjectName("TrafficEditor")
            self.edit_headers.setMaximumHeight(125)
            rl.addWidget(self.edit_headers)

            l_rb = QtWidgets.QLabel("请求 Body（可任意修改参数 / sign 测试校验逻辑）")
            l_rb.setObjectName("SecLabel")
            rl.addWidget(l_rb)
            self.edit_body = QtWidgets.QPlainTextEdit(body)
            self.edit_body.setObjectName("TrafficEditor")
            rl.addWidget(self.edit_body, 1)
            sp.addWidget(req_box)

            # Live Response viewer
            resp_box = QtWidgets.QWidget()
            rsl = QtWidgets.QVBoxLayout(resp_box)
            rsl.setContentsMargins(0, 0, 0, 0)
            rsl.setSpacing(6)
            self.lbl_resp_status = QtWidgets.QLabel("重放响应（点击上方「发送重放」后实时展示，同时写入主抓包列表）")
            self.lbl_resp_status.setObjectName("SecLabel")
            rsl.addWidget(self.lbl_resp_status)
            self.view_resp = QtWidgets.QPlainTextEdit()
            self.view_resp.setObjectName("TrafficEditor")
            self.view_resp.setReadOnly(True)
            rsl.addWidget(self.view_resp, 1)
            sp.addWidget(resp_box)

            sp.setSizes([280, 200])
            lay.addWidget(sp, 1)

            foot = QtWidgets.QHBoxLayout()
            foot.addStretch(1)
            btn_close = QtWidgets.QPushButton("关闭")
            btn_close.clicked.connect(self.accept)
            foot.addWidget(btn_close)
            lay.addLayout(foot)

        def _on_send(self):
            url = self.edit_url.text().strip()
            if not url:
                self.edit_url.setFocus()
                return
            method = self.combo_method.currentText()
            headers = _text_to_headers(self.edit_headers.toPlainText())
            body = self.edit_body.toPlainText()
            self.btn_send.setEnabled(False)
            self.btn_send.setText("发送中...")
            self.lbl_resp_status.setText(f"正在重放 {method} {url} ...")

            def _worker():
                res = self.mitm.replay_request(method, url, headers=headers, body=body)
                self._bridge.replay_done.emit(res)

            threading.Thread(target=_worker, daemon=True).start()

        def _on_replay_done(self, res):
            self.btn_send.setEnabled(True)
            self.btn_send.setText("▶ 发送重放")
            if not res.get("ok"):
                err = res.get("error") or "请求失败"
                self.lbl_resp_status.setText(f"❌ 重放失败：{err}")
                self.view_resp.setPlainText(str(err))
                return
            fl = res.get("flow") or {}
            st = fl.get("status_code")
            dur = fl.get("duration_ms")
            self.lbl_resp_status.setText(f"✅ 重放成功 · HTTP {st} · 耗时 {dur} ms")
            hdrs_txt = _headers_to_text(fl.get("response_headers") or {})
            raw_body = res.get("response_body") or ""
            ct = ""
            for k, v in (fl.get("response_headers") or {}).items():
                if k.lower() == "content-type":
                    ct = v
                    break
            pretty_body = drivers.format_body_preview(raw_body.encode("utf-8", errors="replace"), ct)
            self.view_resp.setPlainText(f"{hdrs_txt}\n\n{pretty_body}".strip())
            if self._on_log:
                self._on_log(f"重放完成: {fl.get('method')} {fl.get('url')} -> HTTP {st} ({dur}ms)")


    class RewriteRulesDialog(QtWidgets.QDialog):
        """Manage live Request/Response Rewrite & Map Local Mock rules."""

        def __init__(self, mitm_mgr, parent=None):
            super().__init__(parent)
            self.mitm = mitm_mgr
            self._rules = self.mitm.get_rewrite_rules()
            self._cur_idx = -1

            self.setWindowTitle("请求重写 & 本地 Mock 规则 (Rewrite / Map Local)")
            self.resize(740, 500)

            lay = QtWidgets.QVBoxLayout(self)
            lay.setContentsMargins(18, 16, 18, 14)
            lay.setSpacing(10)

            hdr = QtWidgets.QHBoxLayout()
            t = QtWidgets.QLabel("重写与 Map Local 规则（实时热生效，无需重启代理）")
            t.setObjectName("CardTitle")
            hdr.addWidget(t)
            hdr.addStretch(1)
            btn_add = QtWidgets.QPushButton("＋ 新增规则")
            btn_add.setObjectName("PrimaryBtn")
            btn_add.clicked.connect(self._add_rule)
            hdr.addWidget(btn_add)
            lay.addLayout(hdr)

            body = QtWidgets.QHBoxLayout()
            body.setSpacing(12)

            # Left list
            left_col = QtWidgets.QVBoxLayout()
            self.list_rules = QtWidgets.QListWidget()
            self.list_rules.setFixedWidth(215)
            self.list_rules.currentRowChanged.connect(self._on_select)
            left_col.addWidget(self.list_rules, 1)
            btn_del = QtWidgets.QPushButton("删除选中规则")
            btn_del.setObjectName("DangerBtn")
            btn_del.clicked.connect(self._del_rule)
            left_col.addWidget(btn_del)
            body.addLayout(left_col)

            # Right editor card
            card = QtWidgets.QFrame()
            card.setObjectName("Card")
            fl = QtWidgets.QFormLayout(card)
            fl.setContentsMargins(14, 12, 14, 12)
            fl.setSpacing(8)

            self.edit_name = QtWidgets.QLineEdit()
            self.edit_name.setMinimumHeight(30)
            self.chk_enabled = QtWidgets.QCheckBox("启用此规则")
            self.chk_enabled.setChecked(True)
            self.combo_phase = QtWidgets.QComboBox()
            self.combo_phase.setMinimumHeight(30)
            self.combo_phase.addItem("修改请求 (request)", "request")
            self.combo_phase.addItem("修改响应 (response)", "response")
            self.combo_phase.addItem("本地 Mock 响应 (map_local)", "map_local")
            self.combo_phase.currentIndexChanged.connect(self._on_phase_changed)

            self.edit_host = QtWidgets.QLineEdit()
            self.edit_host.setMinimumHeight(30)
            self.edit_host.setPlaceholderText("匹配域名（如 api.example.com，留空或 * 匹配全部）")
            self.edit_path = QtWidgets.QLineEdit()
            self.edit_path.setMinimumHeight(30)
            self.edit_path.setPlaceholderText("路径包含关键词（如 /v1/vip）")

            self.edit_set_hdrs = QtWidgets.QPlainTextEdit()
            self.edit_set_hdrs.setObjectName("TrafficEditor")
            self.edit_set_hdrs.setMaximumHeight(68)
            self.edit_set_hdrs.setPlaceholderText("注入或覆盖 Headers（每行 Key: Value）")

            rep_row = QtWidgets.QHBoxLayout()
            self.edit_rep_from = QtWidgets.QLineEdit()
            self.edit_rep_from.setMinimumHeight(30)
            self.edit_rep_from.setPlaceholderText('Body 查找文本（如 "vip":false）')
            self.edit_rep_to = QtWidgets.QLineEdit()
            self.edit_rep_to.setMinimumHeight(30)
            self.edit_rep_to.setPlaceholderText('替换为（如 "vip":true）')
            rep_row.addWidget(self.edit_rep_from, 1)
            rep_row.addWidget(self.edit_rep_to, 1)

            self.spin_mock_status = QtWidgets.QSpinBox()
            self.spin_mock_status.setRange(100, 599)
            self.spin_mock_status.setValue(200)
            self.edit_mock_body = QtWidgets.QPlainTextEdit()
            self.edit_mock_body.setObjectName("TrafficEditor")
            self.edit_mock_body.setMaximumHeight(88)
            self.edit_mock_body.setPlaceholderText('Map Local 返回的 JSON / 文本内容（如 {"code":0,"vip":true}）')

            fl.addRow("规则名称", self.edit_name)
            fl.addRow("状态", self.chk_enabled)
            fl.addRow("生效阶段", self.combo_phase)
            fl.addRow("域名匹配", self.edit_host)
            fl.addRow("路径包含", self.edit_path)
            fl.addRow("改写 Headers", self.edit_set_hdrs)
            fl.addRow("Body 替换", rep_row)
            fl.addRow("Mock 状态码", self.spin_mock_status)
            fl.addRow("Mock Body", self.edit_mock_body)
            body.addWidget(card, 1)
            lay.addLayout(body, 1)

            foot = QtWidgets.QHBoxLayout()
            foot.addStretch(1)
            btn_cancel = QtWidgets.QPushButton("取消")
            btn_cancel.clicked.connect(self.reject)
            btn_save = QtWidgets.QPushButton("保存并热生效")
            btn_save.setObjectName("PrimaryBtn")
            btn_save.clicked.connect(self._on_save)
            foot.addWidget(btn_cancel)
            foot.addWidget(btn_save)
            lay.addLayout(foot)

            self._reload_list()
            if self._rules:
                self.list_rules.setCurrentRow(0)
            else:
                self._on_phase_changed()

        def _reload_list(self):
            self.list_rules.blockSignals(True)
            self.list_rules.clear()
            for r in self._rules:
                mark = "●" if r.get("enabled", True) else "○"
                self.list_rules.addItem(f"{mark} {r.get('name') or '未命名'} [{r.get('phase') or 'request'}]")
            self.list_rules.blockSignals(False)

        def _flush_current(self):
            if 0 <= self._cur_idx < len(self._rules):
                r = self._rules[self._cur_idx]
                r["name"] = self.edit_name.text().strip() or "未命名规则"
                r["enabled"] = self.chk_enabled.isChecked()
                r["phase"] = self.combo_phase.currentData() or "request"
                r["host_pattern"] = self.edit_host.text().strip()
                r["path_pattern"] = self.edit_path.text().strip()
                r["set_headers"] = _text_to_headers(self.edit_set_hdrs.toPlainText())
                r["replace_from"] = self.edit_rep_from.text()
                r["replace_to"] = self.edit_rep_to.text()
                r["mock_status"] = int(self.spin_mock_status.value())
                r["mock_content_type"] = "application/json; charset=utf-8"
                r["mock_body"] = self.edit_mock_body.toPlainText()

        def _on_select(self, row):
            self._flush_current()
            self._cur_idx = row
            if row < 0 or row >= len(self._rules):
                return
            r = self._rules[row]
            self.edit_name.setText(r.get("name") or "")
            self.chk_enabled.setChecked(bool(r.get("enabled", True)))
            pidx = self.combo_phase.findData(r.get("phase") or "request")
            self.combo_phase.setCurrentIndex(pidx if pidx >= 0 else 0)
            self.edit_host.setText(r.get("host_pattern") or "")
            self.edit_path.setText(r.get("path_pattern") or "")
            self.edit_set_hdrs.setPlainText(_headers_to_text(r.get("set_headers") or {}))
            self.edit_rep_from.setText(r.get("replace_from") or "")
            self.edit_rep_to.setText(r.get("replace_to") or "")
            self.spin_mock_status.setValue(int(r.get("mock_status") or 200))
            self.edit_mock_body.setPlainText(r.get("mock_body") or "")
            self._on_phase_changed()

        def _on_phase_changed(self):
            is_mock = (self.combo_phase.currentData() == "map_local")
            self.spin_mock_status.setEnabled(is_mock)
            self.edit_mock_body.setEnabled(is_mock)
            self.edit_rep_from.setEnabled(not is_mock)
            self.edit_rep_to.setEnabled(not is_mock)

        def _add_rule(self):
            self._flush_current()
            self._rules.append({
                "name": f"重写规则 #{len(self._rules) + 1}",
                "enabled": True,
                "phase": "response",
                "host_pattern": "",
                "path_pattern": "/api/",
                "set_headers": {},
                "replace_from": "",
                "replace_to": "",
                "mock_status": 200,
                "mock_body": '{"code":0,"msg":"mocked by MuProxy"}',
            })
            self._reload_list()
            self.list_rules.setCurrentRow(len(self._rules) - 1)

        def _del_rule(self):
            row = self.list_rules.currentRow()
            if 0 <= row < len(self._rules):
                self._rules.pop(row)
                self._cur_idx = -1
                self._reload_list()
                if self._rules:
                    self.list_rules.setCurrentRow(min(row, len(self._rules) - 1))

        def _on_save(self):
            self._flush_current()
            self.mitm.set_rewrite_rules(self._rules)
            self.accept()


    class BreakpointRulesDialog(QtWidgets.QDialog):
        """Manage interactive Breakpoint rules for pausing & editing in-flight mobile traffic."""

        def __init__(self, mitm_mgr, parent=None):
            super().__init__(parent)
            self.mitm = mitm_mgr
            self._rules = self.mitm.get_breakpoint_rules()
            self._cur_idx = -1

            self.setWindowTitle("断点拦截规则 (Interactive Breakpoints)")
            self.resize(660, 400)

            lay = QtWidgets.QVBoxLayout(self)
            lay.setContentsMargins(18, 16, 18, 14)
            lay.setSpacing(10)

            hdr = QtWidgets.QHBoxLayout()
            t = QtWidgets.QLabel("命中规则的请求/响应会实时暂停并弹窗修改，支持放行或丢弃")
            t.setObjectName("CardTitle")
            hdr.addWidget(t)
            hdr.addStretch(1)
            btn_add = QtWidgets.QPushButton("＋ 新增断点")
            btn_add.setObjectName("PrimaryBtn")
            btn_add.clicked.connect(self._add_rule)
            hdr.addWidget(btn_add)
            lay.addLayout(hdr)

            body = QtWidgets.QHBoxLayout()
            body.setSpacing(12)
            left_col = QtWidgets.QVBoxLayout()
            self.list_rules = QtWidgets.QListWidget()
            self.list_rules.setFixedWidth(205)
            self.list_rules.currentRowChanged.connect(self._on_select)
            left_col.addWidget(self.list_rules, 1)
            btn_del = QtWidgets.QPushButton("删除选中")
            btn_del.setObjectName("DangerBtn")
            btn_del.clicked.connect(self._del_rule)
            left_col.addWidget(btn_del)
            body.addLayout(left_col)

            card = QtWidgets.QFrame()
            card.setObjectName("Card")
            fl = QtWidgets.QFormLayout(card)
            fl.setContentsMargins(14, 12, 14, 12)
            fl.setSpacing(8)
            self.edit_name = QtWidgets.QLineEdit()
            self.edit_name.setMinimumHeight(30)
            self.chk_enabled = QtWidgets.QCheckBox("启用此断点")
            self.chk_enabled.setChecked(True)
            self.edit_host = QtWidgets.QLineEdit()
            self.edit_host.setMinimumHeight(30)
            self.edit_host.setPlaceholderText("域名关键词（如 api.example.com，留空匹配全部）")
            self.edit_path = QtWidgets.QLineEdit()
            self.edit_path.setMinimumHeight(30)
            self.edit_path.setPlaceholderText("路径关键词（如 /login 或 /pay）")
            self.combo_method = QtWidgets.QComboBox()
            self.combo_method.setMinimumHeight(30)
            for m in ("ALL", "GET", "POST", "PUT", "DELETE"):
                self.combo_method.addItem(m)
            self.chk_req = QtWidgets.QCheckBox("拦截请求 (Request 发送前暂停修改)")
            self.chk_req.setChecked(True)
            self.chk_resp = QtWidgets.QCheckBox("拦截响应 (Response 返回 App 前暂停修改)")

            fl.addRow("断点名称", self.edit_name)
            fl.addRow("开关", self.chk_enabled)
            fl.addRow("域名匹配", self.edit_host)
            fl.addRow("路径包含", self.edit_path)
            fl.addRow("HTTP 方法", self.combo_method)
            fl.addRow("拦截点", self.chk_req)
            fl.addRow("", self.chk_resp)
            body.addWidget(card, 1)
            lay.addLayout(body, 1)

            foot = QtWidgets.QHBoxLayout()
            foot.addStretch(1)
            btn_cancel = QtWidgets.QPushButton("取消")
            btn_cancel.clicked.connect(self.reject)
            btn_save = QtWidgets.QPushButton("保存并启用")
            btn_save.setObjectName("PrimaryBtn")
            btn_save.clicked.connect(self._on_save)
            foot.addWidget(btn_cancel)
            foot.addWidget(btn_save)
            lay.addLayout(foot)

            self._reload_list()
            if self._rules:
                self.list_rules.setCurrentRow(0)

        def _reload_list(self):
            self.list_rules.blockSignals(True)
            self.list_rules.clear()
            for r in self._rules:
                mark = "⏸" if r.get("enabled", True) else "○"
                self.list_rules.addItem(f"{mark} {r.get('name') or '断点'}")
            self.list_rules.blockSignals(False)

        def _flush_current(self):
            if 0 <= self._cur_idx < len(self._rules):
                r = self._rules[self._cur_idx]
                r["name"] = self.edit_name.text().strip() or "断点规则"
                r["enabled"] = self.chk_enabled.isChecked()
                r["host_pattern"] = self.edit_host.text().strip()
                r["path_pattern"] = self.edit_path.text().strip()
                r["method"] = "" if self.combo_method.currentText() == "ALL" else self.combo_method.currentText()
                r["break_request"] = self.chk_req.isChecked()
                r["break_response"] = self.chk_resp.isChecked()

        def _on_select(self, row):
            self._flush_current()
            self._cur_idx = row
            if row < 0 or row >= len(self._rules):
                return
            r = self._rules[row]
            self.edit_name.setText(r.get("name") or "")
            self.chk_enabled.setChecked(bool(r.get("enabled", True)))
            self.edit_host.setText(r.get("host_pattern") or "")
            self.edit_path.setText(r.get("path_pattern") or "")
            mi = self.combo_method.findText((r.get("method") or "ALL").upper())
            self.combo_method.setCurrentIndex(mi if mi >= 0 else 0)
            self.chk_req.setChecked(bool(r.get("break_request", True)))
            self.chk_resp.setChecked(bool(r.get("break_response", False)))

        def _add_rule(self):
            self._flush_current()
            self._rules.append({
                "name": f"断点 #{len(self._rules) + 1}",
                "enabled": True,
                "host_pattern": "",
                "path_pattern": "/api/",
                "method": "",
                "break_request": True,
                "break_response": False,
            })
            self._reload_list()
            self.list_rules.setCurrentRow(len(self._rules) - 1)

        def _del_rule(self):
            row = self.list_rules.currentRow()
            if 0 <= row < len(self._rules):
                self._rules.pop(row)
                self._cur_idx = -1
                self._reload_list()
                if self._rules:
                    self.list_rules.setCurrentRow(min(row, len(self._rules) - 1))

        def _on_save(self):
            self._flush_current()
            self.mitm.set_breakpoint_rules(self._rules)
            self.accept()


    class BreakpointHitDialog(QtWidgets.QDialog):
        """Interactive modal dialog shown when a live mobile request/response hits a breakpoint."""

        def __init__(self, bp_data, parent=None):
            super().__init__(parent)
            self.bp_data = dict(bp_data or {})
            self.decision = {"action": "continue"}
            phase = self.bp_data.get("phase") or "request"
            phase_cn = "请求 (Request)" if phase == "request" else "响应 (Response)"

            self.setWindowTitle(f"⏸ 断点命中 · {phase_cn}")
            self.resize(680, 500)

            lay = QtWidgets.QVBoxLayout(self)
            lay.setContentsMargins(18, 16, 18, 14)
            lay.setSpacing(10)

            top = QtWidgets.QHBoxLayout()
            badge = QtWidgets.QLabel(f"⏸ 断点已暂停 · {phase_cn}")
            badge.setObjectName("TrafficFallbackBadge")
            top.addWidget(badge)
            lbl_u = QtWidgets.QLabel(f"{self.bp_data.get('method', '')}  {self.bp_data.get('url', '')}")
            lbl_u.setObjectName("CardTitle")
            lbl_u.setWordWrap(True)
            top.addWidget(lbl_u, 1)
            lay.addLayout(top)

            self.spin_status = None
            if phase == "response":
                sr = QtWidgets.QHBoxLayout()
                sr.addWidget(QtWidgets.QLabel("HTTP 状态码："))
                self.spin_status = QtWidgets.QSpinBox()
                self.spin_status.setRange(100, 599)
                self.spin_status.setValue(int(self.bp_data.get("status_code") or 200))
                sr.addWidget(self.spin_status)
                sr.addStretch(1)
                lay.addLayout(sr)

            lay.addWidget(QtWidgets.QLabel("Headers（可直接修改后放行）"))
            self.edit_headers = QtWidgets.QPlainTextEdit(_headers_to_text(self.bp_data.get("headers") or {}))
            self.edit_headers.setObjectName("TrafficEditor")
            self.edit_headers.setMaximumHeight(130)
            lay.addWidget(self.edit_headers)

            lay.addWidget(QtWidgets.QLabel("Body（可直接修改 JSON / 表单后放行）"))
            self.edit_body = QtWidgets.QPlainTextEdit(self.bp_data.get("body") or "")
            self.edit_body.setObjectName("TrafficEditor")
            lay.addWidget(self.edit_body, 1)

            foot = QtWidgets.QHBoxLayout()
            btn_drop = QtWidgets.QPushButton("✕ 丢弃拦截 (返回 502)")
            btn_drop.setObjectName("DangerBtn")
            btn_drop.clicked.connect(self._on_drop)
            foot.addWidget(btn_drop)
            foot.addStretch(1)
            btn_go = QtWidgets.QPushButton("▶ 应用修改并放行")
            btn_go.setObjectName("PrimaryBtn")
            btn_go.clicked.connect(self._on_continue)
            foot.addWidget(btn_go)
            lay.addLayout(foot)

        def _on_drop(self):
            self.decision = {"action": "drop"}
            self.accept()

        def _on_continue(self):
            self.decision = {
                "action": "continue",
                "headers": _text_to_headers(self.edit_headers.toPlainText()),
                "body": self.edit_body.toPlainText(),
                "status_code": int(self.spin_status.value()) if self.spin_status is not None else 0,
            }
            self.accept()


    class FlowDiffDialog(QtWidgets.QDialog):
        """Two-flow differential analysis dialog to isolate dynamic signature / nonce / token fields."""

        def __init__(self, mitm_mgr, flows, idx_a=0, idx_b=1, on_send_to_ai=None, parent=None):
            super().__init__(parent)
            self.mitm = mitm_mgr
            self._flows = list(flows or [])
            self._on_send_to_ai = on_send_to_ai
            self._last_diff = None

            self.setWindowTitle("双请求字段差分分析 (Diff · 定位动态签名字段)")
            self.resize(740, 540)

            lay = QtWidgets.QVBoxLayout(self)
            lay.setContentsMargins(18, 16, 18, 14)
            lay.setSpacing(10)

            sel = QtWidgets.QGridLayout()
            sel.setHorizontalSpacing(8)
            sel.setVerticalSpacing(6)
            self.combo_a = QtWidgets.QComboBox()
            self.combo_a.setMinimumHeight(30)
            self.combo_b = QtWidgets.QComboBox()
            self.combo_b.setMinimumHeight(30)
            for i, f in enumerate(self._flows):
                label = f"#{i + 1} [{f.get('method', '')}] {f.get('host', '')}{f.get('full_path', f.get('path', '/'))[:64]}"
                self.combo_a.addItem(label, i)
                self.combo_b.addItem(label, i)
            if self._flows:
                self.combo_a.setCurrentIndex(max(0, min(idx_a, len(self._flows) - 1)))
                self.combo_b.setCurrentIndex(max(0, min(idx_b, len(self._flows) - 1)))
            self.combo_a.currentIndexChanged.connect(self._compute)
            self.combo_b.currentIndexChanged.connect(self._compute)

            sel.addWidget(QtWidgets.QLabel("基准请求 A："), 0, 0)
            sel.addWidget(self.combo_a, 0, 1)
            sel.addWidget(QtWidgets.QLabel("对比请求 B："), 1, 0)
            sel.addWidget(self.combo_b, 1, 1)
            sel.setColumnStretch(1, 1)
            lay.addLayout(sel)

            self.lbl_summary = QtWidgets.QLabel("")
            self.lbl_summary.setObjectName("TrafficFallbackBadge")
            self.lbl_summary.setWordWrap(True)
            lay.addWidget(self.lbl_summary)

            self.view_diff = QtWidgets.QPlainTextEdit()
            self.view_diff.setObjectName("TrafficEditor")
            self.view_diff.setReadOnly(True)
            lay.addWidget(self.view_diff, 1)

            foot = QtWidgets.QHBoxLayout()
            btn_ai = QtWidgets.QPushButton("发给 AI 还原签名算法")
            btn_ai.setObjectName("PrimaryBtn")
            btn_ai.setIcon(ui_theme.make_vector_icon("sparkles", "#FFFFFF", 14))
            btn_ai.setIconSize(QtCore.QSize(14, 14))
            btn_ai.setEnabled(bool(self._on_send_to_ai))
            btn_ai.clicked.connect(self._send_diff_to_ai)
            foot.addWidget(btn_ai)
            foot.addStretch(1)
            btn_ok = QtWidgets.QPushButton("关闭")
            btn_ok.clicked.connect(self.accept)
            foot.addWidget(btn_ok)
            lay.addLayout(foot)

            self._compute()

        def _compute(self):
            if len(self._flows) < 2:
                self.lbl_summary.setText("至少需要 2 条抓包记录才能做差分对比。")
                self.view_diff.setPlainText("")
                return
            fa = self._flows[self.combo_a.currentIndex()]
            fb = self._flows[self.combo_b.currentIndex()]
            da = self.mitm.read_flow_detail(fa)
            db = self.mitm.read_flow_detail(fb)
            diff_res = muproxy_utils.diff_flows(fa, da, fb, db)
            self._last_diff = diff_res
            cands = diff_res.get("dynamic_candidates") or []
            if cands:
                self.lbl_summary.setText(f"🔍 自动定位到 {len(cands)} 个动态变化字段：{', '.join(cands[:12])}")
            else:
                self.lbl_summary.setText("两条请求的 Query / Headers / Body 完全一致。")
            self.view_diff.setPlainText(muproxy_utils.format_diff_report(diff_res))

        def _send_diff_to_ai(self):
            if self._last_diff and self._on_send_to_ai:
                prompt = muproxy_utils.build_diff_ai_prompt(self._last_diff)
                self.accept()
                self._on_send_to_ai(prompt)


    class TrafficCapturePanel(QtWidgets.QWidget):
        """MuProxy — Self-developed Apple HIG live HTTP/HTTPS traffic capture & RE workbench."""

        def __init__(
            self,
            mitm_mgr,
            parent=None,
            on_log=None,
            on_send_to_ai=None,
            on_state_changed=None,
            get_devices_fn=None,
            on_open_cache_dialog=None,
            skip_startup_timers=False,
        ):
            super().__init__(parent)
            self.setObjectName("TrafficPanel")
            self.mitm = mitm_mgr
            self._on_log = on_log
            self._on_send_to_ai = on_send_to_ai
            self._on_state_changed = on_state_changed
            self._get_devices = get_devices_fn or (lambda: [])
            self._on_open_cache_dialog = on_open_cache_dialog

            self._flows = []
            self._visible_indices = []
            self._selected_flow = None
            self._selected_flow_idx = -1
            self._diff_base_idx = -1
            self._selected_detail = {}
            self._paused = False
            self._file_offset = 0
            self._last_capture_dir = ""
            self._lan_ip = drivers.get_lan_ip()
            self._active_bp_ids = set()
            self._is_dark = False
            self._search_action = None
            self._domain_filter = ""
            self._ws_frames_cache = []
            self._last_ws_count = 0
            self._side_by_side = True
            self._op_bridge = _TrafficBridge(self)
            self._op_bridge.quick_op_done.connect(self._on_quick_op_done)

            self._build_ui()
            self._sync_status_ui()
            self.refresh_theme_icons(self._is_dark)

            self._poll_timer = QtCore.QTimer(self)
            self._poll_timer.timeout.connect(self._poll_new_flows)
            if not skip_startup_timers:
                self._poll_timer.start(450)

        def _build_ui(self):
            root = QtWidgets.QVBoxLayout(self)
            root.setContentsMargins(20, 16, 20, 12)
            root.setSpacing(10)
            hand = _qt_enum(QtCore.Qt, "CursorShape", "PointingHandCursor")

            # Row 1: ProxyPin-style Spacious Header Bar
            top = QtWidgets.QHBoxLayout()
            top.setSpacing(8)

            lbl_title = QtWidgets.QLabel("抓包工作台")
            lbl_title.setObjectName("PageTitle")
            top.addWidget(lbl_title)

            self.lbl_engine = QtWidgets.QLabel("HTTP · SOCKS5 · WS · H3")
            self.lbl_engine.setObjectName("TrafficIdleBadge")
            self.lbl_engine.setToolTip("自研 MuProxy 内核：同端口支持 HTTP/1.1、HTTP/2、HTTPS MITM、WebSocket 单帧拆解、SOCKS5 代理与 HTTP/3 自动降级")
            top.addWidget(self.lbl_engine)

            top.addStretch(1)

            # Unified Address + Inline Port Capsule (supports HTTP + HTTPS + SOCKS5 on same port!)
            addr_grp = QtWidgets.QFrame()
            addr_grp.setObjectName("ProxyAddrGroup")
            addr_grp.setSizePolicy(
                _qt_enum(QtWidgets.QSizePolicy, "Policy", "Fixed"),
                _qt_enum(QtWidgets.QSizePolicy, "Policy", "Fixed"),
            )
            agl = QtWidgets.QHBoxLayout(addr_grp)
            agl.setContentsMargins(7, 3, 5, 3)
            agl.setSpacing(4)

            self.btn_proxy_pill = QtWidgets.QPushButton(self._lan_ip)
            self.btn_proxy_pill.setObjectName("ProxyAddrPill")
            self.btn_proxy_pill.setToolTip("同端口自动识别 HTTP / HTTPS / SOCKS5 代理，点击复制 IP:端口")
            self.btn_proxy_pill.setCursor(hand)
            self.btn_proxy_pill.clicked.connect(self._copy_proxy_addr)
            agl.addWidget(self.btn_proxy_pill)

            lbl_colon = QtWidgets.QLabel(":")
            lbl_colon.setObjectName("HintLabel")
            agl.addWidget(lbl_colon)

            self.spin_port = _InlinePortEdit(8080, addr_grp)
            self.spin_port.valueChanged.connect(self._update_proxy_pill_text)
            agl.addWidget(self.spin_port)
            top.addWidget(addr_grp)

            self.btn_quick_and = QtWidgets.QPushButton("系统配证 ▾")
            self.btn_quick_and.setObjectName("GhostBtn")
            self.btn_quick_and.setCursor(hand)
            self.btn_quick_and.setToolTip("一键将 MuProxy 根证书装入 Android 系统受信任目录 + 一键开关 ADB 代理")
            self.btn_quick_and.clicked.connect(self._open_quick_android_menu)
            top.addWidget(self.btn_quick_and)

            self.btn_setup = QtWidgets.QPushButton("扫码向导")
            self.btn_setup.setObjectName("GhostBtn")
            self.btn_setup.setCursor(hand)
            self.btn_setup.setToolTip("手机扫码安装证书 (iOS .mobileconfig / Android) 与代理配置向导")
            self.btn_setup.clicked.connect(self.action_open_setup_dialog)
            top.addWidget(self.btn_setup)

            self.btn_clear_cache = QtWidgets.QPushButton("清缓存 ▾")
            self.btn_clear_cache.setObjectName("GhostBtn")
            self.btn_clear_cache.setCursor(hand)
            self.btn_clear_cache.setToolTip("清除手机前台 App 网络/QUIC 缓存重抓，或清理本机历史抓包缓存")
            self.btn_clear_cache.clicked.connect(self._open_clear_cache_menu)
            top.addWidget(self.btn_clear_cache)

            self.btn_pause = QtWidgets.QPushButton()
            self.btn_pause.setObjectName("IconBtn")
            self.btn_pause.setFixedSize(30, 30)
            self.btn_pause.setCheckable(True)
            self.btn_pause.setEnabled(False)
            self.btn_pause.setCursor(hand)
            self.btn_pause.setToolTip("暂停 / 继续捕获新流量")
            self.btn_pause.clicked.connect(self._on_toggle_pause)
            top.addWidget(self.btn_pause)

            self.btn_clear = QtWidgets.QPushButton()
            self.btn_clear.setObjectName("IconBtn")
            self.btn_clear.setFixedSize(30, 30)
            self.btn_clear.setCursor(hand)
            self.btn_clear.setToolTip("清空全部流量并彻底删除本机留存的抓包日志文件（磁盘零残留）")
            self.btn_clear.clicked.connect(self.action_clear_flows)
            top.addWidget(self.btn_clear)

            self.btn_export = QtWidgets.QPushButton()
            self.btn_export.setObjectName("IconBtn")
            self.btn_export.setFixedSize(30, 30)
            self.btn_export.setCursor(hand)
            self.btn_export.setToolTip("导出当前流量为 JSON")
            self.btn_export.clicked.connect(self.action_export_flows)
            top.addWidget(self.btn_export)

            self.btn_toggle = QtWidgets.QPushButton("开始抓包")
            self.btn_toggle.setObjectName("PrimaryBtn")
            self.btn_toggle.setMinimumWidth(98)
            self.btn_toggle.setCursor(hand)
            self.btn_toggle.clicked.connect(self.action_toggle_capture)
            top.addWidget(self.btn_toggle)

            root.addLayout(top)

            # Row 2: ProxyPin Filter + Domain Rail Toggle + Pro RE Tools + Layout Split Toggle
            flt_strip = QtWidgets.QFrame()
            flt_strip.setObjectName("SubtleStrip")
            flt = QtWidgets.QHBoxLayout(flt_strip)
            flt.setContentsMargins(10, 6, 12, 6)
            flt.setSpacing(8)

            self.btn_domains = QtWidgets.QPushButton("域名")
            self.btn_domains.setObjectName("GhostBtn")
            self.btn_domains.setCheckable(True)
            self.btn_domains.setChecked(True)
            self.btn_domains.setCursor(hand)
            self.btn_domains.setToolTip("展开 / 收起左侧 ProxyPin 域名分组过滤栏")
            self.btn_domains.toggled.connect(self._on_toggle_domain_rail)
            flt.addWidget(self.btn_domains)

            self.edit_search = QtWidgets.QLineEdit()
            self.edit_search.setObjectName("SearchInput")
            self.edit_search.setMinimumHeight(30)
            self.edit_search.setPlaceholderText("过滤域名、路径、状态码或关键词...")
            self.edit_search.setClearButtonEnabled(True)
            self.edit_search.textChanged.connect(self._rebuild_table)
            flt.addWidget(self.edit_search, 1)

            self.combo_method = QtWidgets.QComboBox()
            self.combo_method.setMinimumHeight(30)
            self.combo_method.setFixedWidth(96)
            self.combo_method.view().setMinimumWidth(112)
            for m in ("全部", "GET", "POST", "PUT", "DELETE", "PATCH", "WS", "SOCKS5", "TLS_PIN", "CONNECT"):
                self.combo_method.addItem(m)
            self.combo_method.currentIndexChanged.connect(self._rebuild_table)
            flt.addWidget(self.combo_method)

            self.chk_filter_noise = ui_theme.MacToggleSwitch("去噪声")
            self.chk_filter_noise.setChecked(True)
            self.chk_filter_noise.setToolTip("自动过滤 apple.com / icloud.com / crashlytics 等系统后台噪声")
            self.chk_filter_noise.toggled.connect(self._on_noise_filter_changed)
            flt.addWidget(self.chk_filter_noise)

            self.btn_rewrite = QtWidgets.QPushButton("重写")
            self.btn_rewrite.setObjectName("ToolPillBtn")
            self.btn_rewrite.setCursor(hand)
            self.btn_rewrite.setToolTip("配置请求/响应改写与 Map Local 本地 Mock 规则")
            self.btn_rewrite.clicked.connect(self.action_open_rewrite_dialog)
            flt.addWidget(self.btn_rewrite)

            self.btn_breakpoint = QtWidgets.QPushButton("断点")
            self.btn_breakpoint.setObjectName("ToolPillBtn")
            self.btn_breakpoint.setCursor(hand)
            self.btn_breakpoint.setToolTip("配置实时断点，暂停并编辑手机请求或响应")
            self.btn_breakpoint.clicked.connect(self.action_open_breakpoint_dialog)
            flt.addWidget(self.btn_breakpoint)

            self.btn_diff = QtWidgets.QPushButton("对比")
            self.btn_diff.setObjectName("ToolPillBtn")
            self.btn_diff.setCursor(hand)
            self.btn_diff.setToolTip("对比两条请求的 Query / Headers / Body，快速定位动态签名字段")
            self.btn_diff.clicked.connect(self.action_open_diff_dialog)
            flt.addWidget(self.btn_diff)

            self.btn_split_orient = QtWidgets.QPushButton()
            self.btn_split_orient.setObjectName("IconBtn")
            self.btn_split_orient.setFixedSize(28, 28)
            self.btn_split_orient.setCursor(hand)
            self.btn_split_orient.setToolTip("切换「左右分栏 (宽屏推荐)」与「上下分栏」布局")
            self.btn_split_orient.clicked.connect(self._toggle_split_orientation)
            flt.addWidget(self.btn_split_orient)

            self.lbl_count = QtWidgets.QLabel("0 条")
            self.lbl_count.setObjectName("HintLabel")
            self.lbl_count.setMinimumWidth(44)
            self.lbl_count.setAlignment(_qt_enum(QtCore.Qt, "AlignmentFlag", "AlignRight") | _qt_enum(QtCore.Qt, "AlignmentFlag", "AlignVCenter"))
            flt.addWidget(self.lbl_count)

            root.addWidget(flt_strip)

            # Row 3: ProxyPin 3-Zone Workspace -> [Left Domain Rail | Traffic Table + Inspector]
            orient_h = _qt_enum(QtCore.Qt, "Orientation", "Horizontal")
            self.outer_splitter = QtWidgets.QSplitter(orient_h)
            self.outer_splitter.setChildrenCollapsible(False)

            # Zone A: ProxyPin Domain Filter List
            self.domain_list = QtWidgets.QListWidget()
            self.domain_list.setObjectName("DomainList")
            self.domain_list.setMinimumWidth(148)
            self.domain_list.setMaximumWidth(250)
            self.domain_list.setHorizontalScrollBarPolicy(_qt_enum(QtCore.Qt, "ScrollBarPolicy", "ScrollBarAlwaysOff"))
            self.domain_list.setContextMenuPolicy(_qt_enum(QtCore.Qt, "ContextMenuPolicy", "CustomContextMenu"))
            self.domain_list.customContextMenuRequested.connect(self._show_domain_menu)
            self.domain_list.currentItemChanged.connect(self._on_domain_selected)
            self._refresh_domain_list()
            self.outer_splitter.addWidget(self.domain_list)

            # Zone B + C: Master-Detail Splitter (Horizontal side-by-side by default for fullscreen comfort!)
            self.splitter = QtWidgets.QSplitter(orient_h)
            self.splitter.setChildrenCollapsible(False)

            self.table = QtWidgets.QTableWidget(0, 8)
            self.table.setObjectName("TrafficTable")
            self.table.setHorizontalHeaderLabels(["#", "时间", "方法", "状态", "域名", "路径 / 协议标签", "耗时", "大小"])
            self.table.verticalHeader().setVisible(False)
            self.table.setShowGrid(False)
            self.table.setWordWrap(False)
            self.table.setTextElideMode(_qt_enum(QtCore.Qt, "TextElideMode", "ElideRight"))
            self.table.setSelectionBehavior(_qt_enum(QtWidgets.QAbstractItemView, "SelectionBehavior", "SelectRows"))
            self.table.setSelectionMode(_qt_enum(QtWidgets.QAbstractItemView, "SelectionMode", "SingleSelection"))
            self.table.setEditTriggers(_qt_enum(QtWidgets.QAbstractItemView, "EditTrigger", "NoEditTriggers"))
            self.table.setContextMenuPolicy(_qt_enum(QtCore.Qt, "ContextMenuPolicy", "CustomContextMenu"))
            self.table.customContextMenuRequested.connect(self._show_row_menu)
            self.table.itemSelectionChanged.connect(self._on_selection_changed)
            ShortcutCls = getattr(QtGui, "QShortcut", None) or getattr(QtWidgets, "QShortcut", None)
            if ShortcutCls is not None:
                w_ctx = _qt_enum(QtCore.Qt, "ShortcutContext", "WidgetWithChildrenShortcut")
                self._del_shortcuts = []
                for seq in ("Delete", "Backspace"):
                    sc = ShortcutCls(QtGui.QKeySequence(seq), self.table)
                    sc.setContext(w_ctx)
                    sc.activated.connect(self.action_delete_selected_flow)
                    self._del_shortcuts.append(sc)

            hdr = self.table.horizontalHeader()
            resize_fixed = _qt_enum(QtWidgets.QHeaderView, "ResizeMode", "Fixed")
            resize_inter = _qt_enum(QtWidgets.QHeaderView, "ResizeMode", "Interactive")
            resize_stretch = _qt_enum(QtWidgets.QHeaderView, "ResizeMode", "Stretch")
            hdr.setSectionResizeMode(0, resize_fixed)
            hdr.setSectionResizeMode(1, resize_fixed)
            hdr.setSectionResizeMode(2, resize_fixed)
            hdr.setSectionResizeMode(3, resize_fixed)
            hdr.setSectionResizeMode(4, resize_inter)
            hdr.setSectionResizeMode(5, resize_stretch)
            hdr.setSectionResizeMode(6, resize_fixed)
            hdr.setSectionResizeMode(7, resize_fixed)
            self.table.setColumnWidth(0, 36)
            self.table.setColumnWidth(1, 82)
            self.table.setColumnWidth(2, 74)
            self.table.setColumnWidth(3, 50)
            self.table.setColumnWidth(4, 152)
            self.table.setColumnWidth(6, 62)
            self.table.setColumnWidth(7, 72)
            self.table.setMinimumHeight(145)
            self.table.setMinimumWidth(260)
            self.splitter.addWidget(self.table)

            # Detail Inspector Card (with WebSocket Single-Frame Dissector Tab!)
            insp_card = QtWidgets.QFrame()
            insp_card.setObjectName("TrafficCard")
            insp_lay = QtWidgets.QVBoxLayout(insp_card)
            insp_lay.setContentsMargins(14, 10, 14, 10)
            insp_lay.setSpacing(8)

            insp_hdr = QtWidgets.QHBoxLayout()
            insp_hdr.setSpacing(6)
            self.lbl_insp_url = QtWidgets.QLabel("点击任意流量查看请求头、Brotli/JSON/Protobuf 解码、WebSocket 单帧拆解或发给 AI")
            self.lbl_insp_url.setObjectName("SecLabel")
            self.lbl_insp_url.setSizePolicy(
                _qt_enum(QtWidgets.QSizePolicy, "Policy", "Ignored"),
                _qt_enum(QtWidgets.QSizePolicy, "Policy", "Preferred"),
            )
            self.lbl_insp_url.setTextInteractionFlags(_qt_enum(QtCore.Qt, "TextInteractionFlag", "TextSelectableByMouse"))
            insp_hdr.addWidget(self.lbl_insp_url, 1)

            self.btn_replay = QtWidgets.QPushButton("重放")
            self.btn_replay.setObjectName("GhostBtn")
            self.btn_replay.setCursor(hand)
            self.btn_replay.setEnabled(False)
            self.btn_replay.setToolTip("编辑此条请求的 URL / Headers / Body 并重新发送")
            self.btn_replay.clicked.connect(self.action_replay_selected)
            insp_hdr.addWidget(self.btn_replay)

            self.btn_copy_curl = QtWidgets.QPushButton("cURL")
            self.btn_copy_curl.setObjectName("GhostBtn")
            self.btn_copy_curl.setCursor(hand)
            self.btn_copy_curl.setEnabled(False)
            self.btn_copy_curl.setToolTip("复制为可复现 cURL 命令")
            self.btn_copy_curl.clicked.connect(self._copy_selected_curl)
            insp_hdr.addWidget(self.btn_copy_curl)

            self.btn_send_ai = QtWidgets.QPushButton("AI 分析")
            self.btn_send_ai.setObjectName("PrimaryBtn")
            self.btn_send_ai.setCursor(hand)
            self.btn_send_ai.setEnabled(False)
            self.btn_send_ai.setToolTip("将此条请求（含 WebSocket 单帧上下文）一键发送到右侧 AI 逆向工作台")
            self.btn_send_ai.clicked.connect(self._send_selected_to_ai)
            insp_hdr.addWidget(self.btn_send_ai)
            insp_lay.addLayout(insp_hdr)

            self.tabs = QtWidgets.QTabWidget()
            self.tabs.setObjectName("TrafficTabs")

            def _make_code_view(placeholder):
                ed = QtWidgets.QPlainTextEdit()
                ed.setObjectName("TrafficCodeView")
                ed.setReadOnly(True)
                ed.setPlaceholderText(placeholder)
                return ed

            self.view_req = _make_code_view("选择一条流量查看请求 Headers、Query 参数与 Body（自动支持 JSON / Protobuf 解码）...")
            self.view_resp = _make_code_view("选择一条流量查看响应 Headers 与美化后的 Brotli / Gzip / Zstd JSON / Protobuf Body...")

            # Dedicated WebSocket Single-Frame Dissector Tab (ProxyPin style!)
            ws_page = QtWidgets.QWidget()
            ws_page.setObjectName("TransparentBox")
            ws_lay = QtWidgets.QVBoxLayout(ws_page)
            ws_lay.setContentsMargins(0, 4, 0, 0)
            ws_lay.setSpacing(6)
            ws_split = QtWidgets.QSplitter(_qt_enum(QtCore.Qt, "Orientation", "Vertical"))
            ws_split.setChildrenCollapsible(False)

            self.ws_table = QtWidgets.QTableWidget(0, 6)
            self.ws_table.setObjectName("WSFramesTable")
            self.ws_table.setHorizontalHeaderLabels(["#", "时间", "方向", "类型", "大小", "单帧内容摘要"])
            self.ws_table.verticalHeader().setVisible(False)
            self.ws_table.setShowGrid(False)
            self.ws_table.setWordWrap(False)
            self.ws_table.setSelectionBehavior(_qt_enum(QtWidgets.QAbstractItemView, "SelectionBehavior", "SelectRows"))
            self.ws_table.setSelectionMode(_qt_enum(QtWidgets.QAbstractItemView, "SelectionMode", "SingleSelection"))
            self.ws_table.setEditTriggers(_qt_enum(QtWidgets.QAbstractItemView, "EditTrigger", "NoEditTriggers"))
            self.ws_table.itemSelectionChanged.connect(self._on_ws_frame_selected)
            wh = self.ws_table.horizontalHeader()
            wh.setSectionResizeMode(0, resize_fixed)
            wh.setSectionResizeMode(1, resize_fixed)
            wh.setSectionResizeMode(2, resize_fixed)
            wh.setSectionResizeMode(3, resize_fixed)
            wh.setSectionResizeMode(4, resize_fixed)
            wh.setSectionResizeMode(5, resize_stretch)
            self.ws_table.setColumnWidth(0, 38)
            self.ws_table.setColumnWidth(1, 88)
            self.ws_table.setColumnWidth(2, 66)
            self.ws_table.setColumnWidth(3, 72)
            self.ws_table.setColumnWidth(4, 64)
            ws_split.addWidget(self.ws_table)

            self.view_ws_payload = _make_code_view("选择一条 WS / WSS 连接并点击上方任意单帧，查看完整 JSON / Protobuf / Hex 载荷...")
            ws_split.addWidget(self.view_ws_payload)
            ws_split.setSizes([160, 180])
            ws_lay.addWidget(ws_split, 1)

            self.view_overview = _make_code_view("选择一条流量查看协议细节 (HTTP/2 · SOCKS5 · H3降级)、SHA-256 与原始文件路径...")
            self.view_curl = _make_code_view("选择一条流量自动生成可复现 cURL 命令...")

            self.tabs.addTab(self.view_req, "请求")
            self.tabs.addTab(self.view_resp, "响应")
            self.tabs.addTab(ws_page, "WebSocket 帧")
            self.tabs.addTab(self.view_overview, "概览")
            self.tabs.addTab(self.view_curl, "cURL")
            self._ws_tab_idx = 2
            insp_lay.addWidget(self.tabs, 1)

            insp_card.setMinimumHeight(185)
            insp_card.setMinimumWidth(260)
            self.splitter.addWidget(insp_card)
            self.splitter.setSizes([560, 440])

            self.outer_splitter.addWidget(self.splitter)
            self.outer_splitter.setSizes([185, 980])
            self.outer_splitter.setStretchFactor(0, 0)
            self.outer_splitter.setStretchFactor(1, 1)
            root.addWidget(self.outer_splitter, 1)

        def refresh_theme_icons(self, is_dark=False):
            """Update all Retina vector icons when Light/Dark appearance changes."""
            self._is_dark = bool(is_dark)
            p = ui_theme.get_palette(self._is_dark)
            fg = p["icon_fg"]
            running = self.mitm.is_running()
            ico_sz = QtCore.QSize(14, 14)
            ico_sz15 = QtCore.QSize(15, 15)

            self.btn_toggle.setIcon(
                ui_theme.make_vector_icon("stop" if running else "play", p["danger_text"] if running else "#FFFFFF", 14)
            )
            self.btn_toggle.setIconSize(ico_sz)
            self.btn_quick_and.setIcon(ui_theme.make_vector_icon("shield", p["and_pill_fg"], 14))
            self.btn_quick_and.setIconSize(ico_sz)
            self.btn_setup.setIcon(ui_theme.make_vector_icon("qrcode", fg, 14))
            self.btn_setup.setIconSize(ico_sz)
            self.btn_clear_cache.setIcon(ui_theme.make_vector_icon("broom", fg, 14))
            self.btn_clear_cache.setIconSize(ico_sz)
            self.btn_domains.setIcon(
                ui_theme.make_vector_icon("globe", p["accent_fg"] if self.btn_domains.isChecked() else fg, 14)
            )
            self.btn_domains.setIconSize(ico_sz)
            self.btn_split_orient.setIcon(
                ui_theme.make_vector_icon("split_v" if self._side_by_side else "split_h", fg, 15)
            )
            self.btn_split_orient.setIconSize(ico_sz15)
            self.btn_pause.setIcon(ui_theme.make_vector_icon("play" if self._paused else "pause", p["accent_fg"] if self._paused else fg, 15))
            self.btn_pause.setIconSize(ico_sz15)
            self.btn_clear.setIcon(ui_theme.make_vector_icon("trash", fg, 15))
            self.btn_clear.setIconSize(ico_sz15)
            self.btn_export.setIcon(ui_theme.make_vector_icon("download", fg, 15))
            self.btn_export.setIconSize(ico_sz15)

            rw_act = self.btn_rewrite.objectName() == "ToolPillActive"
            bp_act = self.btn_breakpoint.objectName() == "ToolPillActive"
            self.btn_rewrite.setIcon(ui_theme.make_vector_icon("sliders", p["accent_fg"] if rw_act else fg, 14))
            self.btn_rewrite.setIconSize(ico_sz)
            self.btn_breakpoint.setIcon(ui_theme.make_vector_icon("breakpoint", p["accent_fg"] if bp_act else fg, 14))
            self.btn_breakpoint.setIconSize(ico_sz)
            self.btn_diff.setIcon(ui_theme.make_vector_icon("diff", fg, 14))
            self.btn_diff.setIconSize(ico_sz)

            self.btn_replay.setIcon(ui_theme.make_vector_icon("replay", fg, 14))
            self.btn_replay.setIconSize(ico_sz)
            self.btn_copy_curl.setIcon(ui_theme.make_vector_icon("copy", fg, 14))
            self.btn_copy_curl.setIconSize(ico_sz)
            self.btn_send_ai.setIcon(ui_theme.make_vector_icon("sparkles", "#FFFFFF", 14))
            self.btn_send_ai.setIconSize(ico_sz)

            if self._search_action is None:
                lead_pos = _qt_enum(QtWidgets.QLineEdit, "ActionPosition", "LeadingPosition")
                self._search_action = self.edit_search.addAction(
                    ui_theme.make_vector_icon("search", p["text_ter"], 14),
                    lead_pos,
                )
            else:
                self._search_action.setIcon(ui_theme.make_vector_icon("search", p["text_ter"], 14))
            if hasattr(self, "chk_filter_noise"):
                self.chk_filter_noise.update()

        def resizeEvent(self, event):
            super().resizeEvent(event)
            # Auto-adapt splitter orientation so table & inspector never overlap when AI drawer narrows the canvas
            if hasattr(self, "splitter"):
                want_h = self._side_by_side and (self.width() >= 1160)
                cur_orient = self.splitter.orientation()
                target_orient = _qt_enum(QtCore.Qt, "Orientation", "Horizontal" if want_h else "Vertical")
                if cur_orient != target_orient:
                    self.splitter.setOrientation(target_orient)
                    if want_h:
                        self.splitter.setSizes([560, 460])
                    else:
                        self.splitter.setSizes([320, 360])

        # ---- Public State & Controls ----
        def is_capturing(self):
            return self.mitm.is_running()

        def flow_count(self):
            return len(self._flows)

        def shutdown(self):
            if hasattr(self, "_poll_timer") and self._poll_timer is not None:
                self._poll_timer.stop()

        def _notify_state(self):
            if self._on_state_changed:
                self._on_state_changed(self.mitm.is_running(), len(self._flows))

        def _update_proxy_pill_text(self):
            self.btn_proxy_pill.setText(self._lan_ip)

        def _copy_proxy_addr(self):
            addr = f"{self._lan_ip}:{self.spin_port.value()}"
            cb = QtWidgets.QApplication.clipboard()
            if cb is not None:
                cb.setText(addr)
            self.btn_proxy_pill.setText("已复制")
            QtCore.QTimer.singleShot(1400, self._update_proxy_pill_text)

        def _sync_rule_badges(self):
            rw_cnt = sum(1 for r in self.mitm.get_rewrite_rules() if r.get("enabled", True))
            bp_cnt = sum(1 for r in self.mitm.get_breakpoint_rules() if r.get("enabled", True))
            self.btn_rewrite.setText(f"重写 ({rw_cnt})" if rw_cnt else "重写")
            self.btn_rewrite.setObjectName("ToolPillActive" if rw_cnt else "ToolPillBtn")
            self.btn_breakpoint.setText(f"断点 ({bp_cnt})" if bp_cnt else "断点")
            self.btn_breakpoint.setObjectName("ToolPillActive" if bp_cnt else "ToolPillBtn")
            for w in (self.btn_rewrite, self.btn_breakpoint):
                w.style().unpolish(w)
                w.style().polish(w)
            self.refresh_theme_icons(self._is_dark)

        def _sync_status_ui(self):
            st = self.mitm.status()
            running = bool(st.get("running"))
            self.spin_port.setEnabled(not running)
            self.btn_pause.setEnabled(running)
            if running:
                self.btn_toggle.setText("停止抓包")
                self.btn_toggle.setObjectName("DangerBtn")
                if st.get("port") and int(st["port"]) != self.spin_port.value():
                    self.spin_port.blockSignals(True)
                    self.spin_port.setValue(int(st["port"]))
                    self.spin_port.blockSignals(False)
                    self._update_proxy_pill_text()
                if self._paused:
                    self.lbl_engine.setText("已暂停")
                    self.lbl_engine.setObjectName("TrafficFallbackBadge")
                elif st.get("engine") == "muproxy_go":
                    self.lbl_engine.setText("● MuProxy 运行中 · HTTPS / WS / SOCKS5")
                    self.lbl_engine.setObjectName("TrafficEngineBadge")
                elif st.get("https_decrypt"):
                    self.lbl_engine.setText("● HTTPS 解密")
                    self.lbl_engine.setObjectName("TrafficEngineBadge")
                else:
                    self.lbl_engine.setText("● HTTP 代理")
                    self.lbl_engine.setObjectName("TrafficFallbackBadge")
            else:
                self._paused = False
                self.btn_pause.setChecked(False)
                self.btn_toggle.setText("开始抓包")
                self.btn_toggle.setObjectName("PrimaryBtn")
                self.lbl_engine.setText("HTTP · SOCKS5 · WS · H3" if st.get("muproxy_available") else "未启动")
                self.lbl_engine.setObjectName("TrafficIdleBadge")
            for w in (self.btn_toggle, self.lbl_engine):
                w.style().unpolish(w)
                w.style().polish(w)
            self._sync_rule_badges()

        def action_toggle_capture(self):
            if self.mitm.is_running():
                self.mitm.stop()
                self._sync_status_ui()
                self._notify_state()
                if self._on_log:
                    self._on_log("已停止 MuProxy 抓包内核。")
                return

            port = int(self.spin_port.value())
            ts = datetime.datetime.now().strftime("cap_%Y%m%d_%H%M%S")
            cap_dir = os.path.join(TRAFFIC_CAPTURE_ROOT, ts)
            excludes = list(drivers.DEFAULT_EXCLUDED_HOSTS) if self.chk_filter_noise.isChecked() else []
            res = self.mitm.start(
                capture_dir=cap_dir,
                port=port,
                exclude_hosts=excludes,
                allow_fallback=True,
            )
            if not res.get("ok"):
                err = res.get("error") or "启动代理失败"
                if self._on_log:
                    self._on_log(f"[抓包错误] {err}")
                QtWidgets.QMessageBox.warning(self, "启动抓包失败", str(err))
                self._sync_status_ui()
                return

            self._lan_ip = res.get("lan_ip") or drivers.get_lan_ip()
            self._last_capture_dir = cap_dir
            self._file_offset = 0
            self._update_proxy_pill_text()
            self._sync_status_ui()
            self._notify_state()

            eng = res.get("engine")
            mode_desc = (
                "MuProxy 自研 Go 内核 · HTTPS 全解密"
                if eng == "muproxy_go"
                else ("mitmproxy HTTPS 解密" if res.get("https_decrypt") else "内置 HTTP 代理")
            )
            msg = f"抓包已启动（{mode_desc}）· 代理 {self._lan_ip}:{res.get('port') or port} · 证书页 http://{self._lan_ip}:{res.get('port') or port}/cert"
            if self._on_log:
                self._on_log(msg)

        def _on_toggle_pause(self, checked):
            self._paused = bool(checked)
            self.btn_pause.setToolTip("继续捕获新流量" if self._paused else "暂停捕获新流量")
            if self.mitm.is_running():
                self.mitm.update_filter(paused=self._paused)
            self._sync_status_ui()

        def _on_noise_filter_changed(self, checked):
            if self.mitm.is_running():
                excludes = list(drivers.DEFAULT_EXCLUDED_HOSTS) if checked else []
                self.mitm.update_filter(exclude_hosts=excludes)

        def _on_toggle_domain_rail(self, checked):
            self.domain_list.setVisible(bool(checked))
            self.refresh_theme_icons(self._is_dark)

        def _toggle_split_orientation(self):
            self._side_by_side = not self._side_by_side
            orient = _qt_enum(QtCore.Qt, "Orientation", "Horizontal" if self._side_by_side else "Vertical")
            self.splitter.setOrientation(orient)
            if self._side_by_side:
                self.splitter.setSizes([560, 460])
            else:
                self.splitter.setSizes([260, 280])
            self.refresh_theme_icons(self._is_dark)

        def _first_online_android(self):
            devs = [d for d in (self._get_devices() or []) if d.get("platform") == "android" and d.get("online")]
            return devs[0] if devs else None

        def _open_quick_android_menu(self):
            menu = QtWidgets.QMenu(self)
            adev = self._first_online_android()
            dev_label = (adev.get("alias") or adev.get("name") or adev.get("serial")) if adev else "未检测到在线安卓机"

            a_all = menu.addAction(f"一键安装系统信任证书 + 开启代理 ({dev_label})")
            a_all.setEnabled(adev is not None)
            a_all.triggered.connect(lambda: self.action_quick_android_op("ca_and_proxy"))

            a_ca = menu.addAction("仅安装根证书并移入系统受信任目录 (cacerts)")
            a_ca.setEnabled(adev is not None)
            a_ca.triggered.connect(lambda: self.action_quick_android_op("install_ca"))

            a_set = menu.addAction(f"仅开启全局代理 -> {self._lan_ip}:{self.spin_port.value()}")
            a_set.setEnabled(adev is not None)
            a_set.triggered.connect(lambda: self.action_quick_android_op("set_proxy"))

            a_clr = menu.addAction("清除全局代理 (恢复手机直连)")
            a_clr.setEnabled(adev is not None)
            a_clr.triggered.connect(lambda: self.action_quick_android_op("clear_proxy"))

            menu.addSeparator()
            a_wiz = menu.addAction("打开完整扫码 / iOS / Android 证书配置向导...")
            a_wiz.triggered.connect(self.action_open_setup_dialog)

            pos = self.btn_quick_and.mapToGlobal(QtCore.QPoint(0, self.btn_quick_and.height() + 4))
            menu.exec_(pos) if hasattr(menu, "exec_") else menu.exec(pos)

        def _open_clear_cache_menu(self):
            menu = QtWidgets.QMenu(self)
            adev = self._first_online_android()

            a_purge_all = menu.addAction("🧹 一键清空全部抓包日志与本机缓存（磁盘零留存）")
            a_purge_all.triggered.connect(self._purge_all_local_logs_now)

            if self._on_open_cache_dialog is not None:
                a_dlg = menu.addAction("🗂 打开缓存与抓包日志清理面板（查看磁盘占用）...")
                a_dlg.triggered.connect(self._on_open_cache_dialog)

            menu.addSeparator()
            a_app_cache = menu.addAction("📱 清除安卓前台 App 缓存并冷启动重抓（保留登录态）")
            a_app_cache.setEnabled(adev is not None)
            a_app_cache.triggered.connect(lambda: self.action_quick_android_op("clear_app_cache"))

            a_app_reset = menu.addAction("📱 重置安卓前台 App 全部数据并冷启动 (pm clear)...")
            a_app_reset.setEnabled(adev is not None)
            a_app_reset.triggered.connect(lambda: self.action_quick_android_op("reset_app_data"))

            pos = self.btn_clear_cache.mapToGlobal(QtCore.QPoint(0, self.btn_clear_cache.height() + 4))
            menu.exec_(pos) if hasattr(menu, "exec_") else menu.exec(pos)

        def _purge_all_local_logs_now(self):
            self.action_clear_flows()
            r = drivers.clear_local_muscrcpy_cache(target="all", mitm_mgr=self.mitm)
            msg = f"已彻底清空全部抓包日志与本机临时缓存（释放 {_format_bytes(r.get('freed_bytes', 0))}，磁盘零留存）。"
            self.lbl_insp_url.setText(msg)
            if self._on_log:
                self._on_log(msg)

        def action_quick_android_op(self, op_name):
            adev = self._first_online_android()
            serial = (adev.get("serial") if adev else "") or ""
            if op_name == "reset_app_data":
                ans = QtWidgets.QMessageBox.question(
                    self,
                    "确认重置前台 App 数据",
                    "将对手机当前前台 App 执行 `pm clear`（会退出登录并清空本地数据），是否继续？",
                )
                yes_btn = _qt_enum(QtWidgets.QMessageBox, "StandardButton", "Yes")
                if ans != yes_btn:
                    return
            if op_name == "ca_and_proxy" and not self.mitm.is_running():
                self.action_toggle_capture()

            self._lan_ip = drivers.get_lan_ip()
            port = int(self.spin_port.value())
            ca_p = self.mitm.get_ca_info(port=port).get("ca_cert") or ""
            if self._on_log:
                self._on_log(f"正在执行快捷操作: {op_name} ...")

            def _worker():
                if op_name == "install_ca":
                    res = drivers.install_android_system_ca(serial, ca_cert_path=ca_p or None)
                elif op_name == "ca_and_proxy":
                    r1 = drivers.install_android_system_ca(serial, ca_cert_path=ca_p or None)
                    r2 = drivers.set_android_http_proxy(serial, self._lan_ip, port)
                    ok = bool(r1.get("ok") and r2.get("ok"))
                    msg = f"{r1.get('message') or ''} · 代理已设为 {self._lan_ip}:{port}".strip(" ·")
                    res = {"ok": ok, "message": msg if ok else (r1.get("error") or r2.get("error") or "失败")}
                elif op_name == "set_proxy":
                    r2 = drivers.set_android_http_proxy(serial, self._lan_ip, port)
                    res = {"ok": r2.get("ok"), "message": f"已设置 Android 全局代理为 {self._lan_ip}:{port}" if r2.get("ok") else r2.get("error")}
                elif op_name == "clear_proxy":
                    r2 = drivers.clear_android_http_proxy(serial)
                    res = {"ok": r2.get("ok"), "message": "已清除 Android 全局代理，恢复直连。" if r2.get("ok") else r2.get("error")}
                elif op_name == "clear_app_cache":
                    res = drivers.clear_android_app_cache(serial, full_reset=False, relaunch=True)
                elif op_name == "reset_app_data":
                    res = drivers.clear_android_app_cache(serial, full_reset=True, relaunch=True)
                elif op_name == "clear_local_cache":
                    r3 = drivers.clear_local_muscrcpy_cache(target="all", mitm_mgr=self.mitm)
                    res = {
                        "ok": True,
                        "message": f"已彻底清理抓包日志与会话缓存（释放 {_format_bytes(r3.get('freed_bytes', 0))}，磁盘零留存）。",
                    }
                else:
                    res = {"ok": False, "message": f"未知操作: {op_name}"}
                self._op_bridge.quick_op_done.emit(res)

            threading.Thread(target=_worker, daemon=True).start()

        def _on_quick_op_done(self, res):
            ok = bool(res.get("ok"))
            msg = res.get("message") or res.get("error") or ("操作完成" if ok else "操作失败")
            if self._on_log:
                self._on_log(msg)
            if not ok:
                QtWidgets.QMessageBox.warning(self, "操作提示", str(msg))

        def action_open_setup_dialog(self):
            self._lan_ip = drivers.get_lan_ip()
            self._update_proxy_pill_text()
            devs = [d for d in (self._get_devices() or []) if d.get("platform") == "android" and d.get("online")]
            st = self.mitm.status()
            dlg = ProxySetupDialog(
                lan_ip=self._lan_ip,
                port=self.spin_port.value(),
                muproxy_ok=bool(st.get("muproxy_available") or st.get("https_decrypt")),
                android_devices=devs,
                ca_info=self.mitm.get_ca_info(port=self.spin_port.value()),
                parent=self,
                on_log=self._on_log,
            )
            _exec_dialog(dlg)

        def action_open_rewrite_dialog(self):
            dlg = RewriteRulesDialog(self.mitm, parent=self)
            _exec_dialog(dlg)
            self._sync_rule_badges()

        def action_open_breakpoint_dialog(self):
            dlg = BreakpointRulesDialog(self.mitm, parent=self)
            _exec_dialog(dlg)
            self._sync_rule_badges()

        def action_replay_selected(self):
            dlg = ReplayDialog(
                self.mitm,
                flow_rec=self._selected_flow,
                detail=self._selected_detail,
                parent=self,
                on_log=self._on_log,
            )
            _exec_dialog(dlg)
            self._poll_new_flows()

        def action_open_diff_dialog(self, idx_a=None, idx_b=None):
            if len(self._flows) < 2:
                QtWidgets.QMessageBox.information(self, "双请求对比 Diff", "至少需要捕获 2 条请求后才能进行差分对比。")
                return
            if idx_a is None or idx_b is None:
                if self._diff_base_idx >= 0 and self._selected_flow_idx >= 0 and self._diff_base_idx != self._selected_flow_idx:
                    idx_a, idx_b = self._diff_base_idx, self._selected_flow_idx
                elif self._selected_flow_idx > 0:
                    idx_a, idx_b = self._selected_flow_idx - 1, self._selected_flow_idx
                else:
                    idx_a, idx_b = max(0, len(self._flows) - 2), len(self._flows) - 1
            dlg = FlowDiffDialog(
                self.mitm,
                self._flows,
                idx_a=idx_a,
                idx_b=idx_b,
                on_send_to_ai=self._on_send_to_ai,
                parent=self,
            )
            _exec_dialog(dlg)

        def _current_capture_dir(self):
            return (self.mitm.status() or {}).get("capture_dir") or self._last_capture_dir or ""

        def _sync_file_offset_after_delete(self):
            cdir = self._current_capture_dir()
            idx_p = os.path.join(cdir, "flows.jsonl") if cdir else ""
            try:
                self._file_offset = os.path.getsize(idx_p) if (idx_p and os.path.isfile(idx_p)) else 0
            except OSError:
                self._file_offset = 0

        def action_clear_flows(self):
            cap_dir = self._current_capture_dir()
            self._flows.clear()
            self._visible_indices.clear()
            self._selected_flow = None
            self._selected_flow_idx = -1
            self._diff_base_idx = -1
            self._selected_detail = {}
            self._domain_filter = ""
            self._ws_frames_cache = []
            self._last_ws_count = 0
            self._file_offset = 0
            clr_res = self.mitm.clear_flows(capture_dir=cap_dir or None, purge_history=True)
            freed = int((clr_res or {}).get("freed_bytes") or 0)
            self.table.setRowCount(0)
            self.ws_table.setRowCount(0)
            self._refresh_domain_list()
            self.tabs.setTabText(self._ws_tab_idx, "WebSocket 帧")
            self.lbl_count.setText("0 条")
            msg = (
                f"已清空流量并彻底删除本地抓包日志（释放 {_format_bytes(freed)}，不留存磁盘）"
                if freed > 0
                else "已清空流量日志（本地磁盘无残留抓包文件）"
            )
            self.lbl_insp_url.setText(msg)
            for ed in (self.view_req, self.view_resp, self.view_ws_payload, self.view_overview, self.view_curl):
                ed.clear()
            self.btn_replay.setEnabled(False)
            self.btn_copy_curl.setEnabled(False)
            self.btn_send_ai.setEnabled(False)
            self._notify_state()
            if self._on_log and freed > 0:
                self._on_log(msg)

        def action_delete_selected_flow(self):
            if self._selected_flow_idx < 0 or self._selected_flow_idx >= len(self._flows):
                return
            rec = self._flows.pop(self._selected_flow_idx)
            cap_dir = self._current_capture_dir()
            del_res = self.mitm.delete_flows([rec], capture_dir=cap_dir or None)
            self._sync_file_offset_after_delete()
            self._selected_flow = None
            self._selected_flow_idx = -1
            self._diff_base_idx = -1
            self._selected_detail = {}
            self._refresh_domain_list()
            self._rebuild_table()
            for ed in (self.view_req, self.view_resp, self.view_ws_payload, self.view_overview, self.view_curl):
                ed.clear()
            self.tabs.setTabText(self._ws_tab_idx, "WebSocket 帧")
            self.btn_replay.setEnabled(False)
            self.btn_copy_curl.setEnabled(False)
            self.btn_send_ai.setEnabled(False)
            freed = int((del_res or {}).get("freed_bytes") or 0)
            msg = f"已删除该条记录并同步销毁本地抓包文件（释放 {_format_bytes(freed)}）"
            self.lbl_insp_url.setText(msg)
            self._notify_state()
            if self._on_log:
                self._on_log(msg)

        def action_export_flows(self):
            if not self._flows:
                QtWidgets.QMessageBox.information(self, "导出流量日志", "当前没有可导出的流量记录。")
                return
            ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            default_path = os.path.join(os.path.expanduser("~/Desktop"), f"muproxy_traffic_{ts}.json")
            dest, _ = QtWidgets.QFileDialog.getSaveFileName(self, "导出抓包日志", default_path, "JSON (*.json)")
            if not dest:
                return
            try:
                with open(dest, "w", encoding="utf-8") as fh:
                    json.dump(self._flows, fh, ensure_ascii=False, indent=2)
                if self._on_log:
                    self._on_log(f"已导出 {len(self._flows)} 条抓包日志 -> {dest}")
            except OSError as exc:
                QtWidgets.QMessageBox.warning(self, "导出失败", str(exc))

        # ---- Live Flow Ingestion & Breakpoint Dispatch ----
        def load_sample_flows(self, records):
            """Directly inject flow records (used by smoke tests / visual verification)."""
            self._flows = list(records or [])
            self._refresh_domain_list()
            self._rebuild_table()
            if self.table.rowCount() > 0:
                self.table.selectRow(0)
            self._notify_state()

        def _poll_breakpoints(self):
            if not self.mitm.is_running() or not any(r.get("enabled", True) for r in self.mitm.get_breakpoint_rules()):
                return
            pending = self.mitm.list_pending_breakpoints()
            for bp in pending:
                bp_id = bp.get("id")
                if not bp_id or bp_id in self._active_bp_ids:
                    continue
                self._active_bp_ids.add(bp_id)
                try:
                    dlg = BreakpointHitDialog(bp, parent=self)
                    _exec_dialog(dlg)
                    dec = dlg.decision
                    self.mitm.resolve_breakpoint(
                        bp_id,
                        action=dec.get("action", "continue"),
                        headers=dec.get("headers"),
                        body=dec.get("body"),
                        status_code=dec.get("status_code", 0),
                    )
                finally:
                    self._active_bp_ids.discard(bp_id)
                break  # Handle one modal breakpoint per timer tick

        def _poll_new_flows(self):
            st = self.mitm.status()
            cap_dir = st.get("capture_dir") or self._last_capture_dir
            want_running = bool(st.get("running"))
            is_btn_running = (self.btn_toggle.objectName() == "DangerBtn")
            if want_running != is_btn_running:
                self._sync_status_ui()
                self._notify_state()

            if want_running:
                self._poll_breakpoints()

            # Live-refresh WebSocket single-frame dissector while a WS/WSS connection is selected!
            if self._selected_flow and str(self._selected_flow.get("method") or "").upper() == "WS":
                live_frames = self.mitm.read_ws_frames(self._selected_flow)
                if len(live_frames) != self._last_ws_count:
                    self._selected_detail["ws_frames"] = live_frames
                    self._render_ws_frames(live_frames)

            if not cap_dir:
                return
            if cap_dir != self._last_capture_dir:
                self._last_capture_dir = cap_dir
                self._file_offset = 0

            index_path = os.path.join(cap_dir, "flows.jsonl")
            if not os.path.isfile(index_path):
                return
            try:
                size = os.path.getsize(index_path)
            except OSError:
                return
            if size < self._file_offset:
                self._file_offset = 0
            if size == self._file_offset:
                return

            new_records = []
            try:
                with open(index_path, "r", encoding="utf-8", errors="replace") as fh:
                    fh.seek(self._file_offset)
                    for line in fh:
                        s = line.strip()
                        if not s:
                            continue
                        try:
                            new_records.append(json.loads(s))
                        except json.JSONDecodeError:
                            continue
                    self._file_offset = fh.tell()
            except OSError:
                return

            if not new_records:
                return

            sb = self.table.verticalScrollBar()
            at_bottom = (sb is None) or (sb.value() >= sb.maximum() - 2)
            base_idx = len(self._flows)
            self._flows.extend(new_records)
            if len(self._flows) > 2000:
                self._flows = self._flows[-2000:]
                self._rebuild_table()
            else:
                for offset, rec in enumerate(new_records):
                    idx = base_idx + offset
                    if self._matches_filter(rec):
                        self._append_table_row(idx, rec)
                self._update_count_label()
            if at_bottom and self.table.rowCount() > 0:
                self.table.scrollToBottom()
            self._refresh_domain_list()
            self._notify_state()

        def _refresh_domain_list(self):
            counts = {}
            for rec in self._flows:
                h = str(rec.get("host") or "").strip()
                if h:
                    counts[h] = counts.get(h, 0) + 1
            user_role = _qt_enum(QtCore.Qt, "ItemDataRole", "UserRole")
            self.domain_list.blockSignals(True)
            self.domain_list.clear()
            all_it = QtWidgets.QListWidgetItem(f"全部域名  ({len(self._flows)})")
            all_it.setData(user_role, "")
            self.domain_list.addItem(all_it)
            target_row = 0
            for idx, (host, cnt) in enumerate(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])), start=1):
                it = QtWidgets.QListWidgetItem(f"{host}  ({cnt})")
                it.setData(user_role, host)
                it.setToolTip(f"{host} · 共 {cnt} 条请求（右键可一键屏蔽噪声域名）")
                self.domain_list.addItem(it)
                if host == self._domain_filter:
                    target_row = idx
            if target_row == 0 and self._domain_filter:
                self._domain_filter = ""
            self.domain_list.setCurrentRow(target_row)
            self.domain_list.blockSignals(False)

        def _on_domain_selected(self, current, _previous):
            if current is None:
                return
            user_role = _qt_enum(QtCore.Qt, "ItemDataRole", "UserRole")
            host = str(current.data(user_role) or "")
            if host != self._domain_filter:
                self._domain_filter = host
                self._rebuild_table()

        def _show_domain_menu(self, pos):
            it = self.domain_list.itemAt(pos)
            if it is None:
                return
            user_role = _qt_enum(QtCore.Qt, "ItemDataRole", "UserRole")
            host = str(it.data(user_role) or "")
            if not host:
                return
            menu = QtWidgets.QMenu(self)
            a_cp = menu.addAction(f"复制域名: {host}")
            a_cp.triggered.connect(lambda: QtWidgets.QApplication.clipboard().setText(host))
            a_del = menu.addAction("🗑 删除该域名全部记录（同步销毁本地日志文件）")
            a_del.triggered.connect(lambda: self._delete_domain_flows_now(host, also_exclude=False))
            a_ign = menu.addAction("🚫 屏蔽此域名并销毁其已抓日志文件")
            a_ign.triggered.connect(lambda: self._exclude_domain_now(host))
            gpos = self.domain_list.viewport().mapToGlobal(pos)
            menu.exec_(gpos) if hasattr(menu, "exec_") else menu.exec(gpos)

        def _delete_domain_flows_now(self, host, also_exclude=False):
            removed = [r for r in self._flows if str(r.get("host") or "") == host]
            self._flows = [r for r in self._flows if str(r.get("host") or "") != host]
            if removed:
                self.mitm.delete_flows(removed, capture_dir=self._current_capture_dir() or None)
                self._sync_file_offset_after_delete()
            if also_exclude and host and host not in drivers.DEFAULT_EXCLUDED_HOSTS:
                drivers.DEFAULT_EXCLUDED_HOSTS.append(host)
                if self.mitm.is_running() and self.chk_filter_noise.isChecked():
                    self.mitm.update_filter(exclude_hosts=list(drivers.DEFAULT_EXCLUDED_HOSTS))
            if self._domain_filter == host:
                self._domain_filter = ""
            self._refresh_domain_list()
            self._rebuild_table()
            self._notify_state()

        def _exclude_domain_now(self, host):
            self._delete_domain_flows_now(host, also_exclude=True)

        def _matches_filter(self, rec):
            if self._domain_filter and str(rec.get("host") or "") != self._domain_filter:
                return False
            m_sel = self.combo_method.currentText()
            if m_sel and m_sel not in ("全部", "全部方法"):
                if m_sel == "SOCKS5":
                    if not (rec.get("via_socks5") or str(rec.get("method") or "").upper() == "SOCKS5"):
                        return False
                elif str(rec.get("method") or "").upper() != m_sel.upper():
                    return False
            kw = self.edit_search.text().strip().lower()
            if kw:
                hay = " ".join(
                    [
                        str(rec.get("method") or ""),
                        str(rec.get("status_code") or ""),
                        str(rec.get("host") or ""),
                        str(rec.get("full_path") or rec.get("path") or ""),
                        str(rec.get("content_type") or ""),
                        str(rec.get("note") or ""),
                    ]
                ).lower()
                if kw not in hay:
                    return False
            return True

        def _update_count_label(self):
            vis = len(self._visible_indices)
            tot = len(self._flows)
            self.lbl_count.setText(f"{vis}/{tot} 条" if vis != tot else f"{tot} 条")

        def _rebuild_table(self):
            self.table.setRowCount(0)
            self._visible_indices.clear()
            for idx, rec in enumerate(self._flows):
                if self._matches_filter(rec):
                    self._append_table_row(idx, rec)
            self._update_count_label()

        @staticmethod
        def _method_color(method):
            m = str(method or "").upper()
            if m == "GET":
                return QtGui.QColor("#0A84FF")
            if m == "POST":
                return QtGui.QColor("#248A3D")
            if m in ("PUT", "PATCH"):
                return QtGui.QColor("#D97706")
            if m in ("DELETE", "TLS_PIN"):
                return QtGui.QColor("#FF3B30")
            if m in ("CONNECT", "WS"):
                return QtGui.QColor("#AF52DE")
            if m == "SOCKS5":
                return QtGui.QColor("#0891B2")
            return QtGui.QColor("#8E8E93")

        @staticmethod
        def _status_color(code):
            try:
                c = int(code)
            except (TypeError, ValueError):
                return QtGui.QColor("#8E8E93")
            if 200 <= c < 300:
                return QtGui.QColor("#248A3D")
            if 100 <= c < 200 or 300 <= c < 400:
                return QtGui.QColor("#0A84FF")
            if 400 <= c < 500:
                return QtGui.QColor("#D97706")
            if c >= 500:
                return QtGui.QColor("#FF3B30")
            return QtGui.QColor("#8E8E93")

        def _append_table_row(self, flow_idx, rec):
            row = self.table.rowCount()
            self.table.insertRow(row)
            self._visible_indices.append(flow_idx)

            method = str(rec.get("method") or "GET").upper()
            status = rec.get("status_code")
            status_str = str(status) if status is not None else "-"
            host = str(rec.get("host") or "")
            path = str(rec.get("full_path") or rec.get("path") or "/")
            tags = []
            if rec.get("via_socks5") and method != "SOCKS5":
                tags.append("SOCKS5")
            if rec.get("h3_downgraded"):
                tags.append("H3→TLS")
            elif str(rec.get("proto") or "").upper().startswith("HTTP/2"):
                tags.append("H2")
            if rec.get("replayed"):
                tags.append("重放")
            if rec.get("rewritten"):
                tags.append("重写")
            if rec.get("breakpoint_hit"):
                tags.append("断点")
            if method == "TLS_PIN":
                tags.append("SSL Pinning")
            if tags:
                path = f"[{'/'.join(tags)}] {path}"
            dur = rec.get("duration_ms")
            dur_str = f"{dur}ms" if dur is not None else "-"
            size_str = _format_bytes(
                rec.get("response_size") or rec.get("resp_size") or rec.get("request_size") or rec.get("req_size") or 0
            )

            vals = [str(flow_idx + 1), _format_time_hhmmss(rec), method, status_str, host, path, dur_str, size_str]
            align_center = _qt_enum(QtCore.Qt, "AlignmentFlag", "AlignCenter")
            align_right = _qt_enum(QtCore.Qt, "AlignmentFlag", "AlignRight") | _qt_enum(QtCore.Qt, "AlignmentFlag", "AlignVCenter")

            for col, txt in enumerate(vals):
                it = QtWidgets.QTableWidgetItem(txt)
                if col in (0, 1, 2, 3):
                    it.setTextAlignment(align_center)
                elif col in (6, 7):
                    it.setTextAlignment(align_right)
                if col == 2:
                    it.setForeground(self._method_color(method))
                    f = it.font()
                    f.setBold(True)
                    it.setFont(f)
                elif col == 3:
                    it.setForeground(self._status_color(status))
                    f = it.font()
                    f.setBold(True)
                    it.setFont(f)
                self.table.setItem(row, col, it)
            self.table.setRowHeight(row, 32)

        def _on_selection_changed(self):
            rows = self.table.selectionModel().selectedRows() if self.table.selectionModel() else []
            if not rows:
                return
            r = rows[0].row()
            if r < 0 or r >= len(self._visible_indices):
                return
            flow_idx = self._visible_indices[r]
            if flow_idx < 0 or flow_idx >= len(self._flows):
                return
            rec = self._flows[flow_idx]
            self._selected_flow = rec
            self._selected_flow_idx = flow_idx
            detail = self.mitm.read_flow_detail(rec)
            self._selected_detail = detail
            self._render_inspector(rec, detail)

        def _render_inspector(self, rec, detail):
            method = str(rec.get("method") or "GET").upper()
            url = rec.get("url") or f"{rec.get('scheme') or 'http'}://{rec.get('host') or ''}{rec.get('full_path') or '/'}"
            status = rec.get("status_code")
            reason = rec.get("status_reason") or ""
            dur = rec.get("duration_ms")
            head = f"{method}  {url}"
            if status is not None:
                head += f"  ·  {status} {reason}".rstrip()
            if dur is not None:
                head += f"  ·  {dur}ms"
            self.lbl_insp_url.setText(head[:170] + ("..." if len(head) > 170 else ""))
            self.lbl_insp_url.setToolTip(url)

            self.btn_replay.setEnabled(method not in ("CONNECT", "TLS_PIN", "WS", "SOCKS5"))
            self.btn_copy_curl.setEnabled(True)
            self.btn_send_ai.setEnabled(True)

            # WebSocket Single-Frame Dissector Tab
            ws_frames = detail.get("ws_frames") or []
            self._render_ws_frames(ws_frames)
            if method == "WS":
                self.tabs.setCurrentIndex(self._ws_tab_idx)

            # 1. Request Tab
            req_lines = [detail.get("request_line") or f"{method} {rec.get('full_path') or '/'} HTTP/1.1"]
            for k, v in (detail.get("request_headers") or {}).items():
                req_lines.append(f"{k}: {v}")
            parsed_q = urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query, keep_blank_values=True)
            if parsed_q:
                req_lines.append("")
                req_lines.append("─── Query 参数 ───")
                for qk, qv in parsed_q:
                    req_lines.append(f"{qk} = {qv}")
            req_body = detail.get("request_body") or ""
            if req_body:
                req_lines.append("")
                req_lines.append("─── Request Body ───")
                req_lines.append(req_body)
            self.view_req.setPlainText("\n".join(req_lines))

            # 2. Response Tab
            resp_lines = [detail.get("response_line") or (f"HTTP/1.1 {status} {reason}".strip() if status is not None else "(无响应头)")]
            for k, v in (detail.get("response_headers") or {}).items():
                resp_lines.append(f"{k}: {v}")
            resp_body = detail.get("response_body") or ""
            if resp_body:
                resp_lines.append("")
                resp_lines.append("─── Response Body ───")
                resp_lines.append(resp_body)
            elif method == "TLS_PIN":
                resp_lines.append("")
                resp_lines.append("⚠ 该域名 TLS 握手被客户端中断：可能是尚未在手机信任 MuProxy Root CA，或该 App 启用了 SSL Pinning（证书绑定），可切到右侧 AI 工作台配合 Frida 过证书校验。")
            self.view_resp.setPlainText("\n".join(resp_lines))

            # 3. Overview Tab
            proto_desc = rec.get("proto") or (rec.get("scheme") or "http").upper()
            if rec.get("via_socks5"):
                proto_desc += " (经同端口 SOCKS5 代理捕获)"
            if rec.get("h3_downgraded"):
                proto_desc += " (已剥离 Alt-Svc 将 HTTP/3 降级至 TLS 解密)"
            ov = [
                f"Flow ID       : {rec.get('flow_id') or '-'}",
                f"捕获时间      : {rec.get('captured_at') or '-'}",
                f"完整 URL      : {url}",
                f"传输协议      : {proto_desc}",
                f"方法 / 状态   : {method} / {status if status is not None else '-'} {reason}".rstrip(),
                f"Content-Type  : {rec.get('content_type') or '-'}",
                f"耗时          : {f'{dur} ms' if dur is not None else '-'}",
                f"WS 帧数量     : {len(ws_frames)} 帧" if method == "WS" else f"备注标记      : {rec.get('note') or '-'}",
                f"请求大小      : {_format_bytes(rec.get('request_size'))}  (SHA-256: {rec.get('request_sha256') or '-'})",
                f"响应大小      : {_format_bytes(rec.get('response_size'))}  (SHA-256: {rec.get('response_sha256') or '-'})",
                f"请求原始文件  : {rec.get('raw_http_path') or '-'}",
                f"响应原始文件  : {rec.get('raw_resp_path') or '-'}",
                f"WS 帧文件     : {rec.get('ws_frames_path') or '-'}",
            ]
            self.view_overview.setPlainText("\n".join(ov))

            # 4. cURL Tab
            self.view_curl.setPlainText(detail.get("curl") or "")

        def _render_ws_frames(self, ws_frames):
            self._ws_frames_cache = list(ws_frames or [])
            self._last_ws_count = len(self._ws_frames_cache)
            cnt = self._last_ws_count
            self.tabs.setTabText(self._ws_tab_idx, f"WebSocket 帧 ({cnt})" if cnt > 0 else "WebSocket 帧")
            self.ws_table.blockSignals(True)
            self.ws_table.setRowCount(0)
            align_c = _qt_enum(QtCore.Qt, "AlignmentFlag", "AlignCenter")
            align_r = _qt_enum(QtCore.Qt, "AlignmentFlag", "AlignRight") | _qt_enum(QtCore.Qt, "AlignmentFlag", "AlignVCenter")
            for idx, fr in enumerate(self._ws_frames_cache):
                r = self.ws_table.rowCount()
                self.ws_table.insertRow(r)
                is_send = (fr.get("dir") or fr.get("direction")) == "send"
                dir_txt = "↑ 发送" if is_send else "↓ 接收"
                ts_val = str(fr.get("ts") or _format_time_hhmmss(fr))
                vals = [
                    str(fr.get("seq") or (idx + 1)),
                    ts_val,
                    dir_txt,
                    str(fr.get("type") or "text").upper(),
                    _format_bytes(fr.get("size") or 0),
                    str(fr.get("preview") or "").replace("\n", " ")[:180],
                ]
                for c, txt in enumerate(vals):
                    it = QtWidgets.QTableWidgetItem(txt)
                    if c in (0, 1, 2, 3):
                        it.setTextAlignment(align_c)
                    elif c == 4:
                        it.setTextAlignment(align_r)
                    if c == 2:
                        it.setForeground(QtGui.QColor("#0A84FF" if is_send else "#10B981"))
                        f = it.font()
                        f.setBold(True)
                        it.setFont(f)
                    self.ws_table.setItem(r, c, it)
                self.ws_table.setRowHeight(r, 28)
            self.ws_table.blockSignals(False)
            if cnt > 0:
                self.ws_table.selectRow(cnt - 1)
                self._on_ws_frame_selected()
            else:
                self.view_ws_payload.setPlainText("")

        def _on_ws_frame_selected(self):
            rows = self.ws_table.selectionModel().selectedRows() if self.ws_table.selectionModel() else []
            if not rows:
                return
            r = rows[0].row()
            if 0 <= r < len(self._ws_frames_cache):
                fr = self._ws_frames_cache[r]
                is_send = (fr.get("dir") or fr.get("direction")) == "send"
                arrow = "Client -> Server (↑ 发送)" if is_send else "Server -> Client (↓ 接收)"
                comp = " · permessage-deflate 已解压" if fr.get("compressed") else ""
                ts_val = fr.get("ts") or _format_time_hhmmss(fr)
                header = f"Frame #{fr.get('seq')}  |  {ts_val}  |  {arrow}  |  Type={fr.get('type')} (opcode={fr.get('opcode')})  |  Size={fr.get('size')} bytes{comp}\n"
                header += "─" * 72 + "\n"
                self.view_ws_payload.setPlainText(header + (fr.get("decoded_body") or fr.get("preview") or ""))

        def _copy_selected_url(self):
            if not self._selected_flow:
                return
            url = self._selected_flow.get("url") or f"{self._selected_flow.get('scheme') or 'http'}://{self._selected_flow.get('host') or ''}{self._selected_flow.get('full_path') or '/'}"
            cb = QtWidgets.QApplication.clipboard()
            if cb is not None:
                cb.setText(url)
            if self._on_log:
                self._on_log("已复制接口 URL 到剪贴板。")

        def _copy_selected_curl(self):
            curl_txt = self._selected_detail.get("curl") or ""
            if not curl_txt:
                return
            cb = QtWidgets.QApplication.clipboard()
            if cb is not None:
                cb.setText(curl_txt)
            if self._on_log:
                self._on_log("已复制 cURL 命令到剪贴板。")

        def _send_selected_to_ai(self):
            if not self._selected_flow or not self._on_send_to_ai:
                return
            prompt = format_flow_for_ai_prompt(self._selected_flow, self._selected_detail)
            self._on_send_to_ai(prompt)

        def _show_row_menu(self, pos):
            it = self.table.itemAt(pos)
            if it is None:
                return
            self.table.selectRow(it.row())
            if not self._selected_flow:
                return
            menu = QtWidgets.QMenu(self)
            a_ai = menu.addAction("✨ 发给 AI 逆向工作台分析")
            a_ai.triggered.connect(self._send_selected_to_ai)
            a_rep = menu.addAction("↻ 编辑并重放此请求 (Composer)...")
            a_rep.triggered.connect(self.action_replay_selected)
            menu.addSeparator()
            a_base = menu.addAction("设为差分对比基准 (请求 A)")
            a_base.triggered.connect(self._set_diff_base)
            if self._diff_base_idx >= 0 and self._diff_base_idx != self._selected_flow_idx:
                a_diff = menu.addAction(f"与基准 #{self._diff_base_idx + 1} 差分对比 (Diff)...")
                a_diff.triggered.connect(lambda: self.action_open_diff_dialog(self._diff_base_idx, self._selected_flow_idx))
            menu.addSeparator()
            a_url = menu.addAction("复制完整 URL")
            a_url.triggered.connect(self._copy_selected_url)
            a_curl = menu.addAction("复制为 cURL 命令")
            a_curl.triggered.connect(self._copy_selected_curl)
            raw_p = self._selected_flow.get("raw_http_path") or ""
            if raw_p and os.path.exists(raw_p):
                menu.addSeparator()
                a_loc = menu.addAction("在文件管理器中定位原始抓包文件")
                a_loc.triggered.connect(lambda: _open_in_file_manager(raw_p))
            menu.addSeparator()
            a_del = menu.addAction("🗑 删除此条记录（同步销毁本地日志文件）")
            a_del.triggered.connect(self.action_delete_selected_flow)
            gpos = self.table.viewport().mapToGlobal(pos)
            menu.exec_(gpos) if hasattr(menu, "exec_") else menu.exec(gpos)

        def _set_diff_base(self):
            if self._selected_flow_idx >= 0:
                self._diff_base_idx = self._selected_flow_idx
                if self._on_log:
                    self._on_log(f"已将 #{self._diff_base_idx + 1} 设为差分对比基准，右键另一条请求即可对比。")
