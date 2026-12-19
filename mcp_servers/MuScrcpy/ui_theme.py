#!/usr/bin/env python3
"""MuScrcpy macOS Sonoma / OrbStack / Proxyman / Raycast Visual Design System.

100% PySide6 / PyQt6 / PyQt5 compatible with zero external dependencies:
- 3-tier surface hierarchy (Sidebar -> Canvas -> Elevated Card) for Light & Dark mode
- Crisp 2x Retina QPainter monochrome vector icons (Lucide / SF Symbols aesthetic, zero emojis!)
- Native-feeling macOS ToggleSwitch widget & custom painted checkmark/chevron assets
- Borderless ghost buttons, soft pill badges, and slim 6px overlay scrollbars
"""
import os
import platform
import tempfile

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


def qt_enum(owner, group_name, member_name):
    grp = getattr(owner, group_name, None)
    if grp is not None and hasattr(grp, member_name):
        return getattr(grp, member_name)
    return getattr(owner, member_name)


def get_palette(is_dark=False):
    """Return refined 3-tier macOS Sonoma / OrbStack color tokens."""
    if is_dark:
        return {
            "is_dark": True,
            "sidebar_bg": "#141519",
            "sidebar_border": "rgba(255, 255, 255, 0.07)",
            "sidebar_hover": "rgba(255, 255, 255, 0.06)",
            "sidebar_active": "rgba(10, 132, 255, 0.18)",
            "sidebar_active_fg": "#5CA8FF",
            "bg": "#1A1B20",
            "canvas": "#1A1B20",
            "card": "#22242B",
            "card_elevated": "#272A33",
            "card_hover": "#282B34",
            "card_border": "rgba(255, 255, 255, 0.08)",
            "card_border_hover": "rgba(255, 255, 255, 0.16)",
            "divider": "rgba(255, 255, 255, 0.07)",
            "text": "#F2F4F8",
            "text_sec": "#9EA4B3",
            "text_ter": "#6B7182",
            "accent": "#0A84FF",
            "accent_hover": "#2B95FF",
            "accent_pressed": "#006EE6",
            "accent_soft": "rgba(10, 132, 255, 0.16)",
            "accent_fg": "#64B0FF",
            "btn_bg": "rgba(255, 255, 255, 0.06)",
            "btn_hover": "rgba(255, 255, 255, 0.11)",
            "btn_pressed": "rgba(255, 255, 255, 0.15)",
            "btn_border": "rgba(255, 255, 255, 0.09)",
            "ghost_hover": "rgba(255, 255, 255, 0.07)",
            "ghost_pressed": "rgba(255, 255, 255, 0.12)",
            "input_bg": "#15161B",
            "input_border": "rgba(255, 255, 255, 0.10)",
            "popup_bg": "#24262E",
            "seg_track": "rgba(255, 255, 255, 0.06)",
            "ios_pill_bg": "rgba(10, 132, 255, 0.16)",
            "ios_pill_fg": "#64B0FF",
            "and_pill_bg": "rgba(16, 185, 129, 0.16)",
            "and_pill_fg": "#34D399",
            "warn_bg": "rgba(245, 158, 11, 0.16)",
            "warn_fg": "#FBBF24",
            "online_fg": "#34D399",
            "offline_fg": "#6B7182",
            "danger_text": "#FF6961",
            "danger_bg": "rgba(255, 69, 58, 0.14)",
            "danger_border": "rgba(255, 69, 58, 0.30)",
            "danger_hover": "rgba(255, 69, 58, 0.22)",
            "scroll_thumb": "rgba(255, 255, 255, 0.16)",
            "scroll_hover": "rgba(255, 255, 255, 0.28)",
            "icon_fg": "#C7CDD9",
            "icon_muted": "#7D8496",
        }
    return {
        "is_dark": False,
        "sidebar_bg": "#F1F2F6",
        "sidebar_border": "#E4E6EC",
        "sidebar_hover": "rgba(0, 0, 0, 0.045)",
        "sidebar_active": "rgba(0, 122, 255, 0.11)",
        "sidebar_active_fg": "#0066D6",
        "bg": "#F9FAFC",
        "canvas": "#F9FAFC",
        "card": "#FFFFFF",
        "card_elevated": "#FFFFFF",
        "card_hover": "#F5F7FA",
        "card_border": "#E6E8EF",
        "card_border_hover": "#CFD4E0",
        "divider": "#ECEEF4",
        "text": "#181A20",
        "text_sec": "#5E6472",
        "text_ter": "#8E94A4",
        "accent": "#007AFF",
        "accent_hover": "#0066D6",
        "accent_pressed": "#0055B3",
        "accent_soft": "rgba(0, 122, 255, 0.10)",
        "accent_fg": "#0066D6",
        "btn_bg": "#FFFFFF",
        "btn_hover": "#F3F4F8",
        "btn_pressed": "#E8EBF2",
        "btn_border": "#DFE2EA",
        "ghost_hover": "rgba(0, 0, 0, 0.05)",
        "ghost_pressed": "rgba(0, 0, 0, 0.09)",
        "input_bg": "#FFFFFF",
        "input_border": "#DCDFE8",
        "popup_bg": "#FFFFFF",
        "seg_track": "#EEF0F5",
        "ios_pill_bg": "rgba(0, 122, 255, 0.10)",
        "ios_pill_fg": "#0066D6",
        "and_pill_bg": "rgba(16, 185, 129, 0.12)",
        "and_pill_fg": "#059669",
        "warn_bg": "rgba(245, 158, 11, 0.14)",
        "warn_fg": "#B45309",
        "online_fg": "#059669",
        "offline_fg": "#8E94A4",
        "danger_text": "#DC2626",
        "danger_bg": "rgba(239, 68, 68, 0.10)",
        "danger_border": "rgba(239, 68, 68, 0.25)",
        "danger_hover": "rgba(239, 68, 68, 0.16)",
        "scroll_thumb": "rgba(0, 0, 0, 0.16)",
        "scroll_hover": "rgba(0, 0, 0, 0.28)",
        "icon_fg": "#474D5C",
        "icon_muted": "#828899",
    }


def _ui_font_stack():
    sys_name = platform.system()
    if sys_name == "Darwin":
        return '"SF Pro Text", "PingFang SC", "Helvetica Neue", sans-serif'
    if sys_name == "Windows":
        return '"Segoe UI", "Microsoft YaHei UI", sans-serif'
    return '"Inter", "Noto Sans CJK SC", "Ubuntu", sans-serif'


def _mono_font_stack():
    sys_name = platform.system()
    if sys_name == "Darwin":
        return '"Menlo", "Monaco"'
    if sys_name == "Windows":
        return '"Cascadia Mono", "Consolas"'
    return '"JetBrains Mono", "DejaVu Sans Mono"'


# ---------------------------------------------------------------------------
# Crisp 2x Retina QPainter Vector Icons (SF Symbols / Lucide aesthetic)
# ---------------------------------------------------------------------------
_ICON_CACHE = {}
_CHECK_PNG_CACHE = {}


def _ensure_qss_indicator_assets(is_dark):
    """Paint tiny crisp Retina checkmark & chevron PNGs once for QSS checkboxes & comboboxes."""
    key = "dark" if is_dark else "light"
    if key in _CHECK_PNG_CACHE:
        return _CHECK_PNG_CACHE[key]
    if QT_BINDING is None:
        return {"check": "", "chevron": ""}

    cache_dir = os.path.join(tempfile.gettempdir(), "muscrcpy_ui_assets_v1")
    os.makedirs(cache_dir, exist_ok=True)
    check_path = os.path.join(cache_dir, "check_white.png")
    chev_path = os.path.join(cache_dir, f"chevron_{key}.png")

    fmt = qt_enum(QtGui.QImage, "Format", "Format_ARGB32_Premultiplied")
    aa = qt_enum(QtGui.QPainter, "RenderHint", "Antialiasing")
    cap = qt_enum(QtCore.Qt, "PenCapStyle", "RoundCap")
    join = qt_enum(QtCore.Qt, "PenJoinStyle", "RoundJoin")

    if not os.path.isfile(check_path):
        img = QtGui.QImage(28, 28, fmt)
        img.fill(QtGui.QColor(0, 0, 0, 0))
        pt = QtGui.QPainter(img)
        pt.setRenderHint(aa, True)
        pen = QtGui.QPen(QtGui.QColor("#FFFFFF"), 3.2)
        pen.setCapStyle(cap)
        pen.setJoinStyle(join)
        pt.setPen(pen)
        pt.drawLine(QtCore.QPointF(6.5, 14.5), QtCore.QPointF(11.8, 19.8))
        pt.drawLine(QtCore.QPointF(11.8, 19.8), QtCore.QPointF(21.5, 8.8))
        pt.end()
        img.save(check_path)

    if not os.path.isfile(chev_path):
        img = QtGui.QImage(24, 24, fmt)
        img.fill(QtGui.QColor(0, 0, 0, 0))
        pt = QtGui.QPainter(img)
        pt.setRenderHint(aa, True)
        col = QtGui.QColor("#9EA4B3" if is_dark else "#6B7280")
        pen = QtGui.QPen(col, 2.2)
        pen.setCapStyle(cap)
        pen.setJoinStyle(join)
        pt.setPen(pen)
        pt.drawLine(QtCore.QPointF(6.5, 9.5), QtCore.QPointF(12.0, 15.0))
        pt.drawLine(QtCore.QPointF(12.0, 15.0), QtCore.QPointF(17.5, 9.5))
        pt.end()
        img.save(chev_path)

    res = {
        "check": check_path.replace("\\", "/"),
        "chevron": chev_path.replace("\\", "/"),
    }
    _CHECK_PNG_CACHE[key] = res
    return res


def make_vector_icon(name, color="#474D5C", size=16, stroke=1.7):
    """Paint a razor-sharp 2x Retina Lucide-style monochrome QIcon in memory."""
    if QT_BINDING is None:
        return None
    cache_key = (name, str(color), int(size), float(stroke))
    if cache_key in _ICON_CACHE:
        return _ICON_CACHE[cache_key]

    dpr = 2
    px = int(size) * dpr
    fmt = qt_enum(QtGui.QImage, "Format", "Format_ARGB32_Premultiplied")
    img = QtGui.QImage(px, px, fmt)
    img.fill(QtGui.QColor(0, 0, 0, 0))
    p = QtGui.QPainter(img)
    p.setRenderHint(qt_enum(QtGui.QPainter, "RenderHint", "Antialiasing"), True)
    # Normalize coordinate space to 24x24 (standard Lucide / SF Symbols grid)
    s = px / 24.0
    p.scale(s, s)

    qcol = QtGui.QColor(color)
    pen = QtGui.QPen(qcol, stroke)
    pen.setCapStyle(qt_enum(QtCore.Qt, "PenCapStyle", "RoundCap"))
    pen.setJoinStyle(qt_enum(QtCore.Qt, "PenJoinStyle", "RoundJoin"))
    p.setPen(pen)
    p.setBrush(qt_enum(QtCore.Qt, "BrushStyle", "NoBrush"))

    F = QtCore.QPointF
    R = QtCore.QRectF

    if name == "smartphone":
        p.drawRoundedRect(R(6, 2.5, 12, 19), 2.5, 2.5)
        p.drawLine(F(10.5, 18.2), F(13.5, 18.2))
    elif name == "android":
        p.drawRoundedRect(R(6.5, 9, 11, 10), 2, 2)
        p.drawArc(R(6.5, 4.5, 11, 9), 0, 180 * 16)
        p.drawLine(F(9, 5.5), F(7.2, 2.8))
        p.drawLine(F(15, 5.5), F(16.8, 2.8))
        p.setBrush(qcol)
        p.drawEllipse(F(10, 7.6), 0.7, 0.7)
        p.drawEllipse(F(14, 7.6), 0.7, 0.7)
    elif name == "activity":
        # Traffic / pulse wave
        pts = [F(2.5, 12), F(6.5, 12), F(9.5, 4.5), F(14.5, 19.5), F(17.5, 12), F(21.5, 12)]
        for i in range(len(pts) - 1):
            p.drawLine(pts[i], pts[i + 1])
    elif name == "sparkles":
        path = QtGui.QPainterPath()
        path.moveTo(12, 2.5)
        path.quadTo(12, 10.5, 20, 11.5)
        path.quadTo(12, 12.5, 12, 20.5)
        path.quadTo(12, 12.5, 4, 11.5)
        path.quadTo(12, 10.5, 12, 2.5)
        p.drawPath(path)
        p.drawLine(F(18.5, 3.5), F(18.5, 6.5))
        p.drawLine(F(17, 5), F(20, 5))
    elif name == "plus":
        p.drawLine(F(12, 5), F(12, 19))
        p.drawLine(F(5, 12), F(19, 12))
    elif name == "refresh":
        p.drawArc(R(4, 4, 16, 16), 35 * 16, 290 * 16)
        p.drawLine(F(17.8, 4.5), F(19.2, 9.2))
        p.drawLine(F(19.2, 9.2), F(14.5, 8.6))
    elif name == "grid":
        p.drawRoundedRect(R(3.5, 3.5, 7, 7), 1.5, 1.5)
        p.drawRoundedRect(R(13.5, 3.5, 7, 7), 1.5, 1.5)
        p.drawRoundedRect(R(3.5, 13.5, 7, 7), 1.5, 1.5)
        p.drawRoundedRect(R(13.5, 13.5, 7, 7), 1.5, 1.5)
    elif name == "stop":
        p.drawRoundedRect(R(5.5, 5.5, 13, 13), 2.5, 2.5)
    elif name == "play":
        poly = QtGui.QPolygonF([F(7, 4.5), F(19.5, 12), F(7, 19.5)])
        p.setBrush(qcol)
        p.drawPolygon(poly)
    elif name == "pause":
        p.drawRoundedRect(R(6.5, 5, 3.5, 14), 1, 1)
        p.drawRoundedRect(R(14, 5, 3.5, 14), 1, 1)
    elif name == "package":
        p.drawRoundedRect(R(4, 5, 16, 14), 2.5, 2.5)
        p.drawLine(F(4, 10), F(20, 10))
        p.drawLine(F(12, 5), F(12, 10))
    elif name == "qrcode":
        p.drawRect(R(3.5, 3.5, 6.5, 6.5))
        p.drawRect(R(14, 3.5, 6.5, 6.5))
        p.drawRect(R(3.5, 14, 6.5, 6.5))
        p.drawLine(F(14, 14), F(17, 14))
        p.drawLine(F(14, 17.5), F(20, 17.5))
        p.drawLine(F(19.5, 14), F(19.5, 20))
    elif name == "sliders":
        p.drawLine(F(4, 7), F(20, 7))
        p.drawLine(F(4, 12), F(20, 12))
        p.drawLine(F(4, 17), F(20, 17))
        p.setBrush(qcol)
        p.drawEllipse(F(9, 7), 1.8, 1.8)
        p.drawEllipse(F(15, 12), 1.8, 1.8)
        p.drawEllipse(F(10.5, 17), 1.8, 1.8)
    elif name == "breakpoint":
        p.drawEllipse(R(4, 4, 16, 16))
        p.setBrush(qcol)
        p.drawEllipse(F(12, 12), 3.2, 3.2)
    elif name == "diff":
        p.drawLine(F(6, 5), F(6, 19))
        p.drawLine(F(18, 5), F(18, 19))
        p.drawLine(F(9.5, 9), F(14.5, 9))
        p.drawLine(F(12, 6.5), F(12, 11.5))
        p.drawLine(F(9.5, 15.5), F(14.5, 15.5))
    elif name == "trash":
        p.drawLine(F(4.5, 6.5), F(19.5, 6.5))
        p.drawLine(F(9.5, 4), F(14.5, 4))
        p.drawRoundedRect(R(6.5, 6.5, 11, 13.5), 1.5, 1.5)
        p.drawLine(F(10, 10.5), F(10, 16.5))
        p.drawLine(F(14, 10.5), F(14, 16.5))
    elif name == "download":
        p.drawLine(F(12, 4), F(12, 15))
        p.drawLine(F(7.5, 11), F(12, 15.5))
        p.drawLine(F(16.5, 11), F(12, 15.5))
        p.drawLine(F(5, 19.5), F(19, 19.5))
    elif name == "send":
        poly = QtGui.QPolygonF([F(20, 4), F(10.5, 13.5), F(14, 20), F(20, 4)])
        p.drawLine(F(20, 4), F(4, 10))
        p.drawLine(F(4, 10), F(10.5, 13.5))
        p.drawPolygon(poly)
    elif name == "replay":
        p.drawArc(R(4.5, 5, 15, 15), 25 * 16, 285 * 16)
        p.drawLine(F(10, 5.2), F(6, 5.2))
        p.drawLine(F(6, 5.2), F(6.5, 9.2))
    elif name == "copy":
        p.drawRoundedRect(R(9, 9, 11, 11), 2, 2)
        p.drawLine(F(6, 15), F(5, 15))
        p.drawArc(R(4, 4, 4, 4), 90 * 16, 90 * 16)
        p.drawLine(F(4, 6), F(4, 13.5))
        p.drawLine(F(6, 4), F(13.5, 4))
    elif name == "keyboard":
        p.drawRoundedRect(R(2.5, 5.5, 19, 13), 2.5, 2.5)
        for x in (6.5, 10, 13.5, 17):
            p.drawPoint(F(x, 9.5))
            p.drawPoint(F(x, 12.5))
        p.drawLine(F(8, 15.5), F(16, 15.5))
    elif name == "shield":
        path = QtGui.QPainterPath()
        path.moveTo(12, 3)
        path.lineTo(19, 6)
        path.lineTo(19, 12)
        path.quadTo(19, 17.5, 12, 21)
        path.quadTo(5, 17.5, 5, 12)
        path.lineTo(5, 6)
        path.closeSubpath()
        p.drawPath(path)
        p.drawLine(F(9, 12), F(11.2, 14.2))
        p.drawLine(F(11.2, 14.2), F(15.5, 9.8))
    elif name == "info":
        p.drawEllipse(R(3.5, 3.5, 17, 17))
        p.drawLine(F(12, 11), F(12, 16.5))
        p.setBrush(qcol)
        p.drawEllipse(F(12, 8), 0.8, 0.8)
    elif name == "settings":
        import math
        p.drawEllipse(R(9.2, 9.2, 5.6, 5.6))
        p.drawEllipse(R(5.8, 5.8, 12.4, 12.4))
        for deg in (0, 60, 120, 180, 240, 300):
            rad = math.radians(deg)
            x1 = 12.0 + 6.4 * math.cos(rad)
            y1 = 12.0 + 6.4 * math.sin(rad)
            x2 = 12.0 + 9.2 * math.cos(rad)
            y2 = 12.0 + 9.2 * math.sin(rad)
            p.drawLine(F(x1, y1), F(x2, y2))
    elif name == "more":
        p.setBrush(qcol)
        p.drawEllipse(F(6, 12), 1.4, 1.4)
        p.drawEllipse(F(12, 12), 1.4, 1.4)
        p.drawEllipse(F(18, 12), 1.4, 1.4)
    elif name == "search":
        p.drawEllipse(R(4, 4, 12.5, 12.5))
        p.drawLine(F(15, 15), F(20, 20))
    elif name == "zap":
        poly = QtGui.QPolygonF([F(13, 2.5), F(4.5, 13.5), F(11.5, 13.5), F(10.5, 21.5), F(19.5, 10.5), F(12.5, 10.5)])
        p.drawPolygon(poly)
    elif name == "eye":
        path = QtGui.QPainterPath()
        path.moveTo(2.5, 12)
        path.quadTo(12, 4.5, 21.5, 12)
        path.quadTo(12, 19.5, 2.5, 12)
        p.drawPath(path)
        p.drawEllipse(R(9.2, 9.2, 5.6, 5.6))
    elif name == "check":
        p.drawLine(F(5, 12.5), F(10, 17.5))
        p.drawLine(F(10, 17.5), F(19, 7))
    elif name == "sidebar_collapse":
        p.drawRoundedRect(R(3, 4, 18, 16), 2.5, 2.5)
        p.drawLine(F(9, 4.5), F(9, 19.5))
        p.drawLine(F(15.5, 9.5), F(12.5, 12))
        p.drawLine(F(12.5, 12), F(15.5, 14.5))
    elif name == "sidebar_expand":
        p.drawRoundedRect(R(3, 4, 18, 16), 2.5, 2.5)
        p.drawLine(F(9, 4.5), F(9, 19.5))
        p.drawLine(F(12.5, 9.5), F(15.5, 12))
        p.drawLine(F(15.5, 12), F(12.5, 14.5))
    elif name == "toolbox":
        p.drawRoundedRect(R(3, 7.5, 18, 12.5), 2.5, 2.5)
        p.drawRoundedRect(R(8.5, 4, 7, 3.5), 1.2, 1.2)
        p.drawLine(F(3, 12.5), F(21, 12.5))
        p.drawLine(F(12, 11), F(12, 14.5))
    elif name == "mcp":
        # Connected AI nodes / MCP protocol icon
        p.drawEllipse(R(3.5, 9.5, 5, 5))
        p.drawEllipse(R(15.5, 4, 5, 5))
        p.drawEllipse(R(15.5, 15, 5, 5))
        p.drawLine(F(8.3, 10.8), F(15.6, 7.2))
        p.drawLine(F(8.3, 13.2), F(15.6, 16.8))
    elif name == "broom":
        # Sparkle / clean cache icon
        p.drawLine(F(19, 5), F(10.5, 13.5))
        poly = QtGui.QPolygonF([F(8.5, 11.5), F(12.5, 15.5), F(7.5, 20.5), F(3.5, 16.5)])
        p.drawPolygon(poly)
        p.drawLine(F(5.5, 18.5), F(8.5, 15.5))
    elif name == "globe":
        p.drawEllipse(R(3.5, 3.5, 17, 17))
        p.drawLine(F(3.8, 12), F(20.2, 12))
        p.drawEllipse(R(8, 3.5, 8, 17))
    elif name == "split_h":
        p.drawRoundedRect(R(3, 4, 18, 16), 2.5, 2.5)
        p.drawLine(F(12, 4.5), F(12, 19.5))
    elif name == "split_v":
        p.drawRoundedRect(R(3, 4, 18, 16), 2.5, 2.5)
        p.drawLine(F(3.5, 12), F(20.5, 12))
    elif name == "brain":
        # Clean reasoning / lightbulb-spark icon for Thinking Effort selector
        p.drawArc(R(5.5, 3.5, 13, 12.5), -35 * 16, 250 * 16)
        p.drawLine(F(8.5, 14.8), F(9.2, 17.5))
        p.drawLine(F(15.5, 14.8), F(14.8, 17.5))
        p.drawLine(F(9.2, 17.5), F(14.8, 17.5))
        p.drawLine(F(10, 20), F(14, 20))
        p.drawLine(F(12, 7.5), F(12, 12))
        p.drawLine(F(9.8, 9.8), F(14.2, 9.8))
    elif name == "cpu":
        # Model chip icon
        p.drawRoundedRect(R(6, 6, 12, 12), 2.2, 2.2)
        p.drawRoundedRect(R(9, 9, 6, 6), 1.0, 1.0)
        for pos in (8.5, 12, 15.5):
            p.drawLine(F(pos, 3.2), F(pos, 6))
            p.drawLine(F(pos, 18), F(pos, 20.8))
            p.drawLine(F(3.2, pos), F(6, pos))
            p.drawLine(F(18, pos), F(20.8, pos))
    else:
        p.drawEllipse(R(6, 6, 12, 12))

    p.end()
    pix = QtGui.QPixmap.fromImage(img)
    if hasattr(pix, "setDevicePixelRatio"):
        pix.setDevicePixelRatio(float(dpr))
    icon = QtGui.QIcon(pix)
    _ICON_CACHE[cache_key] = icon
    return icon


# ---------------------------------------------------------------------------
# Native-Feeling macOS Pill Toggle Switch
# ---------------------------------------------------------------------------
if QT_BINDING is not None:

    class MacToggleSwitch(QtWidgets.QCheckBox):
        """Sleek iOS/macOS Sonoma pill switch (drop-in replacement for QCheckBox)."""

        def __init__(self, text="", parent=None):
            super().__init__(text, parent)
            self.setCursor(qt_enum(QtCore.Qt, "CursorShape", "PointingHandCursor"))
            self._track_w = 34
            self._track_h = 19

        def sizeHint(self):
            fm = self.fontMetrics()
            tw = fm.horizontalAdvance(self.text()) if hasattr(fm, "horizontalAdvance") else fm.width(self.text())
            w = self._track_w + (8 + tw if self.text() else 0) + 4
            return QtCore.QSize(w, max(24, self._track_h + 4))

        def hitButton(self, pos):
            return self.rect().contains(pos)

        def paintEvent(self, _event):
            p = QtGui.QPainter(self)
            p.setRenderHint(qt_enum(QtGui.QPainter, "RenderHint", "Antialiasing"), True)
            h = self.height()
            ty = (h - self._track_h) / 2.0
            checked = self.isChecked()
            win = self.window()
            win_dark = getattr(win, "_is_dark", None) if win is not None else None
            if win_dark is None and win is not None and win.parentWidget() is not None:
                win_dark = getattr(win.parentWidget().window(), "_is_dark", None)
            is_dark = bool(win_dark) if win_dark is not None else (self.palette().window().color().lightness() < 128)

            if checked:
                track_col = QtGui.QColor("#0A84FF" if is_dark else "#007AFF")
            else:
                track_col = QtGui.QColor(255, 255, 255, 42) if is_dark else QtGui.QColor(0, 0, 0, 38)

            p.setPen(qt_enum(QtCore.Qt, "PenStyle", "NoPen"))
            p.setBrush(track_col)
            p.drawRoundedRect(QtCore.QRectF(0, ty, self._track_w, self._track_h), self._track_h / 2.0, self._track_h / 2.0)

            knob_d = self._track_h - 4
            kx = (self._track_w - knob_d - 2) if checked else 2.0
            ky = ty + 2.0
            p.setBrush(QtGui.QColor("#FFFFFF"))
            p.drawEllipse(QtCore.QRectF(kx, ky, knob_d, knob_d))

            if self.text():
                txt_col = QtGui.QColor("#D0D5E0" if is_dark else "#474D5C")
                p.setPen(txt_col)
                p.setFont(self.font())
                r = QtCore.QRect(self._track_w + 8, 0, self.width() - self._track_w - 8, h)
                align = qt_enum(QtCore.Qt, "AlignmentFlag", "AlignVCenter") | qt_enum(QtCore.Qt, "AlignmentFlag", "AlignLeft")
                p.drawText(r, align, self.text())
            p.end()


# ---------------------------------------------------------------------------
# Unified Modern macOS QSS Stylesheet (Sidebar + Devices + Traffic + AI + Dialogs)
# ---------------------------------------------------------------------------
def build_master_stylesheet(is_dark=False):
    p = get_palette(is_dark)
    font = _ui_font_stack()
    mono = _mono_font_stack()
    assets = _ensure_qss_indicator_assets(is_dark)
    check_url = f'url("{assets["check"]}")' if assets.get("check") else "none"
    chev_url = f'url("{assets["chevron"]}")' if assets.get("chevron") else "none"

    return f"""
    QMainWindow, QDialog {{
        background-color: {p['canvas']};
        color: {p['text']};
        font-family: {font};
        font-size: 13px;
    }}
    QWidget {{
        color: {p['text']};
        font-family: {font};
        font-size: 13px;
    }}
    QWidget#TransparentBox {{
        background-color: transparent;
    }}

    /* ===== Slim macOS Overlay Scrollbars ===== */
    QScrollBar:vertical {{
        background: transparent;
        width: 8px;
        margin: 2px 1px 2px 1px;
    }}
    QScrollBar::handle:vertical {{
        background: {p['scroll_thumb']};
        border-radius: 3px;
        min-height: 28px;
    }}
    QScrollBar::handle:vertical:hover {{
        background: {p['scroll_hover']};
    }}
    QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical,
    QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {{
        background: transparent;
        height: 0px;
    }}
    QScrollBar:horizontal {{
        background: transparent;
        height: 8px;
        margin: 1px 2px 1px 2px;
    }}
    QScrollBar::handle:horizontal {{
        background: {p['scroll_thumb']};
        border-radius: 3px;
        min-width: 28px;
    }}
    QScrollBar::handle:horizontal:hover {{
        background: {p['scroll_hover']};
    }}
    QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal,
    QScrollBar::add-page:horizontal, QScrollBar::sub-page:horizontal {{
        background: transparent;
        width: 0px;
    }}

    /* ===== Left Navigation Sidebar (OrbStack / Proxyman) ===== */
    QFrame#Sidebar {{
        background-color: {p['sidebar_bg']};
        border: none;
        border-right: 1px solid {p['sidebar_border']};
    }}
    QLabel#SidebarBrand {{
        color: {p['text']};
        font-size: 15px;
        font-weight: 700;
        background: transparent;
    }}
    QLabel#SidebarVer {{
        color: {p['text_ter']};
        font-size: 11px;
        font-family: {mono};
        background: transparent;
    }}
    QLabel#SidebarSection {{
        color: {p['text_ter']};
        font-size: 11px;
        font-weight: 600;
        padding: 4px 10px 2px 10px;
        background: transparent;
    }}
    QPushButton#NavBtn {{
        background-color: transparent;
        color: {p['text_sec']};
        border: none;
        border-radius: 9px;
        padding: 8px 11px;
        text-align: left;
        font-size: 13px;
        font-weight: 500;
    }}
    QPushButton#NavBtn:hover {{
        background-color: {p['sidebar_hover']};
        color: {p['text']};
    }}
    QPushButton#NavBtn:checked {{
        background-color: {p['sidebar_active']};
        color: {p['sidebar_active_fg']};
        font-weight: 600;
    }}
    QPushButton#NavRailBtn {{
        background-color: transparent;
        color: {p['text_sec']};
        border: none;
        border-radius: 10px;
        padding: 8px;
        text-align: center;
    }}
    QPushButton#NavRailBtn:hover {{
        background-color: {p['sidebar_hover']};
    }}
    QPushButton#NavRailBtn:checked {{
        background-color: {p['sidebar_active']};
        color: {p['sidebar_active_fg']};
    }}
    QPushButton#NavFooterBtn {{
        background-color: transparent;
        color: {p['text_sec']};
        border: none;
        border-radius: 8px;
        padding: 6px 10px;
        text-align: left;
        font-size: 12px;
        font-weight: 500;
    }}
    QPushButton#NavFooterBtn:hover {{
        background-color: {p['sidebar_hover']};
        color: {p['text']};
    }}
    QFrame#SidebarMiniCard {{
        background-color: {p['card']};
        border: 1px solid {p['card_border']};
        border-radius: 10px;
    }}

    /* ===== Typography ===== */
    QLabel {{
        background: transparent;
    }}
    QLabel#PageTitle {{
        color: {p['text']};
        font-size: 19px;
        font-weight: 700;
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
    QLabel#SecLabel {{
        color: {p['text_sec']};
        font-size: 12px;
        font-weight: 500;
    }}
    QLabel#HintLabel {{
        color: {p['text_ter']};
        font-size: 11.5px;
    }}
    QLabel#CardTitle {{
        color: {p['text']};
        font-size: 13.5px;
        font-weight: 600;
    }}
    QLabel#DevName {{
        color: {p['text']};
        font-size: 14px;
        font-weight: 600;
    }}
    QLabel#DevSub {{
        color: {p['text_sec']};
        font-size: 12px;
    }}
    QLabel#OnlineLabel {{
        color: {p['online_fg']};
        font-size: 12px;
        font-weight: 600;
    }}
    QLabel#WarnLabel {{
        color: {p['warn_fg']};
        font-size: 12px;
        font-weight: 600;
    }}
    QLabel#OfflineLabel {{
        color: {p['offline_fg']};
        font-size: 12px;
    }}

    /* ===== Soft Badges & Pills ===== */
    QLabel#IosBadge {{
        background-color: {p['ios_pill_bg']};
        color: {p['ios_pill_fg']};
        border-radius: 8px;
        padding: 3px 9px;
        font-size: 11px;
        font-weight: 600;
    }}
    QLabel#AndBadge {{
        background-color: {p['and_pill_bg']};
        color: {p['and_pill_fg']};
        border-radius: 8px;
        padding: 3px 9px;
        font-size: 11px;
        font-weight: 600;
    }}
    QLabel#IosIconTile {{
        background-color: {p['ios_pill_bg']};
        border-radius: 11px;
    }}
    QLabel#AndIconTile {{
        background-color: {p['and_pill_bg']};
        border-radius: 11px;
    }}
    QLabel#GitHubBadge {{
        background-color: {p['seg_track']};
        color: {p['text']};
        border-radius: 6px;
        padding: 3px 8px;
        font-size: 11.5px;
        font-weight: 600;
    }}
    QLabel#BiliBadge {{
        background-color: rgba(251, 114, 153, 0.16);
        color: #FB7299;
        border-radius: 6px;
        padding: 3px 8px;
        font-size: 11.5px;
        font-weight: 600;
    }}
    QLabel#WeChatBadge {{
        background-color: {p['and_pill_bg']};
        color: {p['and_pill_fg']};
        border-radius: 6px;
        padding: 3px 8px;
        font-size: 11.5px;
        font-weight: 600;
    }}
    QLabel#EnvOkBadge, QLabel#TrafficEngineBadge {{
        background-color: {p['and_pill_bg']};
        color: {p['and_pill_fg']};
        border-radius: 7px;
        padding: 3px 9px;
        font-size: 11px;
        font-weight: 600;
    }}
    QLabel#EnvWarnBadge, QLabel#TrafficFallbackBadge {{
        background-color: {p['warn_bg']};
        color: {p['warn_fg']};
        border-radius: 7px;
        padding: 3px 9px;
        font-size: 11px;
        font-weight: 600;
    }}
    QLabel#EnvErrBadge {{
        background-color: {p['danger_bg']};
        color: {p['danger_text']};
        border-radius: 7px;
        padding: 3px 9px;
        font-size: 11px;
        font-weight: 600;
    }}
    QLabel#TrafficIdleBadge {{
        background-color: {p['seg_track']};
        color: {p['text_sec']};
        border-radius: 7px;
        padding: 3px 9px;
        font-size: 11px;
        font-weight: 500;
    }}
    QLabel#CmdPreview {{
        background-color: {p['seg_track']};
        color: {p['text']};
        border: none;
        border-radius: 8px;
        padding: 6px 10px;
        font-family: {mono};
        font-size: 11.5px;
    }}
    QLabel#KbdPill {{
        background-color: {p['seg_track']};
        color: {p['text']};
        border: 1px solid {p['card_border']};
        border-radius: 6px;
        padding: 2px 8px;
        font-family: {mono};
        font-size: 11px;
        font-weight: 600;
    }}
    QLabel#StatusCapsule {{
        background-color: {p['seg_track']};
        color: {p['text_sec']};
        border: none;
        border-radius: 10px;
        padding: 4px 10px;
        font-size: 11.5px;
        font-weight: 500;
    }}

    /* ===== Cards & Dividers ===== */
    QFrame#Divider {{
        background-color: {p['divider']};
        border: none;
        max-height: 1px;
        min-height: 1px;
    }}
    QFrame#Card, QFrame#TrafficCard {{
        background-color: {p['card']};
        border: 1px solid {p['card_border']};
        border-radius: 13px;
    }}
    QFrame#SubtleStrip {{
        background-color: {p['seg_track']};
        border: none;
        border-radius: 10px;
    }}
    QFrame#QRFrame {{
        background-color: #FFFFFF;
        border: 1px solid {p['card_border']};
        border-radius: 12px;
    }}
    QFrame#DeviceRowCard {{
        background-color: {p['card']};
        border: 1px solid {p['card_border']};
        border-radius: 14px;
    }}
    QFrame#DeviceRowCard:hover {{
        background-color: {p['card_hover']};
        border: 1px solid {p['card_border_hover']};
    }}

    /* ===== Modern Buttons (Borderless Ghost + Soft Tinted + Clean Primary) ===== */
    QPushButton {{
        background-color: {p['btn_bg']};
        color: {p['text']};
        border: 1px solid {p['btn_border']};
        border-radius: 8px;
        padding: 6px 13px;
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
        opacity: 0.55;
    }}
    QPushButton#GhostBtn {{
        background-color: transparent;
        color: {p['text_sec']};
        border: none;
        border-radius: 8px;
        padding: 6px 10px;
        font-size: 12.5px;
        font-weight: 500;
    }}
    QPushButton#GhostBtn:hover {{
        background-color: {p['ghost_hover']};
        color: {p['text']};
    }}
    QPushButton#GhostBtn:pressed {{
        background-color: {p['ghost_pressed']};
    }}
    QPushButton#GhostBtn:checked {{
        background-color: {p['accent_soft']};
        color: {p['accent_fg']};
        font-weight: 600;
    }}
    QPushButton#GhostDangerBtn {{
        background-color: transparent;
        color: {p['danger_text']};
        border: none;
        border-radius: 8px;
        padding: 6px 10px;
        font-size: 12.5px;
        font-weight: 500;
    }}
    QPushButton#GhostDangerBtn:hover {{
        background-color: {p['danger_bg']};
    }}
    QPushButton#PrimaryBtn {{
        background-color: {p['accent']};
        color: #FFFFFF;
        border: none;
        border-radius: 8px;
        padding: 6px 15px;
        font-size: 12.5px;
        font-weight: 600;
    }}
    QPushButton#PrimaryBtn:hover {{
        background-color: {p['accent_hover']};
    }}
    QPushButton#PrimaryBtn:pressed {{
        background-color: {p['accent_pressed']};
    }}
    QPushButton#PrimaryBtn:disabled {{
        background-color: {p['seg_track']};
        color: {p['text_ter']};
    }}
    QPushButton#SuccessBtn {{
        background-color: #10B981;
        color: #FFFFFF;
        border: none;
        border-radius: 8px;
        padding: 6px 14px;
        font-size: 12.5px;
        font-weight: 600;
    }}
    QPushButton#SuccessBtn:hover {{
        background-color: #059669;
    }}
    QPushButton#DangerBtn {{
        background-color: {p['danger_bg']};
        color: {p['danger_text']};
        border: 1px solid {p['danger_border']};
        border-radius: 8px;
        padding: 6px 13px;
        font-size: 12.5px;
        font-weight: 600;
    }}
    QPushButton#DangerBtn:hover {{
        background-color: {p['danger_hover']};
    }}
    QPushButton#IconBtn {{
        background-color: transparent;
        color: {p['text_sec']};
        border: none;
        border-radius: 8px;
        padding: 5px 8px;
        font-size: 14px;
        font-weight: 600;
    }}
    QPushButton#IconBtn:hover {{
        background-color: {p['ghost_hover']};
        color: {p['text']};
    }}
    QPushButton#AvatarBtn {{
        background-color: transparent;
        border: none;
        border-radius: 8px;
        padding: 0px;
    }}
    QPushButton#RemarkTag {{
        background-color: {p['accent_soft']};
        color: {p['accent_fg']};
        border: none;
        border-radius: 6px;
        padding: 2px 8px;
        font-size: 11px;
        font-weight: 600;
    }}
    QPushButton#RemarkTag:hover {{
        background-color: {p['ghost_hover']};
    }}
    QPushButton#RemarkAdd {{
        background-color: transparent;
        color: {p['text_ter']};
        border: 1px dashed {p['card_border_hover']};
        border-radius: 6px;
        padding: 1px 7px;
        font-size: 11px;
    }}
    QPushButton#RemarkAdd:hover {{
        color: {p['accent_fg']};
        border-color: {p['accent']};
    }}
    QPushButton#SmallActionBtn {{
        background-color: {p['btn_bg']};
        color: {p['text']};
        border: 1px solid {p['btn_border']};
        border-radius: 7px;
        padding: 4px 10px;
        font-size: 12px;
        font-weight: 500;
    }}
    QPushButton#SmallActionBtn:hover {{
        background-color: {p['btn_hover']};
    }}
    QPushButton#ToolPillBtn {{
        background-color: transparent;
        color: {p['text_sec']};
        border: none;
        border-radius: 7px;
        padding: 4px 9px;
        font-size: 12px;
        font-weight: 500;
    }}
    QPushButton#ToolPillBtn:hover {{
        background-color: {p['ghost_hover']};
        color: {p['text']};
    }}
    QPushButton#ToolPillActive {{
        background-color: {p['accent_soft']};
        color: {p['accent_fg']};
        border: none;
        border-radius: 7px;
        padding: 4px 10px;
        font-size: 12px;
        font-weight: 600;
    }}
    QFrame#ProxyAddrGroup {{
        background-color: {p['seg_track']};
        border: none;
        border-radius: 9px;
    }}
    QPushButton#ProxyAddrPill {{
        background-color: transparent;
        color: {p['text']};
        border: none;
        border-radius: 7px;
        padding: 4px 8px;
        font-family: {mono};
        font-size: 11.5px;
        font-weight: 600;
    }}
    QPushButton#ProxyAddrPill:hover {{
        background-color: {p['ghost_hover']};
        color: {p['accent_fg']};
    }}
    QPushButton#ModelPillBtn {{
        background-color: {p['seg_track']};
        color: {p['text']};
        border: none;
        border-radius: 8px;
        padding: 5px 11px;
        font-size: 12px;
        font-weight: 600;
    }}
    QPushButton#ModelPillBtn:hover {{
        background-color: {p['accent_soft']};
        color: {p['accent_fg']};
    }}

    /* ===== Clean Inputs, ComboBoxes & CheckBoxes ===== */
    QLineEdit {{
        background-color: {p['input_bg']};
        color: {p['text']};
        border: 1px solid {p['input_border']};
        border-radius: 8px;
        padding: 6px 10px;
        font-size: 12.5px;
    }}
    QLineEdit:focus {{
        border: 1.5px solid {p['accent']};
    }}
    QLineEdit#InlinePortInput {{
        background-color: {p['card']};
        color: {p['text']};
        border: 1px solid {p['card_border']};
        border-radius: 6px;
        padding: 2px 6px;
        font-family: {mono};
        font-size: 12px;
        font-weight: 600;
    }}
    QLineEdit#InlinePortInput:focus {{
        border: 1.5px solid {p['accent']};
    }}
    QLineEdit#SearchInput {{
        background-color: {p['card']};
        color: {p['text']};
        border: 1px solid {p['card_border']};
        border-radius: 8px;
        padding: 4px 10px;
        font-size: 12.5px;
    }}
    QLineEdit#SearchInput:focus {{
        border: 1.5px solid {p['accent']};
    }}
    QSpinBox {{
        background-color: {p['input_bg']};
        color: {p['text']};
        border: 1px solid {p['input_border']};
        border-radius: 8px;
        padding: 5px 10px;
        font-size: 12.5px;
        min-height: 22px;
        min-width: 58px;
    }}
    QSpinBox:focus {{
        border: 1.5px solid {p['accent']};
    }}
    QSpinBox::up-button, QSpinBox::down-button {{
        subcontrol-origin: border;
        width: 20px;
        border: none;
        background: transparent;
    }}
    QSpinBox::up-button:hover, QSpinBox::down-button:hover {{
        background-color: {p['ghost_hover']};
        border-radius: 4px;
    }}
    QComboBox {{
        background-color: {p['card']};
        color: {p['text']};
        border: 1px solid {p['card_border']};
        border-radius: 8px;
        padding: 5px 26px 5px 10px;
        font-size: 12.5px;
    }}
    QComboBox:hover {{
        border-color: {p['card_border_hover']};
        background-color: {p['card_hover']};
    }}
    QComboBox::drop-down {{
        subcontrol-origin: padding;
        subcontrol-position: center right;
        width: 22px;
        border: none;
    }}
    QComboBox::down-arrow {{
        image: {chev_url};
        width: 12px;
        height: 12px;
        margin-right: 4px;
    }}
    QComboBox QAbstractItemView {{
        background-color: {p['popup_bg']};
        color: {p['text']};
        border: 1px solid {p['card_border_hover']};
        border-radius: 10px;
        selection-background-color: {p['accent']};
        selection-color: #FFFFFF;
        padding: 4px;
        outline: none;
    }}
    QCheckBox {{
        background: transparent;
        color: {p['text']};
        spacing: 8px;
        font-size: 12.5px;
    }}
    QCheckBox::indicator {{
        width: 17px;
        height: 17px;
        border-radius: 5px;
        border: 1.5px solid {p['card_border_hover']};
        background-color: {p['input_bg']};
    }}
    QCheckBox::indicator:hover {{
        border-color: {p['accent']};
    }}
    QCheckBox::indicator:checked {{
        background-color: {p['accent']};
        border: 1.5px solid {p['accent']};
        image: {check_url};
    }}

    /* ===== ScrollArea & Menus ===== */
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
        border: 1px solid {p['card_border_hover']};
        border-radius: 10px;
        padding: 5px;
    }}
    QMenu::item {{
        padding: 7px 16px;
        border-radius: 6px;
        font-size: 12.5px;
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

    /* ===== Proxyman / ProxyPin-Grade Traffic Table, Domain Rail & WS Frame Dissector ===== */
    QListWidget#DomainList {{
        background-color: {p['card']};
        color: {p['text']};
        border: 1px solid {p['card_border']};
        border-radius: 12px;
        padding: 5px;
        font-size: 12px;
        outline: none;
    }}
    QListWidget#DomainList::item {{
        border-radius: 7px;
        padding: 6px 8px;
        margin-bottom: 2px;
        color: {p['text_sec']};
    }}
    QListWidget#DomainList::item:hover {{
        background-color: {p['ghost_hover']};
        color: {p['text']};
    }}
    QListWidget#DomainList::item:selected {{
        background-color: {p['accent_soft']};
        color: {p['accent_fg']};
        font-weight: 600;
    }}
    QTableWidget#TrafficTable, QTableWidget#WSFramesTable {{
        background-color: {p['card']};
        color: {p['text']};
        border: 1px solid {p['card_border']};
        border-radius: 12px;
        gridline-color: transparent;
        selection-background-color: {p['accent_soft']};
        selection-color: {p['text']};
        font-size: 12px;
        outline: none;
    }}
    QTableWidget#WSFramesTable {{
        border-radius: 9px;
    }}
    QTableWidget#TrafficTable::item, QTableWidget#WSFramesTable::item {{
        padding: 4px 8px;
        border-bottom: 1px solid {p['divider']};
    }}
    QTableWidget#TrafficTable::item:selected, QTableWidget#WSFramesTable::item:selected {{
        background-color: {p['accent_soft']};
    }}
    QHeaderView::section {{
        background-color: {p['card']};
        color: {p['text_ter']};
        border: none;
        border-bottom: 1px solid {p['divider']};
        padding: 7px 8px;
        font-size: 11px;
        font-weight: 600;
    }}
    QTabWidget#TrafficTabs::pane {{
        border: none;
        border-top: 1px solid {p['divider']};
        background-color: transparent;
    }}
    QTabWidget#TrafficTabs QTabBar::tab {{
        background-color: transparent;
        color: {p['text_sec']};
        border: none;
        border-radius: 7px;
        padding: 5px 12px;
        margin-right: 4px;
        margin-bottom: 4px;
        font-size: 12px;
        font-weight: 500;
    }}
    QTabWidget#TrafficTabs QTabBar::tab:selected {{
        background-color: {p['accent_soft']};
        color: {p['accent_fg']};
        font-weight: 600;
    }}
    QTabWidget#TrafficTabs QTabBar::tab:hover {{
        color: {p['text']};
    }}
    QPlainTextEdit, QTextEdit {{
        background-color: {p['input_bg']};
        color: {p['text']};
        selection-background-color: {p['accent']};
        selection-color: #FFFFFF;
    }}
    QPlainTextEdit#TrafficCodeView {{
        background-color: transparent;
        color: {p['text']};
        border: none;
        font-family: {mono};
        font-size: 11.5px;
        padding: 8px 6px;
    }}
    QPlainTextEdit#TrafficEditor, QPlainTextEdit#TrafficBodyView {{
        background-color: {p['input_bg']};
        color: {p['text']};
        border: 1px solid {p['input_border']};
        border-radius: 9px;
        font-family: {mono};
        font-size: 11.5px;
        padding: 8px;
    }}

    /* ===== Cursor / Raycast-Grade AI Reverse Engineering Drawer ===== */
    QFrame#AIWorkbenchPanel {{
        background-color: {p['sidebar_bg']};
        border: none;
        border-left: 1px solid {p['sidebar_border']};
    }}
    QFrame#AIWelcomeCard {{
        background-color: {p['card']};
        border: 1px solid {p['card_border']};
        border-radius: 13px;
    }}
    QFrame#AIUserBubble, QFrame#AIUserCard {{
        background-color: {p['accent_soft']};
        border: none;
        border-radius: 12px;
    }}
    QFrame#AIAssistantBubble, QFrame#AIAssistantCard {{
        background-color: {p['card']};
        border: 1px solid {p['card_border']};
        border-radius: 12px;
    }}
    QFrame#AIToolCard {{
        background-color: {p['card']};
        border: 1px solid {p['card_border']};
        border-radius: 9px;
    }}
    QPushButton#AIToolToggleBtn {{
        background-color: transparent;
        color: {p['text_sec']};
        border: none;
        padding: 5px 8px;
        text-align: left;
        font-size: 12px;
        font-weight: 500;
    }}
    QPushButton#AIToolToggleBtn:hover {{
        color: {p['text']};
        background-color: {p['ghost_hover']};
        border-radius: 7px;
    }}
    QFrame#AIThinkingCard {{
        background-color: {p['input_bg']};
        border-left: 2.5px solid {p['accent']};
        border-top: 1px solid {p['divider']};
        border-right: 1px solid {p['divider']};
        border-bottom: 1px solid {p['divider']};
        border-radius: 8px;
    }}
    QPushButton#AIThinkingToggle {{
        background-color: transparent;
        color: {p['text_sec']};
        border: none;
        padding: 4px 8px;
        text-align: left;
        font-size: 11.5px;
        font-weight: 600;
    }}
    QPushButton#AIThinkingToggle:hover {{
        color: {p['accent_fg']};
    }}
    QTextBrowser#AIMarkdownView {{
        background-color: transparent;
        color: {p['text']};
        border: none;
        padding: 0px;
        selection-background-color: {p['accent']};
        selection-color: #FFFFFF;
    }}
    QPushButton#ComposerModelBtn, QPushButton#ComposerEffortBtn {{
        background-color: {p['seg_track']};
        color: {p['text_sec']};
        border: 1px solid {p['divider']};
        border-radius: 7px;
        padding: 4px 9px;
        font-size: 11.5px;
        font-weight: 500;
    }}
    QPushButton#ComposerModelBtn:hover, QPushButton#ComposerEffortBtn:hover {{
        background-color: {p['ghost_hover']};
        color: {p['text']};
        border-color: {p['card_border_hover']};
    }}
    QPushButton#ComposerEffortActiveBtn {{
        background-color: {p['accent_soft']};
        color: {p['accent_fg']};
        border: 1px solid transparent;
        border-radius: 7px;
        padding: 4px 9px;
        font-size: 11.5px;
        font-weight: 600;
    }}
    QPushButton#ComposerEffortActiveBtn:hover {{
        background-color: {p['accent']};
        color: #FFFFFF;
    }}
    QFrame#AIShotCard {{
        background-color: {p['card']};
        border: 1px solid {p['card_border']};
        border-radius: 12px;
    }}
    QFrame#AIEvidenceCard {{
        background-color: {p['card']};
        border-left: 3px solid {p['accent']};
        border-top: 1px solid {p['card_border']};
        border-right: 1px solid {p['card_border']};
        border-bottom: 1px solid {p['card_border']};
        border-radius: 8px;
    }}
    QPushButton#ShotThumbBtn {{
        background-color: {p['seg_track']};
        border: 1px solid {p['card_border']};
        border-radius: 8px;
        padding: 4px;
    }}
    QPushButton#ShotThumbBtn:hover {{
        border-color: {p['accent']};
    }}
    QLabel#AIMonoText {{
        background-color: {p['input_bg']};
        color: {p['text']};
        border: 1px solid {p['divider']};
        border-radius: 8px;
        padding: 6px 8px;
        font-family: {mono};
        font-size: 11px;
    }}
    QFrame#AIVerifyPassCard {{
        background-color: {p['and_pill_bg']};
        border: 1px solid {p['and_pill_fg']};
        border-radius: 11px;
    }}
    QFrame#AIVerifyFailCard {{
        background-color: {p['danger_bg']};
        border: 1px solid {p['danger_border']};
        border-radius: 11px;
    }}
    QFrame#AICheckpointCard {{
        background-color: {p['warn_bg']};
        border: 1px solid {p['warn_fg']};
        border-radius: 12px;
    }}
    QFrame#AIErrorCard {{
        background-color: {p['danger_bg']};
        border: 1px solid {p['danger_border']};
        border-radius: 10px;
    }}
    QFrame#AIComposerCard, QFrame#AIComposer {{
        background-color: {p['card']};
        border: 1px solid {p['card_border_hover']};
        border-radius: 13px;
    }}
    QPlainTextEdit#AIComposerInput, QPlainTextEdit#AIComposerEdit {{
        background-color: transparent;
        color: {p['text']};
        border: none;
        padding: 4px 2px;
        font-size: 12.5px;
    }}
    QPlainTextEdit#AICodeBlock {{
        background-color: {p['input_bg']};
        color: {p['text']};
        border: 1px solid {p['divider']};
        border-radius: 8px;
        padding: 7px 9px;
        font-family: {mono};
        font-size: 11.5px;
    }}
    QPushButton#AIQuickChip, QPushButton#QuickChipBtn {{
        background-color: {p['card']};
        color: {p['text_sec']};
        border: 1px solid {p['card_border']};
        border-radius: 11px;
        padding: 4px 10px;
        font-size: 11.5px;
        font-weight: 500;
    }}
    QPushButton#AIQuickChip:hover, QPushButton#QuickChipBtn:hover {{
        background-color: {p['accent_soft']};
        color: {p['accent_fg']};
        border-color: transparent;
    }}
    QPushButton#AIComposerSendBtn {{
        background-color: {p['accent']};
        color: #FFFFFF;
        border: none;
        border-radius: 8px;
        padding: 5px 12px;
        font-size: 12px;
        font-weight: 600;
    }}
    QPushButton#AIComposerSendBtn:hover {{
        background-color: {p['accent_hover']};
    }}
    QPushButton#AIComposerSendBtn:disabled {{
        background-color: {p['seg_track']};
        color: {p['text_ter']};
    }}
    QListWidget#ProviderList {{
        background-color: {p['sidebar_bg']};
        color: {p['text']};
        border: 1px solid {p['card_border']};
        border-radius: 11px;
        padding: 5px;
        outline: none;
    }}
    QListWidget#ProviderList::item {{
        border-radius: 8px;
        padding: 2px;
        margin-bottom: 3px;
    }}
    QListWidget#ProviderList::item:hover {{
        background-color: {p['sidebar_hover']};
    }}
    QListWidget#ProviderList::item:selected {{
        background-color: {p['sidebar_active']};
        color: {p['text']};
    }}
    QSplitter::handle {{
        background-color: transparent;
        height: 6px;
        width: 4px;
    }}
    """
