#!/usr/bin/env python3
"""OpenCode / Claude Code / Codex / Antigravity-Grade AI Reverse Engineering Workbench UI.

Features:
- Real-time SSE token & thinking streaming (zero robotic "1/18 step" counter)
- Collapsible `💭 思考过程` (Thinking / Reasoning) accordion block with live elapsed timer
- Rich zero-dep GFM Markdown -> Apple HIG HTML rendering (tables, fenced code blocks, lists, inline code)
- Compact single-line expandable tool-call pills (`▸ 读取抓包列表 · ✓ 匹配 41 条`)
- Bottom Composer Control Bar with 1-click Model Picker (`✦ 模型 ▾` + live `/v1/models` fetch)
  and Thinking Effort Picker (`🧠 思考: 关闭 / 低 / 中 / 高 / 超高 ▾`)
- Supports PySide6, PyQt6, and PyQt5 seamlessly in Light & Dark system appearances.
"""

import datetime
import html as _html
import json
import os
import platform
import re
import shutil
import subprocess
import threading
import time
import webbrowser

import re_agent
import ui_theme


def _import_qt():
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


def _exec_dialog(dlg):
    return dlg.exec() if hasattr(dlg, "exec") else dlg.exec_()


def _exec_menu(menu, pos):
    return menu.exec(pos) if hasattr(menu, "exec") else menu.exec_(pos)


def _open_in_file_manager(path):
    if not path or not os.path.exists(path):
        return
    sys_name = platform.system()
    try:
        if sys_name == "Darwin":
            subprocess.Popen(["open", "-R", path])
        elif sys_name == "Windows":
            subprocess.Popen(["explorer", "/select,", os.path.normpath(path)])
        else:
            subprocess.Popen(["xdg-open", os.path.dirname(os.path.abspath(path))])
    except Exception:
        pass


TOOL_LABELS = {
    "device_observe": ("eye", "观察真机画面"),
    "device_act": ("smartphone", "执行设备操作"),
    "traffic_start": ("activity", "启动抓包代理"),
    "traffic_inspect": ("search", "读取抓包列表"),
    "traffic_diff": ("diff", "差分定位动态字段"),
    "load_skill": ("package", "加载逆向 Skill"),
    "frida_probe": ("zap", "运行 Frida 探针"),
    "run_python_verify": ("check", "1:1 Python 校验"),
    "ask_human_checkpoint": ("shield", "请求人工配合"),
    "record_evidence": ("info", "记录证据链"),
}

PROTOCOL_SHORT_TAG = {
    "openai_compat": "OpenAI",
    "openai_responses": "GPT",
    "anthropic": "Claude",
    "gemini": "Gemini",
    "cli_claude": "Claude CLI",
    "cli_codex": "Codex CLI",
    "cli_opencode": "OpenCode",
}

QUICK_TASKS = [
    (
        "eye",
        "看屏操机",
        "先调用 device_observe 截取当前手机屏幕，告诉我当前页面有什么元素，并等待我下一步操作指令。",
        "观察当前设备实时画面并回报页面状态",
    ),
    (
        "activity",
        "抓包锁签名",
        "帮我定位目标请求里的动态签名与指纹头：检索当前抓包并用 traffic_diff 对比同接口多条请求，区分固定设备指纹与动态签名字段并记入证据链。",
        "MuProxy 抓包检索 + 多包差分拆解固定/动态请求头",
    ),
    (
        "sparkles",
        "全闭环逆向",
        "对当前授权测试 App 执行全闭环逆向：1) 先看屏确认界面；2) 按需加载对应逆向 Skill 避坑；3) 通过抓包差分和 Frida 探针捕获目标字段明文入参；4) 写出独立 Python 还原脚本并用 run_python_verify 完成 1:1 校验。",
        "看屏 → 加载 Skill → 抓包/Frida 取证 → 1:1 Python 校验",
    ),
]


def build_ai_workbench_qss(_p):
    """Compatibility hook (unified macOS stylesheet is provided by ui_theme.build_master_stylesheet)."""
    return ""


# ---------------------------------------------------------------------------
# Zero-Dependency GFM Markdown -> Apple HIG Styled Qt HTML Renderer
# ---------------------------------------------------------------------------
_INLINE_CODE_RE = re.compile(r"`([^`\n]+)`")
_LINK_RE = re.compile(r"\[([^\]]+)\]\((https?://[^\s\)]+|file://[^\s\)]+)\)")
_BOLD_RE = re.compile(r"\*\*(.+?)\*\*")
_ITALIC_RE = re.compile(r"(?<![A-Za-z0-9_*])\*([^\*\n]+?)\*(?![A-Za-z0-9_*])")


def _render_inline_md(text, pal, mono_stack):
    """Safely escape HTML (preserving `<NSString *>`, `<think>`, etc.) and format inline Markdown spans."""
    code_Tokens = []

    def _stash_code(m):
        idx = len(code_Tokens)
        escaped = _html.escape(m.group(1))
        code_Tokens.append(
            f'<code style="background-color:{pal["code_inline_bg"]};color:{pal["code_inline_fg"]};'
            f'font-family:{mono_stack};font-size:11.5px;padding:1px 4px;border-radius:4px;">{escaped}</code>'
        )
        return f"\x00CODE{idx}\x00"

    raw = _INLINE_CODE_RE.sub(_stash_code, str(text or ""))
    esc = _html.escape(raw)
    esc = _LINK_RE.sub(
        lambda m: f'<a href="{m.group(2)}" style="color:{pal["accent"]};text-decoration:none;">{m.group(1)}</a>',
        esc,
    )
    esc = _BOLD_RE.sub(r"<b>\1</b>", esc)
    esc = _ITALIC_RE.sub(r"<i>\1</i>", esc)
    for idx, tok_html in enumerate(code_Tokens):
        esc = esc.replace(f"\x00CODE{idx}\x00", tok_html)
    return esc


def markdown_to_qt_html(md_text, is_dark=False):
    """Convert GitHub-Flavored Markdown (tables, fenced code blocks, headings, lists) to clean Qt Rich HTML."""
    _, clean_md = re_agent.split_think_tags(md_text or "")
    src = (clean_md or "").replace("\r\n", "\n")
    if is_dark:
        pal = {
            "fg": "#E6EAF2",
            "sec": "#A3ACBE",
            "accent": "#4DA3FF",
            "border": "#2D3342",
            "code_bg": "#141821",
            "code_hdr": "#1D2230",
            "code_fg": "#E2E8F4",
            "code_inline_bg": "#252B3B",
            "code_inline_fg": "#7DC1FF",
            "tbl_hdr": "#1F2534",
            "tbl_alt": "#181D28",
            "quote_bg": "#1B2230",
        }
    else:
        pal = {
            "fg": "#1B1F27",
            "sec": "#5A6275",
            "accent": "#0066CC",
            "border": "#DFE3EC",
            "code_bg": "#F4F6FA",
            "code_hdr": "#E9EDF5",
            "code_fg": "#1E2430",
            "code_inline_bg": "#EEF2F9",
            "code_inline_fg": "#0B5CAD",
            "tbl_hdr": "#F1F4F9",
            "tbl_alt": "#FAFBFD",
            "quote_bg": "#F2F6FC",
        }

    mono_stack = "'SF Mono', 'JetBrains Mono', 'Menlo', 'Consolas', monospace"
    ui_stack = "'PingFang SC', 'Helvetica Neue', 'Microsoft YaHei UI', sans-serif"

    lines = src.split("\n")
    n = len(lines)
    i = 0
    blocks = []

    while i < n:
        ln = lines[i]
        stripped = ln.strip()

        if not stripped:
            i += 1
            continue

        # 1. Fenced code block (supports live unclosed trailing fence while streaming!)
        if stripped.startswith("```"):
            lang = stripped[3:].strip().split()[0] if stripped[3:].strip() else "code"
            code_lines = []
            i += 1
            while i < n and not lines[i].strip().startswith("```"):
                code_lines.append(lines[i])
                i += 1
            if i < n and lines[i].strip().startswith("```"):
                i += 1
            code_esc = _html.escape("\n".join(code_lines))
            lang_badge = _html.escape(lang.upper())
            blocks.append(
                f'<table width="100%" cellspacing="0" cellpadding="0" '
                f'style="margin:6px 0;border:1px solid {pal["border"]};border-radius:7px;background-color:{pal["code_bg"]};">'
                f'<tr><td style="background-color:{pal["code_hdr"]};color:{pal["sec"]};font-family:{mono_stack};'
                f'font-size:10px;font-weight:600;padding:3px 9px;border-bottom:1px solid {pal["border"]};">{lang_badge}</td></tr>'
                f'<tr><td style="padding:7px 9px;font-family:{mono_stack};font-size:11.5px;color:{pal["code_fg"]};'
                f'white-space:pre-wrap;">{code_esc}</td></tr></table>'
            )
            continue

        # 2. Horizontal Rule
        if stripped in ("---", "***", "___"):
            blocks.append(f'<hr style="border:none;border-top:1px solid {pal["border"]};margin:8px 0;">')
            i += 1
            continue

        # 3. Headings (# .. ####)
        hm = re.match(r"^(#{1,4})\s+(.+)$", stripped)
        if hm:
            lvl = len(hm.group(1))
            sizes = {1: "15.5px", 2: "14px", 3: "13px", 4: "12.5px"}
            margins = {1: "8px 0 4px 0", 2: "8px 0 4px 0", 3: "6px 0 3px 0", 4: "5px 0 2px 0"}
            h_txt = _render_inline_md(hm.group(2), pal, mono_stack)
            blocks.append(
                f'<div style="font-size:{sizes[lvl]};font-weight:700;color:{pal["fg"]};margin:{margins[lvl]};">{h_txt}</div>'
            )
            i += 1
            continue

        # 4. GFM Pipe Table
        if "|" in stripped and i + 1 < n and re.match(r"^\s*\|?[\s:\-]+\|[\s:\-\|]+$", lines[i + 1]):
            def _split_row(r_str):
                s_row = r_str.strip()
                if s_row.startswith("|"):
                    s_row = s_row[1:]
                if s_row.endswith("|"):
                    s_row = s_row[:-1]
                return [c.strip() for c in s_row.split("|")]

            headers = _split_row(stripped)
            i += 2  # skip header + separator
            rows = []
            while i < n and "|" in lines[i] and lines[i].strip():
                rows.append(_split_row(lines[i]))
                i += 1
            th_cells = "".join(
                f'<th align="left" style="background-color:{pal["tbl_hdr"]};color:{pal["fg"]};font-weight:600;'
                f'padding:5px 8px;border:1px solid {pal["border"]};font-size:11.5px;">'
                f'{_render_inline_md(h, pal, mono_stack)}</th>'
                for h in headers
            )
            tr_html = [f"<tr>{th_cells}</tr>"]
            for r_idx, row in enumerate(rows):
                bg = pal["tbl_alt"] if r_idx % 2 == 1 else "transparent"
                padded = row + [""] * max(0, len(headers) - len(row))
                tds = "".join(
                    f'<td style="background-color:{bg};padding:4px 8px;border:1px solid {pal["border"]};font-size:11.5px;">'
                    f'{_render_inline_md(c, pal, mono_stack)}</td>'
                    for c in padded[: len(headers)]
                )
                tr_html.append(f"<tr>{tds}</tr>")
            blocks.append(
                f'<table width="100%" cellspacing="0" cellpadding="0" '
                f'style="margin:6px 0;border-collapse:collapse;border:1px solid {pal["border"]};">'
                + "".join(tr_html)
                + "</table>"
            )
            continue

        # 5. Blockquote (> ...)
        if stripped.startswith(">"):
            q_lines = []
            while i < n and lines[i].strip().startswith(">"):
                q_lines.append(re.sub(r"^>\s?", "", lines[i].strip()))
                i += 1
            q_html = "<br>".join(_render_inline_md(ql, pal, mono_stack) for ql in q_lines)
            blocks.append(
                f'<table width="100%" cellspacing="0" cellpadding="0" style="margin:5px 0;">'
                f'<tr><td width="3" style="background-color:{pal["accent"]};"></td>'
                f'<td style="background-color:{pal["quote_bg"]};color:{pal["sec"]};padding:5px 9px;font-size:12px;">'
                f'{q_html}</td></tr></table>'
            )
            continue

        # 6. Unordered / Ordered Lists
        if re.match(r"^(\s*[-*•]\s+|\s*\d+\.\s+)", ln):
            is_ordered = bool(re.match(r"^\s*\d+\.\s+", ln))
            tag = "ol" if is_ordered else "ul"
            li_items = []
            while i < n and re.match(r"^(\s*[-*•]\s+|\s*\d+\.\s+)", lines[i]):
                item_txt = re.sub(r"^(\s*[-*•]\s+|\s*\d+\.\s+)", "", lines[i])
                li_items.append(f'<li style="margin:2px 0;">{_render_inline_md(item_txt, pal, mono_stack)}</li>')
                i += 1
            blocks.append(
                f'<{tag} style="margin:4px 0 4px 18px;padding:0;color:{pal["fg"]};">{"".join(li_items)}</{tag}>'
            )
            continue

        # 7. Normal Paragraph
        p_lines = []
        while i < n:
            cur = lines[i]
            cur_s = cur.strip()
            if not cur_s:
                break
            if cur_s.startswith(("```", "#", ">")) or cur_s in ("---", "***", "___"):
                break
            if re.match(r"^(\s*[-*•]\s+|\s*\d+\.\s+)", cur):
                break
            if "|" in cur_s and i + 1 < n and re.match(r"^\s*\|?[\s:\-]+\|[\s:\-\|]+$", lines[i + 1]):
                break
            p_lines.append(_render_inline_md(cur_s, pal, mono_stack))
            i += 1
        blocks.append(f'<div style="margin:4px 0;line-height:1.5;">{"<br>".join(p_lines)}</div>')

    body_html = "".join(blocks)
    return (
        f'<div style="font-family:{ui_stack};font-size:12.5px;color:{pal["fg"]};line-height:1.5;">'
        f"{body_html}</div>"
    )


def _format_args_brief(args):
    if not isinstance(args, dict) or not args:
        return ""
    parts = []
    for k, v in list(args.items())[:4]:
        if k == "code":
            parts.append(f"code=({len(str(v))} chars)")
            continue
        s = str(v)
        if len(s) > 38:
            s = s[:35] + "…"
        parts.append(f"{k}={s}")
    return " · ".join(parts)


def _format_result_brief(name, res):
    if not isinstance(res, dict):
        return str(res)[:140]
    if not res.get("ok"):
        return f"失败: {str(res.get('error') or '未知错误')[:80]}"
    if name == "device_observe":
        sc = res.get("screen") or {}
        lock_s = " · 锁屏" if res.get("screen_locked") else ""
        return f"{res.get('frontmost') or '桌面'} · {sc.get('width', '?')}×{sc.get('height', '?')}{lock_s}"
    if name == "device_act":
        return f"已执行 `{res.get('action')}`"
    if name == "traffic_start":
        return f"代理就绪 {res.get('proxy_hint') or ''}"
    if name == "traffic_inspect":
        return f"匹配 {res.get('matched_count', 0)} / {res.get('total_captured', 0)} 条"
    if name == "traffic_diff":
        return f"动态字段 {len(res.get('changing_fields') or [])} 项 · 固定 {res.get('static_field_count', 0)} 项"
    if name == "load_skill":
        return f"`{res.get('skill_name')}` 已加载"
    if name == "frida_probe":
        n_lines = len(res.get("console_output") or []) + len(res.get("messages") or [])
        return f"{res.get('preset')} · {n_lines} 行日志"
    if name == "run_python_verify":
        return "1:1 校验一致" if res.get("matched") else "输出不一致"
    if name == "ask_human_checkpoint":
        return f"已确认: {res.get('user_note') or '继续'}"
    if name == "record_evidence":
        return f"证据 #{res.get('evidence_count', 0)}"
    return "完成"


if QT_BINDING is not None:

    class _AgentEventBridge(QtCore.QObject):
        event_received = QtSignal(object)
        test_done = QtSignal(object)
        fetch_done = QtSignal(object)
        speed_done = QtSignal(object)
        composer_fetch_done = QtSignal(object)


    class _ComposerEdit(QtWidgets.QPlainTextEdit):
        """Claude Code / OpenCode style input: Enter sends, Shift+Enter inserts newline (⌘Enter also sends)."""

        submit_requested = QtSignal()

        def keyPressEvent(self, event):
            key_ret = _qt_enum(QtCore.Qt, "Key", "Key_Return")
            key_ent = _qt_enum(QtCore.Qt, "Key", "Key_Enter")
            mod_shift = _qt_enum(QtCore.Qt, "KeyboardModifier", "ShiftModifier")
            mods = event.modifiers()
            if event.key() in (key_ret, key_ent):
                if bool(mods & mod_shift):
                    super().keyPressEvent(event)
                    return
                self.submit_requested.emit()
                return
            super().keyPressEvent(event)


    class _AutoHeightMarkdownView(QtWidgets.QTextBrowser):
        """Borderless, auto-sizing Rich Markdown viewer that grows smoothly inside chat bubbles."""

        def __init__(self, is_dark=False, parent=None):
            super().__init__(parent)
            self.setObjectName("AIMarkdownView")
            self._is_dark = bool(is_dark)
            self._raw_md = ""
            self._dirty = False
            self.setReadOnly(True)
            self.setOpenExternalLinks(True)
            self.setFrameShape(_qt_enum(QtWidgets.QFrame, "Shape", "NoFrame"))
            sb_off = _qt_enum(QtCore.Qt, "ScrollBarPolicy", "ScrollBarAlwaysOff")
            self.setVerticalScrollBarPolicy(sb_off)
            self.setHorizontalScrollBarPolicy(sb_off)
            self.document().setDocumentMargin(2)

            self._coalesce_timer = QtCore.QTimer(self)
            self._coalesce_timer.setSingleShot(True)
            self._coalesce_timer.setInterval(40)
            self._coalesce_timer.timeout.connect(self._flush_render)

        def set_theme(self, is_dark):
            if self._is_dark != bool(is_dark):
                self._is_dark = bool(is_dark)
                self._flush_render()

        def set_markdown_live(self, md_text, immediate=False):
            self._raw_md = str(md_text or "")
            if immediate:
                self._coalesce_timer.stop()
                self._flush_render()
            elif not self._coalesce_timer.isActive():
                self._coalesce_timer.start()

        def _flush_render(self):
            html_str = markdown_to_qt_html(self._raw_md, is_dark=self._is_dark)
            self.setHtml(html_str)
            self._sync_height()

        def _sync_height(self):
            vw = self.viewport().width()
            if vw <= 20:
                vw = max(280, self.width() - 4)
            self.document().setTextWidth(float(vw))
            doc_h = self.document().size().height()
            self.setFixedHeight(max(24, int(doc_h) + 8))

        def resizeEvent(self, event):
            super().resizeEvent(event)
            self._sync_height()


    class _ThinkingBlockWidget(QtWidgets.QFrame):
        """Collapsible `💭 思考过程` accordion block modeled on Antigravity / Claude Code / OpenCode."""

        def __init__(self, parent=None):
            super().__init__(parent)
            self.setObjectName("AIThinkingCard")
            self._t0 = time.time()
            self._elapsed = 0.0
            self._finished_thinking = False
            self._user_toggled = False
            self._expanded = True
            self._text = ""

            lay = QtWidgets.QVBoxLayout(self)
            lay.setContentsMargins(6, 4, 8, 6)
            lay.setSpacing(3)

            self.btn_toggle = QtWidgets.QPushButton("▾  💭 思考中...")
            self.btn_toggle.setObjectName("AIThinkingToggle")
            self.btn_toggle.setCursor(_qt_enum(QtCore.Qt, "CursorShape", "PointingHandCursor"))
            self.btn_toggle.clicked.connect(self._on_user_toggle)
            lay.addWidget(self.btn_toggle)

            self.lbl_body = QtWidgets.QLabel("")
            self.lbl_body.setObjectName("SecLabel")
            self.lbl_body.setWordWrap(True)
            self.lbl_body.setTextFormat(_qt_enum(QtCore.Qt, "TextFormat", "PlainText"))
            self.lbl_body.setTextInteractionFlags(_qt_enum(QtCore.Qt, "TextInteractionFlag", "TextSelectableByMouse"))
            self.lbl_body.setContentsMargins(8, 0, 4, 2)
            lay.addWidget(self.lbl_body)

        def append_thinking(self, delta):
            if not delta:
                return
            if not self._text:
                self._t0 = time.time()
            self._text += str(delta)
            self._elapsed = max(0.1, time.time() - self._t0)
            # Cap live preview length so ultra-long reasoning stays snappy
            disp = self._text if len(self._text) <= 4500 else ("…\n" + self._text[-4500:])
            self.lbl_body.setText(disp.strip())
            self._refresh_header()

        def finish_thinking(self, auto_collapse=True):
            if not self._finished_thinking:
                self._elapsed = max(0.1, time.time() - self._t0)
                self._finished_thinking = True
            if auto_collapse and not self._user_toggled:
                self._expanded = False
                self.lbl_body.setVisible(False)
            self._refresh_header()

        def _on_user_toggle(self):
            self._user_toggled = True
            self._expanded = not self._expanded
            self.lbl_body.setVisible(self._expanded)
            self._refresh_header()

        def _refresh_header(self):
            arrow = "▾" if self._expanded else "▸"
            if self._finished_thinking:
                self.btn_toggle.setText(f"{arrow}  💭 已思考 {self._elapsed:.1f}s")
            else:
                self.btn_toggle.setText(f"{arrow}  💭 思考中... ({self._elapsed:.1f}s)")


    class _AssistantTurnCard(QtWidgets.QFrame):
        """Streaming assistant message card combining collapsible thinking + live GFM Markdown + copy action."""

        def __init__(self, model_name="", effort_label="", is_dark=False, on_copy=None, parent=None):
            super().__init__(parent)
            self.setObjectName("AIAssistantBubble")
            self._is_dark = bool(is_dark)
            self._on_copy = on_copy
            self._thinking_buf = ""
            self._text_buf = ""

            lay = QtWidgets.QVBoxLayout(self)
            lay.setContentsMargins(12, 9, 12, 10)
            lay.setSpacing(6)

            hdr = QtWidgets.QHBoxLayout()
            hdr.setSpacing(6)
            tag = model_name or "AI 逆向助手"
            if effort_label and effort_label != "关闭":
                tag = f"{tag}  ·  思考:{effort_label}"
            self.lbl_meta = QtWidgets.QLabel(f"✦ {tag}")
            self.lbl_meta.setObjectName("HintLabel")
            hdr.addWidget(self.lbl_meta, 1)

            self.btn_copy = QtWidgets.QPushButton("复制")
            self.btn_copy.setObjectName("SmallActionBtn")
            self.btn_copy.setCursor(_qt_enum(QtCore.Qt, "CursorShape", "PointingHandCursor"))
            self.btn_copy.setVisible(False)
            self.btn_copy.clicked.connect(self._copy_md)
            hdr.addWidget(self.btn_copy)
            lay.addLayout(hdr)

            self.thinking_widget = _ThinkingBlockWidget(self)
            self.thinking_widget.setVisible(False)
            lay.addWidget(self.thinking_widget)

            self.md_view = _AutoHeightMarkdownView(is_dark=self._is_dark, parent=self)
            self.md_view.setVisible(False)
            lay.addWidget(self.md_view)

        def set_theme(self, is_dark):
            self._is_dark = bool(is_dark)
            self.md_view.set_theme(self._is_dark)

        def append_thinking_delta(self, delta):
            if not delta:
                return
            self._thinking_buf += str(delta)
            if self.thinking_widget.isHidden():
                self.thinking_widget.setVisible(True)
            self.thinking_widget.append_thinking(delta)

        def append_text_delta(self, delta):
            if not delta:
                return
            if not self.thinking_widget.isHidden():
                self.thinking_widget.finish_thinking(auto_collapse=True)
            self._text_buf += str(delta)
            if self.md_view.isHidden():
                self.md_view.setVisible(True)
            self.md_view.set_markdown_live(self._text_buf, immediate=False)

        def finalize(self, final_text="", final_thinking=""):
            if final_thinking and not self._thinking_buf:
                self.thinking_widget.setVisible(True)
                self.thinking_widget.append_thinking(final_thinking)
            if not self.thinking_widget.isHidden():
                # Keep expanded only if there is no text body (e.g. pure tool-call planning step)
                has_body = bool((final_text or self._text_buf).strip())
                self.thinking_widget.finish_thinking(auto_collapse=has_body)
            txt = (final_text if final_text else self._text_buf).strip()
            self._text_buf = txt
            if txt:
                self.md_view.setVisible(True)
                self.md_view.set_markdown_live(txt, immediate=True)
                self.btn_copy.setVisible(True)

        def _copy_md(self):
            if self._on_copy:
                self._on_copy(self._text_buf, "已复制 AI 回复 (Markdown)")


    class _CollapsibleToolPill(QtWidgets.QFrame):
        """Compact single-line expandable tool execution pill (Antigravity / Claude Code / OpenCode style)."""

        def __init__(self, name, args, is_dark=False, parent=None):
            super().__init__(parent)
            self.setObjectName("AIToolCard")
            self._name = name
            self._args = args or {}
            self._result = None
            self._expanded = False
            self._zh = TOOL_LABELS.get(name, ("sliders", name))[1]
            self._ico_name = TOOL_LABELS.get(name, ("sliders", name))[0]

            lay = QtWidgets.QVBoxLayout(self)
            lay.setContentsMargins(6, 3, 8, 3)
            lay.setSpacing(4)

            top = QtWidgets.QHBoxLayout()
            top.setContentsMargins(0, 0, 0, 0)
            top.setSpacing(6)

            p = ui_theme.get_palette(bool(is_dark))
            self.btn_row = QtWidgets.QPushButton()
            self.btn_row.setObjectName("AIToolToggleBtn")
            self.btn_row.setCursor(_qt_enum(QtCore.Qt, "CursorShape", "PointingHandCursor"))
            ico = ui_theme.make_vector_icon(self._ico_name, p["accent_fg"], 13)
            if ico is not None:
                self.btn_row.setIcon(ico)
                self.btn_row.setIconSize(QtCore.QSize(13, 13))
            self.btn_row.clicked.connect(self._toggle)
            top.addWidget(self.btn_row, 1)

            self.lbl_state = QtWidgets.QLabel("执行中…")
            self.lbl_state.setObjectName("HintLabel")
            top.addWidget(self.lbl_state)
            lay.addLayout(top)

            self.detail_box = QtWidgets.QLabel("")
            self.detail_box.setObjectName("AIMonoText")
            self.detail_box.setWordWrap(True)
            self.detail_box.setTextFormat(_qt_enum(QtCore.Qt, "TextFormat", "PlainText"))
            self.detail_box.setTextInteractionFlags(_qt_enum(QtCore.Qt, "TextInteractionFlag", "TextSelectableByMouse"))
            self.detail_box.setVisible(False)
            lay.addWidget(self.detail_box)

            self._refresh_text()

        def update_result(self, result):
            self._result = result
            ok = isinstance(result, dict) and result.get("ok") is not False
            summary = _format_result_brief(self._name, result)
            self.lbl_state.setText(f"✓ {summary}" if ok else f"✕ {summary}")
            self.lbl_state.setObjectName("OnlineLabel" if ok else "WarnLabel")
            self.lbl_state.style().unpolish(self.lbl_state)
            self.lbl_state.style().polish(self.lbl_state)
            self._refresh_text()

        def _toggle(self):
            self._expanded = not self._expanded
            self.detail_box.setVisible(self._expanded)
            self._refresh_text()

        def _refresh_text(self):
            arrow = "▾" if self._expanded else "▸"
            brief = _format_args_brief(self._args)
            title = f"{arrow}  {self._zh}" + (f"  ({brief})" if brief else "")
            self.btn_row.setText(title)
            if self._expanded:
                args_s = json.dumps(self._args, ensure_ascii=False, indent=2)[:800]
                res_s = json.dumps(self._result, ensure_ascii=False, indent=2)[:1400] if self._result is not None else "等待工具返回..."
                self.detail_box.setText(f"[参数 {self._name}]\n{args_s}\n\n[返回摘要]\n{res_s}")


    class ScreenshotPreviewDialog(QtWidgets.QDialog):
        """Full-resolution preview dialog for device screenshots captured by the Agent."""

        def __init__(self, path, frontmost="", screen=None, parent=None):
            super().__init__(parent)
            self._path = path
            self.setWindowTitle("真机观察画面预览")
            self.resize(440, 680)

            lay = QtWidgets.QVBoxLayout(self)
            lay.setContentsMargins(16, 14, 16, 14)
            lay.setSpacing(10)

            meta_txt = f"前台 App：{frontmost or '未知'}"
            if isinstance(screen, dict) and screen.get("width"):
                meta_txt += f"  ·  逻辑分辨率：{screen.get('width')} × {screen.get('height')}"
            lbl_meta = QtWidgets.QLabel(meta_txt)
            lbl_meta.setObjectName("SecLabel")
            lbl_meta.setWordWrap(True)
            lay.addWidget(lbl_meta)

            lbl_img = QtWidgets.QLabel()
            lbl_img.setAlignment(_qt_enum(QtCore.Qt, "AlignmentFlag", "AlignCenter"))
            if path and os.path.isfile(path):
                pix = QtGui.QPixmap(path)
                if not pix.isNull():
                    pix = pix.scaled(
                        390,
                        560,
                        _qt_enum(QtCore.Qt, "AspectRatioMode", "KeepAspectRatio"),
                        _qt_enum(QtCore.Qt, "TransformationMode", "SmoothTransformation"),
                    )
                    lbl_img.setPixmap(pix)
                else:
                    lbl_img.setText("无法解码该截图文件")
            else:
                lbl_img.setText("截图文件不存在")
            lay.addWidget(lbl_img, 1)

            row = QtWidgets.QHBoxLayout()
            btn_reveal = QtWidgets.QPushButton("定位原图文件")
            btn_reveal.clicked.connect(lambda: _open_in_file_manager(self._path))
            row.addWidget(btn_reveal)
            row.addStretch(1)
            btn_close = QtWidgets.QPushButton("关闭")
            btn_close.setObjectName("PrimaryBtn")
            btn_close.clicked.connect(self.accept)
            row.addWidget(btn_close)
            lay.addLayout(row)


    class AIModelConfigDialog(QtWidgets.QDialog):
        """CC-Switch inspired Apple HIG Multi-Provider Manager (Profiles + Auto Model Fetch + Effort + Speedtest)."""

        def __init__(self, parent=None, initial_cfg=None, config_path=None):
            super().__init__(parent)
            self._config_path = config_path
            self._store = re_agent.load_ai_store(path=config_path)
            self._selected_id = self._store["active_id"]
            if isinstance(initial_cfg, dict) and initial_cfg.get("id"):
                if any(p["id"] == initial_cfg["id"] for p in self._store["providers"]):
                    self._selected_id = initial_cfg["id"]
            self._loading_form = False
            self._current_api_key_url = ""
            self._fetched_models_cache = []
            self.saved_config = None

            self._bridge = _AgentEventBridge(self)
            self._bridge.test_done.connect(self._on_test_done)
            self._bridge.fetch_done.connect(self._on_fetch_done)
            self._bridge.speed_done.connect(self._on_speed_done)

            self.setWindowTitle("AI 供应商与多模型管理")
            self.resize(840, 585)
            self.setMinimumSize(760, 515)

            win_dark = getattr(parent.window(), "_is_dark", False) if parent is not None else False
            self._is_dark = bool(win_dark)
            pal = ui_theme.get_palette(self._is_dark)
            hand = _qt_enum(QtCore.Qt, "CursorShape", "PointingHandCursor")

            root = QtWidgets.QVBoxLayout(self)
            root.setContentsMargins(22, 20, 22, 18)
            root.setSpacing(14)

            hdr = QtWidgets.QHBoxLayout()
            hdr.setSpacing(10)
            lbl_title = QtWidgets.QLabel("AI 供应商与多模型管理")
            lbl_title.setObjectName("PageTitle")
            hdr.addWidget(lbl_title)
            lbl_tag = QtWidgets.QLabel("自动同步 CC-Switch / Claude / Codex / OpenCode")
            lbl_tag.setObjectName("IosBadge")
            hdr.addWidget(lbl_tag)
            hdr.addStretch(1)
            self.btn_sync_cc = QtWidgets.QPushButton("同步 CC-Switch")
            self.btn_sync_cc.setObjectName("GhostBtn")
            self.btn_sync_cc.setIcon(ui_theme.make_vector_icon("refresh", pal["icon_fg"], 14))
            self.btn_sync_cc.setIconSize(QtCore.QSize(14, 14))
            self.btn_sync_cc.setCursor(hand)
            self.btn_sync_cc.clicked.connect(self._on_resync_ccswitch)
            hdr.addWidget(self.btn_sync_cc)
            root.addLayout(hdr)

            body = QtWidgets.QHBoxLayout()
            body.setSpacing(14)

            # ---- Left Sidebar: Saved Provider Profiles ----
            left_card = QtWidgets.QFrame()
            left_card.setObjectName("Card")
            left_card.setFixedWidth(278)
            ll = QtWidgets.QVBoxLayout(left_card)
            ll.setContentsMargins(12, 12, 12, 12)
            ll.setSpacing(10)

            lhdr = QtWidgets.QHBoxLayout()
            lbl_l = QtWidgets.QLabel("已配渠道")
            lbl_l.setObjectName("CardTitle")
            self.lbl_count = QtWidgets.QLabel("")
            self.lbl_count.setObjectName("HintLabel")
            lhdr.addWidget(lbl_l)
            lhdr.addStretch(1)
            lhdr.addWidget(self.lbl_count)
            ll.addLayout(lhdr)

            self.list_providers = QtWidgets.QListWidget()
            self.list_providers.setObjectName("ProviderList")
            self.list_providers.setHorizontalScrollBarPolicy(
                _qt_enum(QtCore.Qt, "ScrollBarPolicy", "ScrollBarAlwaysOff")
            )
            self.list_providers.currentRowChanged.connect(self._on_row_selected)
            ll.addWidget(self.list_providers, 1)

            lbtns = QtWidgets.QHBoxLayout()
            lbtns.setSpacing(6)
            self.btn_add_prov = QtWidgets.QPushButton("新增预设 ▾")
            self.btn_add_prov.setObjectName("PrimaryBtn")
            self.btn_add_prov.setIcon(ui_theme.make_vector_icon("plus", "#FFFFFF", 14))
            self.btn_add_prov.setIconSize(QtCore.QSize(14, 14))
            self.btn_add_prov.setCursor(hand)
            self.btn_add_prov.clicked.connect(self._open_add_preset_menu)
            self.btn_dup_prov = QtWidgets.QPushButton("复制")
            self.btn_dup_prov.setObjectName("GhostBtn")
            self.btn_dup_prov.setCursor(hand)
            self.btn_dup_prov.clicked.connect(self._on_duplicate)
            self.btn_del_prov = QtWidgets.QPushButton("删除")
            self.btn_del_prov.setObjectName("GhostDangerBtn")
            self.btn_del_prov.setCursor(hand)
            self.btn_del_prov.clicked.connect(self._on_delete)
            lbtns.addWidget(self.btn_add_prov, 1)
            lbtns.addWidget(self.btn_dup_prov)
            lbtns.addWidget(self.btn_del_prov)
            ll.addLayout(lbtns)
            body.addWidget(left_card)

            # ---- Right Detail Panel ----
            right_col = QtWidgets.QVBoxLayout()
            right_col.setSpacing(10)

            st_row = QtWidgets.QHBoxLayout()
            st_row.setSpacing(8)
            self.lbl_active_badge = QtWidgets.QLabel("● 当前启用")
            self.lbl_active_badge.setObjectName("EnvOkBadge")
            st_row.addWidget(self.lbl_active_badge)

            self.btn_activate_now = QtWidgets.QPushButton("设为当前启用")
            self.btn_activate_now.setObjectName("GhostBtn")
            self.btn_activate_now.setCursor(hand)
            self.btn_activate_now.clicked.connect(self._on_activate_selected)
            st_row.addWidget(self.btn_activate_now)
            st_row.addStretch(1)

            self.btn_get_key = QtWidgets.QPushButton("获取 API Key ↗")
            self.btn_get_key.setObjectName("GhostBtn")
            self.btn_get_key.setCursor(hand)
            self.btn_get_key.clicked.connect(self._open_api_key_url)
            st_row.addWidget(self.btn_get_key)
            right_col.addLayout(st_row)

            self.form_card = QtWidgets.QFrame()
            self.form_card.setObjectName("Card")
            fl = QtWidgets.QVBoxLayout(self.form_card)
            fl.setContentsMargins(16, 14, 16, 14)
            fl.setSpacing(10)

            def _make_row(label_text, widgets):
                r = QtWidgets.QHBoxLayout()
                r.setSpacing(10)
                lb = QtWidgets.QLabel(label_text)
                lb.setObjectName("SecLabel")
                lb.setFixedWidth(72)
                r.addWidget(lb)
                for w, stretch in widgets:
                    r.addWidget(w, stretch)
                fl.addLayout(r)
                return r

            self.edit_name = QtWidgets.QLineEdit()
            self.edit_name.setMinimumHeight(34)
            self.edit_name.setPlaceholderText("例如：Claude 官方 / 我的 NewAPI 中转")
            _make_row("配置名称", [(self.edit_name, 1)])

            self.combo_protocol = QtWidgets.QComboBox()
            self.combo_protocol.setMinimumHeight(34)
            for pid, plabel in re_agent.PROTOCOL_OPTIONS:
                self.combo_protocol.addItem(plabel, pid)
            self.combo_protocol.currentIndexChanged.connect(self._on_protocol_changed)
            _make_row("接口协议", [(self.combo_protocol, 1)])

            self.api_group = QtWidgets.QWidget()
            self.api_group.setObjectName("TransparentBox")
            agl = QtWidgets.QVBoxLayout(self.api_group)
            agl.setContentsMargins(0, 0, 0, 0)
            agl.setSpacing(10)

            def _make_api_row(label_text, widgets):
                r = QtWidgets.QHBoxLayout()
                r.setSpacing(10)
                lb = QtWidgets.QLabel(label_text)
                lb.setObjectName("SecLabel")
                lb.setFixedWidth(72)
                r.addWidget(lb)
                for w, stretch in widgets:
                    r.addWidget(w, stretch)
                agl.addLayout(r)

            self.edit_base_url = QtWidgets.QLineEdit()
            self.edit_base_url.setMinimumHeight(34)
            self.edit_base_url.setPlaceholderText("https://api.anthropic.com 或 https://api.openai.com/v1")
            self.btn_speed = QtWidgets.QPushButton("测速")
            self.btn_speed.setObjectName("GhostBtn")
            self.btn_speed.setIcon(ui_theme.make_vector_icon("zap", pal["icon_fg"], 14))
            self.btn_speed.setIconSize(QtCore.QSize(14, 14))
            self.btn_speed.setMinimumHeight(34)
            self.btn_speed.setCursor(hand)
            self.btn_speed.clicked.connect(self._on_speedtest)
            _make_api_row("接口地址", [(self.edit_base_url, 1), (self.btn_speed, 0)])

            self.edit_api_key = QtWidgets.QLineEdit()
            self.edit_api_key.setMinimumHeight(34)
            self.edit_api_key.setPlaceholderText("sk-... (本地 Ollama 可留空)")
            self._echo_pwd = _qt_enum(QtWidgets.QLineEdit, "EchoMode", "Password")
            self._echo_norm = _qt_enum(QtWidgets.QLineEdit, "EchoMode", "Normal")
            self.edit_api_key.setEchoMode(self._echo_pwd)
            self.btn_show_key = QtWidgets.QPushButton("显示")
            self.btn_show_key.setObjectName("GhostBtn")
            self.btn_show_key.setMinimumHeight(34)
            self.btn_show_key.setCheckable(True)
            self.btn_show_key.setCursor(hand)
            self.btn_show_key.toggled.connect(self._toggle_key_visibility)
            _make_api_row("API Key", [(self.edit_api_key, 1), (self.btn_show_key, 0)])

            self.edit_headers = QtWidgets.QLineEdit()
            self.edit_headers.setMinimumHeight(32)
            self.edit_headers.setPlaceholderText('可选自定义请求头 JSON，如 {"HTTP-Referer":"https://muscrcpy.local"}')
            _make_api_row("自定义头", [(self.edit_headers, 1)])
            fl.addWidget(self.api_group)

            # Shared Model + Thinking Effort rows (works for BOTH HTTP API & Local CLI!)
            self.combo_model = QtWidgets.QComboBox()
            self.combo_model.setEditable(True)
            self.combo_model.setMinimumHeight(34)
            if self.combo_model.lineEdit():
                self.combo_model.lineEdit().setPlaceholderText("选择或输入模型 ID（如 claude-opus-4-8 / gpt-5.4）")
            self.btn_fetch_models = QtWidgets.QPushButton("获取模型")
            self.btn_fetch_models.setObjectName("GhostBtn")
            self.btn_fetch_models.setIcon(ui_theme.make_vector_icon("refresh", pal["icon_fg"], 14))
            self.btn_fetch_models.setIconSize(QtCore.QSize(14, 14))
            self.btn_fetch_models.setMinimumHeight(34)
            self.btn_fetch_models.setCursor(hand)
            self.btn_fetch_models.clicked.connect(self._on_fetch_models)
            _make_row("默认模型", [(self.combo_model, 1), (self.btn_fetch_models, 0)])

            opt_row = QtWidgets.QHBoxLayout()
            opt_row.setSpacing(10)
            lb_eff = QtWidgets.QLabel("思考强度")
            lb_eff.setObjectName("SecLabel")
            lb_eff.setFixedWidth(72)
            self.combo_effort = QtWidgets.QComboBox()
            self.combo_effort.setMinimumHeight(32)
            for eff_id, eff_zh, eff_desc in re_agent.REASONING_EFFORT_OPTIONS:
                self.combo_effort.addItem(f"{eff_zh} · {eff_desc.split('·')[0].strip()}", eff_id)
            self.chk_vision = ui_theme.MacToggleSwitch("启用视觉看屏 (Vision)")
            opt_row.addWidget(lb_eff)
            opt_row.addWidget(self.combo_effort, 1)
            opt_row.addSpacing(8)
            opt_row.addWidget(self.chk_vision, 0)
            fl.addLayout(opt_row)

            self.cli_group = QtWidgets.QLabel("")
            self.cli_group.setObjectName("SecLabel")
            self.cli_group.setWordWrap(True)
            fl.addWidget(self.cli_group)

            self.lbl_preset_hint = QtWidgets.QLabel("")
            self.lbl_preset_hint.setObjectName("HintLabel")
            self.lbl_preset_hint.setWordWrap(True)
            fl.addWidget(self.lbl_preset_hint)

            right_col.addWidget(self.form_card, 1)

            self.lbl_feedback = QtWidgets.QLabel("提示：聊天框底部可直接一键切换模型与思考强度（关闭 / 低 / 中 / 高 / 超高）。")
            self.lbl_feedback.setObjectName("HintLabel")
            self.lbl_feedback.setWordWrap(True)
            right_col.addWidget(self.lbl_feedback)

            foot = QtWidgets.QHBoxLayout()
            foot.setSpacing(8)
            self.btn_test = QtWidgets.QPushButton("真实对话测试")
            self.btn_test.clicked.connect(self._on_test_chat)
            foot.addWidget(self.btn_test)
            foot.addStretch(1)
            btn_cancel = QtWidgets.QPushButton("关闭")
            btn_cancel.clicked.connect(self.reject)
            self.btn_save_only = QtWidgets.QPushButton("仅保存")
            self.btn_save_only.clicked.connect(lambda: self._save_current(make_active=False, close_after=False))
            self.btn_save_use = QtWidgets.QPushButton("保存并启用")
            self.btn_save_use.setObjectName("PrimaryBtn")
            self.btn_save_use.setDefault(True)
            self.btn_save_use.clicked.connect(lambda: self._save_current(make_active=True, close_after=True))
            foot.addWidget(btn_cancel)
            foot.addWidget(self.btn_save_only)
            foot.addWidget(self.btn_save_use)
            right_col.addLayout(foot)

            body.addLayout(right_col, 1)
            root.addLayout(body, 1)

            self._reload_list(select_id=self._selected_id)

        def _find_profile(self, pid):
            for p in self._store["providers"]:
                if p["id"] == pid:
                    return p
            return self._store["providers"][0] if self._store["providers"] else None

        def _reload_list(self, select_id=None):
            provs = self._store["providers"]
            aid = self._store["active_id"]
            self.lbl_count.setText(f"{len(provs)} 个")
            self.list_providers.blockSignals(True)
            self.list_providers.clear()
            target_row = 0
            for idx, p in enumerate(provs):
                is_act = p["id"] == aid
                dot = "●" if is_act else "○"
                ptag = PROTOCOL_SHORT_TAG.get(p.get("provider"), "API")
                mod = (p.get("model") or ptag).strip()
                if len(mod) > 20:
                    mod = mod[:19] + "…"
                eff_zh = re_agent.get_reasoning_effort_label(p.get("reasoning_effort"))
                nm = (p.get("name") or "未命名").strip()
                it = QtWidgets.QListWidgetItem()
                it.setData(_qt_enum(QtCore.Qt, "ItemDataRole", "UserRole"), p["id"])
                it.setSizeHint(QtCore.QSize(226, 60))
                self.list_providers.addItem(it)

                row_w = QtWidgets.QWidget()
                row_w.setObjectName("TransparentBox")
                rl = QtWidgets.QVBoxLayout(row_w)
                rl.setContentsMargins(10, 8, 10, 8)
                rl.setSpacing(3)
                t_row = QtWidgets.QHBoxLayout()
                t_row.setContentsMargins(0, 0, 0, 0)
                t_row.setSpacing(5)
                dot_lbl = QtWidgets.QLabel(dot)
                dot_lbl.setObjectName("OnlineLabel" if is_act else "OfflineLabel")
                t_lbl = QtWidgets.QLabel(nm)
                t_lbl.setObjectName("CardTitle")
                t_row.addWidget(dot_lbl)
                t_row.addWidget(t_lbl, 1)
                rl.addLayout(t_row)

                sub_lbl = QtWidgets.QLabel(f"{ptag} · {mod} · 思考:{eff_zh}")
                sub_lbl.setObjectName("HintLabel")
                rl.addWidget(sub_lbl)
                self.list_providers.setItemWidget(it, row_w)
                if p["id"] == select_id:
                    target_row = idx
            self.list_providers.blockSignals(False)
            if provs:
                self.list_providers.setCurrentRow(target_row)
                self._load_profile_into_form(provs[target_row])
            cur_prof = provs[target_row] if provs else {}
            self.btn_del_prov.setEnabled(len(provs) > 1 and not bool(cur_prof.get("auto_source")))

        def _on_row_selected(self, row):
            if row < 0 or row >= len(self._store["providers"]):
                return
            self._load_profile_into_form(self._store["providers"][row])

        def _load_profile_into_form(self, prof):
            self._loading_form = True
            self._selected_id = prof["id"]
            self._fetched_models_cache = list(prof.get("available_models") or [])
            is_act = prof["id"] == self._store["active_id"]
            self.lbl_active_badge.setVisible(is_act)
            self.btn_activate_now.setVisible(not is_act)

            self._current_api_key_url = (prof.get("api_key_url") or prof.get("website_url") or "").strip()
            self.btn_get_key.setVisible(bool(self._current_api_key_url))

            self.edit_name.setText(str(prof.get("name") or ""))
            p_idx = self.combo_protocol.findData(prof.get("provider") or "openai_compat")
            self.combo_protocol.setCurrentIndex(max(0, p_idx))
            self.edit_base_url.setText(str(prof.get("base_url") or ""))
            self.edit_api_key.setText(str(prof.get("api_key") or ""))

            self.combo_model.blockSignals(True)
            self.combo_model.clear()
            cand_models = re_agent.get_candidate_models_for_profile(prof)
            for m in cand_models:
                self.combo_model.addItem(m)
            cur_model = str(prof.get("model") or "")
            self.combo_model.setEditText(cur_model)
            self.combo_model.blockSignals(False)

            eff = re_agent.normalize_reasoning_effort(prof.get("reasoning_effort"), default="high")
            eff_idx = self.combo_effort.findData(eff)
            self.combo_effort.setCurrentIndex(max(0, eff_idx))
            self.chk_vision.setChecked(bool(prof.get("vision", True)))

            ch = prof.get("custom_headers") or {}
            self.edit_headers.setText(json.dumps(ch, ensure_ascii=False) if ch else "")

            pr = re_agent.find_preset(prof.get("preset") or "openai")
            auto_src = str(prof.get("auto_source") or "").strip()
            if auto_src:
                self.lbl_preset_hint.setText(
                    f"✨ 已从本机 {auto_src} 自动同步，免重复填 Key；也可直接在下方切换模型与思考强度。"
                )
            else:
                self.lbl_preset_hint.setText(pr.get("hint") or "")
            self.btn_del_prov.setEnabled(len(self._store["providers"]) > 1 and not bool(auto_src))
            self._loading_form = False
            self._sync_protocol_visibility()

        def _on_resync_ccswitch(self):
            self._store = re_agent.load_ai_store(path=self._config_path)
            auto_cnt = sum(1 for p in self._store["providers"] if p.get("auto_source"))
            self._reload_list(select_id=self._store["active_id"])
            self.lbl_feedback.setText(f"✅ 已同步本机 CC-Switch / Claude / Codex / OpenCode（共 {auto_cnt} 个免配渠道）。")

        def _sync_protocol_visibility(self):
            proto = self.combo_protocol.currentData() or "openai_compat"
            is_cli = proto in ("cli_claude", "cli_codex", "cli_opencode")
            self.api_group.setVisible(not is_cli)
            self.btn_fetch_models.setVisible(not is_cli)
            self.cli_group.setVisible(is_cli)
            if is_cli:
                exe = {"cli_claude": "claude", "cli_codex": "codex", "cli_opencode": "opencode"}[proto]
                path = re_agent.find_cli_executable(exe)
                if path:
                    self.cli_group.setText(f"✅ 已检测到本机 `{exe}` CLI：{path}\n直接复用本地登录态，并自动挂载 MuScrcpy 实时 MCP 与所选思考强度。")
                else:
                    self.cli_group.setText(f"⚠️ 未在 PATH 中检测到 `{exe}` CLI，请先在终端安装登录，或切换为 API 协议。")

        def _on_protocol_changed(self, _idx):
            if self._loading_form:
                return
            self._sync_protocol_visibility()

        def _toggle_key_visibility(self, checked):
            self.edit_api_key.setEchoMode(self._echo_norm if checked else self._echo_pwd)
            self.btn_show_key.setText("隐藏" if checked else "显示")

        def _open_api_key_url(self):
            if self._current_api_key_url:
                webbrowser.open(self._current_api_key_url)

        def _open_add_preset_menu(self):
            menu = QtWidgets.QMenu(self)
            for cat_id, cat_label in re_agent.PROVIDER_CATEGORIES:
                sub = menu.addMenu(cat_label)
                for pr in re_agent.PROVIDER_PRESETS:
                    if pr.get("category") == cat_id:
                        act = sub.addAction(pr["label"])
                        act.triggered.connect(lambda _=False, pid=pr["id"]: self._add_from_preset(pid))
            _exec_menu(menu, self.btn_add_prov.mapToGlobal(QtCore.QPoint(0, self.btn_add_prov.height() + 4)))

        def _add_from_preset(self, preset_id):
            new_prof = re_agent.create_provider_from_preset(preset_id)
            self._store = re_agent.upsert_provider(new_prof, make_active=False, path=self._config_path)
            self._reload_list(select_id=new_prof["id"])
            self.lbl_feedback.setText(f"已从预设创建「{new_prof['name']}」，填写 Key 后点击「保存并启用」。")

        def _on_duplicate(self):
            store, dup = re_agent.duplicate_provider(self._selected_id, path=self._config_path)
            self._store = store
            if dup:
                self._reload_list(select_id=dup["id"])
                self.lbl_feedback.setText(f"已复制配置：{dup['name']}")

        def _on_delete(self):
            if len(self._store["providers"]) <= 1:
                return
            self._store = re_agent.delete_provider(self._selected_id, path=self._config_path)
            self._reload_list(select_id=self._store["active_id"])
            self.lbl_feedback.setText("已删除该配置档案。")

        def _on_activate_selected(self):
            self._save_current(make_active=True, close_after=False)

        def _collect_draft(self):
            base_prof = dict(self._find_profile(self._selected_id) or re_agent.DEFAULT_AI_CONFIG)
            raw_hdrs = self.edit_headers.text().strip()
            custom_hdrs = {}
            if raw_hdrs:
                try:
                    parsed = json.loads(raw_hdrs)
                    if isinstance(parsed, dict):
                        custom_hdrs = {str(k): str(v) for k, v in parsed.items()}
                    else:
                        raise ValueError("自定义头必须是 JSON 对象")
                except Exception as exc:
                    raise ValueError(f"自定义请求头 JSON 格式错误：{exc}") from exc
            new_mod = self.combo_model.currentText().strip()
            user_sel = bool(base_prof.get("_user_selected_model")) or (new_mod != str(base_prof.get("model") or ""))
            avail = list(self._fetched_models_cache or base_prof.get("available_models") or [])
            if new_mod and new_mod not in avail:
                avail.insert(0, new_mod)
            base_prof.update(
                {
                    "id": self._selected_id,
                    "name": self.edit_name.text().strip() or base_prof.get("name") or "自定义供应商",
                    "provider": self.combo_protocol.currentData() or "openai_compat",
                    "base_url": self.edit_base_url.text().strip(),
                    "api_key": self.edit_api_key.text().strip(),
                    "model": new_mod,
                    "_user_selected_model": user_sel,
                    "available_models": avail,
                    "reasoning_effort": self.combo_effort.currentData() or "high",
                    "vision": bool(self.chk_vision.isChecked()),
                    "custom_headers": custom_hdrs,
                }
            )
            return base_prof

        def _save_current(self, make_active=True, close_after=False):
            try:
                draft = self._collect_draft()
            except ValueError as exc:
                self.lbl_feedback.setText(f"❌ {exc}")
                return
            self._store = re_agent.upsert_provider(draft, make_active=make_active, path=self._config_path)
            self.saved_config = re_agent.load_ai_config(path=self._config_path)
            self._reload_list(select_id=draft["id"])
            self.lbl_feedback.setText(f"✅ 已保存「{draft['name']}」" + ("并设为当前启用" if make_active else ""))
            if close_after:
                self.accept()

        def _on_speedtest(self):
            url = self.edit_base_url.text().strip()
            if not url:
                self.lbl_feedback.setText("❌ 请先填写接口地址后再测速。")
                return
            self.btn_speed.setEnabled(False)
            self.btn_speed.setText("测速中...")
            self.lbl_feedback.setText(f"正在测量 {url} 的 TTFB 响应延迟...")

            def _worker():
                res = re_agent.speedtest_endpoints([url], timeout=6)
                self._bridge.speed_done.emit(res[0] if res else {"ok": False, "error": "测速失败"})

            threading.Thread(target=_worker, name="ai-speedtest", daemon=True).start()

        def _on_speed_done(self, res):
            self.btn_speed.setEnabled(True)
            self.btn_speed.setText("测速")
            if isinstance(res, dict) and res.get("ok"):
                self.lbl_feedback.setText(f"● 网关可达 · TTFB {res.get('latency_ms', 0)} ms (HTTP {res.get('status', 0)})")
            else:
                err = (res or {}).get("error") if isinstance(res, dict) else str(res)
                self.lbl_feedback.setText(f"✕ 网关不可达：{err}")

        def _on_fetch_models(self):
            try:
                draft = self._collect_draft()
            except ValueError as exc:
                self.lbl_feedback.setText(f"❌ {exc}")
                return
            self.btn_fetch_models.setEnabled(False)
            self.btn_fetch_models.setText("获取中...")
            self.lbl_feedback.setText("正在从网关探测可用对话模型列表...")

            def _worker():
                res = re_agent.fetch_models(draft, timeout=15)
                self._bridge.fetch_done.emit(res)

            threading.Thread(target=_worker, name="ai-fetch-models", daemon=True).start()

        def _on_fetch_done(self, res):
            self.btn_fetch_models.setEnabled(True)
            self.btn_fetch_models.setText("获取模型")
            if isinstance(res, dict) and res.get("ok"):
                models = res.get("models") or []
                self._fetched_models_cache = list(models)
                cur = self.combo_model.currentText().strip()
                self.combo_model.blockSignals(True)
                self.combo_model.clear()
                for m in models:
                    self.combo_model.addItem(m)
                if cur:
                    idx = self.combo_model.findText(cur)
                    if idx >= 0:
                        self.combo_model.setCurrentIndex(idx)
                    else:
                        self.combo_model.setEditText(cur)
                elif models:
                    self.combo_model.setCurrentIndex(0)
                self.combo_model.blockSignals(False)
                self.lbl_feedback.setText(f"✅ 已拉取 {len(models)} 个可用模型 ({res.get('latency_ms', 0)} ms)，点「保存并启用」即可生效。")
                if models:
                    self.combo_model.showPopup()
            else:
                err = (res or {}).get("error") if isinstance(res, dict) else str(res)
                self.lbl_feedback.setText(f"❌ 拉取模型失败：{err}")

        def _on_test_chat(self):
            try:
                draft = self._collect_draft()
            except ValueError as exc:
                self.lbl_feedback.setText(f"❌ {exc}")
                return
            self.btn_test.setEnabled(False)
            self.btn_test.setText("测试中...")
            self.lbl_feedback.setText("正在发起真实对话连通性验证...")

            def _worker():
                res = re_agent.test_ai_connection(draft)
                self._bridge.test_done.emit(res)

            threading.Thread(target=_worker, name="ai-test-conn", daemon=True).start()

        def _on_test_done(self, res):
            self.btn_test.setEnabled(True)
            self.btn_test.setText("真实对话测试")
            if isinstance(res, dict) and res.get("ok"):
                self.lbl_feedback.setText(f"✅ 连通正常 ({res.get('latency_ms', 0)} ms) · 返回: {res.get('reply') or 'OK'}")
            else:
                err = (res or {}).get("error") if isinstance(res, dict) else str(res)
                self.lbl_feedback.setText(f"❌ 对话测试失败：{err}")


    class AIWorkbenchPanel(QtWidgets.QFrame):
        """Claude Code / OpenCode / Codex / Antigravity-grade AI Reverse Engineering Workbench."""

        def __init__(self, fleet_mgr, parent=None, on_log=None, mitm_mgr=None):
            super().__init__(parent)
            self.setObjectName("AIWorkbenchPanel")
            self.setMinimumWidth(430)

            self._fleet = fleet_mgr
            self._on_log = on_log
            self._mitm_mgr = mitm_mgr
            self._devices = []
            self._cfg = re_agent.load_ai_config()
            self._tool_cards = {}
            self._turn_cards = []
            self._active_turn_card = None
            self._cli_card_label = None
            self._cli_lines = []
            self._welcome_card = None
            self._is_dark = False
            self._quick_chips = []

            self._bridge = _AgentEventBridge(self)
            self._bridge.event_received.connect(self._on_agent_event)
            self._bridge.composer_fetch_done.connect(self._on_composer_models_fetched)
            self.session = re_agent.ReverseAgentSession(
                fleet_mgr=self._fleet,
                get_device_fn=self._get_bound_device,
                on_event=self._emit_from_worker,
                mitm_mgr=self._mitm_mgr,
            )

            self._build_ui()
            self._refresh_composer_pills()
            self.refresh_theme_icons(self._is_dark)
            self._add_welcome_card()

        def _emit_from_worker(self, ev):
            try:
                self._bridge.event_received.emit(ev)
            except RuntimeError:
                pass

        def _build_ui(self):
            root = QtWidgets.QVBoxLayout(self)
            root.setContentsMargins(14, 14, 14, 12)
            root.setSpacing(10)
            hand = _qt_enum(QtCore.Qt, "CursorShape", "PointingHandCursor")

            # 1. Clean Top Header Bar (Title + Skills Badge + Bound Device + Actions)
            hdr = QtWidgets.QHBoxLayout()
            hdr.setSpacing(7)
            self._lbl_ai_icon = QtWidgets.QLabel()
            self._lbl_ai_icon.setFixedSize(18, 18)
            self._lbl_ai_icon.setAlignment(_qt_enum(QtCore.Qt, "AlignmentFlag", "AlignCenter"))
            hdr.addWidget(self._lbl_ai_icon)

            lbl_title = QtWidgets.QLabel("AI 逆向")
            lbl_title.setObjectName("HeaderTitle")
            hdr.addWidget(lbl_title)

            skills_cnt = len(re_agent.list_available_skills())
            self.lbl_skills_badge = QtWidgets.QLabel(f"{skills_cnt} Skills")
            self.lbl_skills_badge.setObjectName("IosBadge")
            self.lbl_skills_badge.setToolTip(
                "按需自动挂载的 9 套移动端逆向 SOP：\n" + "\n".join(f"• {s}" for s in re_agent.list_available_skills())
            )
            hdr.addWidget(self.lbl_skills_badge)

            self.combo_dev = QtWidgets.QComboBox()
            self.combo_dev.setMinimumWidth(135)
            self.combo_dev.setMaximumHeight(28)
            self.combo_dev.addItem("暂无已连设备", "")
            hdr.addWidget(self.combo_dev, 1)

            self.btn_cfg = QtWidgets.QPushButton()
            self.btn_cfg.setObjectName("IconBtn")
            self.btn_cfg.setFixedSize(28, 28)
            self.btn_cfg.setCursor(hand)
            self.btn_cfg.setToolTip("供应商与多模型管理")
            self.btn_cfg.clicked.connect(self.open_model_config)
            hdr.addWidget(self.btn_cfg)

            self.btn_export = QtWidgets.QPushButton()
            self.btn_export.setObjectName("IconBtn")
            self.btn_export.setFixedSize(28, 28)
            self.btn_export.setCursor(hand)
            self.btn_export.setToolTip("导出 Markdown 逆向分析报告与 1:1 还原脚本")
            self.btn_export.clicked.connect(self.action_export_report)
            hdr.addWidget(self.btn_export)

            self.btn_clear = QtWidgets.QPushButton()
            self.btn_clear.setObjectName("IconBtn")
            self.btn_clear.setFixedSize(28, 28)
            self.btn_clear.setCursor(hand)
            self.btn_clear.setToolTip("新建 / 清空会话")
            self.btn_clear.clicked.connect(self.action_clear_session)
            hdr.addWidget(self.btn_clear)
            root.addLayout(hdr)

            # 2. Compact Quick-Task Chips
            chip_row = QtWidgets.QHBoxLayout()
            chip_row.setSpacing(6)
            self._quick_chips = []
            for ico_name, label, prompt, tip in QUICK_TASKS:
                chip = QtWidgets.QPushButton(label)
                chip.setObjectName("AIQuickChip")
                chip.setToolTip(tip)
                chip.setCursor(hand)
                chip.clicked.connect(lambda _checked=False, p=prompt: self._fill_quick_prompt(p))
                chip_row.addWidget(chip)
                self._quick_chips.append((chip, ico_name))
            chip_row.addStretch(1)
            root.addLayout(chip_row)

            # 3. Scrollable Conversation & Tool Stream Timeline
            self.scroll = QtWidgets.QScrollArea()
            self.scroll.setWidgetResizable(True)
            self.timeline_widget = QtWidgets.QWidget()
            self.timeline_widget.setObjectName("TransparentBox")
            self.timeline_lay = QtWidgets.QVBoxLayout(self.timeline_widget)
            self.timeline_lay.setContentsMargins(0, 2, 4, 4)
            self.timeline_lay.setSpacing(8)
            self.timeline_lay.addStretch(1)
            self.scroll.setWidget(self.timeline_widget)
            root.addWidget(self.scroll, 1)

            # 4. Claude Code / OpenCode / Codex-Style Bottom Composer Card
            comp = QtWidgets.QFrame()
            comp.setObjectName("AIComposerCard")
            cl = QtWidgets.QVBoxLayout(comp)
            cl.setContentsMargins(11, 9, 10, 8)
            cl.setSpacing(6)

            self.edit_input = _ComposerEdit()
            self.edit_input.setObjectName("AIComposerInput")
            self.edit_input.setFixedHeight(66)
            self.edit_input.setPlaceholderText(
                "输入逆向指令或提问（Enter 发送，Shift+Enter 换行）..."
            )
            self.edit_input.submit_requested.connect(self.action_send)
            cl.addWidget(self.edit_input)

            # Bottom Control Bar inside Composer: [Model Picker ▾] [Thinking Effort ▾]  <status>  [Stop / Send]
            ctrl_row = QtWidgets.QHBoxLayout()
            ctrl_row.setContentsMargins(0, 0, 0, 0)
            ctrl_row.setSpacing(6)

            self.btn_model_pill = QtWidgets.QPushButton("")
            self.btn_model_pill.setObjectName("ComposerModelBtn")
            self.btn_model_pill.setCursor(hand)
            self.btn_model_pill.clicked.connect(self._open_composer_model_menu)
            ctrl_row.addWidget(self.btn_model_pill)

            self.btn_effort_pill = QtWidgets.QPushButton("")
            self.btn_effort_pill.setObjectName("ComposerEffortActiveBtn")
            self.btn_effort_pill.setCursor(hand)
            self.btn_effort_pill.clicked.connect(self._open_composer_effort_menu)
            ctrl_row.addWidget(self.btn_effort_pill)

            self.lbl_status = QtWidgets.QLabel("就绪")
            self.lbl_status.setObjectName("HintLabel")
            ctrl_row.addWidget(self.lbl_status, 1)

            self.btn_stop = QtWidgets.QPushButton("停止")
            self.btn_stop.setObjectName("DangerBtn")
            self.btn_stop.setCursor(hand)
            self.btn_stop.setVisible(False)
            self.btn_stop.clicked.connect(self.action_stop)
            ctrl_row.addWidget(self.btn_stop)

            self.btn_send = QtWidgets.QPushButton("发送")
            self.btn_send.setObjectName("AIComposerSendBtn")
            self.btn_send.setCursor(hand)
            self.btn_send.clicked.connect(self.action_send)
            ctrl_row.addWidget(self.btn_send)
            cl.addLayout(ctrl_row)

            root.addWidget(comp)

        def refresh_theme_icons(self, is_dark=False):
            """Update Retina vector icons & re-render Markdown cards when Light/Dark appearance changes."""
            self._is_dark = bool(is_dark)
            p = ui_theme.get_palette(self._is_dark)
            fg = p["icon_fg"]
            ico15 = QtCore.QSize(15, 15)
            ico13 = QtCore.QSize(13, 13)

            sp_ico = ui_theme.make_vector_icon("sparkles", p["accent_fg"], 17, stroke=1.8)
            if sp_ico is not None:
                self._lbl_ai_icon.setPixmap(sp_ico.pixmap(17, 17))
            self.btn_cfg.setIcon(ui_theme.make_vector_icon("settings", fg, 14))
            self.btn_cfg.setIconSize(ico15)
            self.btn_export.setIcon(ui_theme.make_vector_icon("download", fg, 14))
            self.btn_export.setIconSize(ico15)
            self.btn_clear.setIcon(ui_theme.make_vector_icon("trash", fg, 14))
            self.btn_clear.setIconSize(ico15)
            self.btn_send.setIcon(ui_theme.make_vector_icon("send", "#FFFFFF", 12))
            self.btn_send.setIconSize(ico13)
            self.btn_stop.setIcon(ui_theme.make_vector_icon("stop", p["danger_text"], 12))
            self.btn_stop.setIconSize(ico13)
            self.btn_model_pill.setIcon(ui_theme.make_vector_icon("cpu", p["accent_fg"], 12))
            self.btn_model_pill.setIconSize(ico13)
            for chip, ico_name in self._quick_chips:
                chip.setIcon(ui_theme.make_vector_icon(ico_name, fg, 12))
                chip.setIconSize(ico13)
            self._refresh_composer_pills()
            for tc in list(self._turn_cards):
                tc.set_theme(self._is_dark)

        # ---- Device Sync & Bottom Composer Model / Thinking Selectors ----
        def set_devices(self, devices, primary_id=None):
            prev_id = self.combo_dev.currentData() if self.combo_dev.count() else ""
            self._devices = list(devices or [])
            self.combo_dev.blockSignals(True)
            self.combo_dev.clear()
            if not self._devices:
                self.combo_dev.addItem("暂无已连设备", "")
            else:
                for d in self._devices:
                    plat = "iOS" if d.get("platform") == "ios" else "Android"
                    name = d.get("alias") or d.get("name") or d.get("model") or d.get("id")
                    st = "●" if d.get("online") else "○"
                    self.combo_dev.addItem(f"{st} [{plat}] {name}", d["id"])
                target_id = prev_id if any(d["id"] == prev_id for d in self._devices) else (primary_id or "")
                idx = self.combo_dev.findData(target_id)
                if idx >= 0:
                    self.combo_dev.setCurrentIndex(idx)
            self.combo_dev.blockSignals(False)

        def _get_bound_device(self):
            did = self.combo_dev.currentData() if self.combo_dev.count() else ""
            for d in self._devices:
                if d.get("id") == did:
                    return d
            for d in self._devices:
                if d.get("online"):
                    return d
            return self._devices[0] if self._devices else None

        @staticmethod
        def _compact_profile_label(pname):
            s = (pname or "").strip()
            for prefix in (
                "[CC-Switch Claude · 当前] ",
                "[CC-Switch GPT · 当前] ",
                "[CC-Switch Gemini · 当前] ",
                "[CC-Switch Claude] ",
                "[CC-Switch GPT] ",
                "[CC-Switch Gemini] ",
                "[CC-Switch] ",
            ):
                if s.startswith(prefix):
                    return s[len(prefix) :].strip()
            if "Claude 当前生效" in s:
                return "Claude"
            if "Codex 当前生效" in s:
                return "Codex"
            return s

        def _refresh_composer_pills(self):
            self._cfg = re_agent.load_ai_config()
            p = ui_theme.get_palette(self._is_dark)
            prov = self._cfg.get("provider") or "openai_compat"
            pname = self._compact_profile_label(self._cfg.get("name") or "")
            model = (self._cfg.get("model") or PROTOCOL_SHORT_TAG.get(prov, "默认模型")).strip()
            disp_model = model if len(model) <= 20 else (model[:19] + "…")
            needs_key = self._needs_api_key(self._cfg)
            if needs_key:
                self.btn_model_pill.setText(f"待配 Key · {disp_model} ▾")
            else:
                self.btn_model_pill.setText(f"{disp_model} ▾")
            self.btn_model_pill.setToolTip(
                f"当前渠道：{self._cfg.get('name')} ({prov})\n当前模型：{model}\n点击切换模型或切换 CC-Switch / CLI 渠道"
            )

            eff = re_agent.normalize_reasoning_effort(self._cfg.get("reasoning_effort"), default="high")
            eff_zh = re_agent.get_reasoning_effort_label(eff)
            is_active_eff = eff != "off"
            obj_name = "ComposerEffortActiveBtn" if is_active_eff else "ComposerEffortBtn"
            if self.btn_effort_pill.objectName() != obj_name:
                self.btn_effort_pill.setObjectName(obj_name)
                self.btn_effort_pill.style().unpolish(self.btn_effort_pill)
                self.btn_effort_pill.style().polish(self.btn_effort_pill)
            ico_col = p["accent_fg"] if is_active_eff else p["icon_fg"]
            self.btn_effort_pill.setIcon(ui_theme.make_vector_icon("brain", ico_col, 12))
            self.btn_effort_pill.setIconSize(QtCore.QSize(13, 13))
            self.btn_effort_pill.setText(f"思考: {eff_zh} ▾")
            self.btn_effort_pill.setToolTip(
                f"当前思考强度：{eff_zh} ({eff})\n点击切换 关闭 / 低 / 中 / 高 / 超高（像 Claude Code / Codex / OpenCode 一样按任务复杂度调节）"
            )

        def _open_composer_effort_menu(self):
            cur_eff = re_agent.normalize_reasoning_effort(self._cfg.get("reasoning_effort"), default="high")
            menu = QtWidgets.QMenu(self)
            for eff_id, eff_zh, eff_desc in re_agent.REASONING_EFFORT_OPTIONS:
                mark = "✓ " if eff_id == cur_eff else "   "
                act = menu.addAction(f"{mark}思考: {eff_zh}   ({eff_desc})")
                act.triggered.connect(lambda _=False, e=eff_id: self._select_effort(e))
            _exec_menu(menu, self.btn_effort_pill.mapToGlobal(QtCore.QPoint(0, -menu.sizeHint().height() - 4)))

        def _select_effort(self, effort_id):
            self._cfg = re_agent.update_active_model_or_effort(reasoning_effort=effort_id)
            self._refresh_composer_pills()
            eff_zh = re_agent.get_reasoning_effort_label(effort_id)
            self.lbl_status.setText(f"思考模式：{eff_zh}")

        def _open_composer_model_menu(self):
            store = re_agent.load_ai_store()
            aid = store["active_id"]
            provs = store["providers"]
            cur_prof = next((x for x in provs if x["id"] == aid), provs[0])
            cur_model = str(cur_prof.get("model") or "").strip()
            cur_prov_type = cur_prof.get("provider") or "openai_compat"

            menu = QtWidgets.QMenu(self)

            # Section 1: Direct Model Selection for Current Channel
            chan_name = self._compact_profile_label(cur_prof.get("name") or "当前渠道")
            hdr_act = menu.addAction(f"当前渠道 ({chan_name}) 可选模型：")
            hdr_act.setEnabled(False)

            cand_models = re_agent.get_candidate_models_for_profile(cur_prof)
            for m in cand_models[:18]:
                mark = "✓ " if m == cur_model else "   "
                act = menu.addAction(f"{mark}{m}")
                act.triggered.connect(lambda _=False, mid=m: self._select_model(mid))
            if len(cand_models) > 18:
                more_m = menu.addMenu(f"   更多已拉取模型 ({len(cand_models) - 18} 个)")
                for m in cand_models[18:]:
                    mark = "✓ " if m == cur_model else "   "
                    act = more_m.addAction(f"{mark}{m}")
                    act.triggered.connect(lambda _=False, mid=m: self._select_model(mid))

            if cur_prov_type not in ("cli_claude", "cli_codex", "cli_opencode"):
                act_fetch = menu.addAction("🔄 从当前网关实时拉取模型列表 (/v1/models)...")
                act_fetch.triggered.connect(self._fetch_models_from_composer)
            act_custom_m = menu.addAction("✏️ 输入自定义模型名称...")
            act_custom_m.triggered.connect(self._prompt_custom_model)

            menu.addSeparator()

            # Section 2: Switch Provider / CC-Switch / Local CLI Channel
            ready_primary = []
            ready_extra = []
            unready = []
            for p in provs:
                ready = not self._needs_api_key(p)
                is_act = p["id"] == aid
                is_top = p["id"].startswith("auto_") or bool(p.get("is_live_current")) or not str(p.get("auto_source") or "")
                if is_act or (ready and is_top and len(ready_primary) < 8):
                    ready_primary.append(p)
                elif ready:
                    ready_extra.append(p)
                else:
                    unready.append(p)

            ch_hdr = menu.addAction("切换接入渠道 / CLI：")
            ch_hdr.setEnabled(False)

            def _add_channel(target_m, p):
                mark = "● " if p["id"] == aid else "   "
                mod = p.get("model") or PROTOCOL_SHORT_TAG.get(p.get("provider"), "CLI")
                act = target_m.addAction(f"{mark}{p.get('name')}  ·  {mod}")
                act.triggered.connect(lambda _=False, pid=p["id"]: self._switch_active_provider(pid))

            for p in ready_primary:
                _add_channel(menu, p)
            if ready_extra:
                sub_cc = menu.addMenu(f"   更多 CC-Switch 已配渠道 ({len(ready_extra)} 个)")
                for p in ready_extra:
                    _add_channel(sub_cc, p)
            if unready:
                sub_un = menu.addMenu(f"   待填 Key 预设 ({len(unready)} 个)")
                for p in unready:
                    _add_channel(sub_un, p)

            menu.addSeparator()
            act_sync = menu.addAction("🔄 同步 CC-Switch / Claude / Codex")
            act_sync.triggered.connect(self._resync_quick_providers)
            act_mgr = menu.addAction("⚙️ 供应商与多模型管理...")
            act_mgr.triggered.connect(self.open_model_config)

            _exec_menu(menu, self.btn_model_pill.mapToGlobal(QtCore.QPoint(0, -menu.sizeHint().height() - 4)))

        def _select_model(self, model_id):
            self._cfg = re_agent.update_active_model_or_effort(model=model_id)
            self._refresh_composer_pills()
            self.lbl_status.setText(f"已选模型：{model_id}")
            if self._on_log:
                self._on_log(f"AI 工作台已切换模型：{model_id}")

        def _prompt_custom_model(self):
            cur = str(self._cfg.get("model") or "")
            txt, ok = QtWidgets.QInputDialog.getText(
                self,
                "切换自定义模型",
                "输入目标模型 ID（如 claude-opus-4-8、claude-sonnet-4-6、gpt-5.4、o3、deepseek-reasoner）：",
                text=cur,
            )
            if ok and txt.strip():
                self._select_model(txt.strip())

        def _fetch_models_from_composer(self):
            cfg_snap = dict(self._cfg)
            self.lbl_status.setText("正在拉取可用模型...")

            def _worker():
                res = re_agent.fetch_models(cfg_snap, timeout=15)
                self._bridge.composer_fetch_done.emit(res)

            threading.Thread(target=_worker, name="composer-fetch-models", daemon=True).start()

        def _on_composer_models_fetched(self, res):
            if isinstance(res, dict) and res.get("ok"):
                models = res.get("models") or []
                self._cfg = re_agent.update_active_model_or_effort(available_models=models)
                self._refresh_composer_pills()
                self.lbl_status.setText(f"已拉取 {len(models)} 个模型")
                if models:
                    self._open_composer_model_menu()
            else:
                err = (res or {}).get("error") if isinstance(res, dict) else str(res)
                self.lbl_status.setText(f"拉取模型失败：{str(err)[:36]}")

        def _resync_quick_providers(self):
            self._refresh_composer_pills()
            store = re_agent.load_ai_store()
            ready_cnt = sum(1 for p in store["providers"] if not self._needs_api_key(p))
            self.lbl_status.setText(f"已同步 {ready_cnt} 个可用渠道")

        def _switch_active_provider(self, provider_id):
            re_agent.set_active_provider(provider_id)
            self._refresh_composer_pills()
            self.lbl_status.setText(f"已切换：{self._compact_profile_label(self._cfg.get('name'))}")
            if self._on_log:
                self._on_log(f"AI 工作台已切换渠道：{self._cfg.get('name')} / {self._cfg.get('model') or 'CLI'}")

        @staticmethod
        def _needs_api_key(cfg):
            return not re_agent._profile_is_ready(cfg)

        def open_model_config(self):
            dlg = AIModelConfigDialog(parent=self if self.isVisible() else self.window(), initial_cfg=self._cfg)
            _exec_dialog(dlg)
            self._refresh_composer_pills()

        def prefill_prompt(self, prompt):
            self._fill_quick_prompt(prompt)

        def _fill_quick_prompt(self, prompt):
            self.edit_input.setPlainText(prompt)
            self.edit_input.setFocus()
            cur = self.edit_input.textCursor()
            cur.movePosition(_qt_enum(QtGui.QTextCursor, "MoveOperation", "End"))
            self.edit_input.setTextCursor(cur)

        # ---- Timeline Card Helpers ----
        def _append_card(self, widget):
            if self._welcome_card is not None:
                self._welcome_card.setParent(None)
                self._welcome_card.deleteLater()
                self._welcome_card = None
            idx = max(0, self.timeline_lay.count() - 1)
            self.timeline_lay.insertWidget(idx, widget)
            QtCore.QTimer.singleShot(20, self._scroll_to_bottom)

        def _scroll_to_bottom(self):
            sb = self.scroll.verticalScrollBar()
            if sb is not None:
                sb.setValue(sb.maximum())

        def _add_welcome_card(self):
            card = QtWidgets.QFrame()
            card.setObjectName("AIWelcomeCard")
            lay = QtWidgets.QVBoxLayout(card)
            lay.setContentsMargins(15, 13, 15, 13)
            lay.setSpacing(7)

            t = QtWidgets.QLabel("同屏 AI 移动端逆向工作台")
            t.setObjectName("CardTitle")
            lay.addWidget(t)

            desc = QtWidgets.QLabel(
                "• <b>流式推理 & 思考强度可调</b> — 底部直接选模型与思考档位（关闭 / 低 / 中 / 高 / 超高），支持折叠查看思考过程<br>"
                "• <b>CC-Switch / CLI 零配置同步</b> — 自动读取本机 Claude / Codex / OpenCode 与全部中转渠道<br>"
                "• <b>看屏操机 + MuProxy 抓包闭环</b> — 真机触控、多包差分定位签名头、9 套逆向 Skill 与 1:1 Python 校验"
            )
            desc.setObjectName("SecLabel")
            desc.setWordWrap(True)
            lay.addWidget(desc)

            idx = max(0, self.timeline_lay.count() - 1)
            self.timeline_lay.insertWidget(idx, card)
            self._welcome_card = card

        def _add_user_card(self, text):
            card = QtWidgets.QFrame()
            card.setObjectName("AIUserBubble")
            lay = QtWidgets.QVBoxLayout(card)
            lay.setContentsMargins(12, 9, 12, 9)
            lay.setSpacing(3)
            lb = QtWidgets.QLabel(text)
            lb.setTextFormat(_qt_enum(QtCore.Qt, "TextFormat", "PlainText"))
            lb.setWordWrap(True)
            lb.setTextInteractionFlags(_qt_enum(QtCore.Qt, "TextInteractionFlag", "TextSelectableByMouse"))
            lay.addWidget(lb)
            self._append_card(card)
            return card

        def _ensure_active_turn_card(self, model="", effort_label=""):
            if self._active_turn_card is None:
                m_name = model or self._cfg.get("model") or PROTOCOL_SHORT_TAG.get(self._cfg.get("provider"), "AI")
                e_lbl = effort_label or re_agent.get_reasoning_effort_label(self._cfg.get("reasoning_effort"))
                card = _AssistantTurnCard(
                    model_name=m_name,
                    effort_label=e_lbl,
                    is_dark=self._is_dark,
                    on_copy=self._copy_text,
                    parent=self.timeline_widget,
                )
                self._turn_cards.append(card)
                self._append_card(card)
                self._active_turn_card = card
            return self._active_turn_card

        def _add_tool_card(self, step, name, args):
            # Close active text card so subsequent post-tool response renders below the tool pill cleanly!
            self._active_turn_card = None
            pill = _CollapsibleToolPill(name=name, args=args, is_dark=self._is_dark, parent=self.timeline_widget)
            self._append_card(pill)
            self._tool_cards[f"{step}:{name}"] = pill

        def _update_tool_card(self, step, name, result):
            key = f"{step}:{name}"
            pill = self._tool_cards.get(key)
            if pill is not None:
                pill.update_result(result)
            else:
                fallback = _CollapsibleToolPill(name=name, args={}, is_dark=self._is_dark, parent=self.timeline_widget)
                fallback.update_result(result)
                self._append_card(fallback)

        def _add_screenshot_card(self, path, frontmost, screen, note=""):
            card = QtWidgets.QFrame()
            card.setObjectName("AIShotCard")
            lay = QtWidgets.QHBoxLayout(card)
            lay.setContentsMargins(10, 8, 10, 8)
            lay.setSpacing(10)

            btn_thumb = QtWidgets.QPushButton()
            btn_thumb.setObjectName("ShotThumbBtn")
            btn_thumb.setCursor(_qt_enum(QtCore.Qt, "CursorShape", "PointingHandCursor"))
            btn_thumb.setToolTip("点击查看高清原图")
            if path and os.path.isfile(path):
                pix = QtGui.QPixmap(path)
                if not pix.isNull():
                    scaled = pix.scaled(
                        72,
                        128,
                        _qt_enum(QtCore.Qt, "AspectRatioMode", "KeepAspectRatio"),
                        _qt_enum(QtCore.Qt, "TransformationMode", "SmoothTransformation"),
                    )
                    btn_thumb.setIcon(QtGui.QIcon(scaled))
                    btn_thumb.setIconSize(scaled.size())
                    btn_thumb.setFixedSize(scaled.width() + 10, scaled.height() + 10)
            btn_thumb.clicked.connect(lambda: _exec_dialog(ScreenshotPreviewDialog(path, frontmost, screen, self)))
            lay.addWidget(btn_thumb)

            col = QtWidgets.QVBoxLayout()
            col.setSpacing(4)
            t = QtWidgets.QLabel("真机实时观察帧")
            t.setObjectName("CardTitle")
            col.addWidget(t)
            sc_str = f"{screen.get('width', '?')} × {screen.get('height', '?')}" if isinstance(screen, dict) else "未知"
            meta = QtWidgets.QLabel(f"前台：{frontmost or '桌面'}  ·  {sc_str}")
            meta.setObjectName("SecLabel")
            meta.setWordWrap(True)
            col.addWidget(meta)
            if note:
                ln = QtWidgets.QLabel(f"备注：{note}")
                ln.setObjectName("HintLabel")
                ln.setWordWrap(True)
                col.addWidget(ln)
            col.addStretch(1)
            btn_open = QtWidgets.QPushButton("查看大图")
            btn_open.setObjectName("SmallActionBtn")
            btn_open.clicked.connect(lambda: _exec_dialog(ScreenshotPreviewDialog(path, frontmost, screen, self)))
            col.addWidget(btn_open)
            lay.addLayout(col, 1)
            self._append_card(card)

        def _add_verify_card(self, ev):
            matched = bool(ev.get("matched"))
            card = QtWidgets.QFrame()
            card.setObjectName("AIVerifyPassCard" if matched else "AIVerifyFailCard")
            lay = QtWidgets.QVBoxLayout(card)
            lay.setContentsMargins(11, 8, 11, 8)
            lay.setSpacing(5)

            badge = "✓ 1:1 算法校验通过" if matched else "✕ 1:1 校验未通过"
            lt = QtWidgets.QLabel(f"{badge} · {ev.get('label') or ''}")
            lt.setObjectName("CardTitle")
            lay.addWidget(lt)

            cmp_txt = f"Expected: {ev.get('expected') or ''}\nActual:   {ev.get('actual') or ''}"
            if ev.get("stderr"):
                cmp_txt += f"\nStderr:   {ev.get('stderr')}"
            lm = QtWidgets.QLabel(cmp_txt)
            lm.setObjectName("AIMonoText")
            lm.setTextFormat(_qt_enum(QtCore.Qt, "TextFormat", "PlainText"))
            lm.setWordWrap(True)
            lm.setTextInteractionFlags(_qt_enum(QtCore.Qt, "TextInteractionFlag", "TextSelectableByMouse"))
            lay.addWidget(lm)

            row = QtWidgets.QHBoxLayout()
            code = ev.get("code") or ""
            script_path = ev.get("script_path") or ""
            btn_copy = QtWidgets.QPushButton("复制还原脚本")
            btn_copy.setObjectName("SmallActionBtn")
            btn_copy.setIcon(ui_theme.make_vector_icon("copy", ui_theme.get_palette(self._is_dark)["icon_fg"], 12))
            btn_copy.setIconSize(QtCore.QSize(12, 12))
            btn_copy.clicked.connect(lambda: self._copy_text(code, "已复制 1:1 还原脚本"))
            row.addWidget(btn_copy)
            if script_path:
                btn_loc = QtWidgets.QPushButton("定位脚本")
                btn_loc.setObjectName("SmallActionBtn")
                btn_loc.clicked.connect(lambda: _open_in_file_manager(script_path))
                row.addWidget(btn_loc)
            row.addStretch(1)
            lay.addLayout(row)
            self._append_card(card)

        def _add_checkpoint_card(self, reason):
            card = QtWidgets.QFrame()
            card.setObjectName("AICheckpointCard")
            lay = QtWidgets.QVBoxLayout(card)
            lay.setContentsMargins(11, 10, 11, 10)
            lay.setSpacing(7)

            lt = QtWidgets.QLabel("需要真机手动配合")
            lt.setObjectName("CardTitle")
            lay.addWidget(lt)

            lr = QtWidgets.QLabel(reason)
            lr.setTextFormat(_qt_enum(QtCore.Qt, "TextFormat", "PlainText"))
            lr.setWordWrap(True)
            lay.addWidget(lr)

            note_edit = QtWidgets.QLineEdit()
            note_edit.setPlaceholderText("可选说明（如：已解锁 / 已完成验证码）")
            lay.addWidget(note_edit)

            btn_ok = QtWidgets.QPushButton("已完成，继续执行")
            btn_ok.setObjectName("PrimaryBtn")

            def _confirm():
                note_txt = note_edit.text().strip()
                note_edit.setEnabled(False)
                btn_ok.setEnabled(False)
                btn_ok.setText("已确认 · 继续执行中")
                self.session.confirm_human_checkpoint(note_txt)

            btn_ok.clicked.connect(_confirm)
            lay.addWidget(btn_ok)
            self._append_card(card)

        def _add_evidence_card(self, ev):
            card = QtWidgets.QFrame()
            card.setObjectName("AIEvidenceCard")
            lay = QtWidgets.QVBoxLayout(card)
            lay.setContentsMargins(10, 6, 10, 6)
            lay.setSpacing(2)
            lt = QtWidgets.QLabel(f"[{ev.get('category', 'note')}] {ev.get('title', '')}")
            lt.setObjectName("CardTitle")
            lt.setTextFormat(_qt_enum(QtCore.Qt, "TextFormat", "PlainText"))
            lt.setWordWrap(True)
            ld = QtWidgets.QLabel(ev.get("detail") or "")
            ld.setObjectName("SecLabel")
            ld.setTextFormat(_qt_enum(QtCore.Qt, "TextFormat", "PlainText"))
            ld.setWordWrap(True)
            ld.setTextInteractionFlags(_qt_enum(QtCore.Qt, "TextInteractionFlag", "TextSelectableByMouse"))
            lay.addWidget(lt)
            lay.addWidget(ld)
            self._append_card(card)

        def _add_error_card(self, msg):
            self._active_turn_card = None
            card = QtWidgets.QFrame()
            card.setObjectName("AIErrorCard")
            lay = QtWidgets.QVBoxLayout(card)
            lay.setContentsMargins(11, 9, 11, 9)
            lay.setSpacing(6)
            lt = QtWidgets.QLabel("请求异常")
            lt.setObjectName("CardTitle")
            lm = QtWidgets.QLabel(msg)
            lm.setTextFormat(_qt_enum(QtCore.Qt, "TextFormat", "PlainText"))
            lm.setWordWrap(True)
            lm.setTextInteractionFlags(_qt_enum(QtCore.Qt, "TextInteractionFlag", "TextSelectableByMouse"))
            lay.addWidget(lt)
            lay.addWidget(lm)
            if any(k in msg.lower() for k in ("401", "api key", "key", "unauthorized", "cli")):
                btn = QtWidgets.QPushButton("切换渠道 / 模型设置")
                btn.setObjectName("SmallActionBtn")
                btn.clicked.connect(self.open_model_config)
                lay.addWidget(btn)
            self._append_card(card)

        def _copy_text(self, text, status_msg):
            app = QtWidgets.QApplication.instance()
            if app is not None:
                app.clipboard().setText(text or "")
            self.lbl_status.setText(status_msg)

        # ---- Actions & Streaming Event Handler ----
        def _set_running_ui(self, running):
            self.btn_send.setVisible(not running)
            self.btn_stop.setVisible(running)
            self.btn_clear.setEnabled(not running)

        def action_send(self):
            text = self.edit_input.toPlainText().strip()
            if not text or self.session.is_running:
                return
            self._cfg = re_agent.load_ai_config()
            if self._needs_api_key(self._cfg):
                self.lbl_status.setText("请先选择已就绪渠道或填写 API Key")
                self.open_model_config()
                self._cfg = re_agent.load_ai_config()
                if self._needs_api_key(self._cfg):
                    return
            self.edit_input.clear()
            self._active_turn_card = None
            self._cli_card_label = None
            self._cli_lines = []
            self._add_user_card(text)
            self._set_running_ui(True)
            eff_zh = re_agent.get_reasoning_effort_label(self._cfg.get("reasoning_effort"))
            self.lbl_status.setText(f"思考中 ({eff_zh})..." if eff_zh != "关闭" else "正在请求...")
            self.session.send_user_message(text, self._cfg)

        def action_stop(self):
            self.session.stop()
            self.lbl_status.setText("正在停止...")

        def action_clear_session(self):
            if self.session.is_running:
                return
            self.session.reset()
            self._tool_cards.clear()
            self._turn_cards.clear()
            self._active_turn_card = None
            self._cli_card_label = None
            self._cli_lines = []
            while self.timeline_lay.count() > 1:
                item = self.timeline_lay.takeAt(0)
                w = item.widget()
                if w is not None:
                    w.deleteLater()
            self._welcome_card = None
            self._add_welcome_card()
            self.lbl_status.setText("就绪")

        def action_export_report(self):
            default_name = f"MuScrcpy_RE_Report_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
            default_path = os.path.join(os.path.expanduser("~/Desktop"), default_name)
            save_path, _ = QtWidgets.QFileDialog.getSaveFileName(
                self, "导出 AI 逆向分析报告", default_path, "Markdown (*.md)"
            )
            if not save_path:
                return
            src_report = self.session.toolbox.export_markdown_report(
                task_goal=self.session.last_goal,
                final_summary=self.session.last_summary,
            )
            try:
                shutil.copyfile(src_report, save_path)
                self.lbl_status.setText(f"已导出：{os.path.basename(save_path)}")
                if self._on_log:
                    self._on_log(f"已导出 AI 逆向报告：{save_path}")
                _open_in_file_manager(save_path)
            except OSError as exc:
                QtWidgets.QMessageBox.warning(self, "导出失败", str(exc))

        def _on_agent_event(self, ev):
            if not isinstance(ev, dict):
                return
            etype = ev.get("type")
            if etype == "status":
                self.lbl_status.setText(str(ev.get("text") or ""))
            elif etype == "turn_start":
                self._active_turn_card = None
                self._ensure_active_turn_card(
                    model=str(ev.get("model") or ""),
                    effort_label=str(ev.get("effort_label") or ""),
                )
            elif etype == "thinking_delta":
                card = self._ensure_active_turn_card()
                card.append_thinking_delta(str(ev.get("delta") or ""))
                QtCore.QTimer.singleShot(25, self._scroll_to_bottom)
            elif etype == "text_delta":
                card = self._ensure_active_turn_card()
                card.append_text_delta(str(ev.get("delta") or ""))
                QtCore.QTimer.singleShot(25, self._scroll_to_bottom)
            elif etype == "assistant":
                txt = str(ev.get("text") or "")
                thk = str(ev.get("thinking") or "")
                if self._active_turn_card is not None:
                    self._active_turn_card.finalize(final_text=txt, final_thinking=thk)
                    self._active_turn_card = None
                elif txt or thk:
                    card = self._ensure_active_turn_card(
                        model=str(ev.get("model") or ""),
                        effort_label=str(ev.get("effort_label") or ""),
                    )
                    card.finalize(final_text=txt, final_thinking=thk)
                    self._active_turn_card = None
                QtCore.QTimer.singleShot(25, self._scroll_to_bottom)
            elif etype == "tool_start":
                self._add_tool_card(ev.get("step", 0), ev.get("name", ""), ev.get("args") or {})
            elif etype == "tool_done":
                self._update_tool_card(ev.get("step", 0), ev.get("name", ""), ev.get("result") or {})
            elif etype == "screenshot":
                self._add_screenshot_card(
                    ev.get("path", ""),
                    ev.get("frontmost", ""),
                    ev.get("screen") or {},
                    ev.get("note", ""),
                )
            elif etype == "verify":
                self._add_verify_card(ev)
            elif etype == "human_checkpoint":
                self.lbl_status.setText("等待真机手动操作...")
                self._add_checkpoint_card(str(ev.get("reason") or ""))
            elif etype == "evidence":
                self._add_evidence_card(ev)
            elif etype == "error":
                self._add_error_card(str(ev.get("message") or "未知错误"))
                self.lbl_status.setText("出错中止")
            elif etype == "finished":
                self._active_turn_card = None
                self._set_running_ui(False)
                if not self.lbl_status.text() or "思考" in self.lbl_status.text() or "输出" in self.lbl_status.text():
                    self.lbl_status.setText("就绪")

        def shutdown(self):
            try:
                self.session.stop()
                self.session.toolbox.cleanup()
            except Exception:
                pass
