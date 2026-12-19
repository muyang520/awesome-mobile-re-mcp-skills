#!/usr/bin/env python3
"""MuScrcpy Full-Stack Live MCP Server Bridge (Android + iOS + MuProxy HTTP/HTTPS/WS/SOCKS5/H3).

Exposes live MuScrcpy device control and live MuProxy traffic inspection to external AI agents
(Claude Code, Codex, Cursor, Antigravity, Windsurf, Cline) via:
1. In-process Streamable HTTP JSON-RPC MCP endpoint (`http://127.0.0.1:18099/mcp`) hosted inside MuScrcpy GUI
2. Stdio JSON-RPC 2.0 CLI (`python3 mcp_bridge.py --stdio`), which transparently forwards to the live
   running MuScrcpy GUI when open (sharing live active capture & fleet state!) and falls back to
   standalone local execution when GUI is closed.
"""
import argparse
import base64
import datetime
import glob
import http.server
import json
import os
import shutil
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import drivers  # noqa: E402
import fleet  # noqa: E402
import muproxy_utils  # noqa: E402
import re_agent  # noqa: E402

DEFAULT_MCP_HTTP_PORT = 18099
MCP_SERVER_NAME = "muscrcpy-mcp"
MCP_SERVER_VERSION = "1.4.0"


MCP_TOOLS = [
    {
        "name": "muscrcpy_list_devices",
        "description": "List all connected Android and iOS devices managed by MuScrcpy (online status, screen resolution, transport, frontmost app).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "muscrcpy_screen_observe",
        "description": "Capture a live screenshot and foreground app info from an Android or iOS device.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "device_id": {"type": "string", "description": "Optional device id/serial/alias (empty = first online device)"},
                "include_base64": {"type": "boolean", "description": "Include base64 image block in MCP response (default false)"},
            },
        },
    },
    {
        "name": "muscrcpy_device_act",
        "description": "Control an Android or iOS device: tap, long_press, swipe, type, press (home/back/wake/lock), launch_app, terminate_app.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "device_id": {"type": "string", "description": "Optional device id/serial/alias"},
                "action": {
                    "type": "string",
                    "enum": ["tap", "long_press", "swipe", "type", "press", "launch_app", "terminate_app"],
                },
                "x": {"type": "number"},
                "y": {"type": "number"},
                "x2": {"type": "number"},
                "y2": {"type": "number"},
                "duration": {"type": "number"},
                "text": {"type": "string"},
                "key": {"type": "string"},
                "app_id": {"type": "string", "description": "Android package name or iOS bundle ID"},
            },
            "required": ["action"],
        },
    },
    {
        "name": "muscrcpy_proxy_control",
        "description": "Query, start, stop, or clear MuProxy self-developed capture engine (HTTP/HTTPS/HTTP2/WebSocket frames/SOCKS5/HTTP3 Alt-Svc downgrade).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["status", "start", "stop", "clear"], "default": "status"},
                "port": {"type": "integer", "description": "Listen port when starting (default 8080)"},
                "filter_noise": {"type": "boolean", "description": "Exclude background OS noise domains (default true)"},
            },
        },
    },
    {
        "name": "muscrcpy_traffic_list",
        "description": "List captured HTTP/HTTPS/WebSocket/SOCKS5 traffic flows with optional domain, keyword, or method filtering.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "host": {"type": "string", "description": "Domain substring filter"},
                "keyword": {"type": "string", "description": "Path/URL/note keyword filter"},
                "method": {"type": "string", "description": "GET/POST/WS/SOCKS5/TLS_PIN filter"},
                "limit": {"type": "integer", "description": "Max records (default 30, max 100)"},
            },
        },
    },
    {
        "name": "muscrcpy_traffic_detail",
        "description": "Read full request & response headers, decoded Brotli/Gzip/Zstd JSON or Protobuf body, and reproducible cURL for a specific flow_id.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "flow_id": {"type": "string", "description": "Flow ID such as 'flow-000012'"},
            },
            "required": ["flow_id"],
        },
    },
    {
        "name": "muscrcpy_ws_frames",
        "description": "Read dissected RFC 6455 WebSocket single-frame messages (direction send/recv, text/binary/ping/pong, decoded JSON/Protobuf/Hex) for a WS/WSS flow.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "flow_id": {"type": "string", "description": "WebSocket flow ID such as 'flow-000015'"},
                "limit": {"type": "integer", "description": "Max frames to return (default 50)"},
            },
            "required": ["flow_id"],
        },
    },
    {
        "name": "muscrcpy_traffic_diff",
        "description": "Perform differential analysis on two captured requests (flow_id_a vs flow_id_b) to isolate dynamic signature, token, nonce, and timestamp fields.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "flow_id_a": {"type": "string"},
                "flow_id_b": {"type": "string"},
            },
            "required": ["flow_id_a", "flow_id_b"],
        },
    },
    {
        "name": "muscrcpy_traffic_replay",
        "description": "Replay or send a custom/modified HTTP/HTTPS request through MuProxy Composer and record the live response.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "method": {"type": "string", "default": "GET"},
                "url": {"type": "string"},
                "headers": {"type": "object"},
                "body": {"type": "string"},
            },
            "required": ["url"],
        },
    },
    {
        "name": "muscrcpy_rewrite_rules",
        "description": "Get or update live Request/Response Rewrite & Map Local Mock rules in MuProxy.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["get", "set"], "default": "get"},
                "rules": {"type": "array", "items": {"type": "object"}},
            },
        },
    },
    {
        "name": "muscrcpy_android_cert_and_proxy",
        "description": "One-click install MuProxy Root CA into Android System Trusted Store (`cacerts`), or set/clear Android global HTTP proxy via ADB.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["install_system_ca", "set_proxy", "clear_proxy"]},
                "serial": {"type": "string", "description": "Optional Android ADB serial (empty = first online Android)"},
                "port": {"type": "integer", "description": "Proxy port for set_proxy (default active MuProxy port or 8080)"},
            },
            "required": ["action"],
        },
    },
    {
        "name": "muscrcpy_clear_cache",
        "description": "Clear Android foreground/target app network & disk caches (or full app data reset), or clean local MuScrcpy historical capture caches.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "enum": ["android_app", "local_captures"], "default": "android_app"},
                "serial": {"type": "string", "description": "Optional Android serial"},
                "package_name": {"type": "string", "description": "Optional Android package (empty = auto-detect foreground app)"},
                "full_reset": {"type": "boolean", "description": "Full pm clear reset instead of safe cache-only clear (default false)"},
                "relaunch": {"type": "boolean", "description": "Cold-relaunch app after clearing cache (default true)"},
            },
        },
    },
    {
        "name": "muscrcpy_frida_probe",
        "description": "Execute a bounded Frida 16/17 probe ('ios_http', 'ios_crypto', 'android_http', 'android_crypto', or 'custom') against an authorized app.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "device_id": {"type": "string"},
                "target": {"type": "string", "description": "Bundle ID / package name (empty = frontmost)"},
                "preset": {"type": "string", "enum": ["ios_http", "ios_crypto", "android_http", "android_crypto", "custom"]},
                "script_code": {"type": "string"},
                "duration_sec": {"type": "number"},
            },
        },
    },
    {
        "name": "muscrcpy_install_package",
        "description": "Install an .apk onto Android or .ipa onto iOS.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "package_path": {"type": "string"},
                "device_id": {"type": "string"},
            },
            "required": ["package_path"],
        },
    },
]


class MuScrcpyMcpDispatcher:
    """Executes all 14 Full-Stack MCP tools against a live or standalone FleetManager + MitmCaptureManager."""

    def __init__(self, fleet_mgr=None, mitm_mgr=None, on_ui_sync=None):
        self.fleet = fleet_mgr or fleet.FleetManager()
        self.mitm = mitm_mgr or drivers.MitmCaptureManager()
        self._on_ui_sync = on_ui_sync
        self._cached_devices = []

    def _resolve_devices(self, refresh=False):
        if refresh or not self._cached_devices:
            self._cached_devices = self.fleet.discover_all_devices()
        return self._cached_devices

    def _pick_device(self, device_id="", platform_filter=""):
        devs = self._resolve_devices(refresh=True)
        q = (device_id or "").strip().lower()
        for d in devs:
            if platform_filter and d.get("platform") != platform_filter:
                continue
            if not q:
                if d.get("online"):
                    return d
            else:
                fields = [d.get("id", ""), d.get("serial", ""), d.get("udid", ""), d.get("alias", ""), d.get("name", ""), d.get("wifi_ip", "")]
                if any(q == str(f).lower() or q in str(f).lower() for f in fields if f):
                    return d
        for d in devs:
            if (not platform_filter or d.get("platform") == platform_filter) and d.get("online"):
                return d
        return devs[0] if (devs and not platform_filter) else None

    def _latest_capture_dir(self):
        st = self.mitm.status()
        if st.get("capture_dir") and os.path.isdir(st["capture_dir"]):
            return st["capture_dir"]
        cap_root = os.path.expanduser("~/.muscrcpy_captures")
        cands = sorted(glob.glob(os.path.join(cap_root, "cap_*")), reverse=True)
        for c in cands:
            if os.path.isfile(os.path.join(c, "flows.jsonl")):
                return c
        return ""

    def _load_all_flows(self):
        cdir = self._latest_capture_dir()
        if not cdir:
            return cdir, []
        idx_p = os.path.join(cdir, "flows.jsonl")
        if not os.path.isfile(idx_p):
            return cdir, []
        out = []
        try:
            with open(idx_p, "r", encoding="utf-8", errors="replace") as fh:
                for ln in fh:
                    s = ln.strip()
                    if s:
                        try:
                            out.append(json.loads(s))
                        except json.JSONDecodeError:
                            continue
        except OSError:
            pass
        return cdir, out

    def call_tool(self, name, args):
        args = args if isinstance(args, dict) else {}
        aliases = {
            "muscrcpy_device_observe": "muscrcpy_screen_observe",
            "muscrcpy_android_cert": "muscrcpy_android_cert_and_proxy",
        }
        name = aliases.get(name, name)
        if name == "muscrcpy_list_devices":
            devs = self._resolve_devices(refresh=True)
            safe = [{k: v for k, v in d.items() if k != "token"} for d in devs]
            return {"ok": True, "count": len(safe), "devices": safe}

        if name == "muscrcpy_screen_observe":
            dev = self._pick_device(args.get("device_id", ""))
            if not dev:
                return {"ok": False, "error": "No connected Android or iOS device found."}
            tb = re_agent.REToolbox(self.fleet, lambda: dev, None, lambda _e: None, mitm_mgr=self.mitm)
            res = tb._tool_device_observe({"note": "mcp_observe"})
            b64 = res.pop("_attach_image_b64", "")
            mime = res.pop("_attach_image_mime", "image/jpeg")
            if args.get("include_base64") and b64:
                res["_mcp_image"] = {"data": b64, "mimeType": mime}
            return res

        if name == "muscrcpy_device_act":
            dev = self._pick_device(args.get("device_id", ""))
            if not dev:
                return {"ok": False, "error": "No connected Android or iOS device found."}
            tb = re_agent.REToolbox(self.fleet, lambda: dev, None, lambda _e: None, mitm_mgr=self.mitm)
            return tb._tool_device_act(args)

        if name == "muscrcpy_proxy_control":
            act = (args.get("action") or "status").strip().lower()
            if act == "status":
                st = self.mitm.status()
                cdir, flows = self._load_all_flows()
                st["active_or_latest_capture_dir"] = cdir
                st["captured_flow_count"] = len(flows)
                st["supported_protocols"] = ["HTTP/1.1", "HTTPS MITM", "HTTP/2", "WebSocket Frames", "SOCKS5 (Same Port)", "HTTP/3 Alt-Svc Downgrade"]
                return {"ok": True, **st}
            if act == "start":
                if self.mitm.is_running():
                    return {"ok": True, "already_running": True, **self.mitm.status()}
                port = int(args.get("port") or 8080)
                ts = datetime.datetime.now().strftime("cap_%Y%m%d_%H%M%S")
                cap_dir = os.path.join(os.path.expanduser("~/.muscrcpy_captures"), ts)
                excludes = list(drivers.DEFAULT_EXCLUDED_HOSTS) if args.get("filter_noise", True) else []
                res = self.mitm.start(capture_dir=cap_dir, port=port, exclude_hosts=excludes, allow_fallback=True)
                if self._on_ui_sync:
                    self._on_ui_sync("proxy_state")
                return res
            if act == "stop":
                res = self.mitm.stop()
                if self._on_ui_sync:
                    self._on_ui_sync("proxy_state")
                return res
            if act == "clear":
                res = self.mitm.clear_flows(self._latest_capture_dir())
                if self._on_ui_sync:
                    self._on_ui_sync("proxy_clear")
                return res
            return {"ok": False, "error": f"Unknown proxy action: {act}"}

        if name == "muscrcpy_traffic_list":
            cdir, flows = self._load_all_flows()
            host_kw = (args.get("host") or "").strip().lower()
            kw = (args.get("keyword") or "").strip().lower()
            m_flt = (args.get("method") or "").strip().upper()
            limit = min(max(int(args.get("limit") or 30), 1), 100)
            matched = []
            for f in flows:
                if host_kw and host_kw not in str(f.get("host") or "").lower():
                    continue
                if m_flt and str(f.get("method") or "").upper() != m_flt:
                    continue
                if kw:
                    hay = f"{f.get('url','')} {f.get('full_path','')} {f.get('status_code','')} {f.get('note','')}".lower()
                    if kw not in hay:
                        continue
                matched.append(
                    {
                        "flow_id": f.get("flow_id"),
                        "method": f.get("method"),
                        "status_code": f.get("status_code"),
                        "scheme": f.get("scheme"),
                        "proto": f.get("proto", ""),
                        "via_socks5": bool(f.get("via_socks5")),
                        "h3_downgraded": bool(f.get("h3_downgraded")),
                        "host": f.get("host"),
                        "full_path": (f.get("full_path") or "")[:180],
                        "duration_ms": f.get("duration_ms"),
                        "response_size": f.get("response_size"),
                    }
                )
            return {
                "ok": True,
                "capture_dir": cdir,
                "total_flows": len(flows),
                "matched_count": len(matched),
                "flows": matched[-limit:],
            }

        if name == "muscrcpy_traffic_detail":
            fid = (args.get("flow_id") or "").strip()
            _, flows = self._load_all_flows()
            rec = next((x for x in flows if x.get("flow_id") == fid), None)
            if not rec:
                return {"ok": False, "error": f"flow_id '{fid}' not found."}
            det = self.mitm.read_flow_detail(rec)
            return {
                "ok": True,
                "flow": {k: v for k, v in rec.items() if k not in ("request_headers", "response_headers")},
                "request_line": det["request_line"],
                "request_headers": det["request_headers"],
                "request_body": det["request_body"][:12000],
                "response_line": det["response_line"],
                "response_headers": det["response_headers"],
                "response_body": det["response_body"][:12000],
                "ws_frame_count": len(det.get("ws_frames") or []),
                "curl": det["curl"],
            }

        if name == "muscrcpy_ws_frames":
            fid = (args.get("flow_id") or "").strip()
            limit = min(max(int(args.get("limit") or 50), 1), 300)
            _, flows = self._load_all_flows()
            rec = next((x for x in flows if x.get("flow_id") == fid), None)
            if not rec:
                return {"ok": False, "error": f"flow_id '{fid}' not found."}
            frames = self.mitm.read_ws_frames(rec, limit=limit)
            clean_frames = [
                {
                    "seq": fr.get("seq"),
                    "ts": fr.get("ts"),
                    "dir": fr.get("dir"),
                    "type": fr.get("type"),
                    "size": fr.get("size"),
                    "compressed": bool(fr.get("compressed")),
                    "decoded_body": fr.get("decoded_body", "")[:3000],
                }
                for fr in frames
            ]
            return {"ok": True, "flow_id": fid, "url": rec.get("url"), "frame_count": len(clean_frames), "frames": clean_frames}

        if name == "muscrcpy_traffic_diff":
            fa_id = (args.get("flow_id_a") or "").strip()
            fb_id = (args.get("flow_id_b") or "").strip()
            _, flows = self._load_all_flows()
            fa = next((x for x in flows if x.get("flow_id") == fa_id), None)
            fb = next((x for x in flows if x.get("flow_id") == fb_id), None)
            if not fa or not fb:
                return {"ok": False, "error": f"Could not find both flows ({fa_id}, {fb_id})."}
            da = self.mitm.read_flow_detail(fa)
            db = self.mitm.read_flow_detail(fb)
            diff_res = muproxy_utils.diff_flows(fa, da, fb, db)
            return {"ok": True, **diff_res, "report": muproxy_utils.format_diff_report(diff_res)}

        if name == "muscrcpy_traffic_replay":
            res = self.mitm.replay_request(
                args.get("method") or "GET",
                args.get("url") or "",
                headers=args.get("headers") or {},
                body=args.get("body") or "",
            )
            return res

        if name == "muscrcpy_rewrite_rules":
            act = (args.get("action") or "get").strip().lower()
            if act == "set":
                self.mitm.set_rewrite_rules(args.get("rules") or [])
                if self._on_ui_sync:
                    self._on_ui_sync("rewrite_rules")
            return {"ok": True, "rules": self.mitm.get_rewrite_rules()}

        if name == "muscrcpy_android_cert_and_proxy":
            act = (args.get("action") or "").strip().lower()
            serial = (args.get("serial") or "").strip()
            if not serial:
                adev = self._pick_device("", platform_filter="android")
                serial = (adev.get("serial") if adev else "") or ""
            if act == "install_system_ca":
                ca_p = (self.mitm.get_ca_info().get("ca_cert") or "")
                return drivers.install_android_system_ca(serial, ca_cert_path=ca_p or None)
            if act == "set_proxy":
                port = int(args.get("port") or self.mitm.status().get("port") or 8080)
                return drivers.set_android_http_proxy(serial, drivers.get_lan_ip(), port)
            if act == "clear_proxy":
                return drivers.clear_android_http_proxy(serial)
            return {"ok": False, "error": f"Unknown action: {act}"}

        if name == "muscrcpy_clear_cache":
            tgt = (args.get("target") or "android_app").strip().lower()
            if tgt in ("local_captures", "all_local"):
                t_mode = "captures" if tgt == "local_captures" else "all"
                return drivers.clear_local_muscrcpy_cache(target=t_mode, mitm_mgr=self.mitm)
            serial = (args.get("serial") or "").strip()
            if not serial:
                adev = self._pick_device("", platform_filter="android")
                serial = (adev.get("serial") if adev else "") or ""
            return drivers.clear_android_app_cache(
                serial,
                package_name=args.get("package_name") or "",
                full_reset=bool(args.get("full_reset", False)),
                relaunch=bool(args.get("relaunch", True)),
            )

        if name == "muscrcpy_frida_probe":
            dev = self._pick_device(args.get("device_id", ""))
            if not dev:
                return {"ok": False, "error": "No connected device found."}
            tb = re_agent.REToolbox(self.fleet, lambda: dev, None, lambda _e: None, mitm_mgr=self.mitm)
            return tb._tool_frida_probe(args)

        if name == "muscrcpy_install_package":
            pkg_p = args.get("package_path") or ""
            if not os.path.isfile(pkg_p):
                return {"ok": False, "error": f"File not found: {pkg_p}"}
            ext = os.path.splitext(pkg_p)[1].lower()
            plat = "android" if ext == ".apk" else ("ios" if ext == ".ipa" else "")
            dev = self._pick_device(args.get("device_id", ""), platform_filter=plat)
            if not dev:
                return {"ok": False, "error": f"No matching online {plat or 'mobile'} device found."}
            return self.fleet.install_package(dev, pkg_p)

        raise KeyError(f"Unknown MCP tool: {name}")

    def handle_jsonrpc(self, msg):
        """Process a single MCP JSON-RPC 2.0 request/notification dict and return response dict (or None)."""
        method = msg.get("method", "")
        req_id = msg.get("id")
        params = msg.get("params") or {}

        if req_id is None:
            return None

        if method == "initialize":
            client_ver = params.get("protocolVersion") or "2024-11-05"
            supported = client_ver if client_ver in ("2024-11-05", "2025-03-26") else "2024-11-05"
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": supported,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": MCP_SERVER_NAME, "version": MCP_SERVER_VERSION},
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS}}

        if method == "tools/call":
            tname = params.get("name", "")
            targs = params.get("arguments") or {}
            try:
                out = self.call_tool(tname, targs)
                img_blk = out.pop("_mcp_image", None) if isinstance(out, dict) else None
                content = [{"type": "text", "text": json.dumps(out, ensure_ascii=False, indent=2)}]
                if isinstance(img_blk, dict) and img_blk.get("data"):
                    content.append({"type": "image", "data": img_blk["data"], "mimeType": img_blk.get("mimeType", "image/jpeg")})
                is_err = isinstance(out, dict) and (out.get("ok") is False)
                return {"jsonrpc": "2.0", "id": req_id, "result": {"content": content, "isError": bool(is_err)}}
            except KeyError as exc:
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": str(exc)}}
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False)}],
                        "isError": True,
                    },
                }

        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


class _ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True


class LiveMcpHttpServer:
    """In-process Streamable HTTP MCP 2025-03-26 / 2024-11-05 Server embedded inside MuScrcpy GUI."""

    def __init__(self, dispatcher, host="127.0.0.1", port=DEFAULT_MCP_HTTP_PORT):
        self.dispatcher = dispatcher
        self.host = host
        self.port = int(port)
        self._httpd = None
        self._thread = None

    def is_running(self):
        return self._httpd is not None and self._thread is not None and self._thread.is_alive()

    def endpoint_url(self):
        return f"http://{self.host}:{self.port}/mcp"

    def start(self, port=None):
        if self.is_running():
            return {"ok": True, "port": self.port, "url": self.endpoint_url()}
        if port is not None:
            self.port = int(port)
        parent = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def _send_json(self, code, obj):
                raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_OPTIONS(self):
                self.send_response(204)
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
                self.send_header("Access-Control-Allow-Headers", "Content-Type, Accept, MCP-Protocol-Version")
                self.end_headers()

            def do_GET(self):
                if self.path.startswith("/health") or self.path == "/":
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "server": MCP_SERVER_NAME,
                            "version": MCP_SERVER_VERSION,
                            "mcp_url": parent.endpoint_url(),
                            "tools": len(MCP_TOOLS),
                        },
                    )
                    return
                self._send_json(405, {"error": "POST JSON-RPC 2.0 to /mcp"})

            def do_POST(self):
                if not (self.path.startswith("/mcp") or self.path == "/"):
                    self._send_json(404, {"error": "Not found"})
                    return
                ln = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(ln).decode("utf-8", errors="replace") if ln > 0 else ""
                try:
                    payload = json.loads(raw)
                except json.JSONDecodeError as exc:
                    self._send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}})
                    return
                if isinstance(payload, list):
                    resps = [r for r in (parent.dispatcher.handle_jsonrpc(m) for m in payload if isinstance(m, dict)) if r is not None]
                    if not resps:
                        self.send_response(202)
                        self.end_headers()
                        return
                    self._send_json(200, resps)
                    return
                resp = parent.dispatcher.handle_jsonrpc(payload)
                if resp is None:
                    self.send_response(202)
                    self.end_headers()
                    return
                self._send_json(200, resp)

        try:
            srv = _ThreadingHTTPServer((self.host, self.port), _Handler)
        except OSError:
            # Auto-fallback to random free port if default port is busy
            srv = _ThreadingHTTPServer((self.host, 0), _Handler)
        self.port = int(srv.server_address[1])
        self._httpd = srv
        self._thread = threading.Thread(target=srv.serve_forever, name="muscrcpy-mcp-http", daemon=True)
        self._thread.start()
        return {"ok": True, "port": self.port, "url": self.endpoint_url(), "tools": len(MCP_TOOLS)}

    def stop(self):
        srv = self._httpd
        self._httpd = None
        if srv is not None:
            try:
                srv.shutdown()
            except Exception:
                pass
            try:
                srv.server_close()
            except Exception:
                pass
        self._thread = None
        return {"ok": True}


def resolve_stdio_command(live_port=DEFAULT_MCP_HTTP_PORT):
    """Build portable stdio MCP command snippets for Claude Code, Codex, Cursor, and Antigravity."""
    py_exe = shutil.which("python3") or sys.executable
    if getattr(sys, "frozen", False):
        # When running inside packaged MuScrcpy.app, point stdio config to source script if available or HTTP URL
        cand = os.path.abspath(__file__)
        script_path = cand
    else:
        script_path = os.path.abspath(__file__)
    http_url = f"http://127.0.0.1:{int(live_port)}/mcp"
    stdio_json = {
        "mcpServers": {
            "muscrcpy": {
                "command": py_exe,
                "args": [script_path, "--stdio", "--port", str(int(live_port))],
            }
        }
    }
    http_json = {
        "mcpServers": {
            "muscrcpy": {
                "type": "http",
                "url": http_url,
            }
        }
    }
    claude_cmd = f"claude mcp add --transport http muscrcpy {http_url}"
    codex_toml = (
        f"[mcp_servers.muscrcpy]\n"
        f'type = "stdio"\n'
        f'command = "{py_exe}"\n'
        f'args = ["{script_path}", "--stdio", "--port", "{int(live_port)}"]\n'
    )
    return {
        "http_url": http_url,
        "stdio_json": json.dumps(stdio_json, ensure_ascii=False, indent=2),
        "http_json": json.dumps(http_json, ensure_ascii=False, indent=2),
        "claude_cli_cmd": claude_cmd,
        "codex_toml": codex_toml,
        "python": py_exe,
        "script_path": script_path,
    }


def register_mcp_into_claude_code(live_port=DEFAULT_MCP_HTTP_PORT):
    """Non-destructively upsert `muscrcpy` MCP server into `~/.claude.json`."""
    p = os.path.expanduser("~/.claude.json")
    data = {}
    if os.path.isfile(p):
        try:
            with open(p, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except Exception:
            return {"ok": False, "error": "无法解析现有 ~/.claude.json，为保护数据已跳过自动写入，请复制配置命令手动添加。"}
    if not isinstance(data, dict):
        data = {}
    info = resolve_stdio_command(live_port)
    servers = data.setdefault("mcpServers", {})
    if not isinstance(servers, dict):
        servers = {}
        data["mcpServers"] = servers
    servers["muscrcpy"] = {
        "type": "http",
        "url": info["http_url"],
    }
    tmp = f"{p}.tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)
    os.replace(tmp, p)
    return {"ok": True, "path": p, "url": info["http_url"]}


def _forward_to_live_gui(msg, port):
    url = f"http://127.0.0.1:{int(port)}/mcp"
    raw = json.dumps(msg, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=raw, headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=45) as resp:
        if resp.status == 202:
            return True, None
        body = resp.read().decode("utf-8", errors="replace")
        return True, (json.loads(body) if body.strip() else None)


def run_stdio_loop(live_port=DEFAULT_MCP_HTTP_PORT):
    """Stdio MCP loop: forwards to live MuScrcpy GUI HTTP server if running, else executes locally."""
    local_disp = None
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}) + "\n")
            sys.stdout.flush()
            continue

        resp = None
        forwarded = False
        try:
            forwarded, resp = _forward_to_live_gui(msg, live_port)
        except Exception:
            forwarded = False

        if not forwarded:
            if local_disp is None:
                local_disp = MuScrcpyMcpDispatcher()
            resp = local_disp.handle_jsonrpc(msg)

        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()


def main():
    ap = argparse.ArgumentParser(description="MuScrcpy Full-Stack MCP Server Bridge")
    ap.add_argument("--stdio", action="store_true", help="Run JSON-RPC 2.0 MCP over stdio")
    ap.add_argument("--http", action="store_true", help="Run standalone Streamable HTTP MCP server")
    ap.add_argument("--port", type=int, default=DEFAULT_MCP_HTTP_PORT, help="Live MCP HTTP port (default 18099)")
    ap.add_argument("--self-test", action="store_true", help="Run self-test of HTTP + stdio MCP bridge")
    args = ap.parse_args()

    if args.self_test:
        disp = MuScrcpyMcpDispatcher()
        srv = LiveMcpHttpServer(disp, port=0)
        st = srv.start()
        try:
            ok1, r_init = _forward_to_live_gui({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}, st["port"])
            ok2, r_list = _forward_to_live_gui({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}, st["port"])
            ok3, r_px = _forward_to_live_gui(
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "muscrcpy_proxy_control", "arguments": {"action": "status"}}},
                st["port"],
            )
            tools = ((r_list or {}).get("result") or {}).get("tools") or []
            ok_all = bool(ok1 and ok2 and ok3 and len(tools) == len(MCP_TOOLS) and r_init["result"]["serverInfo"]["name"] == MCP_SERVER_NAME)
            print(json.dumps({"ok": ok_all, "tools": len(tools), "mcp_url": st["url"]}, ensure_ascii=False))
            sys.exit(0 if ok_all else 1)
        finally:
            srv.stop()

    if args.http:
        disp = MuScrcpyMcpDispatcher()
        srv = LiveMcpHttpServer(disp, port=args.port)
        st = srv.start()
        print(json.dumps(st, ensure_ascii=False), flush=True)
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            srv.stop()
        return

    run_stdio_loop(live_port=args.port)


if __name__ == "__main__":
    main()
