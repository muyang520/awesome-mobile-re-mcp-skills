#!/usr/bin/env python3
"""Unified iOS Reverse Engineering MCP Server (`ios-re-mcp`).

100% Python 3 standard library JSON-RPC 2.0 MCP stdio server designed for:
  - Roothide (arm64e iPhone 13 Pro), Rootless, and Rootful jailbroken iOS devices
  - Reverse-engineering-grade UI inspection (`topViewController` + `UIControl` target-action + IDA addresses)
  - Pluggable zero-Xcode/zero-WDA UI click drivers (`frida` 0-tweak, `witchan`, `zxtouch`, `wda`) with auto-`iproxy`
  - Scoped `mitmproxy` capture + 1-call `ios_act_and_capture` with automatic `http_packet_differ` field confirmation
  - Authorized IPA FairPlay `cryptid` gate (`macho_ipa_triage`), Frida 17 runtime probes, ASLR math, and SHA-256 `evidence_bus`

Usage:
  python3 mcp_servers/ios_re_mcp/server.py
  python3 mcp_servers/ios_re_mcp/server.py --list-tools
"""
import argparse
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time


SERVER_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(SERVER_DIR))
if SERVER_DIR not in sys.path:
    sys.path.insert(0, SERVER_DIR)

import drivers  # noqa: E402


SERVER_NAME = "ios-re-mcp"
SERVER_VERSION = "1.0.0"

IOS_SCRIPTS = {
    "runtime_inspector": os.path.join(REPO_ROOT, "skills", "ios-macho-re", "scripts", "frida17_ios_runtime_inspector.js"),
    "crypto_tracer": os.path.join(REPO_ROOT, "skills", "ios-macho-re", "scripts", "frida17_ios_crypto_tracer.js"),
    "network_and_pinning": os.path.join(REPO_ROOT, "skills", "ios-macho-re", "scripts", "frida17_ios_network_and_pinning.js"),
    "anti_detect": os.path.join(REPO_ROOT, "skills", "ios-macho-re", "scripts", "frida17_ios_anti_detect.js"),
    "flutter_boringssl": os.path.join(REPO_ROOT, "skills", "flutter-https-capture", "scripts", "frida17_flutter_boringssl_bypass.js"),
}

MACHO_TRIAGE_SCRIPT = os.path.join(REPO_ROOT, "skills", "ios-macho-re", "scripts", "macho_ipa_triage.py")
HTTP_DIFFER_SCRIPT = os.path.join(REPO_ROOT, "skills", "protocol-sign-reconstruct", "scripts", "http_packet_differ.py")
EVIDENCE_BUS_SCRIPT = os.path.join(REPO_ROOT, "skills", "mobile-auto-re-orchestrator", "scripts", "evidence_bus.py")


def _configure_utf8_stdio():
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def _load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class IosReMcpServer:
    def __init__(self):
        self.iproxy = drivers.IproxyManager()
        self.ios_agent = drivers.IosReAgentDriver(self.iproxy)
        self.frida_ui = drivers.FridaUIDriver()
        self.witchan = drivers.WitchanDriver(self.iproxy)
        self.zxtouch = drivers.ZXTouchDriver(self.iproxy)
        self.wda = drivers.WdaDriver(self.iproxy)
        self.mitm = drivers.MitmCaptureManager()

    def tool_definitions(self):
        return [
            {
                "name": "ios_device_preflight",
                "description": (
                    "Read-only iOS device & environment preflight: discovers connected USB iPhones (UDID, model such as iPhone 13 Pro, "
                    "iOS version, arm64e arch), checks host tools, and optionally probes active UI click drivers "
                    "(frida 0-tweak, witchan:8090, zxtouch:6000, wda:8100) with automatic iproxy forwarding. Supports Roothide/Rootless/Rootful."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "probe_drivers": {
                            "type": "boolean",
                            "description": "Whether to probe on-device witchan/zxtouch/wda ports over auto-iproxy (default: true).",
                        }
                    },
                },
            },
            {
                "name": "ios_list_apps",
                "description": "Lists installed and running apps on the connected iOS device via Frida (`bundle_id`, `name`, `pid`).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "udid": {"type": "string", "description": "Optional iOS device UDID."},
                        "query": {"type": "string", "description": "Optional substring filter on app name or bundle_id."},
                    },
                },
            },
            {
                "name": "ios_prepare_ipa",
                "description": (
                    "Authorized IPA intake & FairPlay cryptid gate: inspects a local .ipa (or acquires from an authorized test device "
                    "via bagbak when explicitly requested with authorized_scope), verifies cryptid==0 on BOTH main binary and every "
                    "embedded Frameworks/*.framework, classifies tech stack, and extracts Info.plist capture_hints."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "ipa_path": {"type": "string", "description": "Path to existing local .ipa or Mach-O binary."},
                        "bundle_id": {"type": "string", "description": "Target iOS bundle ID when acquiring from an authorized test device."},
                        "output_dir": {"type": "string", "description": "Local Mac output directory for acquired IPA."},
                        "acquire_tool": {
                            "type": "string",
                            "enum": ["check_only", "bagbak"],
                            "description": "How to handle missing local ipa_path (`check_only` gives instructions; `bagbak` invokes installed bagbak on authorized device).",
                        },
                        "udid": {"type": "string", "description": "Optional iOS device UDID."},
                        "authorized_scope": {"type": "string", "description": "Recorded written authorization scope for device extraction."},
                    },
                },
            },
            {
                "name": "ios_screen_inspect",
                "description": (
                    "Reverse-engineering-grade iOS screen inspector: captures screenshot, reads foreground topViewController + module + IDA address, "
                    "lists interactive UIControls WITH targetClass/actionSelector/idaAddr and sensitive-field flags, and optionally runs Mac-native Vision OCR."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target_app": {"type": "string", "description": "Optional bundle_id or PID (defaults to frontmost app)."},
                        "udid": {"type": "string", "description": "Optional iOS device UDID."},
                        "screenshot_path": {"type": "string", "description": "Optional PNG path to save screenshot."},
                        "use_ocr": {"type": "boolean", "description": "Run macOS Vision OCR on screenshot (auto-enabled if UIKit element tree is empty, e.g., Flutter/Unity)."},
                        "max_elements": {"type": "integer", "description": "Maximum UI elements to return (default 80)."},
                    },
                },
            },
            {
                "name": "ios_ui_act",
                "description": (
                    "Performs one controlled iOS UI action (tap, swipe, input_text, press, launch_app, terminate_app) via pluggable drivers "
                    "(`auto`: bundled ios_re_agent:8099 SpringBoard HID + frida UIKit -> witchan -> zxtouch -> wda with auto-iproxy). "
                    "Blocks password/OTP/CAPTCHA/payment unless human_confirmed=true."
                ),
                "inputSchema": {
                    "type": "object",
                    "required": ["action"],
                    "properties": {
                        "action": {"type": "string", "enum": ["tap", "swipe", "input_text", "press", "launch_app", "terminate_app"]},
                        "driver": {"type": "string", "enum": ["auto", "ios_re_agent", "frida", "witchan", "zxtouch", "wda"]},
                        "target_app": {"type": "string", "description": "Bundle ID or PID for Frida UI driver or launch/terminate."},
                        "udid": {"type": "string", "description": "Optional iOS device UDID."},
                        "key": {"type": "string", "enum": ["home", "lock", "volume_up", "volume_down"], "description": "Hardware key for action='press'."},
                        "element_index": {"type": "integer", "description": "Element index from ios_screen_inspect."},
                        "text": {"type": "string", "description": "Element text label to tap, OR text to type for input_text."},
                        "input_value": {"type": "string", "description": "Text value to type when using input_text with element selection."},
                        "accessibility_id": {"type": "string", "description": "Target accessibilityIdentifier."},
                        "selector": {"type": "string", "description": "Target ObjC action selector substring (e.g. 'onLoginClicked:')."},
                        "x": {"type": "number", "description": "X coordinate for tap or swipe start."},
                        "y": {"type": "number", "description": "Y coordinate for tap or swipe start."},
                        "x2": {"type": "number", "description": "End X coordinate for swipe."},
                        "y2": {"type": "number", "description": "End Y coordinate for swipe."},
                        "human_confirmed": {"type": "boolean", "description": "Must be true ONLY after explicit human confirmation for sensitive actions."},
                    },
                },
            },
            {
                "name": "ios_capture_control",
                "description": (
                    "Starts, updates live host/path filters on, queries, or stops a scoped mitmproxy capture session "
                    "(automatically excludes Apple/iCloud/Crashlytics telemetry and writes raw .http files for http_packet_differ)."
                ),
                "inputSchema": {
                    "type": "object",
                    "required": ["action"],
                    "properties": {
                        "action": {"type": "string", "enum": ["start", "update_filter", "list_flows", "stop"]},
                        "capture_dir": {"type": "string", "description": "Directory to store capture_config.json, flows.jsonl, and raw .http files."},
                        "port": {"type": "integer", "description": "mitmdump listen port (default 8080)."},
                        "include_hosts": {"type": "array", "items": {"type": "string"}, "description": "Target host/domain substrings to capture."},
                        "exclude_hosts": {"type": "array", "items": {"type": "string"}, "description": "Hosts to exclude (defaults to Apple/analytics noise)."},
                        "path_contains": {"type": "string", "description": "Optional URL path substring filter."},
                        "methods": {"type": "array", "items": {"type": "string"}, "description": "Optional HTTP methods filter (e.g. ['POST'])."},
                        "correlation_id": {"type": "string", "description": "Correlation ID tagged onto captured flows."},
                        "limit": {"type": "integer", "description": "Max flows to return for list_flows (default 30)."},
                    },
                },
            },
            {
                "name": "ios_act_and_capture",
                "description": (
                    "Compound RE primitive: marks capture window -> triggers one iOS UI action -> waits for settle -> collects newly captured flows -> "
                    "automatically diffs matching requests with http_packet_differ and returns candidate dynamic/signature fields so the agent can ask the user "
                    "which field to reverse engineer (or lock onto target_fields if already specified)."
                ),
                "inputSchema": {
                    "type": "object",
                    "required": ["action", "capture_dir"],
                    "properties": {
                        "action": {"type": "string", "enum": ["tap", "swipe", "input_text", "launch_app"]},
                        "capture_dir": {"type": "string", "description": "Active mitmproxy capture directory."},
                        "correlation_id": {"type": "string", "description": "Correlation ID for this journey step."},
                        "driver": {"type": "string", "enum": ["auto", "ios_re_agent", "frida", "witchan", "zxtouch", "wda"]},
                        "target_app": {"type": "string"},
                        "udid": {"type": "string"},
                        "element_index": {"type": "integer"},
                        "text": {"type": "string"},
                        "input_value": {"type": "string"},
                        "accessibility_id": {"type": "string"},
                        "x": {"type": "number"},
                        "y": {"type": "number"},
                        "x2": {"type": "number"},
                        "y2": {"type": "number"},
                        "settle_seconds": {"type": "number", "description": "Seconds to wait for network requests after UI action (default 1.5)."},
                        "target_fields": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "Optional target field names already specified by the user (e.g. ['x-sign', 'body.data']).",
                        },
                        "human_confirmed": {"type": "boolean"},
                    },
                },
            },
            {
                "name": "ios_diff_packets",
                "description": (
                    "Runs http_packet_differ on 2+ captured flow_ids or raw .http file paths to normalize case-insensitive headers, "
                    "flatten nested JSON, split Cookie pairs, and classify dynamic timestamps/nonces/signatures/encrypted payloads."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "packet_paths": {"type": "array", "items": {"type": "string"}, "description": "Paths to 2+ raw .http capture files."},
                        "capture_dir": {"type": "string", "description": "Capture directory when selecting by flow_ids."},
                        "flow_ids": {"type": "array", "items": {"type": "string"}, "description": "2+ flow_ids from flows.jsonl."},
                    },
                },
            },
            {
                "name": "ios_runtime_probe",
                "description": (
                    "Runs a bundled Frida 17 arm64e PAC-safe iOS script (`runtime_inspector`, `crypto_tracer`, `network_and_pinning`, `anti_detect`) "
                    "for a bounded duration against the target app and returns structured logs plus script SHA-256."
                ),
                "inputSchema": {
                    "type": "object",
                    "required": ["script", "target_app"],
                    "properties": {
                        "script": {"type": "string", "enum": ["runtime_inspector", "crypto_tracer", "network_and_pinning", "anti_detect"]},
                        "target_app": {"type": "string", "description": "Bundle ID or PID."},
                        "mode": {"type": "string", "enum": ["attach", "spawn"], "description": "Attach to running process or spawn (default: attach)."},
                        "duration_sec": {"type": "number", "description": "Bounded capture duration in seconds (default 5, max 30)."},
                        "udid": {"type": "string", "description": "Optional iOS device UDID."},
                    },
                },
            },
            {
                "name": "ios_aslr_convert",
                "description": (
                    "Converts between IDA/Ghidra static addresses and live iOS runtime / LLDB addresses, accurately handling both "
                    "main executables (static __TEXT 0x100000000) and embedded Frameworks/*.framework (static __TEXT 0x0)."
                ),
                "inputSchema": {
                    "type": "object",
                    "required": ["module_base"],
                    "properties": {
                        "module_base": {"type": "string", "description": "Live runtime module base hex (e.g. '0x104a1c000')."},
                        "static_addr": {"type": "string", "description": "IDA/Ghidra static address hex to convert to runtime address."},
                        "runtime_addr": {"type": "string", "description": "Live runtime address hex to convert to IDA static address."},
                        "is_framework": {"type": "boolean", "description": "Set true for embedded Frameworks/*.framework (static __TEXT=0x0); false for main executable (0x100000000)."},
                        "module_name": {"type": "string", "description": "Optional module name for generated Frida/LLDB snippets."},
                    },
                },
            },
            {
                "name": "ios_evidence_record",
                "description": (
                    "Records, lists, validates, or renders Markdown reports from the SHA-256 6-stage evidence bus (`artifact`, `screen`, "
                    "`traffic`, `static`, `dynamic`, `verification`)."
                ),
                "inputSchema": {
                    "type": "object",
                    "required": ["command", "root"],
                    "properties": {
                        "command": {"type": "string", "enum": ["init", "append", "list", "validate", "report"]},
                        "root": {"type": "string", "description": "Evidence case directory."},
                        "case_id": {"type": "string"},
                        "target": {"type": "string"},
                        "scope": {"type": "string"},
                        "stage": {"type": "string", "enum": ["artifact", "screen", "traffic", "static", "dynamic", "verification"]},
                        "kind": {"type": "string"},
                        "correlation_id": {"type": "string"},
                        "summary": {"type": "string"},
                        "file": {"type": "string"},
                        "ingest": {"type": "boolean"},
                        "data": {"type": "object", "description": "Key-value metadata dictionary for append."},
                        "format": {"type": "string", "enum": ["json", "markdown"]},
                    },
                },
            },
        ]

    # --- Tool Handlers ---

    def _handle_device_preflight(self, args):
        probe = args.get("probe_drivers", True)
        return drivers.discover_ios_devices(self.iproxy, probe_drivers=bool(probe))

    def _handle_list_apps(self, args):
        res = drivers.list_ios_apps(udid=args.get("udid"))
        query = str(args.get("query") or "").strip().lower()
        if res.get("ok") and query:
            filtered = [
                a for a in res["apps"] if query in a["name"].lower() or query in a["bundle_id"].lower()
            ]
            res["apps"] = filtered
            res["count"] = len(filtered)
            res["query"] = query
        return res

    def _handle_prepare_ipa(self, args):
        ipa_path = args.get("ipa_path")
        bundle_id = args.get("bundle_id")
        output_dir = args.get("output_dir") or os.path.join(os.getcwd(), "work", bundle_id or "ios-target")
        acquire_tool = args.get("acquire_tool", "check_only")
        udid = args.get("udid")
        scope = str(args.get("authorized_scope") or "").strip()

        if not ipa_path:
            if not bundle_id:
                return {"ok": False, "error": "Provide either `ipa_path` (local .ipa) or `bundle_id` (on-device app)."}
            os.makedirs(output_dir, exist_ok=True)
            existing_ipas = sorted(
                os.path.join(output_dir, f) for f in os.listdir(output_dir) if f.lower().endswith(".ipa")
            )
            if existing_ipas:
                ipa_path = existing_ipas[-1]
            elif acquire_tool == "bagbak":
                if not scope:
                    return {
                        "ok": False,
                        "error": "Refusing on-device IPA extraction without explicit `authorized_scope` confirmation.",
                    }
                bagbak_exe = shutil.which("bagbak")
                if not bagbak_exe:
                    return {
                        "ok": False,
                        "error": "bagbak not found in PATH. Install via `npm install -g bagbak`, or place an authorized decrypted .ipa into output_dir.",
                        "output_dir": os.path.abspath(output_dir),
                    }
                cmd = [bagbak_exe, "-o", os.path.abspath(output_dir)]
                if udid:
                    cmd.extend(["-u", udid])
                cmd.append(bundle_id)
                res = drivers._run_cmd(cmd, timeout=180)
                if not res["ok"]:
                    return {"ok": False, "error": res["stderr"] or res["stdout"] or "bagbak failed"}
                found = sorted(
                    os.path.join(output_dir, f) for f in os.listdir(output_dir) if f.lower().endswith(".ipa")
                )
                if not found:
                    return {"ok": False, "error": "bagbak completed but no .ipa file was written to output_dir", "stdout": res["stdout"][:400]}
                ipa_path = found[-1]
            else:
                return {
                    "ok": False,
                    "needs_local_ipa": True,
                    "bundle_id": bundle_id,
                    "output_dir": os.path.abspath(output_dir),
                    "next_steps": [
                        f"Obtain an authorized unencrypted/decrypted IPA for `{bundle_id}` and save it under `{os.path.abspath(output_dir)}` (e.g. via authorized dev build, `bagbak`, or `TrollDecrypt` + `pymobiledevice3`), then re-run `ios_prepare_ipa` with `ipa_path`.",
                        "Or pass `acquire_tool='bagbak'` with `authorized_scope` if `bagbak` is installed and the device is authorized.",
                    ],
                }

        triage_mod = _load_module("macho_ipa_triage_mcp", MACHO_TRIAGE_SCRIPT)
        try:
            report = triage_mod.inspect_target(ipa_path)
            report["sha256"] = _sha256_file(ipa_path)
            return report
        except triage_mod.TriageError as exc:
            return {"ok": False, "error_code": exc.code, "error": exc.message}

    def _handle_screen_inspect(self, args):
        target_app = args.get("target_app")
        udid = args.get("udid")
        max_elements = int(args.get("max_elements") or 80)
        shot_path = args.get("screenshot_path")
        if not shot_path:
            shot_dir = os.path.join(tempfile.gettempdir(), "ios-re-mcp-screens")
            os.makedirs(shot_dir, exist_ok=True)
            shot_path = os.path.join(shot_dir, f"screen-{int(time.time() * 1000)}.png")

        frontmost = self.ios_agent.frontmost(udid=udid)
        if not target_app and frontmost.get("ok") and frontmost.get("frontmost_bundle_id"):
            target_app = frontmost["frontmost_bundle_id"]

        ui_tree = self.frida_ui.inspect_screen(target_app=target_app, udid=udid, max_elements=max_elements)
        shot = self.ios_agent.screenshot(shot_path, udid=udid)
        if not shot.get("ok"):
            shot = drivers.capture_host_screenshot(shot_path, udid=udid)
        if not shot.get("ok"):
            shot = self.wda.screenshot(shot_path, udid=udid)
        if not shot.get("ok"):
            shot = self.frida_ui.capture_screenshot(shot_path, target_app=target_app, udid=udid)

        ocr = None
        need_ocr = bool(args.get("use_ocr")) or not ui_tree.get("ok") or ui_tree.get("elementCount", 0) == 0
        if need_ocr and shot.get("ok"):
            ocr = drivers.macos_vision_ocr(shot["path"])
            scale = float((frontmost.get("screen") or {}).get("scale") or 1.0)
            if ocr.get("ok") and scale > 0:
                ocr["screen_scale"] = scale
                for item in ocr.get("items", []):
                    item["tap_x"] = round(item["cx"] / scale, 1)
                    item["tap_y"] = round(item["cy"] / scale, 1)

        return {
            "ok": bool(ui_tree.get("ok") or shot.get("ok")),
            "frontmost": frontmost if frontmost.get("ok") else None,
            "screenshot": shot,
            "ui_tree": ui_tree,
            "ocr": ocr,
        }

    def _handle_ui_act(self, args):
        action = args["action"]
        driver = args.get("driver", "auto")
        target_app = args.get("target_app")
        udid = args.get("udid")
        human_confirmed = bool(args.get("human_confirmed"))

        if action == "press":
            key = args.get("key") or "home"
            return self.ios_agent.press(key, udid=udid)

        if action == "terminate_app":
            if not target_app:
                return {"ok": False, "error": "terminate_app requires `target_app` (bundle_id)."}
            return self.ios_agent.terminate_app(target_app, udid=udid)

        if action == "launch_app":
            if not target_app:
                return {"ok": False, "error": "launch_app requires `target_app` (bundle_id)."}
            if driver in ("auto", "ios_re_agent"):
                a_res = self.ios_agent.launch_app(target_app, udid=udid)
                if a_res.get("ok") or driver == "ios_re_agent":
                    return a_res
            if driver in ("auto", "witchan"):
                w_res = self.witchan.launch_app(target_app, udid=udid)
                if w_res.get("ok") or driver == "witchan":
                    return w_res
            pmd3 = shutil.which("pymobiledevice3")
            if pmd3:
                cmd = [pmd3, "developer", "dvt", "launch", target_app]
                if udid:
                    cmd[1:1] = ["--udid", udid]
                r = drivers._run_cmd(cmd, timeout=12)
                if r["ok"]:
                    return {"ok": True, "driver": "pymobiledevice3", "bundle_id": target_app}
            return {"ok": False, "error": f"Could not launch {target_app} via ios_re_agent, witchan, or pymobiledevice3"}

        if action == "input_text":
            text_val = args.get("input_value") if args.get("input_value") is not None else args.get("text", "")
            query = {
                "index": args.get("element_index"),
                "text": args.get("text") if args.get("input_value") is not None else "",
                "accessibilityId": args.get("accessibility_id") or "",
                "humanConfirmed": human_confirmed,
            }
            if driver == "ios_re_agent":
                return self.ios_agent.type_text(text_val, udid=udid)
            if driver in ("auto", "frida"):
                f_res = self.frida_ui.input_text(query, text_val, target_app=target_app, udid=udid)
                if f_res.get("requiresHumanCheckpoint") or f_res.get("ok") or driver == "frida":
                    return f_res
            if driver == "auto":
                a_res = self.ios_agent.type_text(text_val, udid=udid)
                if a_res.get("ok"):
                    return a_res
            if driver in ("auto", "witchan"):
                return self.witchan.input_text(text_val, udid=udid)
            return {"ok": False, "error": f"input_text unsupported for driver={driver}"}

        if action == "swipe":
            for coord in ("x", "y", "x2", "y2"):
                if args.get(coord) is None:
                    return {"ok": False, "error": f"swipe requires numeric `{coord}`"}
            order = [driver] if driver != "auto" else ["ios_re_agent", "witchan", "zxtouch", "wda"]
            errors = {}
            for drv in order:
                if drv == "ios_re_agent":
                    res = self.ios_agent.swipe(args["x"], args["y"], args["x2"], args["y2"], udid=udid)
                elif drv == "witchan":
                    res = self.witchan.swipe(args["x"], args["y"], args["x2"], args["y2"], udid=udid)
                elif drv == "zxtouch":
                    res = self.zxtouch.swipe(args["x"], args["y"], args["x2"], args["y2"], udid=udid)
                elif drv == "wda":
                    res = self.wda.swipe(args["x"], args["y"], args["x2"], args["y2"], udid=udid)
                else:
                    res = {"ok": False, "error": "frida driver does not perform coordinate swipes"}
                if res.get("ok"):
                    return res
                errors[drv] = res.get("error")
            return {"ok": False, "error": "All swipe drivers failed", "details": errors}

        # action == "tap"
        has_selector = any(args.get(k) is not None for k in ("element_index", "text", "accessibility_id", "selector"))
        tap_x, tap_y = args.get("x"), args.get("y")
        frida_note = None

        if has_selector and driver in ("auto", "frida"):
            query = {
                "index": args.get("element_index"),
                "text": args.get("text") or "",
                "accessibilityId": args.get("accessibility_id") or "",
                "selector": args.get("selector") or "",
                "humanConfirmed": human_confirmed,
            }
            f_res = self.frida_ui.tap_element(query, target_app=target_app, udid=udid)
            if f_res.get("requiresHumanCheckpoint") or f_res.get("ok") or driver == "frida":
                return f_res
            frida_note = f_res
            coords = f_res.get("coordinates") or {}
            if tap_x is None and coords.get("x") is not None:
                tap_x, tap_y = coords["x"], coords["y"]

        if tap_x is None or tap_y is None:
            return {
                "ok": False,
                "error": "No tap coordinates resolved; provide element_index/text/accessibility_id or (x, y).",
                "frida_detail": frida_note,
            }

        order = [driver] if driver not in ("auto", "frida") else ["ios_re_agent", "witchan", "zxtouch", "wda"]
        errors = {}
        for drv in order:
            if drv == "ios_re_agent":
                res = self.ios_agent.tap(tap_x, tap_y, udid=udid)
            elif drv == "witchan":
                res = self.witchan.tap(tap_x, tap_y, udid=udid)
            elif drv == "zxtouch":
                res = self.zxtouch.tap(tap_x, tap_y, udid=udid)
            elif drv == "wda":
                res = self.wda.tap(tap_x, tap_y, udid=udid)
            else:
                res = {"ok": False, "error": "Unsupported coordinate tap driver"}
            if res.get("ok"):
                res["coordinates"] = {"x": tap_x, "y": tap_y}
                if frida_note and frida_note.get("element"):
                    res["matched_element"] = frida_note["element"]
                return res
            errors[drv] = res.get("error")
        return {
            "ok": False,
            "error": "No system-level coordinate touch driver responded (ios_re_agent:8099 / witchan:8090 / zxtouch:6000 / wda:8100).",
            "coordinates": {"x": tap_x, "y": tap_y},
            "driver_errors": errors,
            "frida_detail": frida_note,
        }

    def _handle_capture_control(self, args):
        action = args["action"]
        cdir = args.get("capture_dir")
        if action == "start":
            if not cdir:
                return {"ok": False, "error": "capture_dir is required for action='start'"}
            return self.mitm.start(
                capture_dir=cdir,
                port=int(args.get("port") or 8080),
                include_hosts=args.get("include_hosts"),
                exclude_hosts=args.get("exclude_hosts"),
                path_contains=args.get("path_contains") or "",
                methods=args.get("methods"),
                correlation_id=args.get("correlation_id") or "",
            )
        if action == "update_filter":
            return self.mitm.update_filter(
                capture_dir=cdir,
                include_hosts=args.get("include_hosts"),
                exclude_hosts=args.get("exclude_hosts"),
                path_contains=args.get("path_contains"),
                methods=args.get("methods"),
                correlation_id=args.get("correlation_id"),
            )
        if action == "list_flows":
            return self.mitm.list_flows(
                capture_dir=cdir,
                correlation_id=args.get("correlation_id"),
                limit=int(args.get("limit") or 30),
            )
        if action == "stop":
            return self.mitm.stop()
        return {"ok": False, "error": f"Unknown capture action: {action}"}

    def _diff_raw_files(self, paths):
        differ = _load_module("http_packet_differ_mcp", HTTP_DIFFER_SCRIPT)
        parsed = []
        for p in paths:
            if not os.path.isfile(p):
                return {"ok": False, "error": f"Packet file not found: {p}"}
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                parsed.append(differ.parse_raw_http(f.read(), p))
        return differ.diff_packets(parsed)

    def _handle_diff_packets(self, args):
        paths = list(args.get("packet_paths") or [])
        if not paths and args.get("capture_dir") and args.get("flow_ids"):
            listed = self.mitm.list_flows(capture_dir=args["capture_dir"], limit=500)
            by_id = {f["flow_id"]: f["raw_http_path"] for f in listed.get("flows", [])}
            for fid in args["flow_ids"]:
                if fid in by_id:
                    paths.append(by_id[fid])
        if len(paths) < 2:
            return {"ok": False, "error": "Provide at least 2 valid packet_paths or flow_ids."}
        try:
            return self._diff_raw_files(paths)
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def _handle_act_and_capture(self, args):
        capture_dir = args["capture_dir"]
        cid = args.get("correlation_id") or f"journey-{int(time.time())}"
        settle = min(max(float(args.get("settle_seconds", 1.5)), 0.0), 15.0)
        target_fields = [str(f).strip().lower() for f in (args.get("target_fields") or []) if str(f).strip()]

        self.mitm.update_filter(capture_dir=capture_dir, correlation_id=cid)
        before_epoch = time.time() - 0.05

        act_res = self._handle_ui_act(args)
        if act_res.get("requiresHumanCheckpoint"):
            return {"ok": False, "requiresHumanCheckpoint": True, "action_result": act_res}

        if settle > 0:
            time.sleep(settle)

        new_flows_res = self.mitm.list_flows(capture_dir=capture_dir, since_epoch=before_epoch, limit=50)
        new_flows = new_flows_res.get("flows", [])

        # Group all historical + new flows by (method, host, path) to enable automatic diffing
        all_flows = self.mitm.list_flows(capture_dir=capture_dir, limit=200).get("flows", [])
        endpoint_diffs = []
        seen_endpoints = []
        for nf in new_flows:
            key = (nf.get("method"), nf.get("host"), nf.get("path"))
            if key not in seen_endpoints:
                seen_endpoints.append(key)

        for method, host, path in seen_endpoints[:5]:
            matching = [
                f for f in all_flows if f.get("method") == method and f.get("host") == host and f.get("path") == path
            ]
            entry = {
                "endpoint": f"{method} https://{host}{path}",
                "sample_count": len(matching),
                "flow_ids": [f["flow_id"] for f in matching[-3:]],
                "dynamic_candidates": {},
            }
            if len(matching) >= 2:
                diff = self._diff_raw_files([f["raw_http_path"] for f in matching[-3:]])
                if diff.get("ok"):
                    entry["dynamic_candidates"] = diff.get("dynamic_fields", {})
            endpoint_diffs.append(entry)

        matched_target_fields = []
        if target_fields:
            for ep in endpoint_diffs:
                for field_name in ep.get("dynamic_candidates", {}).keys():
                    if any(tf in field_name.lower() for tf in target_fields):
                        matched_target_fields.append({"endpoint": ep["endpoint"], "field": field_name})

        needs_confirm = not bool(target_fields) and bool(endpoint_diffs)
        return {
            "ok": bool(act_res.get("ok")),
            "correlation_id": cid,
            "action_result": act_res,
            "new_flow_count": len(new_flows),
            "new_flows": [
                {
                    "flow_id": f["flow_id"],
                    "method": f["method"],
                    "host": f["host"],
                    "path": f["path"],
                    "status_code": f["status_code"],
                    "raw_http_path": f["raw_http_path"],
                }
                for f in new_flows
            ],
            "endpoint_diffs": endpoint_diffs,
            "target_fields_locked": matched_target_fields,
            "needs_target_field_confirmation": needs_confirm,
            "next_prompt": (
                "Captured new traffic. Present `endpoint_diffs` dynamic candidate fields to the user and ask which endpoint/field(s) to reverse engineer."
                if needs_confirm
                else (
                    "User target fields matched; proceed to static/dynamic RE (`ios_runtime_probe` + `ida-pro-mcp`)."
                    if matched_target_fields
                    else "Repeat the action once more (Request B) and change 1 param (Request C) to isolate dynamic signature fields."
                )
            ),
        }

    def _handle_runtime_probe(self, args):
        script_key = args["script"]
        script_path = IOS_SCRIPTS.get(script_key)
        if not script_path or not os.path.isfile(script_path):
            return {"ok": False, "error": f"Unknown script: {script_key}"}
        target_app = args["target_app"]
        mode = args.get("mode", "attach")
        duration = min(max(float(args.get("duration_sec", 5.0)), 0.5), 30.0)
        udid = drivers._resolve_ios_udid(args.get("udid"))

        py_bin = drivers._find_frida_python()
        runner = r"""
import json, sys, time, frida
cfg = json.loads(sys.stdin.read())
logs = []
dev = frida.get_device(cfg["udid"], timeout=5) if cfg.get("udid") else frida.get_usb_device(timeout=5)
target = cfg["target"]
spawned_pid = None
if cfg["mode"] == "spawn":
    spawned_pid = dev.spawn([target])
    session = dev.attach(spawned_pid)
elif isinstance(target, int) or (isinstance(target, str) and target.isdigit()):
    session = dev.attach(int(target))
else:
    apps = [a for a in dev.enumerate_applications() if a.identifier == target or a.name == target]
    running = [a for a in apps if a.pid]
    if not running:
        print(json.dumps({"ok": False, "error": f"Target app not running: {target}. Pass mode='spawn' or launch it first."}))
        sys.exit(0)
    session = dev.attach(running[0].pid)
with open(cfg["script_path"], "r", encoding="utf-8") as f:
    src = f.read()
script = session.create_script(src)
def on_msg(msg, _data):
    logs.append(msg)
script.on("message", on_msg)
script.load()
if spawned_pid is not None:
    dev.resume(spawned_pid)
time.sleep(cfg["duration"])
extra = {}
if cfg["script_key"] == "runtime_inspector":
    try:
        extra["modules"] = script.exports_sync.inspect_app_modules()
    except Exception:
        pass
elif cfg["script_key"] in ("crypto_tracer", "network_and_pinning"):
    try:
        extra["stats"] = script.exports_sync.get_stats()
    except Exception:
        pass
script.unload()
session.detach()
print(json.dumps({"ok": True, "captured_messages": len(logs), "messages": logs[:200], "extra": extra}, ensure_ascii=False))
"""
        payload = json.dumps(
            {
                "udid": udid,
                "target": target_app,
                "mode": mode,
                "duration": duration,
                "script_key": script_key,
                "script_path": script_path,
            }
        )
        res = drivers._run_cmd([py_bin, "-c", runner], timeout=int(duration + 18), input_text=payload)
        if not res["ok"]:
            return {"ok": False, "error": res["stderr"] or res["stdout"] or "Frida probe failed"}
        try:
            lines = [ln for ln in res["stdout"].splitlines() if ln.strip()]
            out = json.loads(lines[-1])
            out["script"] = script_key
            out["script_sha256"] = _sha256_file(script_path)
            return out
        except Exception as exc:
            return {"ok": False, "error": f"Could not parse Frida output ({exc})", "raw": res["stdout"][:400]}

    def _handle_aslr_convert(self, args):
        try:
            mod_base = int(str(args["module_base"]), 0)
        except ValueError:
            return {"ok": False, "error": f"Invalid module_base hex: {args.get('module_base')}"}
        is_fw = bool(args.get("is_framework", False))
        text_base = 0x0 if is_fw else 0x100000000
        slide = mod_base - text_base
        mod_name = args.get("module_name") or ("TargetFramework" if is_fw else "TargetApp")

        result = {
            "ok": True,
            "module_name": mod_name,
            "is_framework": is_fw,
            "static_text_base": hex(text_base),
            "module_base": hex(mod_base),
            "aslr_slide": hex(slide),
        }
        if args.get("static_addr"):
            sa = int(str(args["static_addr"]), 0)
            offset = sa - text_base if sa >= text_base else sa
            rt = mod_base + offset
            result.update(
                {
                    "static_addr": hex(sa),
                    "offset": hex(offset),
                    "runtime_addr": hex(rt),
                    "lldb_breakpoint_cmd": f"br s -a {hex(rt)}",
                    "frida_attach_snippet": f'Interceptor.attach(Process.getModuleByName("{mod_name}").base.add({hex(offset)}), {{ onEnter(args) {{}} }});',
                }
            )
        if args.get("runtime_addr"):
            rt = int(str(args["runtime_addr"]), 0)
            offset = rt - mod_base
            sa = text_base + offset
            result.update({"runtime_addr": hex(rt), "offset": hex(offset), "ida_addr": hex(sa)})
        return result

    def _handle_evidence_record(self, args):
        cmd_name = args["command"]
        cli_args = [sys.executable, EVIDENCE_BUS_SCRIPT, cmd_name, "--root", args["root"]]
        if cmd_name == "init":
            if args.get("case_id"):
                cli_args.extend(["--case-id", str(args["case_id"])])
            if args.get("target"):
                cli_args.extend(["--target", str(args["target"])])
            if args.get("scope"):
                cli_args.extend(["--scope", str(args["scope"])])
        elif cmd_name == "append":
            for flag, key in (
                ("--stage", "stage"),
                ("--kind", "kind"),
                ("--correlation-id", "correlation_id"),
                ("--summary", "summary"),
                ("--file", "file"),
            ):
                if args.get(key):
                    cli_args.extend([flag, str(args[key])])
            if args.get("ingest"):
                cli_args.append("--ingest")
            if isinstance(args.get("data"), dict) and args["data"]:
                cli_args.extend(["--data-json", json.dumps(args["data"], ensure_ascii=False)])
        elif cmd_name == "list":
            if args.get("correlation_id"):
                cli_args.extend(["--correlation-id", str(args["correlation_id"])])
            if args.get("stage"):
                cli_args.extend(["--stage", str(args["stage"])])
        elif cmd_name == "report":
            if args.get("correlation_id"):
                cli_args.extend(["--correlation-id", str(args["correlation_id"])])
            if args.get("format"):
                cli_args.extend(["--format", str(args["format"])])

        proc = subprocess.run(
            cli_args,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=20,
            **drivers.win_subprocess_kwargs(hide_window=True),
        )
        if cmd_name == "report" and args.get("format") == "markdown":
            return {"ok": proc.returncode == 0, "returncode": proc.returncode, "markdown": proc.stdout}
        try:
            return json.loads(proc.stdout)
        except json.JSONDecodeError:
            return {"ok": False, "returncode": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr}

    def dispatch_tool(self, name, arguments):
        handlers = {
            "ios_device_preflight": self._handle_device_preflight,
            "ios_list_apps": self._handle_list_apps,
            "ios_prepare_ipa": self._handle_prepare_ipa,
            "ios_screen_inspect": self._handle_screen_inspect,
            "ios_ui_act": self._handle_ui_act,
            "ios_capture_control": self._handle_capture_control,
            "ios_act_and_capture": self._handle_act_and_capture,
            "ios_diff_packets": self._handle_diff_packets,
            "ios_runtime_probe": self._handle_runtime_probe,
            "ios_aslr_convert": self._handle_aslr_convert,
            "ios_evidence_record": self._handle_evidence_record,
        }
        fn = handlers.get(name)
        if not fn:
            return {"ok": False, "error": f"Unknown tool: {name}"}, True
        try:
            res = fn(arguments or {})
            is_err = isinstance(res, dict) and res.get("ok") is False and not res.get("requiresHumanCheckpoint")
            return res, is_err
        except Exception as exc:
            return {"ok": False, "error": f"Tool execution error: {exc}"}, True

    def handle_jsonrpc(self, msg):
        method = msg.get("method")
        msg_id = msg.get("id")
        params = msg.get("params") or {}

        if method == "initialize":
            client_proto = params.get("protocolVersion") or "2024-11-05"
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "protocolVersion": client_proto,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                },
            }
        if method in ("notifications/initialized", "notifications/cancelled"):
            return None
        if method == "ping":
            return {"jsonrpc": "2.0", "id": msg_id, "result": {}}
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": self.tool_definitions()}}
        if method == "tools/call":
            tool_name = params.get("name", "")
            tool_args = params.get("arguments") or {}
            payload, is_err = self.dispatch_tool(tool_name, tool_args)
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False, indent=2)}],
                    "isError": bool(is_err),
                },
            }
        if msg_id is not None:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }
        return None

    def serve_stdio(self):
        for raw in sys.stdin:
            line = raw.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError as exc:
                err_resp = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                }
                sys.stdout.write(json.dumps(err_resp, ensure_ascii=False) + "\n")
                sys.stdout.flush()
                continue
            resp = self.handle_jsonrpc(msg)
            if resp is not None:
                sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
                sys.stdout.flush()


def main():
    _configure_utf8_stdio()
    parser = argparse.ArgumentParser(description="Unified iOS Reverse Engineering MCP Server (stdio JSON-RPC 2.0).")
    parser.add_argument("--list-tools", action="store_true", help="Print registered MCP tool names and exit.")
    args = parser.parse_args()

    srv = IosReMcpServer()
    if args.list_tools:
        for t in srv.tool_definitions():
            print(f"- {t['name']}: {t['description']}")
        return
    srv.serve_stdio()


if __name__ == "__main__":
    main()
