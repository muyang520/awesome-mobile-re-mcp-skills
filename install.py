#!/usr/bin/env python3
"""Cross-Platform Safe Installer, Multi-Client MCP Config Generator & Strict Doctor (`install.py`).

Capabilities:
1. Safe non-destructive Skill/Plugin installation (SHA-256 diff check, timestamped backup, transactional per-file sync with rollback)
2. Multi-client MCP config generator (`claude`, `antigravity`, `cursor`, `vscode`, `codex` TOML) backed by `configs/dependencies.lock.json`
3. Version-aware toolchain Doctor (`--strict`, Node/Python engine checks, Frida device parity, and JSON-RPC 2.0 MCP stdio smoke test)
4. Read-only target inventory (`--device-info`) for Android ADB and Frida-visible iOS device preflight

Usage:
    python install.py --device-info [--json]
    python install.py --doctor [--profile android-re] [--strict] [--smoke-mcp] [--json]
    python install.py --render-mcp --profile android-re --client claude|vscode|codex [--auto-device] [--output FILE]
    python install.py --target claude|antigravity|workspace|all [--force] [--dry-run]
"""
import argparse
import datetime
import glob
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile


def _configure_utf8_stdio():
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


REPO_ROOT = os.path.dirname(os.path.abspath(__file__))
SKILLS_SRC = os.path.join(REPO_ROOT, "skills")
LOCKFILE_PATH = os.path.join(REPO_ROOT, "configs", "dependencies.lock.json")


def load_lockfile():
    with open(LOCKFILE_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def discover_skills():
    if not os.path.isdir(SKILLS_SRC):
        return []
    return [
        name
        for name in sorted(os.listdir(SKILLS_SRC))
        if os.path.isfile(os.path.join(SKILLS_SRC, name, "SKILL.md"))
    ]


def parse_semver(text):
    if not text:
        return None
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", text)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))


def parse_version_range(spec):
    """Parse the simple comma-separated semver constraints used by the lockfile."""
    if not spec:
        return None
    constraint = {"min": None, "min_inclusive": True, "max": None, "max_inclusive": False, "raw": spec}
    for part in re.split(r"\s*,\s*", spec.strip()):
        if not part:
            continue
        m = re.match(r"^(>=|<=|>|<|==)\s*(\d+\.\d+(?:\.\d+)?)$", part)
        if not m:
            raise ValueError(f"Unsupported version constraint '{part}' in '{spec}'")
        op, version = m.groups()
        parsed = parse_semver(version)
        if op in (">=", ">"):
            inc = op == ">="
            if constraint["min"] is None or parsed > constraint["min"]:
                constraint["min"] = parsed
                constraint["min_inclusive"] = inc
            elif parsed == constraint["min"] and not inc:
                constraint["min_inclusive"] = False
        elif op == "==":
            constraint["min"] = parsed
            constraint["min_inclusive"] = True
            constraint["max"] = parsed
            constraint["max_inclusive"] = True
        else:
            inc = op == "<="
            if constraint["max"] is None or parsed < constraint["max"]:
                constraint["max"] = parsed
                constraint["max_inclusive"] = inc
            elif parsed == constraint["max"] and not inc:
                constraint["max_inclusive"] = False
    return constraint


def check_version_constraint(actual_tuple, constraint):
    if actual_tuple is None:
        return False
    if not constraint:
        return True
    min_ver = constraint.get("min")
    if min_ver is not None:
        if actual_tuple < min_ver:
            return False
        if actual_tuple == min_ver and not constraint.get("min_inclusive", True):
            return False
    max_ver = constraint.get("max")
    if max_ver is not None:
        if actual_tuple > max_ver:
            return False
        if actual_tuple == max_ver and not constraint.get("max_inclusive", False):
            return False
    return True


def combine_version_constraints(constraints):
    combined = {"min": None, "min_inclusive": True, "max": None, "max_inclusive": False, "raw": ""}
    raw_parts = []
    for constraint in constraints:
        if not constraint:
            continue
        raw_parts.append(constraint["raw"])
        c_min = constraint.get("min")
        if c_min is not None:
            if combined["min"] is None or c_min > combined["min"]:
                combined["min"] = c_min
                combined["min_inclusive"] = constraint.get("min_inclusive", True)
            elif c_min == combined["min"] and not constraint.get("min_inclusive", True):
                combined["min_inclusive"] = False
        c_max = constraint.get("max")
        if c_max is not None:
            if combined["max"] is None or c_max < combined["max"]:
                combined["max"] = c_max
                combined["max_inclusive"] = constraint.get("max_inclusive", False)
            elif c_max == combined["max"] and not constraint.get("max_inclusive", False):
                combined["max_inclusive"] = False
    combined["raw"] = ", ".join(raw_parts)
    return combined


def format_version_tuple(value):
    return ".".join(str(v) for v in value) if value else "?"


def format_version_constraint(constraint):
    if not constraint:
        return "presence"
    parts = []
    if constraint.get("min") is not None:
        op = ">=" if constraint.get("min_inclusive", True) else ">"
        parts.append(f"{op}{format_version_tuple(constraint['min'])}")
    if constraint.get("max") is not None:
        op = "<=" if constraint.get("max_inclusive") else "<"
        parts.append(f"{op}{format_version_tuple(constraint['max'])}")
    return ", ".join(parts) or "presence"


def _find_macos_app_bundle_hint(binary_candidates):
    if platform.system() != "Darwin":
        return None
    patterns = []
    for cand in binary_candidates:
        if cand.startswith("ida"):
            patterns.append(f"/Applications/IDA*.app/Contents/MacOS/{cand}")
            patterns.append(os.path.expanduser(f"~/Applications/IDA*.app/Contents/MacOS/{cand}"))
        elif "ghidra" in cand.lower():
            patterns.append(f"/Applications/ghidra*/{cand}")
            patterns.append(f"/opt/homebrew/bin/{cand}")
            patterns.append(f"/usr/local/bin/{cand}")
    for pat in patterns:
        for match in sorted(glob.glob(pat)):
            if os.path.isfile(match) and os.access(match, os.X_OK):
                return match
    return None


def probe_tool(binary_candidates, args=None, min_ver=None, version_constraint=None):
    exe = None
    for cand in binary_candidates:
        exe = shutil.which(cand)
        if exe:
            break
    if not exe and "python" in binary_candidates:
        exe = sys.executable

    if not exe:
        hint = _find_macos_app_bundle_hint(binary_candidates)
        detail = (
            f"Not found in PATH (detected app binary at {hint}; add to PATH or symlink it)"
            if hint
            else "Not found in PATH"
        )
        return {"present": False, "ok": False, "version": None, "path": None, "detail": detail}

    if not args:
        return {
            "present": True,
            "ok": True,
            "version": None,
            "path": exe,
            "detail": f"Found at {exe}",
        }

    try:
        proc = subprocess.run([exe] + args, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=8)
        raw_out = (proc.stdout or proc.stderr or "").strip()
        first_line = raw_out.splitlines()[0][:72] if raw_out else ""
        if proc.returncode != 0:
            return {
                "present": True,
                "ok": False,
                "version": None,
                "path": exe,
                "detail": f"Exited with code {proc.returncode}: {first_line}",
            }
        ver = parse_semver(raw_out)
        constraint = version_constraint
        if constraint is None and min_ver:
            constraint = {"min": min_ver, "max": None, "max_inclusive": False, "raw": f">={format_version_tuple(min_ver)}"}
        has_bounds = bool(constraint and (constraint.get("min") is not None or constraint.get("max") is not None))
        if has_bounds and not check_version_constraint(ver, constraint):
            return {
                "present": True,
                "ok": False,
                "version": ver,
                "path": exe,
                "detail": f"Version {first_line} does not satisfy {format_version_constraint(constraint)}",
            }
        return {"present": True, "ok": True, "version": ver, "path": exe, "detail": first_line or "OK"}
    except Exception as exc:
        return {"present": True, "ok": False, "version": None, "path": exe, "detail": f"Probe error: {exc}"}


def run_capture(command, args, timeout=8):
    """Run a read-only command and return stable, JSON-serializable output."""
    try:
        proc = subprocess.run(
            [command] + list(args),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        return {
            "ok": proc.returncode == 0,
            "returncode": proc.returncode,
            "stdout": (proc.stdout or "").strip(),
            "stderr": (proc.stderr or "").strip(),
        }
    except Exception as exc:
        return {
            "ok": False,
            "returncode": None,
            "stdout": "",
            "stderr": str(exc),
        }


def parse_adb_devices(output):
    """Parse `adb devices -l` without assuming that only `state == device` rows exist."""
    devices = []
    for raw_line in (output or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("*") or line.lower().startswith("list of devices"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue

        serial = parts[0]
        state = parts[1]
        rest = parts[2:]
        if state == "no" and rest and rest[0] == "permissions":
            state = "no permissions"
            rest = rest[1:]

        attributes = {}
        for token in rest:
            if ":" in token:
                key, value = token.split(":", 1)
                attributes[key] = value

        if serial.startswith("emulator-"):
            connection = "emulator"
        elif ":" in serial:
            connection = "network"
        elif attributes.get("usb") or attributes.get("transport_id"):
            connection = "usb"
        else:
            connection = "unknown"

        devices.append(
            {
                "serial": serial,
                "state": state,
                "connection": connection,
                "adb_attributes": attributes,
            }
        )
    return devices


def parse_android_getprop(output):
    """Parse Android `[key]: [value]` getprop output into a plain dictionary."""
    props = {}
    for line in (output or "").splitlines():
        match = re.match(r"^\[([^\]]+)\]: \[(.*)\]\s*$", line)
        if match:
            props[match.group(1)] = match.group(2)
    return props


def parse_frida_ls_devices(output):
    """Parse the whitespace table emitted by `frida-ls-devices`."""
    devices = []
    for raw_line in (output or "").splitlines():
        line = raw_line.strip()
        if not line or line.lower().startswith("id "):
            continue
        if set(line.replace(" ", "")) <= {"-", "="}:
            continue
        parts = line.split(None, 2)
        if len(parts) < 3:
            continue
        device_id, device_type, device_name = parts
        devices.append(
            {
                "id": device_id,
                "type": device_type.lower(),
                "name": device_name.strip(),
            }
        )
    return devices


def _as_bool_prop(value):
    return str(value).strip().lower() in ("1", "true", "yes")


def _as_int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _first_line(text):
    for line in (text or "").splitlines():
        stripped = line.strip()
        if stripped:
            return stripped
    return None


APPLE_UDID_RE = re.compile(r"^(?:[0-9a-fA-F]{8}-[0-9a-fA-F]{16}|[0-9a-f]{40})$")


def _classify_frida_device(device, android_serials):
    if device["type"] != "usb":
        return "host_transport"
    if device["id"] in android_serials:
        return "android"
    if APPLE_UDID_RE.match(device["id"]):
        return "ios"
    if re.search(r"\b(iphone|ipad|ipod|apple|ios)\b", device["name"], re.IGNORECASE):
        return "ios"
    return "unknown_usb"


def _query_android_device(adb_exe, device):
    serial = device["serial"]
    warnings = []
    prop_result = run_capture(adb_exe, ["-s", serial, "shell", "getprop"], timeout=10)
    props = parse_android_getprop(prop_result["stdout"])
    if not prop_result["ok"]:
        warnings.append(f"getprop failed: {_first_line(prop_result['stderr']) or 'unknown error'}")
    elif not props:
        warnings.append("getprop returned no parseable Android properties")

    su_script = (
        "for p in /system/bin/su /system/xbin/su /sbin/su /data/adb/ksu/bin/su; "
        'do if [ -e "$p" ]; then echo "$p"; exit 0; fi; done; '
        "command -v su 2>/dev/null || true"
    )
    su_result = run_capture(adb_exe, ["-s", serial, "shell", su_script], timeout=6)
    su_path = _first_line(su_result["stdout"])
    if not su_result["ok"]:
        warnings.append(f"su detection failed: {_first_line(su_result['stderr']) or 'unknown error'}")

    frida_script = (
        "if [ -e /data/local/tmp/frida-server ]; then "
        "if [ -x /data/local/tmp/frida-server ]; then "
        "/data/local/tmp/frida-server --version 2>/dev/null || echo PRESENT; "
        "else echo PRESENT_NOT_EXECUTABLE; fi; "
        "else echo MISSING; fi"
    )
    frida_result = run_capture(adb_exe, ["-s", serial, "shell", frida_script], timeout=6)
    frida_line = _first_line(frida_result["stdout"]) or ""
    frida_present = frida_line not in ("", "MISSING")
    frida_executable = frida_present and frida_line != "PRESENT_NOT_EXECUTABLE"
    frida_version = parse_semver(frida_line) if frida_executable else None
    if not frida_result["ok"]:
        warnings.append(f"frida-server check failed: {_first_line(frida_result['stderr']) or 'unknown error'}")

    normalized_props = {
        "manufacturer": props.get("ro.product.manufacturer"),
        "brand": props.get("ro.product.brand"),
        "model": props.get("ro.product.model"),
        "device": props.get("ro.product.device"),
        "product": props.get("ro.product.product"),
        "android_release": props.get("ro.build.version.release"),
        "sdk": _as_int(props.get("ro.build.version.sdk")),
        "cpu_abi": props.get("ro.product.cpu.abi"),
        "cpu_abilist": props.get("ro.product.cpu.abilist"),
        "build_type": props.get("ro.build.type"),
        "debuggable": _as_bool_prop(props.get("ro.debuggable")),
        "secure": _as_bool_prop(props.get("ro.secure")),
        "fingerprint": props.get("ro.build.fingerprint"),
    }

    return {
        "serial": serial,
        "state": device["state"],
        "connection": device["connection"],
        "adb_attributes": device["adb_attributes"],
        "properties": normalized_props,
        "root": {
            "su_detected": bool(su_path),
            "su_path": su_path,
        },
        "frida_server": {
            "path": "/data/local/tmp/frida-server",
            "present": frida_present,
            "executable": frida_executable,
            "version": format_version_tuple(frida_version) if frida_version else None,
        },
        "warnings": warnings,
    }


def build_device_inventory():
    """Collect a read-only Android/Frida target inventory without changing the device."""
    host_system = platform.system()
    adb_exe = shutil.which("adb")
    frida_ls_exe = shutil.which("frida-ls-devices")
    warnings = []

    android_entries = []
    if adb_exe:
        adb_result = run_capture(adb_exe, ["devices", "-l"], timeout=8)
        if adb_result["ok"]:
            android_entries = parse_adb_devices(adb_result["stdout"])
        else:
            warnings.append(f"adb devices -l failed: {_first_line(adb_result['stderr']) or 'unknown error'}")
    else:
        warnings.append("adb not found; Android target inventory skipped")

    android_devices = []
    for device in android_entries:
        if device["state"] == "device":
            android_devices.append(_query_android_device(adb_exe, device))

    frida_devices = []
    if frida_ls_exe:
        frida_result = run_capture(frida_ls_exe, [], timeout=6)
        if frida_result["ok"]:
            frida_devices = parse_frida_ls_devices(frida_result["stdout"])
        else:
            warnings.append(
                f"frida-ls-devices failed: {_first_line(frida_result['stderr']) or 'unknown error'}"
            )
    else:
        warnings.append("frida-ls-devices not found; iOS/Frida target visibility skipped")

    android_serials = {device["serial"] for device in android_devices}
    ios_devices = []
    unknown_usb_devices = []
    for device in frida_devices:
        classification = _classify_frida_device(device, android_serials)
        item = dict(device)
        item["classification"] = classification
        if classification == "ios":
            item["confidence"] = "udid_format" if APPLE_UDID_RE.match(device["id"]) else "name_heuristic"
            ios_devices.append(item)
        elif classification == "unknown_usb":
            unknown_usb_devices.append(item)

    io_platform_supported = host_system == "Darwin"
    idevice_id_exe = shutil.which("idevice_id")
    ios_usb_udids = []
    if idevice_id_exe:
        idev_res = run_capture(idevice_id_exe, ["-l"], timeout=5)
        if idev_res["ok"] and idev_res["stdout"]:
            ios_usb_udids = [ln.strip() for ln in idev_res["stdout"].splitlines() if ln.strip()]
            known_ios_ids = {d["id"] for d in ios_devices}
            for udid in ios_usb_udids:
                if udid not in known_ios_ids:
                    ios_devices.append(
                        {
                            "id": udid,
                            "type": "usb",
                            "name": "iOS USB Device (usbmuxd)",
                            "classification": "ios",
                            "confidence": "idevice_id",
                            "frida_visible": False,
                        }
                    )

    ios_tooling = {
        "go_ios": {"present": bool(shutil.which("ios")), "path": shutil.which("ios")},
        "iproxy": {"present": bool(shutil.which("iproxy")), "path": shutil.which("iproxy")},
        "idevice_id": {"present": bool(idevice_id_exe), "path": idevice_id_exe},
        "pymobiledevice3": {"present": bool(shutil.which("pymobiledevice3")), "path": shutil.which("pymobiledevice3")},
        "bagbak": {"present": bool(shutil.which("bagbak")), "path": shutil.which("bagbak")},
        "xcrun": {"present": bool(shutil.which("xcrun")), "path": shutil.which("xcrun")},
        "lldb": {"present": bool(shutil.which("lldb")), "path": shutil.which("lldb")},
    }

    if android_devices and not ios_devices:
        hint = "Android target ready. Run --doctor for host readiness, then render config with --auto-device."
    elif ios_devices:
        if io_platform_supported:
            if not ios_tooling["go_ios"]["present"]:
                hint = (
                    "iOS target detected. For real-device UI clicks via `mobile-mcp`, install `go-ios` (`npm i -g go-ios`), "
                    "start `ios tunnel start --userspace` + `ios forward 8100 8100`, and run WebDriverAgent via Xcode; "
                    "verify Frida access with `frida-ps -Uai`."
                )
            else:
                hint = "iOS target detected. Verify Frida access with `frida-ps -Uai` and WDA on port 8100 for `mobile-mcp`."
        else:
            hint = (
                "Frida-visible iOS target detected, but the LLDB/debugserver workflow requires macOS. "
                "Static IPA triage still runs on this host."
            )
    elif android_entries:
        states = {device["state"] for device in android_entries}
        if "unauthorized" in states:
            hint = "ADB sees a device but it is unauthorized. Unlock the phone and accept the USB debugging RSA prompt."
        elif "offline" in states:
            hint = "ADB sees an offline device. Reconnect USB, restart the ADB server, and verify the cable/driver."
        else:
            hint = f"ADB sees a device in state(s) {', '.join(sorted(states))}; no active target is ready yet."
    elif unknown_usb_devices:
        hint = "A Frida USB target was detected but could not be labeled as iOS. Inspect it with `frida-ps -U`."
    else:
        hint = (
            "No authorized Android ADB target or Frida-visible iOS target detected. "
            "Connect a test device, accept USB debugging/trust, and rerun."
        )

    return {
        "schema_version": "1.0",
        "ok": True,
        "read_only": True,
        "generated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "host": {
            "system": host_system,
            "release": platform.release(),
            "machine": platform.machine(),
            "android_dynamic_supported": True,
            "ios_static_supported": True,
            "ios_dynamic_supported": io_platform_supported,
        },
        "tools": {
            "adb": {"present": bool(adb_exe), "path": adb_exe},
            "frida_ls_devices": {"present": bool(frida_ls_exe), "path": frida_ls_exe},
        },
        "ios_tooling": ios_tooling,
        "android_devices": android_devices,
        "android_adb_entries": android_entries,
        "frida_devices": frida_devices,
        "ios_devices": ios_devices,
        "unknown_frida_usb_devices": unknown_usb_devices,
        "targets_detected": len(android_devices) + len(ios_devices),
        "warnings": warnings,
        "hint": hint,
    }


def _short_target_id(value):
    if not value:
        return "?"
    if len(value) <= 4:
        return "****"
    return "****" + value[-4:]


def print_device_inventory(report):
    host = report["host"]
    yes_no = lambda value: "yes" if value else "no"
    print("=== Mobile Target Preflight (read-only) ===")
    print(f"Host: {host['system']} {host['release']} ({host['machine']})")
    print(
        "Dynamic support: "
        f"Android={yes_no(host['android_dynamic_supported'])} | "
        f"iOS={yes_no(host['ios_dynamic_supported'])} | "
        f"iOS static={yes_no(host['ios_static_supported'])}"
    )
    for tool_name, tool_info in report["tools"].items():
        state = tool_info["path"] if tool_info["present"] else "not found"
        print(f"Tool {tool_name:18s}: {state}")

    print(
        f"\nAndroid ADB entries: {len(report['android_adb_entries'])} "
        f"(active/queryable: {len(report['android_devices'])})"
    )
    for device in report["android_adb_entries"]:
        if device["state"] != "device":
            print(
                f"  [ANDROID] serial={_short_target_id(device['serial'])} "
                f"state={device['state']} connection={device['connection']}"
            )
    for device in report["android_devices"]:
        props = device["properties"]
        print(
            f"  [ANDROID] serial={_short_target_id(device['serial'])} "
            f"state={device['state']} connection={device['connection']}"
        )
        print(
            f"    model={props.get('manufacturer') or '?'} {props.get('model') or '?'} | "
            f"Android={props.get('android_release') or '?'} SDK={props.get('sdk') or '?'} | "
            f"ABI={props.get('cpu_abi') or '?'}"
        )
        print(
            f"    debuggable={yes_no(props.get('debuggable'))} secure={yes_no(props.get('secure'))} | "
            f"su={'yes' if device['root']['su_detected'] else 'no'} | "
            f"frida-server={device['frida_server']['version'] or ('present' if device['frida_server']['present'] else 'missing')}"
        )
        for warning in device["warnings"]:
            print(f"    [WARN] {warning}")

    print(f"\niOS devices visible to Frida: {len(report['ios_devices'])}")
    for device in report["ios_devices"]:
        print(
            f"  [IOS?] id={_short_target_id(device['id'])} type={device['type']} "
            f"name={device['name']} confidence={device['confidence']}"
        )
    if not report["ios_devices"]:
        print("  [IOS] no iOS device could be identified from frida-ls-devices / usbmuxd")

    ios_tooling = report.get("ios_tooling") or {}
    if ios_tooling and host["ios_dynamic_supported"]:
        ready_ios_tools = [k for k, v in ios_tooling.items() if v.get("present")]
        missing_ios_tools = [k for k, v in ios_tooling.items() if not v.get("present")]
        print(
            f"  [IOS-TOOLS] present=[{', '.join(ready_ios_tools) or 'none'}] | "
            f"missing=[{', '.join(missing_ios_tools) or 'none'}]"
        )

    if report["unknown_frida_usb_devices"]:
        print(f"\nUnclassified Frida USB devices: {len(report['unknown_frida_usb_devices'])}")
        for device in report["unknown_frida_usb_devices"]:
            print(f"  [USB?] id={_short_target_id(device['id'])} name={device['name']}")

    if report["warnings"]:
        print("\nWarnings:")
        for warning in report["warnings"]:
            print(f"  [WARN] {warning}")
    print(f"\nHint: {report['hint']}")


def detect_connected_adb_devices():
    adb_exe = shutil.which("adb")
    if not adb_exe:
        return []
    result = run_capture(adb_exe, ["devices", "-l"], timeout=5)
    if not result["ok"]:
        return []
    return [
        device["serial"]
        for device in parse_adb_devices(result["stdout"])
        if device["state"] == "device"
    ]


def check_frida_device_parity(host_frida_ver):
    if not host_frida_ver:
        return None
    serials = detect_connected_adb_devices()
    if not serials:
        return {"status": "skipped", "detail": "No active Android ADB device attached"}
    adb_exe = shutil.which("adb")
    try:
        proc = subprocess.run(
            [adb_exe, "-s", serials[0], "shell", "/data/local/tmp/frida-server --version 2>/dev/null || su -c '/data/local/tmp/frida-server --version' 2>/dev/null"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
        )
        dev_ver = parse_semver(proc.stdout)
        if not dev_ver:
            return {"status": "info", "detail": f"Device {serials[0]} attached (default /data/local/tmp/frida-server not queried)"}
        if dev_ver[0] != host_frida_ver[0]:
            return {
                "status": "mismatch",
                "detail": f"MAJOR MISMATCH: host frida {host_frida_ver[0]}.x != device frida-server {dev_ver[0]}.x on {serials[0]}",
            }
        return {"status": "ok", "detail": f"Host & device ({serials[0]}) aligned on Frida {dev_ver[0]}.x"}
    except Exception as exc:
        return {"status": "info", "detail": str(exc)}


def run_mcp_stdio_smoke_test(command, args, env=None, timeout=12):
    """Perform a real Model Context Protocol JSON-RPC 2.0 `initialize` handshake over stdio."""
    exe = command if os.path.isfile(command) else shutil.which(command)
    if not exe:
        return {"ok": False, "detail": f"Executable not found: {command}"}

    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)

    init_req = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "mobile-re-doctor", "version": "2.2.0"},
        },
    }
    try:
        proc = subprocess.Popen(
            [exe] + list(args),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=merged_env,
            cwd=REPO_ROOT,
        )
        try:
            payload = json.dumps(init_req) + "\n"
            stdout_data, stderr_data = proc.communicate(input=payload, timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            return {"ok": False, "detail": f"Timed out after {timeout}s waiting for JSON-RPC initialize response"}

        for line in stdout_data.splitlines():
            line = line.strip()
            if line.startswith("{") and '"jsonrpc"' in line:
                resp = json.loads(line)
                if resp.get("id") == 1 and "result" in resp:
                    srv = resp["result"].get("serverInfo", {})
                    return {"ok": True, "detail": f"Handshake OK ({srv.get('name', 'mcp-server')} {srv.get('version', '')})".strip()}
        err_snip = (stderr_data or stdout_data or "").strip().splitlines()
        return {"ok": False, "detail": f"No valid JSON-RPC initialize result ({err_snip[0][:80] if err_snip else 'empty stdout'})"}
    except Exception as exc:
        return {"ok": False, "detail": f"Spawn error: {exc}"}


def internal_mcp_echo_server():
    """Minimal spec-compliant MCP stdio responder for deterministic CI & offline self-testing."""
    for raw in sys.stdin:
        raw = raw.strip()
        if not raw:
            continue
        try:
            msg = json.loads(raw)
        except Exception:
            continue
        if msg.get("method") == "initialize":
            resp = {
                "jsonrpc": "2.0",
                "id": msg.get("id", 1),
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "muyang-re-selfcheck-mcp", "version": "2.2.0"},
                },
            }
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
            return 0
    return 0


def build_doctor_requirements(lock, profile):
    """Derive required host tools from the selected MCP profile and shared lockfile registry."""
    toolchain = lock.get("toolchain", {})
    if not toolchain:
        raise ValueError("Lockfile is missing the required 'toolchain' registry")

    profile_spec = lock.get("profile_requirements", {}).get(profile, {})
    requested = {}

    def add_requirement(tool, version_spec=None):
        if tool not in toolchain:
            raise ValueError(f"Unknown doctor tool '{tool}' referenced by profile '{profile}'")
        constraints = requested.setdefault(tool, [])
        if version_spec:
            constraints.append(parse_version_range(version_spec))

    add_requirement("python")
    for tool in profile_spec.get("tools", []):
        add_requirement(tool)

    for server_name in lock["profiles"][profile]:
        server = lock["servers"][server_name]
        command = server.get("command")
        if command == "uvx":
            add_requirement("uv")
        elif command == "npx":
            add_requirement("npx")
        elif command in toolchain:
            add_requirement(command)
        for tool, version_spec in server.get("requires", {}).items():
            if tool in toolchain:
                add_requirement(tool, version_spec)

    requirements = {}
    for tool in sorted(requested):
        spec = toolchain[tool]
        constraints = []
        if spec.get("version"):
            constraints.append(parse_version_range(spec["version"]))
        constraints.extend(requested[tool])
        requirements[tool] = {
            "spec": spec,
            "constraint": combine_version_constraints(constraints),
        }
    return requirements, profile_spec


def run_doctor(profile="android-re", strict=False, smoke_mcp=False, smoke_server=None, as_json=False):
    lock = load_lockfile()
    if profile not in lock["profiles"]:
        raise ValueError(f"Unknown profile '{profile}'. Available: {', '.join(lock['profiles'])}")

    requirements, profile_spec = build_doctor_requirements(lock, profile)
    supported_platforms = profile_spec.get("platforms")
    platform_supported = not supported_platforms or platform.system() in supported_platforms

    results = {}
    required_failures = []
    if not platform_supported:
        required_failures.append("profile-platform")
    for name, requirement in requirements.items():
        spec = requirement["spec"]
        res = probe_tool(
            spec["binaries"],
            spec.get("version_args", []),
            version_constraint=requirement["constraint"],
        )
        res["required_for_profile"] = True
        res["required_version"] = format_version_constraint(requirement["constraint"])
        res["platform_supported"] = platform_supported
        results[name] = res
        if not res["ok"]:
            required_failures.append(name)

    if profile.startswith("ios-"):
        ios_ids = detect_connected_ios_frida_devices()
        parity = (
            {"status": "ok", "detail": f"Frida-visible iOS target(s): {', '.join(ios_ids)}"}
            if ios_ids
            else {"status": "skipped", "detail": "No Frida-visible iOS USB target attached"}
        )
    else:
        parity = check_frida_device_parity(results.get("frida", {}).get("version"))
        if parity and parity.get("status") == "mismatch":
            required_failures.append("frida-server-parity")

    smoke_results = {}
    if smoke_mcp:
        smoke_results["mcp_stdio_framing_selftest"] = run_mcp_stdio_smoke_test(
            sys.executable, [os.path.abspath(__file__), "--_internal-mcp-echo"]
        )
        if not smoke_results["mcp_stdio_framing_selftest"]["ok"]:
            required_failures.append("mcp_stdio_framing_selftest")

    if smoke_server:
        if smoke_server not in lock["servers"]:
            smoke_results[smoke_server] = {"ok": False, "detail": f"Unknown server '{smoke_server}' in lockfile"}
            required_failures.append(smoke_server)
        else:
            spec = lock["servers"][smoke_server]
            smoke_results[smoke_server] = run_mcp_stdio_smoke_test(spec["command"], spec["args"])
            if not smoke_results[smoke_server]["ok"]:
                required_failures.append(smoke_server)

    skills = discover_skills()
    overall_ok = len(required_failures) == 0

    report = {
        "ok": overall_ok,
        "profile": profile,
        "platform": f"{platform.system()} {platform.release()}",
        "bundled_skills_count": len(skills),
        "bundled_skills": skills,
        "profile_supported_platforms": supported_platforms or ["all"],
        "profile_platform_supported": platform_supported,
        "checks": results,
        "frida_device_parity": parity,
        "mcp_smoke_tests": smoke_results,
        "failed_requirements": required_failures,
    }

    if as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(f"=== Mobile RE × AI Environment Doctor (profile={profile}, {report['platform']}) ===\n")
        for name, info in results.items():
            req_tag = "REQ" if info["required_for_profile"] else "OPT"
            status = "OK  " if info["ok"] else ("FAIL" if info["required_for_profile"] else "WARN")
            print(f"  [{status}] ({req_tag}) {name:10s} -> {info['detail']}")
        if not platform_supported:
            print(
                f"  [FAIL] (PLATFORM) profile={profile} requires "
                f"{', '.join(supported_platforms)}; current={platform.system()}"
            )
        if parity:
            print(f"\n  [PARITY] Frida Host/Device -> {parity['detail']}")
        for sk_name, sk_info in smoke_results.items():
            st = "OK  " if sk_info["ok"] else "FAIL"
            print(f"  [{st}] (MCP) {sk_name:26s} -> {sk_info['detail']}")
        print(f"\n  [SKILLS] {len(skills)} bundled skills verified ({', '.join(skills)})")
        if required_failures:
            print(f"  [RESULT] Missing/incompatible profile requirements: {', '.join(required_failures)}")
        else:
            print(f"  [RESULT] All required dependencies for profile '{profile}' are ready.")

    if strict and not overall_ok:
        return 1
    return 0


def detect_connected_ios_frida_devices():
    frida_ls_exe = shutil.which("frida-ls-devices")
    if not frida_ls_exe:
        return []
    result = run_capture(frida_ls_exe, [], timeout=5)
    if not result["ok"]:
        return []
    android_serials = set(detect_connected_adb_devices())
    return [
        d["id"]
        for d in parse_frida_ls_devices(result["stdout"])
        if _classify_frida_device(d, android_serials) == "ios"
    ]


def render_mcp_config(profile="android-re", client="claude", auto_device=False):
    lock = load_lockfile()
    if profile not in lock["profiles"]:
        raise ValueError(f"Unknown profile '{profile}'. Available: {', '.join(lock['profiles'])}")

    is_ios_profile = profile.startswith("ios-")
    detected_android_serial = None
    detected_ios_udid = None
    if auto_device:
        if is_ios_profile:
            ios_ids = detect_connected_ios_frida_devices()
            if ios_ids:
                detected_ios_udid = ios_ids[0]
        else:
            serials = detect_connected_adb_devices()
            if serials:
                detected_android_serial = serials[0]

    server_names = lock["profiles"][profile]
    entries = {}
    for name in server_names:
        spec = lock["servers"][name]
        entry = {
            "command": spec["command"],
            "args": list(spec["args"]),
        }
        env_key = spec.get("device_env_key")
        if env_key:
            target_id = detected_ios_udid if is_ios_profile else detected_android_serial
            if target_id:
                entry["env"] = {env_key: target_id}
        entries[name] = entry

    if client in ("claude", "antigravity", "cursor"):
        return json.dumps({"mcpServers": entries}, ensure_ascii=False, indent=2) + "\n"

    if client == "vscode":
        vs_servers = {}
        for name, ent in entries.items():
            obj = {"type": "stdio", "command": ent["command"], "args": ent["args"]}
            if "env" in ent:
                obj["env"] = ent["env"]
            vs_servers[name] = obj
        return json.dumps({"servers": vs_servers}, ensure_ascii=False, indent=2) + "\n"

    if client == "codex":
        lines = [
            f"# Generated from configs/dependencies.lock.json (profile: {profile})",
            "# Paste into ~/.codex/config.toml",
            "",
        ]
        for name, ent in entries.items():
            q_name = f'"{name}"' if "-" in name else name
            lines.append(f"[mcp_servers.{q_name}]")
            lines.append(f"command = {json.dumps(ent['command'])}")
            lines.append(f"args = {json.dumps(ent['args'])}")
            if "env" in ent:
                env_pairs = ", ".join(f"{k} = {json.dumps(v)}" for k, v in ent["env"].items())
                lines.append(f"env = {{ {env_pairs} }}")
            lines.append("")
        return "\n".join(lines)

    raise ValueError(f"Unsupported client '{client}'")


CODEX_MANAGED_BEGIN = "# BEGIN awesome-mobile-re-mcp-skills managed block"
CODEX_MANAGED_END = "# END awesome-mobile-re-mcp-skills managed block"


def _mcp_server_table_names(text):
    names = set()
    pattern = re.compile(r'(?m)^\s*\[mcp_servers\.(?:"([^"]+)"|([A-Za-z0-9_-]+))\]\s*$')
    for match in pattern.finditer(text):
        names.add(match.group(1) or match.group(2))
    return names


def merge_codex_managed_block(existing_text, rendered, profile):
    """Merge generated Codex MCP tables into a managed block without touching user settings."""
    begin_count = existing_text.count(CODEX_MANAGED_BEGIN)
    end_count = existing_text.count(CODEX_MANAGED_END)
    if begin_count != end_count or begin_count > 1:
        raise ValueError("Malformed or duplicate Codex managed markers; refusing to edit the file")

    block = (
        f"{CODEX_MANAGED_BEGIN} (profile: {profile})\n"
        f"{rendered.strip()}\n"
        f"{CODEX_MANAGED_END}"
    )
    pattern = re.compile(
        rf"(?ms)^{re.escape(CODEX_MANAGED_BEGIN)}[^\n]*\n"
        rf".*?^{re.escape(CODEX_MANAGED_END)}[ \t]*(?:\n|$)"
    )
    match = pattern.search(existing_text)
    if match:
        unmanaged_text = existing_text[: match.start()] + existing_text[match.end() :]
        conflicts = _mcp_server_table_names(rendered) & _mcp_server_table_names(unmanaged_text)
        if conflicts:
            raise ValueError(
                "Codex config already defines generated MCP server table(s) outside the managed block: "
                + ", ".join(sorted(conflicts))
            )
        trailing = existing_text[match.end() :]
        separator = "\n" if trailing and not trailing.startswith("\n") else ""
        merged = existing_text[: match.start()] + block + separator + trailing
        return merged if merged.endswith("\n") else merged + "\n"

    conflicts = _mcp_server_table_names(rendered) & _mcp_server_table_names(existing_text)
    if conflicts:
        raise ValueError(
            "Codex config already defines generated MCP server table(s) outside the managed block: "
            + ", ".join(sorted(conflicts))
        )
    base = existing_text.rstrip()
    return (base + "\n\n" if base else "") + block + "\n"


def expand_user_path(path):
    return os.path.abspath(os.path.expanduser(path))


def atomic_write_text(path, text):
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    fd, temp_path = tempfile.mkstemp(prefix=".mcp_config_", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_path, path)
    finally:
        if os.path.exists(temp_path):
            os.remove(temp_path)


def write_rendered_mcp_config(output_path, rendered, client, profile, force=False):
    out_abs = expand_user_path(output_path)
    existing = None
    if os.path.isfile(out_abs):
        with open(out_abs, "r", encoding="utf-8") as handle:
            existing = handle.read()

    if existing is not None and client == "codex":
        try:
            merged = merge_codex_managed_block(existing, rendered, profile)
        except ValueError as exc:
            print(f"[CONFLICT] {exc}", file=sys.stderr)
            print(f"[CONFLICT] Existing file was not changed: {out_abs}", file=sys.stderr)
            return 2
        if merged == existing:
            print(f"[UP-TO-DATE] {client} ({profile}) -> {out_abs}")
            return 0
        atomic_write_text(out_abs, merged)
        print(f"[MERGED] {client} ({profile}) managed block -> {out_abs}")
        return 0

    if existing is not None:
        if existing == rendered:
            print(f"[UP-TO-DATE] {client} ({profile}) -> {out_abs}")
            return 0
        if not force:
            print(f"[CONFLICT] Existing file differs and was not changed: {out_abs}", file=sys.stderr)
            print("[CONFLICT] Re-run with --force to overwrite it atomically.", file=sys.stderr)
            return 2

    atomic_write_text(out_abs, rendered)
    print(f"[RENDERED] {client} ({profile}) -> {out_abs}")
    return 0


def hash_directory(root_dir, ignore_names=(".git", "__pycache__", ".venv")):
    manifest = {}
    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = [d for d in sorted(dirnames) if d not in ignore_names]
        for fn in sorted(filenames):
            if fn.endswith((".pyc", ".pyo")):
                continue
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root_dir).replace("\\", "/")
            h = hashlib.sha256()
            with open(full, "rb") as f:
                while True:
                    chunk = f.read(65536)
                    if not chunk:
                        break
                    h.update(chunk)
            manifest[rel] = h.hexdigest()
    return manifest


def diff_manifests(src_manifest, dst_manifest):
    changed = []
    for rel, sha in src_manifest.items():
        if rel not in dst_manifest:
            changed.append(f"+ {rel}")
        elif dst_manifest[rel] != sha:
            changed.append(f"~ {rel}")
    for rel in dst_manifest:
        if rel not in src_manifest:
            changed.append(f"- {rel} (user-added file)")
    return changed


def _install_ignore():
    return shutil.ignore_patterns(".git", "__pycache__", "*.pyc", ".venv")


def _unique_backup_path(bak_base, target_name):
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    candidate = os.path.join(bak_base, f"{target_name}.backup-{stamp}")
    suffix = 1
    while os.path.exists(candidate):
        candidate = os.path.join(bak_base, f"{target_name}.backup-{stamp}-{suffix}")
        suffix += 1
    return candidate


def _atomic_copy_file(src_file, dst_file):
    os.makedirs(os.path.dirname(dst_file), exist_ok=True)
    fd, temp_path = tempfile.mkstemp(prefix=".re_skills_copy_", dir=os.path.dirname(dst_file))
    os.close(fd)
    try:
        shutil.copy2(src_file, temp_path)
        os.replace(temp_path, dst_file)
    finally:
        if os.path.exists(temp_path):
            os.remove(temp_path)


def _sync_directory_from_staging(staging_target, dst_dir, src_manifest, dst_manifest):
    for rel in sorted(src_manifest):
        source = os.path.join(staging_target, *rel.split("/"))
        destination = os.path.join(dst_dir, *rel.split("/"))
        _atomic_copy_file(source, destination)
    for rel in sorted(dst_manifest):
        if rel not in src_manifest:
            stale = os.path.join(dst_dir, *rel.split("/"))
            if os.path.isfile(stale):
                os.remove(stale)


def _rollback_directory_from_backup(dst_dir, backup_dir, src_manifest):
    backup_manifest = hash_directory(backup_dir, ignore_names=(".git", "__pycache__", ".venv"))
    current_manifest = hash_directory(dst_dir, ignore_names=(".git", "__pycache__", ".venv")) if os.path.isdir(dst_dir) else {}

    for rel in sorted(current_manifest):
        if rel not in backup_manifest and rel in src_manifest:
            stale = os.path.join(dst_dir, *rel.split("/"))
            if os.path.isfile(stale):
                os.remove(stale)
    for rel in sorted(backup_manifest):
        source = os.path.join(backup_dir, *rel.split("/"))
        destination = os.path.join(dst_dir, *rel.split("/"))
        _atomic_copy_file(source, destination)


def safe_atomic_install_dir(src_dir, dst_dir, force=False, backup_root=None, dry_run=False):
    src_manifest = hash_directory(src_dir)
    dst_exists = os.path.isdir(dst_dir)
    if os.path.exists(dst_dir) and not dst_exists:
        print(f"  [CONFLICT] Destination exists but is not a directory: {dst_dir}")
        print("             Remove or move it manually, then re-run the installer.")
        return False
    if dst_exists:
        dst_manifest = hash_directory(dst_dir)
        diffs = diff_manifests(src_manifest, dst_manifest)
        if not diffs:
            print(f"  [UP-TO-DATE] {dst_dir} (SHA-256 identical)")
            return True
        if not force:
            print(f"  [CONFLICT] Existing directory differs at {dst_dir} ({len(diffs)} file(s)):")
            for d in diffs[:8]:
                print(f"             {d}")
            print("             Refusing destructive overwrite. Re-run with `--force` to back up and replace.")
            return False

    if dry_run:
        print(f"  [DRY-RUN] Would atomically install {src_dir} -> {dst_dir}")
        return True

    parent = os.path.dirname(os.path.abspath(dst_dir))
    os.makedirs(parent, exist_ok=True)
    staging_parent = tempfile.mkdtemp(prefix=".staging_re_skills_", dir=parent)
    staging_target = os.path.join(staging_parent, "payload")
    try:
        ignore = _install_ignore()
        shutil.copytree(src_dir, staging_target, ignore=ignore)
        if dst_exists:
            dst_manifest = hash_directory(dst_dir)
            # Default backups outside active skills/plugins discovery roots to prevent duplicate plugin IDs
            bak_base = backup_root if backup_root else os.path.join(tempfile.gettempdir(), "mobile-re-skills-backups")
            os.makedirs(bak_base, exist_ok=True)
            bak_path = _unique_backup_path(bak_base, os.path.basename(dst_dir))
            try:
                shutil.copytree(dst_dir, bak_path, ignore=ignore)
                print(f"  [BACKUP]    Saved previous version -> {bak_path}")
            except OSError as exc:
                print(f"  [ERROR] Could not create backup before install: {exc}", file=sys.stderr)
                return False

            try:
                # Keep the original directory in place. Each file swap is atomic, and a failed
                # sync is rolled back from the completed snapshot backup.
                _sync_directory_from_staging(staging_target, dst_dir, src_manifest, dst_manifest)
                print(f"  [INSTALLED] {dst_dir} (transactional atomic file sync)")
                return True
            except OSError as exc:
                try:
                    _rollback_directory_from_backup(dst_dir, bak_path, src_manifest)
                    print(f"  [ROLLBACK]  Restored {dst_dir} from {bak_path}")
                except OSError as rollback_exc:
                    print(
                        f"  [ERROR] Install failed and automatic rollback also failed: {rollback_exc}",
                        file=sys.stderr,
                    )
                    print(f"  [BACKUP]    Manual recovery snapshot preserved at {bak_path}", file=sys.stderr)
                print(f"  [ERROR] Failed installing to {dst_dir}: {exc}", file=sys.stderr)
                return False

        os.replace(staging_target, dst_dir)
        print(f"  [INSTALLED] {dst_dir}")
        return True
    except OSError as exc:
        print(f"  [ERROR] Failed installing to {dst_dir}: {exc}", file=sys.stderr)
        return False
    finally:
        if os.path.exists(staging_parent):
            shutil.rmtree(staging_parent, ignore_errors=True)


def install_skills_collection(dest_skills_root, force=False, backup_root=None, dry_run=False):
    if not dry_run:
        os.makedirs(dest_skills_root, exist_ok=True)
    all_ok = True
    for sk in discover_skills():
        ok = safe_atomic_install_dir(
            os.path.join(SKILLS_SRC, sk),
            os.path.join(dest_skills_root, sk),
            force=force,
            backup_root=backup_root,
            dry_run=dry_run,
        )
        if not ok:
            all_ok = False
    return all_ok


def main():
    _configure_utf8_stdio()
    parser = argparse.ArgumentParser(description="Safe installer, multi-client MCP renderer, and toolchain doctor.")
    parser.add_argument("--_internal-mcp-echo", action="store_true", help=argparse.SUPPRESS)
    profile_choices = list(load_lockfile()["profiles"].keys())
    parser.add_argument(
        "--device-info",
        action="store_true",
        help="Read-only Android/Frida target inventory (no install or device changes)",
    )
    parser.add_argument("--doctor", action="store_true", help="Diagnose local RE & MCP version prerequisites")
    parser.add_argument("--strict", action="store_true", help="Exit non-zero if any required doctor check fails")
    parser.add_argument("--smoke-mcp", action="store_true", help="Run JSON-RPC 2.0 MCP stdio handshake smoke test")
    parser.add_argument("--smoke-server", help="Optional lockfile server name to live-handshake via stdio")
    parser.add_argument("--json", action="store_true", help="Output structured JSON for --device-info or --doctor")
    parser.add_argument("--list", action="store_true", help="List all bundled Mobile RE skills")

    parser.add_argument("--render-mcp", action="store_true", help="Render pinned MCP config for a target client")
    parser.add_argument(
        "--profile",
        default="android-re",
        choices=profile_choices,
        help="MCP profile name (default: android-re)",
    )
    parser.add_argument(
        "--client",
        default="claude",
        choices=["claude", "antigravity", "cursor", "vscode", "codex"],
        help="Target MCP client config schema (default: claude)",
    )
    parser.add_argument("--auto-device", action="store_true", help="Inject connected ADB device serial into config")
    parser.add_argument("--output", help="Write rendered MCP config to file instead of stdout")

    parser.add_argument(
        "--target",
        choices=["claude", "antigravity", "workspace", "all"],
        help="Install bundled skills/plugin into target agent environment",
    )
    parser.add_argument("--dir", default=".", help="Workspace root when using `--target workspace`")
    parser.add_argument(
        "--force",
        action="store_true",
        help="Install over modified skill dirs or atomically overwrite an existing non-Codex config file",
    )
    parser.add_argument("--backup-dir", help="Custom directory to store `.backup-<timestamp>` archives")
    parser.add_argument("--dry-run", action="store_true", help="Preview installation without writing")
    args = parser.parse_args()

    if args._internal_mcp_echo:
        raise SystemExit(internal_mcp_echo_server())

    if args.list:
        for idx, sk in enumerate(discover_skills(), 1):
            print(f"{idx}. {sk}")
        return

    if args.device_info:
        report = build_device_inventory()
        if args.json:
            print(json.dumps(report, ensure_ascii=False, indent=2))
        else:
            print_device_inventory(report)
        return

    if args.render_mcp:
        rendered = render_mcp_config(profile=args.profile, client=args.client, auto_device=args.auto_device)
        if args.output:
            raise SystemExit(
                write_rendered_mcp_config(
                    args.output,
                    rendered,
                    client=args.client,
                    profile=args.profile,
                    force=args.force,
                )
            )
        else:
            sys.stdout.write(rendered)
        return

    if args.doctor:
        raise SystemExit(
            run_doctor(
                profile=args.profile,
                strict=args.strict,
                smoke_mcp=args.smoke_mcp,
                smoke_server=args.smoke_server,
                as_json=args.json,
            )
        )

    if not args.target:
        parser.print_help()
        return

    home = os.path.expanduser("~")
    ok = True
    if args.target in ("claude", "all"):
        if not install_skills_collection(
            os.path.join(home, ".claude", "skills"),
            force=args.force,
            backup_root=args.backup_dir,
            dry_run=args.dry_run,
        ):
            ok = False
    if args.target in ("antigravity", "all"):
        plugin_dst = os.path.join(home, ".gemini", "config", "plugins", "awesome-mobile-re-mcp-skills")
        if not safe_atomic_install_dir(
            REPO_ROOT,
            plugin_dst,
            force=args.force,
            backup_root=args.backup_dir,
            dry_run=args.dry_run,
        ):
            ok = False
    if args.target == "workspace":
        ws_skills = os.path.join(os.path.abspath(args.dir), ".agents", "skills")
        if not install_skills_collection(
            ws_skills,
            force=args.force,
            backup_root=args.backup_dir,
            dry_run=args.dry_run,
        ):
            ok = False

    if not ok:
        raise SystemExit(2)


if __name__ == "__main__":
    main()
