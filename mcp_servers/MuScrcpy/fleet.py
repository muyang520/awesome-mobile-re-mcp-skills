#!/usr/bin/env python3
"""Unified Multi-iPhone + Multi-Android Fleet Manager (100% Python 3 stdlib).

Powers the QtScrcpy-style GUI (`mobile_scrcpy_gui.py`), `ios_scrcpy.py`, and `ios-re-mcp`:
  - Zero-`iproxy` USB iOS discovery & tunneling via native `usbmuxd` (`usbmux.py`)
  - Multi-device persistent registry (`~/.ios_re_fleet.json`, backward-synced with `~/.ios_re_wifi.json`)
  - Multi-Android discovery (`adb devices -l`), one-click `adb tcpip 5555` Wi-Fi pairing & `scrcpy` launch
  - Multi-device normalized Sync Control broadcast hub (iOS + Android mixed fleet!)
  - Macro recording & replay (JSON)
  - Lossless H.264 -> MP4 stream recording (zero re-encode)
  - Drag-and-drop `.ipa` / `.apk` installation
  - One-click RE actions: Frida `topViewController` + IDA address inspection & FairPlay IPA dump
"""
import concurrent.futures
import http.server
import json
import os
import platform
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

SCRIPT_DIR = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
REPO_ROOT = os.path.dirname(os.path.dirname(SCRIPT_DIR))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import usbmux  # noqa: E402
from drivers import APPLE_UDID_RE, IOS_MODEL_NAMES, FridaUIDriver, _find_frida_python, _http_json, _run_cmd, list_frida_pythons  # noqa: E402

FLEET_REGISTRY_PATH = os.path.expanduser("~/.ios_re_fleet.json")
LEGACY_WIFI_PATH = os.path.expanduser("~/.ios_re_wifi.json")
_FROZEN_DUMP = os.path.join(SCRIPT_DIR, "bundled_scripts", "frida_dump_ipa.py")
FRIDA_DUMP_SCRIPT = (
    _FROZEN_DUMP
    if os.path.isfile(_FROZEN_DUMP)
    else os.path.join(REPO_ROOT, "skills", "ios-macho-re", "scripts", "frida_dump_ipa.py")
)


def _atomic_write_json(path, obj, mode=0o600):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    tmp = path + f".tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)
    try:
        os.chmod(tmp, mode)
    except OSError:
        pass
    os.replace(tmp, path)


def load_fleet_registry(path=FLEET_REGISTRY_PATH, legacy_path=LEGACY_WIFI_PATH):
    """Load multi-device registry (`schema_version=2`), auto-migrating legacy `~/.ios_re_wifi.json`."""
    reg = {"schema_version": 2, "default_ios": "", "devices": {}}
    if os.path.isfile(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict) and isinstance(data.get("devices"), dict):
                reg["default_ios"] = str(data.get("default_ios") or "")
                reg["devices"] = data["devices"]
        except (OSError, json.JSONDecodeError):
            pass

    # Migrate single-device legacy ~/.ios_re_wifi.json if not already imported
    if legacy_path and os.path.isfile(legacy_path):
        try:
            with open(legacy_path, "r", encoding="utf-8") as f:
                leg = json.load(f)
            if isinstance(leg, dict) and leg.get("agent_url"):
                leg_url = str(leg["agent_url"]).rstrip("/")
                already = any(
                    d.get("platform") == "ios" and str(d.get("agent_url", "")).rstrip("/") == leg_url
                    for d in reg["devices"].values()
                )
                if not already:
                    ip = str(leg.get("wifi_ip") or "").strip()
                    key = str(leg.get("udid") or (f"wifi-{ip}" if ip else "ios-default"))
                    reg["devices"][key] = {
                        "id": key,
                        "platform": "ios",
                        "udid": str(leg.get("udid") or ""),
                        "alias": str(leg.get("alias") or "iPhone-WiFi"),
                        "name": str(leg.get("name") or "iPhone"),
                        "model": str(leg.get("model") or ""),
                        "ios_version": str(leg.get("ios_version") or ""),
                        "jb_scheme": str(leg.get("jb_scheme") or ""),
                        "agent_url": leg_url,
                        "wifi_ip": ip,
                        "wifi_port": int(leg.get("wifi_port") or 8099),
                        "token": str(leg.get("token") or ""),
                    }
                    if not reg["default_ios"]:
                        reg["default_ios"] = key
        except (OSError, json.JSONDecodeError):
            pass
    return reg


def save_fleet_registry(reg, path=FLEET_REGISTRY_PATH, legacy_path=LEGACY_WIFI_PATH):
    reg["schema_version"] = 2
    _atomic_write_json(path, reg, mode=0o600)
    # Sync default iOS device to legacy ~/.ios_re_wifi.json for older single-device callers & C net.c fallback
    if legacy_path:
        def_id = reg.get("default_ios") or ""
        dev = reg.get("devices", {}).get(def_id)
        if not dev or dev.get("platform") != "ios" or not dev.get("agent_url"):
            dev = None
            for d in reg.get("devices", {}).values():
                if d.get("platform") == "ios" and d.get("agent_url"):
                    dev = d
                    break
        if dev and dev.get("agent_url"):
            _atomic_write_json(
                legacy_path,
                {
                    "agent_url": dev["agent_url"],
                    "token": dev.get("token", ""),
                    "wifi_ip": dev.get("wifi_ip", ""),
                    "wifi_port": int(dev.get("wifi_port") or 8099),
                    "udid": dev.get("udid", ""),
                    "alias": dev.get("alias", ""),
                },
                mode=0o600,
            )
        elif os.path.isfile(legacy_path):
            # Prevent deleted last iOS Wi-Fi device from being re-imported on next refresh!
            try:
                os.remove(legacy_path)
            except OSError:
                pass


def upsert_device(entry, path=FLEET_REGISTRY_PATH, legacy_path=LEGACY_WIFI_PATH):
    reg = load_fleet_registry(path=path, legacy_path=legacy_path)
    dev_id = str(entry["id"])
    existing = reg["devices"].get(dev_id, {})
    merged = dict(existing)
    for k, v in entry.items():
        if v is not None and v != "":
            merged[k] = v
    merged["id"] = dev_id
    reg["devices"][dev_id] = merged
    if merged.get("platform") == "ios" and merged.get("agent_url"):
        if not reg.get("default_ios"):
            reg["default_ios"] = dev_id
    save_fleet_registry(reg, path=path, legacy_path=legacy_path)
    return merged


def set_device_alias(device_id, alias, path=FLEET_REGISTRY_PATH, legacy_path=LEGACY_WIFI_PATH):
    reg = load_fleet_registry(path=path, legacy_path=legacy_path)
    if device_id not in reg["devices"]:
        reg["devices"][device_id] = {"id": device_id}
    reg["devices"][device_id]["alias"] = str(alias or "").strip()
    save_fleet_registry(reg, path=path, legacy_path=legacy_path)
    return reg["devices"][device_id]


def remove_saved_device(device_id, path=FLEET_REGISTRY_PATH, legacy_path=LEGACY_WIFI_PATH, extra_match=None):
    reg = load_fleet_registry(path=path, legacy_path=legacy_path)
    removed = reg["devices"].pop(device_id, None) is not None
    if not removed and isinstance(extra_match, dict):
        # Match by agent_url / serial / udid / wifi_ip in case a legacy entry was imported under another key
        m_url = str(extra_match.get("agent_url") or extra_match.get("wifi_url") or "").rstrip("/")
        m_udid = str(extra_match.get("udid") or "").strip()
        m_ser = str(extra_match.get("serial") or "").strip()
        m_ip = str(extra_match.get("wifi_ip") or "").strip()
        m_plat = str(extra_match.get("platform") or "").strip()
        for k in list(reg["devices"].keys()):
            d = reg["devices"][k]
            if m_plat and d.get("platform") and d.get("platform") != m_plat:
                continue
            d_url = str(d.get("agent_url") or "").rstrip("/")
            if (
                (m_url and d_url == m_url)
                or (m_udid and d.get("udid") == m_udid)
                or (m_ser and d.get("serial") == m_ser)
                or (m_ip and d.get("wifi_ip") == m_ip)
            ):
                reg["devices"].pop(k, None)
                removed = True
    if reg.get("default_ios") == device_id or reg.get("default_ios") not in reg["devices"]:
        reg["default_ios"] = ""
    save_fleet_registry(reg, path=path, legacy_path=legacy_path)
    return removed


def compute_tile_positions(count, screen_w=1920, screen_h=1080, win_w=390, win_h=820, margin_x=16, margin_y=40):
    """Compute non-overlapping grid window positions `(x, y, w, h)` for N side-by-side phone windows."""
    if count <= 0:
        return []
    cols = max(1, min(count, int((screen_w - margin_x) // max(280, win_w + 12))))
    rows = (count + cols - 1) // cols
    avail_h = max(460, screen_h - margin_y - 36)
    per_h = min(win_h, int((avail_h - (rows - 1) * 28) // max(1, rows)))
    per_w = max(260, int(round(per_h * (win_w / float(max(1, win_h))))))
    positions = []
    for idx in range(count):
        r = idx // cols
        c = idx % cols
        x = margin_x + c * (per_w + 14)
        y = margin_y + r * (per_h + 32)
        positions.append((x, y, per_w, per_h))
    return positions


class FleetManager:
    """Unified multi-iOS (USB usbmuxd + Wi-Fi) & multi-Android (USB + Wi-Fi ADB) controller."""

    def __init__(self, registry_path=FLEET_REGISTRY_PATH, legacy_wifi_path=LEGACY_WIFI_PATH):
        self.registry_path = registry_path
        self.legacy_wifi_path = legacy_wifi_path
        self.usbmux_mgr = usbmux.UsbmuxBridgeManager()

    def _probe_ios_health(self, base_url, token=None, timeout=1.6):
        headers = {"X-Auth-Token": token} if token else None
        resp = _http_json(f"{base_url.rstrip('/')}/health", timeout=timeout, headers=headers)
        if resp["ok"] and isinstance(resp.get("json"), dict) and resp["json"].get("agent") in ("ios-re-agent", "mu_ios_agent"):
            return resp["json"]
        return None

    def _auto_connect_adb_mdns(self, adb, already_connected):
        """Auto-discover LAN wireless Android devices via `adb mdns services` (survives router DHCP IP changes)."""
        mdns = _run_cmd([adb, "mdns", "services"], timeout=2)
        if not mdns["ok"]:
            return
        for raw in mdns["stdout"].splitlines():
            m = re.search(r"(\d+\.\d+\.\d+\.\d+):(\d+)", raw)
            if not m:
                continue
            ip, port_s = m.group(1), m.group(2)
            ep = f"{ip}:{port_s}"
            if ep in already_connected or "_adb._tcp" not in raw:
                continue
            try:
                with socket.create_connection((ip, int(port_s)), timeout=0.6):
                    pass
            except OSError:
                continue
            _run_cmd([adb, "connect", ep], timeout=3)

    def _discover_android_devices(self):
        adb = shutil.which("adb")
        if not adb:
            return []
        res = _run_cmd([adb, "devices", "-l"], timeout=5)
        if not res["ok"]:
            return []
        existing = set()
        for raw in res["stdout"].splitlines()[1:]:
            parts = raw.strip().split()
            if len(parts) >= 2 and parts[1] == "device":
                existing.add(parts[0])
        # Discover LAN wireless Android phones via mDNS even when DHCP changed their IP
        self._auto_connect_adb_mdns(adb, existing)
        res = _run_cmd([adb, "devices", "-l"], timeout=5)
        if not res["ok"]:
            return []
        out = []
        for raw in res["stdout"].splitlines()[1:]:
            ln = raw.strip()
            if not ln:
                continue
            parts = ln.split()
            if len(parts) < 2:
                continue
            serial, state = parts[0], parts[1]
            online = state == "device"
            kv = {}
            for p in parts[2:]:
                if ":" in p:
                    k, v = p.split(":", 1)
                    kv[k] = v
            is_wifi = ":" in serial and not serial.startswith("emulator-")
            model = kv.get("model", "").replace("_", " ") or serial
            market_name = ""
            android_ver = ""
            screen_w, screen_h = 1080, 2400
            if online:
                probe_cmd = (
                    "echo VER=$(getprop ro.build.version.release); "
                    "echo MKT=$(getprop ro.product.marketname); "
                    "echo ODM=$(getprop ro.product.odm.marketname); "
                    "echo HW=$(getprop ro.config.marketing_name); "
                    "echo OP=$(getprop ro.oppo.market.name); "
                    "echo VV=$(getprop ro.vivo.market.name); "
                    "echo MOD=$(getprop ro.product.model); "
                    "wm size"
                )
                pr = _run_cmd([adb, "-s", serial, "shell", probe_cmd], timeout=4)
                if pr["ok"]:
                    for line in pr["stdout"].splitlines():
                        line = line.strip()
                        if line.startswith("VER="):
                            android_ver = line[4:].strip()
                        elif line.startswith(("MKT=", "ODM=", "HW=", "OP=", "VV=")) and not market_name:
                            cand = line.split("=", 1)[1].strip()
                            if cand:
                                market_name = cand
                        elif line.startswith("MOD="):
                            cand_m = line[4:].strip()
                            if cand_m:
                                model = cand_m
                        else:
                            m = re.search(r"(\d+)x(\d+)", line)
                            if m:
                                screen_w, screen_h = int(m.group(1)), int(m.group(2))
            wifi_ip = serial.split(":")[0] if is_wifi else ""
            display_name = market_name or model
            out.append(
                {
                    "id": serial,
                    "platform": "android",
                    "serial": serial,
                    "udid": serial,
                    "alias": "",
                    "name": display_name,
                    "model": model,
                    "os_version": f"Android {android_ver}" if android_ver else "Android",
                    "jb_scheme": "adb",
                    "transport": "wifi" if is_wifi else "usb",
                    "online": online,
                    "state": state,
                    "wifi_ip": wifi_ip,
                    "wifi_port": int(serial.split(":")[1]) if is_wifi and serial.split(":")[1].isdigit() else 5555,
                    "agent_url": "",
                    "token": "",
                    "screen": {"width": screen_w, "height": screen_h, "scale": 1.0},
                    "frontmost": "",
                    "agent_version": "",
                }
            )
        return out

    def discover_all_devices(self):
        """Return unified list of all USB & Wi-Fi iOS + Android devices (zero `iproxy` required)."""
        reg = load_fleet_registry(self.registry_path, self.legacy_wifi_path)
        saved = reg.get("devices", {})
        by_id = {}

        # 1. Direct USB iOS devices via native usbmuxd (zero iproxy / zero idevice_id!)
        usb_ios = []
        if usbmux.is_usbmux_available():
            try:
                usb_ios = usbmux.list_usb_devices(timeout=1.5)
            except Exception:
                usb_ios = []

        # Enrich USB iOS devices with DeviceName / ProductType / iOS version (works even without .deb installed!)
        usb_meta_by_udid = {}
        if usb_ios:
            pmd3 = shutil.which("pymobiledevice3")
            if pmd3:
                mr = _run_cmd([pmd3, "--no-color", "usbmux", "list"], timeout=4)
                if mr["ok"] and mr["stdout"].strip().startswith("["):
                    try:
                        for item in json.loads(mr["stdout"]):
                            uid = str(item.get("UniqueDeviceID") or item.get("Identifier") or "").strip()
                            if uid:
                                usb_meta_by_udid[uid] = item
                    except json.JSONDecodeError:
                        pass

        for udev in usb_ios:
            udid = udev["udid"]
            sv = saved.get(udid, {})
            meta = usb_meta_by_udid.get(udid, {})
            host, lport, err = self.usbmux_mgr.resolve_endpoint(8099, udid=udid)
            health = self._probe_ios_health(f"http://{host}:{lport}", timeout=1.5) if (not err and host) else None
            model_id = (
                (health or {}).get("model_identifier")
                or meta.get("ProductType")
                or sv.get("model")
                or udev.get("family", "iPhone")
            )
            model_pretty = IOS_MODEL_NAMES.get(model_id, model_id)
            dev_name = model_pretty if model_pretty != "iPhone" else ((health or {}).get("device_name") or meta.get("DeviceName") or sv.get("name") or "iPhone")
            raw_dev_name = (health or {}).get("device_name") or meta.get("DeviceName") or sv.get("name") or ""
            ios_ver = (health or {}).get("ios_version") or meta.get("ProductVersion") or sv.get("ios_version") or ""
            jb = (health or {}).get("jb_scheme") or sv.get("jb_scheme") or ""
            wifi_ip = (health or {}).get("wifi_ip") or sv.get("wifi_ip") or ""
            wifi_on = bool((health or {}).get("wifi_listening"))
            by_id[udid] = {
                "id": udid,
                "platform": "ios",
                "udid": udid,
                "serial": udid,
                "alias": sv.get("alias") or "",
                "name": dev_name,
                "device_name": raw_dev_name,
                "model": model_pretty,
                "os_version": f"iOS {ios_ver}" if ios_ver else "iOS",
                "jb_scheme": jb,
                "transport": "usb+wifi" if (wifi_on and (sv.get("token") or (health or {}).get("wifi_auth_required") is False)) else "usb",
                "usb_connected": True,
                "agent_ready": bool(health),
                "online": bool(health),
                "state": "ready" if health else "usb_no_agent",
                "usb_url": f"http://{host}:{lport}" if (not err and host) else "",
                "agent_url": f"http://{host}:{lport}" if (not err and host) else sv.get("agent_url", ""),
                "wifi_url": sv.get("agent_url") or (f"http://{wifi_ip}:8099" if wifi_ip else ""),
                "wifi_ip": wifi_ip,
                "wifi_port": int((health or {}).get("wifi_port") or sv.get("wifi_port") or 8099),
                "token": sv.get("token", ""),
                "screen": (health or {}).get("screen") or {"width": 390, "height": 844, "scale": 3.0},
                "frontmost": (health or {}).get("frontmost_bundle_id") or "",
                "agent_version": (health or {}).get("version") or "",
                "clipboard_ready": bool((health or {}).get("clipboard_ready")),
                "h264_stream_ready": bool((health or {}).get("h264_stream_ready")),
            }

        # 2. Saved Wi-Fi iOS devices (probe concurrently so offline phones don't stall refresh)
        wifi_candidates = []
        for dev_id, sv in saved.items():
            if sv.get("platform") != "ios":
                continue
            if dev_id in by_id:
                continue
            url = str(sv.get("agent_url") or "").rstrip("/")
            if url:
                wifi_candidates.append((dev_id, sv, url))

        def _probe_one(item):
            dev_id, sv, url = item
            health = self._probe_ios_health(url, token=sv.get("token"), timeout=1.6)
            return dev_id, sv, url, health

        if wifi_candidates:
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(wifi_candidates))) as ex:
                for dev_id, sv, url, health in ex.map(_probe_one, wifi_candidates):
                    model_id = (health or {}).get("model_identifier") or sv.get("model") or "iPhone"
                    model_pretty = IOS_MODEL_NAMES.get(model_id, model_id)
                    dev_name = (health or {}).get("device_name") or sv.get("name") or model_pretty
                    ios_ver = (health or {}).get("ios_version") or sv.get("ios_version") or ""
                    by_id[dev_id] = {
                        "id": dev_id,
                        "platform": "ios",
                        "udid": sv.get("udid") or dev_id,
                        "serial": sv.get("udid") or dev_id,
                        "alias": sv.get("alias") or "",
                        "name": dev_name,
                        "model": model_pretty,
                        "os_version": f"iOS {ios_ver}" if ios_ver else "iOS",
                        "jb_scheme": (health or {}).get("jb_scheme") or sv.get("jb_scheme") or "",
                        "transport": "wifi",
                        "online": bool(health),
                        "state": "ready" if health else "wifi_offline",
                        "usb_url": "",
                        "agent_url": url,
                        "wifi_url": url,
                        "wifi_ip": (health or {}).get("wifi_ip") or sv.get("wifi_ip") or "",
                        "wifi_port": int((health or {}).get("wifi_port") or sv.get("wifi_port") or 8099),
                        "token": sv.get("token", ""),
                        "screen": (health or {}).get("screen") or {"width": 390, "height": 844, "scale": 3.0},
                        "frontmost": (health or {}).get("frontmost_bundle_id") or "",
                        "agent_version": (health or {}).get("version") or "",
                        "clipboard_ready": bool((health or {}).get("clipboard_ready")),
                        "h264_stream_ready": bool((health or {}).get("h264_stream_ready")),
                    }

        # 3. Android USB & Wi-Fi devices via adb
        for adev in self._discover_android_devices():
            sv = saved.get(adev["id"], {})
            if sv.get("alias"):
                adev["alias"] = sv["alias"]
            by_id[adev["id"]] = adev

        # Include saved offline Android Wi-Fi devices so user can reconnect in 1 click
        for dev_id, sv in saved.items():
            if sv.get("platform") == "android" and dev_id not in by_id:
                by_id[dev_id] = {
                    "id": dev_id,
                    "platform": "android",
                    "serial": dev_id,
                    "udid": dev_id,
                    "alias": sv.get("alias") or "",
                    "name": sv.get("name") or dev_id,
                    "model": sv.get("model") or dev_id,
                    "os_version": sv.get("os_version") or "Android",
                    "jb_scheme": "adb",
                    "transport": "wifi",
                    "online": False,
                    "state": "wifi_offline",
                    "wifi_ip": sv.get("wifi_ip", ""),
                    "wifi_port": int(sv.get("wifi_port") or 5555),
                    "agent_url": "",
                    "token": "",
                    "screen": {"width": 1080, "height": 2400, "scale": 1.0},
                    "frontmost": "",
                    "agent_version": "",
                }

        devices = list(by_id.values())
        devices.sort(key=lambda d: (0 if d["online"] else 1, d["platform"], d.get("alias") or d.get("name") or d["id"]))
        return devices

    def resolve_device(self, selector):
        """Find a device by exact id/udid/serial, alias, or Wi-Fi IP."""
        sel = str(selector or "").strip().lower()
        devs = self.discover_all_devices()
        if not sel:
            online = [d for d in devs if d["online"]]
            return online[0] if online else (devs[0] if devs else None)
        for d in devs:
            cands = (d["id"], d.get("udid", ""), d.get("alias", ""), d.get("wifi_ip", ""), d.get("name", ""))
            if any(str(c).strip().lower() == sel for c in cands if c):
                return d
        for d in devs:
            if sel in str(d["id"]).lower() or sel in str(d.get("alias", "")).lower() or sel in str(d.get("name", "")).lower():
                return d
        return None

    def pair_ios_wifi(self, udid=None, alias="", remote_port=8099):
        """Enable Wi-Fi en0 listener on a USB iPhone via native `usbmuxd` (no `iproxy`) and save to fleet registry."""
        host, lport, err = self.usbmux_mgr.resolve_endpoint(remote_port, udid=udid)
        if err or not host:
            return {"ok": False, "error": err or "USB iPhone unavailable via usbmuxd"}
        base = f"http://{host}:{lport}"
        health = self._probe_ios_health(base, timeout=3.0) or {}
        resp = _http_json(f"{base}/wifi", method="POST", payload={"enabled": True}, timeout=6.0)
        if not resp["ok"] or not isinstance(resp.get("json"), dict):
            return {"ok": False, "error": resp.get("error") or f"HTTP {resp['status']}"}
        j = resp["json"]
        if not j.get("ok") or not j.get("connect_url") or (j.get("wifi_auth_required", True) and not j.get("token")):
            return {"ok": False, "error": f"iPhone Wi-Fi pairing failed (check Wi-Fi connected & v1.2.0+): {j}"}

        resolved_udid = udid
        if not resolved_udid:
            usb_devs = usbmux.list_usb_devices(timeout=1.5)
            if usb_devs:
                resolved_udid = usb_devs[0]["udid"]
        dev_id = resolved_udid or f"wifi-{j.get('wifi_ip', 'ios')}"
        model_id = health.get("model_identifier") or "iPhone"
        model_pretty = IOS_MODEL_NAMES.get(model_id, model_id)
        entry = upsert_device(
            {
                "id": dev_id,
                "platform": "ios",
                "udid": resolved_udid or "",
                "alias": alias or health.get("device_name") or model_pretty,
                "name": health.get("device_name") or model_pretty,
                "model": model_pretty,
                "ios_version": health.get("ios_version") or "",
                "jb_scheme": health.get("jb_scheme") or "",
                "agent_url": j["connect_url"],
                "wifi_ip": j.get("wifi_ip", ""),
                "wifi_port": int(j.get("wifi_port") or 8099),
                "token": "" if j.get("wifi_auth_required") is False else str(j.get("token") or ""),
            },
            path=self.registry_path,
            legacy_path=self.legacy_wifi_path,
        )
        return {"ok": True, "device": entry}

    def add_manual_ios_wifi(self, ip, token="", port=8099, alias=""):
        raw = str(ip or "").strip()
        if raw.startswith(("http://", "https://")):
            sp = urllib.parse.urlsplit(raw)
            host = (sp.hostname or "").strip()
            parsed_port = int(sp.port or port)
        elif ":" in raw:
            h_part, p_part = raw.rsplit(":", 1)
            host = h_part.strip()
            parsed_port = int(p_part) if p_part.strip().isdigit() else int(port)
        else:
            host = raw
            parsed_port = int(port)
        if not host:
            return {"ok": False, "error": "IP 地址不能为空"}
        clean_tok = str(token or "").strip()
        url = f"http://{host}:{parsed_port}"
        headers = {"X-Auth-Token": clean_tok} if clean_tok else None
        resp = _http_json(f"{url}/health", timeout=3.0, headers=headers)
        health = resp.get("json") if (resp.get("ok") and isinstance(resp.get("json"), dict) and resp["json"].get("agent") in ("ios-re-agent", "mu_ios_agent")) else None
        if not health:
            if resp.get("status") in (401, 403) and not clean_tok:
                return {"ok": False, "error": f"{url} 开启了无线鉴权 (HTTP {resp['status']})，请填写配对生成的 X-Auth-Token"}
            return {"ok": False, "error": f"无法连接 {url}/health（请确认 IP、端口 {parsed_port} 及 X-Auth-Token）"}
        model_id = health.get("model_identifier") or "iPhone"
        model_pretty = IOS_MODEL_NAMES.get(model_id, model_id)
        dev_id = f"wifi-{host}" if parsed_port == 8099 else f"wifi-{host}-{parsed_port}"
        entry = upsert_device(
            {
                "id": dev_id,
                "platform": "ios",
                "udid": "",
                "alias": alias or (model_pretty if model_pretty != "iPhone" else (health.get("device_name") or model_pretty)),
                "name": model_pretty if model_pretty != "iPhone" else (health.get("device_name") or model_pretty),
                "model": model_pretty,
                "ios_version": health.get("ios_version") or "",
                "jb_scheme": health.get("jb_scheme") or "",
                "agent_url": url,
                "wifi_ip": host,
                "wifi_port": parsed_port,
                "token": clean_tok,
            },
            path=self.registry_path,
            legacy_path=self.legacy_wifi_path,
        )
        if not clean_tok and dev_id in load_fleet_registry(self.registry_path, self.legacy_wifi_path).get("devices", {}):
            # Ensure explicit empty token is persisted cleanly when re-adding without token
            reg = load_fleet_registry(self.registry_path, self.legacy_wifi_path)
            reg["devices"][dev_id]["token"] = ""
            save_fleet_registry(reg, self.registry_path, self.legacy_wifi_path)
            entry["token"] = ""
        return {"ok": True, "device": entry, "health": health}

    def pair_android_wifi(self, serial, port=5555, alias=""):
        adb = shutil.which("adb")
        if not adb:
            return {"ok": False, "error": "adb not found in PATH"}
        ip_res = _run_cmd([adb, "-s", serial, "shell", "ip", "-f", "inet", "addr", "show", "wlan0"], timeout=5)
        m = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+)/", ip_res.get("stdout", ""))
        if not m:
            route_res = _run_cmd([adb, "-s", serial, "shell", "ip", "route"], timeout=5)
            m = re.search(r"src\s+(\d+\.\d+\.\d+\.\d+)", route_res.get("stdout", ""))
        if not m:
            return {"ok": False, "error": f"Could not detect wlan0 IPv4 address on Android {serial}"}
        wifi_ip = m.group(1)
        tp = _run_cmd([adb, "-s", serial, "tcpip", str(int(port))], timeout=8)
        if not tp["ok"]:
            return {"ok": False, "error": tp["stderr"] or tp["stdout"] or "adb tcpip failed"}
        time.sleep(1.0)
        return self.connect_android_wifi(wifi_ip, port=port, alias=alias)

    def connect_android_wifi(self, ip, port=5555, alias=""):
        adb = shutil.which("adb")
        if not adb:
            return {"ok": False, "error": "adb not found in PATH"}
        host = ip.strip()
        port_i = int(port)
        target = f"{host}:{port_i}"
        # Fast TCP reachability probe so dead/offline IPs fail cleanly in 2s instead of hanging adb for 75s
        try:
            with socket.create_connection((host, port_i), timeout=2.0):
                pass
        except OSError as exc:
            return {"ok": False, "error": f"无法连接 {target}（请确认手机与电脑同 Wi-Fi 且已开启无线 ADB 调试）: {exc}"}
        res = _run_cmd([adb, "connect", target], timeout=6)
        out = (res["stdout"] + " " + res["stderr"]).strip()
        if not res["ok"] or ("connected" not in out.lower() and "already" not in out.lower()):
            return {"ok": False, "error": out or f"adb connect {target} failed"}
        model_r = _run_cmd([adb, "-s", target, "shell", "getprop", "ro.product.model"], timeout=4)
        ver_r = _run_cmd([adb, "-s", target, "shell", "getprop", "ro.build.version.release"], timeout=4)
        model = model_r["stdout"].strip() if model_r["ok"] and model_r["stdout"].strip() else target
        ver = ver_r["stdout"].strip() if ver_r["ok"] else ""
        entry = upsert_device(
            {
                "id": target,
                "platform": "android",
                "serial": target,
                "alias": alias or model,
                "name": model,
                "model": model,
                "os_version": f"Android {ver}" if ver else "Android",
                "wifi_ip": ip.strip(),
                "wifi_port": int(port),
            },
            path=self.registry_path,
            legacy_path=self.legacy_wifi_path,
        )
        return {"ok": True, "device": entry, "output": out}

    @staticmethod
    def _parse_host_port(raw_addr, default_port):
        raw = str(raw_addr or "").strip()
        if not raw:
            return "", int(default_port), "IP 地址不能为空"
        if raw.startswith(("http://", "https://")):
            sp = urllib.parse.urlsplit(raw)
            host = (sp.hostname or "").strip()
            try:
                parsed_port = int(sp.port) if sp.port is not None else int(default_port)
            except ValueError:
                return "", int(default_port), f"无效端口号: {raw}"
        elif ":" in raw:
            h_part, p_part = raw.rsplit(":", 1)
            host = h_part.strip()
            p_str = p_part.strip()
            if not p_str.isdigit():
                return "", int(default_port), f"无效端口号: {p_str}"
            parsed_port = int(p_str)
        else:
            host = raw
            parsed_port = int(default_port)
        if not host:
            return "", int(default_port), "IP 地址不能为空"
        if not (1 <= parsed_port <= 65535):
            return "", int(default_port), f"端口超出有效范围 (1-65535): {parsed_port}"
        return host, parsed_port, ""

    def remove_device(self, device):
        """Remove a device from saved fleet/legacy registries and disconnect Android Wi-Fi ADB if active."""
        dev = device if isinstance(device, dict) else {"id": str(device)}
        did = str(dev.get("id") or "")
        removed_saved = remove_saved_device(
            did,
            path=self.registry_path,
            legacy_path=self.legacy_wifi_path,
            extra_match=dev,
        )
        disconnected_adb = False
        if dev.get("platform") == "android":
            serial = str(dev.get("serial") or did).strip()
            if (":" in serial and not serial.startswith("emulator-")) or (dev.get("transport") == "wifi" and dev.get("wifi_ip")):
                target = serial if ":" in serial else f"{dev['wifi_ip']}:{int(dev.get('wifi_port') or 5555)}"
                adb = shutil.which("adb")
                if adb:
                    r = _run_cmd([adb, "disconnect", target], timeout=5)
                    disconnected_adb = bool(r["ok"])
        usb_still_attached = bool(dev.get("usb_connected")) or (
            dev.get("transport") == "usb" and bool(dev.get("online"))
        )
        return {
            "ok": True,
            "id": did,
            "removed_saved": removed_saved,
            "disconnected_adb": disconnected_adb,
            "usb_still_attached": usb_still_attached,
        }

    def update_device_wifi(self, old_device, new_ip, token=None, port=None, alias=None):
        """Update an existing iOS or Android device's Wi-Fi IP/port/token/alias and reconnect immediately."""
        dev = old_device if isinstance(old_device, dict) else {"id": str(old_device)}
        old_id = str(dev.get("id") or "")
        plat = str(dev.get("platform") or "ios")
        new_alias = str(dev.get("alias") or "").strip() if alias is None else str(alias).strip()

        if plat == "ios":
            def_port = int(port or dev.get("wifi_port") or 8099)
            host, parsed_port, perr = self._parse_host_port(new_ip, def_port)
            if perr:
                return {"ok": False, "error": perr}
            clean_tok = str(dev.get("token") or "").strip() if token is None else str(token).strip()
            url = f"http://{host}:{parsed_port}"
            headers = {"X-Auth-Token": clean_tok} if clean_tok else None
            resp = _http_json(f"{url}/health", timeout=3.0, headers=headers)
            health = (
                resp.get("json")
                if (resp.get("ok") and isinstance(resp.get("json"), dict) and resp["json"].get("agent") in ("ios-re-agent", "mu_ios_agent"))
                else None
            )
            if not health:
                if resp.get("status") in (401, 403) and not clean_tok:
                    return {"ok": False, "error": f"{url} 开启了无线鉴权 (HTTP {resp['status']})，请填写配对生成的 X-Auth-Token"}
                return {"ok": False, "error": f"无法连接 {url}/health（请确认新 IP、端口 {parsed_port} 及 X-Auth-Token）"}

            model_id = health.get("model_identifier") or dev.get("model") or "iPhone"
            model_pretty = IOS_MODEL_NAMES.get(model_id, model_id)
            keep_udid = old_id if APPLE_UDID_RE.match(old_id) else str(dev.get("udid") or "")
            if keep_udid and APPLE_UDID_RE.match(keep_udid):
                new_id = keep_udid
            else:
                new_id = f"wifi-{host}" if parsed_port == 8099 else f"wifi-{host}-{parsed_port}"

            reg = load_fleet_registry(path=self.registry_path, legacy_path=self.legacy_wifi_path)
            was_default = (reg.get("default_ios") == old_id) or (not reg.get("default_ios"))
            if old_id and old_id != new_id:
                reg["devices"].pop(old_id, None)
            # Also clean any stale entry pointing to the exact old agent_url
            old_url = str(dev.get("agent_url") or dev.get("wifi_url") or "").rstrip("/")
            if old_url and old_url != url:
                for k in list(reg["devices"].keys()):
                    if k != new_id and str(reg["devices"][k].get("agent_url") or "").rstrip("/") == old_url:
                        reg["devices"].pop(k, None)

            entry = {
                "id": new_id,
                "platform": "ios",
                "udid": keep_udid if APPLE_UDID_RE.match(keep_udid) else "",
                "alias": new_alias,
                "name": model_pretty if model_pretty != "iPhone" else (health.get("device_name") or dev.get("name") or model_pretty),
                "model": model_pretty,
                "ios_version": health.get("ios_version") or dev.get("ios_version") or "",
                "jb_scheme": health.get("jb_scheme") or dev.get("jb_scheme") or "",
                "agent_url": url,
                "wifi_ip": host,
                "wifi_port": parsed_port,
                "token": clean_tok,
            }
            reg["devices"][new_id] = entry
            if was_default:
                reg["default_ios"] = new_id
            save_fleet_registry(reg, path=self.registry_path, legacy_path=self.legacy_wifi_path)
            return {"ok": True, "old_id": old_id, "device": entry, "health": health}

        # Android Wi-Fi update & reconnect
        adb = shutil.which("adb")
        if not adb:
            return {"ok": False, "error": "adb not found in PATH"}
        def_port = int(port or dev.get("wifi_port") or 5555)
        host, parsed_port, perr = self._parse_host_port(new_ip, def_port)
        if perr:
            return {"ok": False, "error": perr}
        target = f"{host}:{parsed_port}"
        res = _run_cmd([adb, "connect", target], timeout=8)
        out = (res["stdout"] + " " + res["stderr"]).strip()
        if not res["ok"] or ("connected" not in out.lower() and "already" not in out.lower()):
            return {"ok": False, "error": out or f"adb connect {target} 失败（请确认手机与电脑同网段且已开启 adb tcpip {parsed_port}）"}

        old_serial = str(dev.get("serial") or old_id).strip()
        if old_serial and old_serial != target and ":" in old_serial and not old_serial.startswith("emulator-"):
            _run_cmd([adb, "disconnect", old_serial], timeout=5)

        model_r = _run_cmd([adb, "-s", target, "shell", "getprop", "ro.product.model"], timeout=4)
        mkt_r = _run_cmd([adb, "-s", target, "shell", "getprop", "ro.product.marketname"], timeout=4)
        ver_r = _run_cmd([adb, "-s", target, "shell", "getprop", "ro.build.version.release"], timeout=4)
        model = model_r["stdout"].strip() if model_r["ok"] and model_r["stdout"].strip() else (dev.get("model") or target)
        mkt = mkt_r["stdout"].strip() if mkt_r["ok"] and mkt_r["stdout"].strip() else ""
        ver = ver_r["stdout"].strip() if ver_r["ok"] else ""

        reg = load_fleet_registry(path=self.registry_path, legacy_path=self.legacy_wifi_path)
        if old_id and old_id != target and ":" in old_id:
            reg["devices"].pop(old_id, None)
        entry = {
            "id": target,
            "platform": "android",
            "serial": target,
            "alias": new_alias,
            "name": mkt or model,
            "model": model,
            "os_version": f"Android {ver}" if ver else (dev.get("os_version") or "Android"),
            "wifi_ip": host,
            "wifi_port": parsed_port,
        }
        reg["devices"][target] = entry
        save_fleet_registry(reg, path=self.registry_path, legacy_path=self.legacy_wifi_path)
        return {"ok": True, "old_id": old_id, "device": entry, "output": out}

    def ios_api_post(self, device, path, payload, timeout=6.0):
        url = device.get("agent_url") or device.get("wifi_url") or ""
        tok = device.get("token") or ""
        if not url and device.get("udid"):
            host, lport, err = self.usbmux_mgr.resolve_endpoint(8099, udid=device["udid"])
            if not err and host:
                url = f"http://{host}:{lport}"
                tok = ""
        if not url:
            return {"ok": False, "error": "No endpoint for iOS device"}
        headers = {"X-Auth-Token": tok} if (tok and not url.startswith("http://127.0.0.1:")) else None
        resp = _http_json(f"{url.rstrip('/')}{path}", method="POST", payload=payload, timeout=timeout, headers=headers)
        if not resp["ok"] or not isinstance(resp.get("json"), dict):
            return {"ok": False, "error": resp.get("error") or f"HTTP {resp['status']}"}
        return resp["json"]

    def ios_api_get(self, device, path, timeout=4.0):
        url = device.get("agent_url") or device.get("wifi_url") or ""
        tok = device.get("token") or ""
        if not url:
            return {"ok": False, "error": "No endpoint for iOS device"}
        headers = {"X-Auth-Token": tok} if (tok and not url.startswith("http://127.0.0.1:")) else None
        resp = _http_json(f"{url.rstrip('/')}{path}", method="GET", timeout=timeout, headers=headers)
        if not resp["ok"] or not isinstance(resp.get("json"), dict):
            return {"ok": False, "error": resp.get("error") or f"HTTP {resp['status']}"}
        return resp["json"]

    def send_action_to_device(self, device, event):
        """Execute a normalized action (`tap`, `swipe`, `type`, `key`, `press`, `launch`, `wake`) on iOS OR Android."""
        act = event.get("action")
        scr = device.get("screen") or {}
        sw = float(scr.get("width") or (390 if device["platform"] == "ios" else 1080))
        sh = float(scr.get("height") or (844 if device["platform"] == "ios" else 2400))

        if device["platform"] == "ios":
            if act == "tap":
                nx = float(event.get("nx", 0.5))
                ny = float(event.get("ny", 0.5))
                return self.ios_api_post(device, "/tap", {"x": round(nx * sw, 1), "y": round(ny * sh, 1), "duration": float(event.get("duration", 0.05))})
            if act == "swipe":
                return self.ios_api_post(
                    device,
                    "/swipe",
                    {
                        "x1": round(float(event["nx1"]) * sw, 1),
                        "y1": round(float(event["ny1"]) * sh, 1),
                        "x2": round(float(event["nx2"]) * sw, 1),
                        "y2": round(float(event["ny2"]) * sh, 1),
                        "duration": float(event.get("duration", 0.28)),
                        "steps": int(event.get("steps", 12)),
                    },
                )
            if act == "type":
                return self.ios_api_post(device, "/type", {"text": str(event.get("text", "")), "method": str(event.get("method", "auto")), "submit": bool(event.get("submit", False))})
            if act == "key":
                return self.ios_api_post(device, "/key", {"key": str(event.get("key", "")), "modifiers": list(event.get("modifiers") or [])})
            if act == "press":
                k = str(event.get("key", "home")).strip().lower()
                if k == "wake":
                    return self.ios_api_post(device, "/wake", {})
                if k == "back":
                    return self.ios_api_post(
                        device,
                        "/swipe",
                        {"x1": round(0.02 * sw, 1), "y1": round(0.5 * sh, 1), "x2": round(0.65 * sw, 1), "y2": round(0.5 * sh, 1), "duration": 0.25, "steps": 10},
                    )
                return self.ios_api_post(device, "/press", {"key": k})
            if act == "launch":
                return self.ios_api_post(device, "/launch", {"bundle_id": str(event.get("bundle_id", ""))})
            if act == "wake":
                return self.ios_api_post(device, "/wake", {})
            return {"ok": False, "error": f"Unsupported action: {act}"}

        # Android via adb input
        adb = shutil.which("adb")
        if not adb:
            return {"ok": False, "error": "adb not found"}
        ser = device["serial"]
        if act == "tap":
            x, y = int(round(float(event["nx"]) * sw)), int(round(float(event["ny"]) * sh))
            r = _run_cmd([adb, "-s", ser, "shell", "input", "tap", str(x), str(y)], timeout=5)
            return {"ok": r["ok"], "error": r["stderr"]}
        if act == "swipe":
            x1, y1 = int(round(float(event["nx1"]) * sw)), int(round(float(event["ny1"]) * sh))
            x2, y2 = int(round(float(event["nx2"]) * sw)), int(round(float(event["ny2"]) * sh))
            ms = max(80, int(round(float(event.get("duration", 0.28)) * 1000)))
            r = _run_cmd([adb, "-s", ser, "shell", "input", "swipe", str(x1), str(y1), str(x2), str(y2), str(ms)], timeout=6)
            return {"ok": r["ok"], "error": r["stderr"]}
        if act == "type":
            txt = str(event.get("text", "")).replace(" ", "%s")
            r = _run_cmd([adb, "-s", ser, "shell", "input", "text", txt], timeout=5)
            return {"ok": r["ok"], "error": r["stderr"]}
        if act in ("key", "press"):
            kmap = {
                "home": "3", "back": "4", "escape": "4", "lock": "26", "wake": "224",
                "volume_up": "24", "volume_down": "25", "enter": "66", "backspace": "67",
                "tab": "61", "up": "19", "down": "20", "left": "21", "right": "22",
            }
            kc = kmap.get(str(event.get("key", "")).lower())
            if not kc:
                return {"ok": False, "error": f"Unmapped Android key: {event.get('key')}"}
            r = _run_cmd([adb, "-s", ser, "shell", "input", "keyevent", kc], timeout=5)
            return {"ok": r["ok"], "error": r["stderr"]}
        if act == "wake":
            r = _run_cmd([adb, "-s", ser, "shell", "input", "keyevent", "224"], timeout=5)
            return {"ok": r["ok"], "error": r["stderr"]}
        if act == "launch":
            pkg = str(event.get("bundle_id", "")).strip()
            r = _run_cmd([adb, "-s", ser, "shell", "monkey", "-p", pkg, "-c", "android.intent.category.LAUNCHER", "1"], timeout=8)
            return {"ok": r["ok"], "error": r["stderr"]}
        return {"ok": False, "error": f"Unsupported Android action: {act}"}

    def broadcast_action(self, devices, event):
        """Fan out one normalized action concurrently across all target iOS/Android devices."""
        results = {}
        if not devices:
            return results
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(12, len(devices))) as ex:
            futs = {ex.submit(self.send_action_to_device, d, event): d["id"] for d in devices}
            for fut, did in futs.items():
                try:
                    results[did] = fut.result()
                except Exception as exc:
                    results[did] = {"ok": False, "error": str(exc)}
        return results

    def install_package(self, device, pkg_path):
        """Install `.apk` onto Android or `.ipa` onto iOS."""
        pkg_path = os.path.abspath(pkg_path)
        if not os.path.isfile(pkg_path):
            return {"ok": False, "error": f"File not found: {pkg_path}"}
        ext = os.path.splitext(pkg_path)[1].lower()
        if device["platform"] == "android":
            if ext != ".apk":
                return {"ok": False, "error": f"Android 设备仅支持安装 .apk，当前文件为 {ext}"}
            adb = shutil.which("adb")
            if not adb:
                return {"ok": False, "error": "未找到 adb 命令"}
            r = _run_cmd([adb, "-s", device["serial"], "install", "-r", pkg_path], timeout=120)
            combined = f"{r['stdout']}\n{r['stderr']}".strip()
            ok = r["ok"] and ("Success" in r["stdout"]) and ("Failure" not in combined)
            if not ok and "INSTALL_FAILED_USER_RESTRICTED" in combined:
                # Xiaomi MIUI / HyperOS / ColorOS often blocks unattended `adb install`; auto-fallback to root `pm install` if rooted!
                su_chk = _run_cmd([adb, "-s", device["serial"], "shell", "su -c id"], timeout=6)
                if su_chk["ok"] and "uid=0" in (su_chk.get("stdout") or ""):
                    rtmp = "/data/local/tmp/_muscrcpy_install.apk"
                    p_res = _run_cmd([adb, "-s", device["serial"], "push", pkg_path, rtmp], timeout=60)
                    if p_res["ok"]:
                        pm_res = _run_cmd(
                            [adb, "-s", device["serial"], "shell", f"su -c 'pm install -r -g {rtmp}; rm -f {rtmp}'"],
                            timeout=90,
                        )
                        pm_comb = f"{pm_res['stdout']}\n{pm_res['stderr']}".strip()
                        if pm_res["ok"] and "Success" in pm_res["stdout"] and "Failure" not in pm_comb:
                            return {"ok": True, "stdout": pm_res["stdout"], "via_root_pm": True, "error": ""}
                combined = (
                    f"手机系统拦截了静默安装 (INSTALL_FAILED_USER_RESTRICTED)：请亮屏并在手机弹窗点击「继续安装」，"
                    f"或在「开发者选项」开启「USB 安装」。\n{combined}"
                )
            return {"ok": ok, "stdout": r["stdout"], "error": "" if ok else (combined or "adb install 失败")}

        if ext != ".ipa":
            return {"ok": False, "error": f"iOS 设备仅支持安装 .ipa，当前文件为 {ext}"}

        raw_udid = (device.get("udid") or "").strip()
        real_udid = raw_udid if APPLE_UDID_RE.match(raw_udid) else ""

        # Check live USB devices so we never fail silently when USB is unplugged
        usb_devs = []
        if usbmux.is_usbmux_available():
            try:
                usb_devs = usbmux.list_usb_devices(timeout=1.2)
            except Exception:
                usb_devs = []
        if usb_devs:
            if not real_udid or not any(u["udid"] == real_udid for u in usb_devs):
                real_udid = usb_devs[0]["udid"]

        pmd3 = shutil.which("pymobiledevice3")
        if pmd3:
            if usb_devs:
                cmd = [pmd3, "--no-color", "apps", "install"]
                if real_udid:
                    cmd.extend(["--udid", real_udid])
                cmd.append(pkg_path)
                r = _run_cmd(cmd, timeout=180)
            else:
                # Try Apple Bonjour/mobdev2 Wi-Fi Sync if user enabled "Show this iPhone when on Wi-Fi" in Finder
                cmd = [pmd3, "--no-color", "apps", "install", "--mobdev2"]
                if real_udid:
                    cmd.extend(["--udid", real_udid])
                cmd.append(pkg_path)
                r = _run_cmd(cmd, timeout=30)

            combined_raw = f"{r['stdout']}\n{r['stderr']}"
            combined = re.sub(r"\x1b\[[0-9;]*m", "", combined_raw).strip()
            low = combined.lower()

            # IMPORTANT: pymobiledevice3 may log "ERROR Device is not connected" or AppInstallError yet STILL exit 0!
            has_err = (
                (not r["ok"])
                or (" error " in f" {low} ")
                or ("\nerror" in low)
                or ("traceback" in low)
                or ("appinstallerror" in low)
                or ("device is not connected" in low)
                or ("nodeviceconnected" in low)
                or ("failed" in low)
            )
            has_done = ("100%" in combined) or ("complete" in low) or ("succeed" in low)

            if has_err or not has_done:
                if any(k in low for k in ("device is not connected", "no device", "not found", "nodeviceconnected", "mobdev2", "timed out")):
                    msg = "未检测到连接的 iPhone：安装 .ipa 需要插上 USB 数据线（或在 Finder 开启「通过 Wi-Fi 显示此 iPhone」）。"
                elif any(k in low for k in ("verification", "signature", "signer", "entitlement", "provisioning", "code sign")):
                    msg = f"IPA 签名校验失败（未签名/砸壳包）：越狱机请先安装 AppSync Unified 或改用 TrollStore 安装。原始信息：{combined[-240:]}"
                else:
                    msg = combined or "pymobiledevice3 未确认安装完成（请检查 USB 连接与签名状态）"
                return {"ok": False, "method": "pymobiledevice3", "stdout": r["stdout"], "error": msg}

            return {"ok": True, "method": "pymobiledevice3", "stdout": r["stdout"], "error": ""}

        inst = shutil.which("ideviceinstaller")
        if inst:
            if not usb_devs:
                return {"ok": False, "method": "ideviceinstaller", "error": "安装 .ipa 需要插上 USB 数据线。"}
            cmd = [inst, "-i", pkg_path]
            if real_udid:
                cmd[1:1] = ["-u", real_udid]
            r = _run_cmd(cmd, timeout=180)
            return {"ok": r["ok"], "method": "ideviceinstaller", "stdout": r["stdout"], "error": r["stderr"] if not r["ok"] else ""}
        return {"ok": False, "error": "请先安装 pymobiledevice3（pip install pymobiledevice3）或 ideviceinstaller 以安装 .ipa"}

    def re_inspect_ios_page(self, device, max_elements=60):
        """RE-Native action: inspect foreground topViewController + UIControl target-action IDA addresses via Frida."""
        if device["platform"] != "ios":
            return {"ok": False, "error": "IDA UIControl inspection is iOS-only"}
        drv = FridaUIDriver()
        target = device.get("frontmost") or None
        udid = device.get("udid") or None
        if udid and udid.startswith("wifi-"):
            udid = None
        return drv.inspect_screen(target_app=target, udid=udid, max_elements=max_elements)

    def re_dump_ios_ipa(self, device, bundle_id=None, output_dir=None, frida_host=None, frida_python=None):
        """RE-Native action: FairPlay memory-dump foreground/target iOS app using bundled `frida_dump_ipa.py`.

        Automatically supports:
          1. Connected USB iPhone (`usbmuxd` -> Frida USB)
          2. Wireless remote `frida-server` (`frida_host` or `<wifi_ip>:27042`)
          3. Automatic Frida 16 / 17 Python selection (prefers Frida 16.x for jailbroken iOS, auto-retries alternate major on protocol mismatch)
        """
        if device["platform"] != "ios":
            return {"ok": False, "error": "Frida FairPlay 砸壳仅支持 iOS 设备"}

        bid = (bundle_id or "").strip() or (device.get("frontmost") or "").strip()
        if not bid:
            fm = self.ios_api_get(device, "/frontmost")
            bid = str(fm.get("frontmost_bundle_id") or "").strip() if fm.get("ok") else ""
        if not bid:
            return {
                "ok": False,
                "error": "当前停留在桌面（未检测到前台 App）：请先在手机打开目标 App，或在输入框直接填写 Bundle ID（如 com.netease.news）",
            }

        # Determine transport: explicit frida_host -> live USB -> Wi-Fi <ip>:27042
        target_host = (frida_host or "").strip()
        usb_udid = ""
        if not target_host:
            usb_devs = []
            if usbmux.is_usbmux_available():
                try:
                    usb_devs = usbmux.list_usb_devices(timeout=1.2)
                except Exception:
                    usb_devs = []
            dev_udid = device.get("udid") or ""
            if usb_devs:
                if dev_udid and any(u["udid"] == dev_udid for u in usb_devs):
                    usb_udid = dev_udid
                else:
                    usb_udid = usb_devs[0]["udid"]
            else:
                wifi_ip = (device.get("wifi_ip") or "").strip()
                if not wifi_ip and device.get("agent_url"):
                    wifi_ip = urllib.parse.urlsplit(device["agent_url"]).hostname or ""
                if wifi_ip and wifi_ip not in ("127.0.0.1", "localhost"):
                    probe_ok = False
                    try:
                        with socket.create_connection((wifi_ip, 27042), timeout=1.2):
                            probe_ok = True
                    except OSError:
                        probe_ok = False
                    if probe_ok:
                        target_host = f"{wifi_ip}:27042"
                    else:
                        return {
                            "ok": False,
                            "bundle_id": bid,
                            "error": (
                                f"当前手机未插 USB 且 {wifi_ip}:27042 未开放（iPhone 端 frida-server 默认仅监听本机 USB 通道）。"
                                f"解决方法：① 插上数据线直接砸壳；或 ② 在手机终端执行 `frida-server -l 0.0.0.0:27042` 开启无线砸壳。"
                            ),
                        }
                else:
                    return {"ok": False, "bundle_id": bid, "error": "未检测到 USB 连接的 iPhone，请插上数据线或填写远程 Frida 地址（IP:27042）"}

        out_dir = output_dir or os.path.join(os.path.expanduser("~/Desktop/ios_re_dumps"), bid)
        os.makedirs(out_dir, exist_ok=True)
        ipa_out = os.path.join(out_dir, f"{bid}.ipa")

        # Build ordered Python list: explicit choice first, then detected Frida 16 -> 17
        py_candidates = []
        if frida_python and os.path.isfile(frida_python):
            py_candidates.append(frida_python)
        for env in list_frida_pythons():
            if env["python"] not in py_candidates:
                py_candidates.append(env["python"])
        if not py_candidates:
            py_candidates.append(_find_frida_python())

        last_err = ""
        for idx, py_bin in enumerate(py_candidates[:2]):
            cmd = [py_bin, FRIDA_DUMP_SCRIPT, "--bundle-id", bid, "-o", ipa_out, "--json"]
            if target_host:
                cmd.extend(["--host", target_host])
            elif usb_udid:
                cmd.extend(["--udid", usb_udid])

            r = _run_cmd(cmd, timeout=180)
            parsed = None
            if r["stdout"].strip():
                try:
                    parsed = json.loads(r["stdout"])
                except json.JSONDecodeError:
                    parsed = None
            if r["ok"]:
                return {
                    "ok": True,
                    "bundle_id": bid,
                    "frida_version": parsed.get("frida_version") if isinstance(parsed, dict) else "",
                    "output_path": (parsed.get("output_path") if isinstance(parsed, dict) else None) or ipa_out,
                    "output_size": parsed.get("output_size") if isinstance(parsed, dict) else os.path.getsize(ipa_out),
                    "encrypted_modules_found": parsed.get("encrypted_modules_found") if isinstance(parsed, dict) else None,
                }
            last_err = (parsed.get("error") if isinstance(parsed, dict) else None) or r["stderr"] or r["stdout"] or "frida_dump_ipa failed"
            # Retry with alternate Frida major version if error looks like protocol/version incompatibility
            low = last_err.lower()
            if idx == 0 and len(py_candidates) > 1 and any(k in low for k in ("protocol", "version", "closed", "incompatible", "unable to connect")):
                continue
            break

        return {"ok": False, "bundle_id": bid, "error": last_err.strip()}

    def cleanup(self):
        self.usbmux_mgr.cleanup()


class SyncHubServer:
    """Local `127.0.0.1` event hub receiving master mirror actions to broadcast to follower devices & record macros."""

    def __init__(self, fleet_mgr, on_log=None):
        self.fleet = fleet_mgr
        self.on_log = on_log
        self._lock = threading.Lock()
        self._sync_enabled = False
        self._master_id = ""
        self._followers = []
        self._recording = False
        self._macro_events = []
        self._macro_t0 = 0.0
        self._srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), self._make_handler())
        self.port = self._srv.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}/event"
        self._thread = threading.Thread(target=self._srv.serve_forever, name="fleet-sync-hub", daemon=True)
        self._thread.start()

    def configure_sync(self, enabled, master_id="", followers=None):
        with self._lock:
            self._sync_enabled = bool(enabled)
            self._master_id = str(master_id or "")
            self._followers = list(followers or [])

    def start_macro(self):
        with self._lock:
            self._recording = True
            self._macro_events = []
            self._macro_t0 = time.monotonic()

    def stop_macro(self, save_path=None):
        with self._lock:
            self._recording = False
            events = list(self._macro_events)
        if save_path:
            _atomic_write_json(save_path, {"schema_version": 1, "events": events}, mode=0o644)
        return events

    def replay_macro(self, events_or_path, devices, speed=1.0, on_step=None):
        if isinstance(events_or_path, str):
            with open(events_or_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            events = data.get("events", data) if isinstance(data, dict) else data
        else:
            events = list(events_or_path)
        prev_t = 0.0
        for idx, ev in enumerate(events):
            dt = max(0.0, (float(ev.get("t", 0.0)) - prev_t) / max(0.2, float(speed)))
            prev_t = float(ev.get("t", prev_t))
            if dt > 0:
                time.sleep(min(dt, 4.0))
            res = self.fleet.broadcast_action(devices, ev)
            if on_step:
                on_step(idx + 1, len(events), ev, res)
        return {"ok": True, "replayed": len(events), "device_count": len(devices)}

    def _make_handler(self):
        hub = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0") or "0")
                raw = self.rfile.read(min(length, 65536)) if length > 0 else b"{}"
                try:
                    ev = json.loads(raw.decode("utf-8"))
                except Exception:
                    ev = {}
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", "11")
                self.end_headers()
                self.wfile.write(b'{"ok":true}')

                if not isinstance(ev, dict) or not ev.get("action"):
                    return
                with hub._lock:
                    if hub._recording:
                        rec = dict(ev)
                        rec["t"] = round(time.monotonic() - hub._macro_t0, 3)
                        hub._macro_events.append(rec)
                    sync_on = hub._sync_enabled
                    followers = [d for d in hub._followers if d["id"] != hub._master_id]
                if sync_on and followers:
                    threading.Thread(target=hub.fleet.broadcast_action, args=(followers, ev), daemon=True).start()
                    if hub.on_log:
                        hub.on_log(f"[同步群控] {ev.get('action')} -> {len(followers)} 台从机")

        return Handler

    def close(self):
        try:
            self._srv.shutdown()
            self._srv.server_close()
        except Exception:
            pass


class Mp4StreamRecorder:
    """Lossless H.264 -> MP4 stream recorder (zero re-encoding!) for iOS & Android."""

    def __init__(self, device, output_path, fps=60, width=720, bitrate=4500000):
        self.device = device
        self.output_path = os.path.abspath(output_path)
        self.fps = int(fps)
        self.width = int(width)
        self.bitrate = int(bitrate)
        self._stop = threading.Event()
        self._proc = None
        self._sock = None
        self._thread = None
        self._android_tmp_mkv = None
        self.actual_path = self.output_path
        self.error = ""

    def start(self):
        os.makedirs(os.path.dirname(self.output_path), exist_ok=True)
        if self.device["platform"] == "android":
            scrcpy = None
            scrcpy_env = None
            try:
                import ios_scrcpy as _isc
                scrcpy = _isc.find_scrcpy_binary()
                scrcpy_env = _isc.scrcpy_subprocess_env(scrcpy) if scrcpy else None
            except Exception:
                scrcpy = shutil.which("scrcpy")
            if not scrcpy:
                self.error = "scrcpy not found for Android recording"
                return False
            # Record to crash-safe MKV when ffmpeg is available, then remux losslessly to faststart MP4 on stop!
            # This guarantees QuickTime/macOS Preview NEVER fails with "moov atom not found".
            ffmpeg = shutil.which("ffmpeg")
            if ffmpeg and self.output_path.lower().endswith(".mp4"):
                self._android_tmp_mkv = os.path.splitext(self.output_path)[0] + ".tmp.mkv"
                rec_fmt = "mkv"
                rec_target = self._android_tmp_mkv
            else:
                self._android_tmp_mkv = None
                rec_fmt = "mp4"
                rec_target = self.output_path
            popen_kwargs = {"stdout": subprocess.DEVNULL, "stderr": subprocess.PIPE}
            if scrcpy_env is not None:
                popen_kwargs["env"] = scrcpy_env
            if platform.system() == "Windows":
                popen_kwargs.update(drivers.win_subprocess_kwargs(hide_window=True))
                popen_kwargs["creationflags"] = popen_kwargs.get("creationflags", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            self._proc = subprocess.Popen(
                [
                    scrcpy,
                    "-s",
                    self.device["serial"],
                    "--no-playback",
                    "--no-audio",
                    f"--record-format={rec_fmt}",
                    "--record",
                    rec_target,
                ],
                **popen_kwargs,
            )
            return True

        self._thread = threading.Thread(target=self._record_ios_loop, name="ios-mp4-rec", daemon=True)
        self._thread.start()
        return True

    def _record_ios_loop(self):
        url = self.device.get("agent_url") or self.device.get("wifi_url") or ""
        tok = self.device.get("token") or ""
        if not url:
            self.error = "No endpoint for iOS recording"
            return
        parsed = urllib.parse.urlsplit(url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 8099

        ffmpeg = shutil.which("ffmpeg")
        raw_fp = None
        try:
            if ffmpeg:
                self._proc = subprocess.Popen(
                    [ffmpeg, "-y", "-hide_banner", "-loglevel", "error", "-f", "h264", "-r", str(self.fps), "-i", "pipe:0", "-c:v", "copy", "-movflags", "+faststart", self.output_path],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                    **drivers.win_subprocess_kwargs(hide_window=True),
                )
            else:
                self.actual_path = os.path.splitext(self.output_path)[0] + ".h264"
                raw_fp = open(self.actual_path, "wb")

            s = socket.create_connection((host, port), timeout=5.0)
            self._sock = s
            s.settimeout(4.0)
            auth = f"X-Auth-Token: {tok}\r\n" if (tok and host != "127.0.0.1") else ""
            req = (
                f"GET /stream/h264?raw=1&fps={self.fps}&width={self.width}&bitrate={self.bitrate} HTTP/1.1\r\n"
                f"Host: {host}:{port}\r\n{auth}Connection: close\r\n\r\n"
            ).encode("ascii")
            s.sendall(req)

            hdr = bytearray()
            while b"\r\n\r\n" not in hdr and len(hdr) < 8192 and not self._stop.is_set():
                ch = s.recv(4096)
                if not ch:
                    break
                hdr.extend(ch)
            sep = hdr.find(b"\r\n\r\n")
            if sep < 0:
                self.error = "Stream closed before headers"
                return
            leftover = bytes(hdr[sep + 4:])
            sink = self._proc.stdin if self._proc else raw_fp
            if leftover and sink:
                sink.write(leftover)
            while not self._stop.is_set():
                try:
                    chunk = s.recv(65536)
                except socket.timeout:
                    continue
                if not chunk:
                    break
                if sink:
                    sink.write(chunk)
        except Exception as exc:
            self.error = str(exc)
        finally:
            if self._sock:
                try:
                    self._sock.close()
                except OSError:
                    pass
            if self._proc:
                try:
                    if self._proc.stdin:
                        self._proc.stdin.close()
                    self._proc.wait(timeout=6.0)
                except Exception:
                    try:
                        self._proc.terminate()
                    except Exception:
                        pass
            if raw_fp:
                raw_fp.close()

    def stop(self):
        self._stop.set()
        if self._sock:
            try:
                self._sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        if self.device["platform"] == "android" and self._proc:
            try:
                # scrcpy cleanly flushes & finalizes the container on SIGINT (Ctrl+C), NOT abrupt kill!
                if platform.system() == "Windows":
                    ctrl_brk = getattr(signal, "CTRL_BREAK_EVENT", None)
                    if ctrl_brk is not None:
                        self._proc.send_signal(ctrl_brk)
                    else:
                        self._proc.terminate()
                else:
                    self._proc.send_signal(signal.SIGINT)
                self._proc.wait(timeout=1.5 if self._android_tmp_mkv else 6.0)
            except Exception:
                try:
                    self._proc.terminate()
                    self._proc.wait(timeout=0.5 if self._android_tmp_mkv else 3.0)
                except Exception:
                    try:
                        self._proc.kill()
                        self._proc.wait(timeout=2.0)
                    except Exception:
                        pass
            if self._android_tmp_mkv and os.path.isfile(self._android_tmp_mkv) and os.path.getsize(self._android_tmp_mkv) > 0:
                ffmpeg = shutil.which("ffmpeg")
                if ffmpeg:
                    remux = _run_cmd(
                        [
                            ffmpeg,
                            "-y",
                            "-hide_banner",
                            "-loglevel",
                            "error",
                            "-i",
                            self._android_tmp_mkv,
                            "-c:v",
                            "copy",
                            "-movflags",
                            "+faststart",
                            self.output_path,
                        ],
                        timeout=30,
                    )
                    if remux["ok"] and os.path.isfile(self.output_path) and os.path.getsize(self.output_path) > 0:
                        try:
                            os.remove(self._android_tmp_mkv)
                        except OSError:
                            pass
                        self.actual_path = self.output_path
                    else:
                        self.actual_path = self._android_tmp_mkv
                        self.error = remux.get("stderr") or "ffmpeg remux failed; kept playable mkv"
                else:
                    self.actual_path = self._android_tmp_mkv
        if self._thread:
            self._thread.join(timeout=6.0)
        return {"ok": os.path.isfile(self.actual_path) and os.path.getsize(self.actual_path) > 0, "path": self.actual_path, "error": self.error}
