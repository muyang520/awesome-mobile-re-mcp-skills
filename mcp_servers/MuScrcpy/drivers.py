#!/usr/bin/env python3
"""USB Tunneling, Pluggable iOS UI Drivers (Frida / Witchan / ZXTouch / WDA),
macOS Vision OCR, and Bounded mitmproxy Controller for `ios-re-mcp`.

100% Python 3 standard library (no third-party pip dependencies required).
Supports Roothide (arm64e iPhone 13 Pro), Rootless, and Rootful jailbreaks.
"""
import atexit
import base64
import datetime
import gzip
import hashlib
import http.client
import json
import os
import platform
import re
import select
import shlex
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib

PACKAGE_DIR = os.path.dirname(os.path.abspath(__file__))
MEIPASS_DIR = getattr(sys, "_MEIPASS", None)
REPO_ROOT = os.path.dirname(os.path.dirname(PACKAGE_DIR))
if PACKAGE_DIR not in sys.path:
    sys.path.insert(0, PACKAGE_DIR)

try:
    import usbmux as _usbmux  # noqa: E402
except Exception:
    _usbmux = None
try:
    import muproxy_utils as _muproxy_utils  # noqa: E402
except Exception:
    _muproxy_utils = None
FRIDA_UI_AGENT_PATH = os.path.join(PACKAGE_DIR, "frida_ui_agent.js")


def _resolve_mitm_addon_path():
    candidates = [os.path.join(PACKAGE_DIR, "mitm_capture_addon.py")]
    if MEIPASS_DIR:
        candidates.insert(0, os.path.join(MEIPASS_DIR, "mitm_capture_addon.py"))
    for p in candidates:
        if os.path.isfile(p):
            return p
    return candidates[-1]


MITM_ADDON_PATH = _resolve_mitm_addon_path()

IOS_MODEL_NAMES = {
    "iPhone8,1": "iPhone 6s",
    "iPhone8,2": "iPhone 6s Plus",
    "iPhone8,4": "iPhone SE",
    "iPhone9,1": "iPhone 7",
    "iPhone9,3": "iPhone 7",
    "iPhone9,2": "iPhone 7 Plus",
    "iPhone9,4": "iPhone 7 Plus",
    "iPhone10,1": "iPhone 8",
    "iPhone10,4": "iPhone 8",
    "iPhone10,2": "iPhone 8 Plus",
    "iPhone10,5": "iPhone 8 Plus",
    "iPhone10,3": "iPhone X",
    "iPhone10,6": "iPhone X",
    "iPhone11,2": "iPhone XS",
    "iPhone11,4": "iPhone XS Max",
    "iPhone11,6": "iPhone XS Max",
    "iPhone11,8": "iPhone XR",
    "iPhone12,1": "iPhone 11",
    "iPhone12,3": "iPhone 11 Pro",
    "iPhone12,5": "iPhone 11 Pro Max",
    "iPhone12,8": "iPhone SE 2",
    "iPhone13,1": "iPhone 12 mini",
    "iPhone13,2": "iPhone 12",
    "iPhone13,3": "iPhone 12 Pro",
    "iPhone13,4": "iPhone 12 Pro Max",
    "iPhone14,2": "iPhone 13 Pro",
    "iPhone14,3": "iPhone 13 Pro Max",
    "iPhone14,4": "iPhone 13 mini",
    "iPhone14,5": "iPhone 13",
    "iPhone14,6": "iPhone SE 3",
    "iPhone14,7": "iPhone 14",
    "iPhone14,8": "iPhone 14 Plus",
    "iPhone15,2": "iPhone 14 Pro",
    "iPhone15,3": "iPhone 14 Pro Max",
    "iPhone15,4": "iPhone 15",
    "iPhone15,5": "iPhone 15 Plus",
    "iPhone16,1": "iPhone 15 Pro",
    "iPhone16,2": "iPhone 15 Pro Max",
    "iPhone17,1": "iPhone 16 Pro",
    "iPhone17,2": "iPhone 16 Pro Max",
    "iPhone17,3": "iPhone 16",
    "iPhone17,4": "iPhone 16 Plus",
}

DEFAULT_EXCLUDED_HOSTS = [
    "apple.com",
    "icloud.com",
    "mzstatic.com",
    "aaplimg.com",
    "apple-cloudkit.com",
    "crashlytics.com",
    "app-measurement.com",
]

APPLE_UDID_RE = re.compile(r"^(?:[0-9a-fA-F]{8}-[0-9a-fA-F]{16}|[0-9a-f]{40})$")


def win_subprocess_kwargs(hide_window=True):
    """Suppress flashing Windows cmd.exe console windows when spawned from a GUI app."""
    if platform.system() != "Windows":
        return {}
    kw = {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)}
    if hide_window:
        si = subprocess.STARTUPINFO()
        si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        si.wShowWindow = 0  # SW_HIDE
        kw["startupinfo"] = si
    return kw


def _clean_frozen_linux_env():
    """Avoid PyInstaller's _MEIPASS LD_LIBRARY_PATH polluting external Linux binaries like adb."""
    if platform.system() != "Linux" or not getattr(sys, "frozen", False):
        return None
    env = os.environ.copy()
    orig = env.get("LD_LIBRARY_PATH_ORIG")
    if orig is not None:
        env["LD_LIBRARY_PATH"] = orig
    else:
        meipass = os.path.abspath(getattr(sys, "_MEIPASS", ""))
        cur = env.get("LD_LIBRARY_PATH", "")
        parts = [p for p in cur.split(":") if p and os.path.abspath(p) != meipass]
        if parts:
            env["LD_LIBRARY_PATH"] = ":".join(parts)
        else:
            env.pop("LD_LIBRARY_PATH", None)
    return env


def _run_cmd(cmd, timeout=10, input_text=None, env=None):
    try:
        extra_env = _clean_frozen_linux_env()
        if isinstance(env, dict):
            merged_env = dict(extra_env if isinstance(extra_env, dict) else os.environ)
            merged_env.update(env)
            extra_env = merged_env
        proc = subprocess.run(
            cmd,
            input=input_text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=extra_env,
            **win_subprocess_kwargs(hide_window=True),
        )
        return {
            "ok": proc.returncode == 0,
            "returncode": proc.returncode,
            "stdout": (proc.stdout or "").strip(),
            "stderr": (proc.stderr or "").strip(),
        }
    except Exception as exc:
        return {"ok": False, "returncode": None, "stdout": "", "stderr": str(exc)}


def _pick_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _tcp_probe(host, port, timeout=1.0):
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def _tcp_tunnel_alive(host, port, connect_timeout=1.0, wait_sec=0.25):
    """Distinguish a genuinely listening remote port behind `iproxy` from an immediate EOF/RST."""
    try:
        with socket.create_connection((host, int(port)), timeout=connect_timeout) as s:
            s.settimeout(wait_sec)
            try:
                data = s.recv(1)
                return data != b""
            except (socket.timeout, TimeoutError):
                return True
            except OSError:
                return False
    except OSError:
        return False


_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _http_json(url, method="GET", payload=None, timeout=5.0, headers=None):
    req_headers = {"Accept": "application/json"}
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        req_headers["Content-Type"] = "application/json"
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with _NO_PROXY_OPENER.open(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                return {"ok": True, "status": resp.status, "json": json.loads(raw), "raw": raw}
            except json.JSONDecodeError:
                return {"ok": True, "status": resp.status, "json": None, "raw": raw}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
        return {"ok": False, "status": exc.code, "error": str(exc), "raw": raw}
    except Exception as exc:
        return {"ok": False, "status": 0, "error": str(exc), "raw": ""}


class IproxyManager:
    """Automatically creates and cleans up USB TCP tunnels via native `usbmuxd` (zero `iproxy`!) with `iproxy` CLI fallback."""

    def __init__(self):
        self._forwards = {}  # (udid, remote_port) -> (Popen, local_port)
        self._colon_syntax = None
        self._usbmux = _usbmux.UsbmuxBridgeManager() if _usbmux else None
        atexit.register(self.cleanup)

    def _supports_colon_syntax(self, iproxy_exe):
        if self._colon_syntax is not None:
            return self._colon_syntax
        res = _run_cmd([iproxy_exe, "--help"], timeout=4)
        combined = (res["stdout"] + "\n" + res["stderr"]).lower()
        self._colon_syntax = "local_port:device_port" in combined or "local:device" in combined or "-u" in combined
        return self._colon_syntax

    def resolve_endpoint(self, remote_port, udid=None):
        """Return (host, port, err) via LAN override, native zero-`iproxy` `usbmuxd`, or `iproxy` CLI fallback."""
        lan_host = os.environ.get("IOS_RE_DEVICE_HOST", "").strip()
        if lan_host:
            return lan_host, int(remote_port), None

        # 1. Preferred zero-dependency path: direct native usbmuxd bridge (zero iproxy binary needed!)
        if self._usbmux is not None and _usbmux.is_usbmux_available():
            u_host, u_port, u_err = self._usbmux.resolve_endpoint(int(remote_port), udid=udid)
            if not u_err and u_host:
                return u_host, u_port, None

        key = (udid or "", int(remote_port))
        existing = self._forwards.get(key)
        if existing:
            proc, local_port = existing
            if proc.poll() is None and _tcp_probe("127.0.0.1", local_port, timeout=0.4):
                return "127.0.0.1", local_port, None
            self._terminate(key)

        iproxy_exe = shutil.which("iproxy")
        if not iproxy_exe:
            return None, None, "No USB iOS device via usbmuxd and iproxy not found in PATH (or set IOS_RE_DEVICE_HOST)"

        local_port = _pick_free_port()
        if self._supports_colon_syntax(iproxy_exe):
            cmd = [iproxy_exe, f"{local_port}:{remote_port}"]
            if udid:
                cmd.extend(["-u", udid])
        else:
            cmd = [iproxy_exe, str(local_port), str(remote_port)]
            if udid:
                cmd.append(udid)

        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **win_subprocess_kwargs(hide_window=True))
        except OSError as exc:
            return None, None, f"Failed launching iproxy: {exc}"

        deadline = time.time() + 2.0
        while time.time() < deadline:
            if proc.poll() is not None:
                return None, None, f"iproxy exited immediately (code={proc.returncode}) for port {remote_port}"
            if _tcp_probe("127.0.0.1", local_port, timeout=0.25):
                self._forwards[key] = (proc, local_port)
                return "127.0.0.1", local_port, None
            time.sleep(0.1)

        proc.terminate()
        return None, None, f"Timed out waiting for iproxy localhost:{local_port} -> device:{remote_port}"

    def _terminate(self, key):
        item = self._forwards.pop(key, None)
        if item:
            proc, _ = item
            try:
                proc.terminate()
                proc.wait(timeout=1.5)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass

    def cleanup(self):
        if self._usbmux is not None:
            self._usbmux.cleanup()
        for key in list(self._forwards.keys()):
            self._terminate(key)


_FRIDA_PYTHONS_CACHE = None


def list_frida_pythons(force_refresh=False):
    """Discover installed Python binaries that have `frida` installed, returning `[{python, version, major, label}, ...]`.

    Prioritizes `IOS_RE_FRIDA_PYTHON`, then Frida 16.x (widest jailbroken iOS Roothide/Dopamine compatibility),
    then Frida 17.x, then older majors.
    """
    global _FRIDA_PYTHONS_CACHE
    if _FRIDA_PYTHONS_CACHE is not None and not force_refresh:
        return list(_FRIDA_PYTHONS_CACHE)

    candidates = []
    seen_real = set()

    def _add(p):
        if not p or not os.path.isfile(p) or not os.access(p, os.X_OK):
            return
        real = os.path.realpath(p)
        if real in seen_real:
            return
        seen_real.add(real)
        candidates.append(p)

    _add(os.environ.get("IOS_RE_FRIDA_PYTHON", "").strip())
    if not getattr(sys, "frozen", False):
        _add(sys.executable)
    _add(shutil.which("python3"))
    _add(shutil.which("python"))

    # Check pyenv installations (e.g. ~/.pyenv/versions/3.8.6/bin/python3 with frida 16.x)
    pyenv_root = os.path.expanduser("~/.pyenv/versions")
    if os.path.isdir(pyenv_root):
        try:
            for name in sorted(os.listdir(pyenv_root), reverse=True):
                _add(os.path.join(pyenv_root, name, "bin", "python3"))
        except OSError:
            pass

    # Check frida CLI shebang
    frida_cli = shutil.which("frida")
    if frida_cli and os.path.isfile(frida_cli):
        try:
            with open(frida_cli, "r", encoding="utf-8", errors="replace") as f:
                first_line = f.readline().strip()
            if first_line.startswith("#!"):
                interp = first_line[2:].strip().split()[0]
                _add(interp)
        except OSError:
            pass

    found = []
    seen_real_py = set()
    if candidates:
        from concurrent.futures import ThreadPoolExecutor

        def _probe_py(py):
            return py, _run_cmd(
                [py, "-c", "import frida, os, sys; print(frida.__version__ + '|' + '.'.join(map(str, sys.version_info[:3])) + '|' + os.path.realpath(sys.executable))"],
                timeout=2.5,
            )

        with ThreadPoolExecutor(max_workers=min(6, len(candidates))) as pool:
            results = list(pool.map(_probe_py, candidates))
        for py, r in results:
            if r["ok"] and r["stdout"].count("|") >= 2:
                fver, pyver, real_exe = r["stdout"].splitlines()[-1].strip().split("|", 2)
                if real_exe in seen_real_py:
                    continue
                seen_real_py.add(real_exe)
                try:
                    major = int(fver.split(".")[0])
                except ValueError:
                    major = 0
                found.append(
                    {
                        "python": real_exe if os.path.isfile(real_exe) else py,
                        "version": fver,
                        "major": major,
                        "py_version": pyver,
                        "label": f"Frida {fver} (Py {pyver})",
                    }
                )

    # Sort: Frida 16 first (iOS jailbreak standard), then 17, then newer/older descending
    def _rank(item):
        m = item["major"]
        if m == 16:
            return (0, item["version"])
        if m == 17:
            return (1, item["version"])
        return (2, -m)

    found.sort(key=_rank)
    _FRIDA_PYTHONS_CACHE = found
    return list(found)


def _find_frida_python(prefer_major=None):
    """Return a Python executable capable of `import frida` (prefers `IOS_RE_FRIDA_PYTHON`, then Frida 16.x)."""
    override = os.environ.get("IOS_RE_FRIDA_PYTHON", "").strip()
    if override and os.path.isfile(override) and prefer_major is None:
        return override
    envs = list_frida_pythons()
    if prefer_major is not None:
        for e in envs:
            if e["major"] == int(prefer_major):
                return e["python"]
    if envs:
        return envs[0]["python"]
    return sys.executable


def discover_ios_devices(iproxy_mgr=None, probe_drivers=False):
    """Discover connected iOS USB devices, architecture (e.g. arm64e), and available drivers."""
    devices_by_udid = {}
    idevice_id = shutil.which("idevice_id")
    ideviceinfo = shutil.which("ideviceinfo")
    frida_ls = shutil.which("frida-ls-devices")

    if idevice_id:
        res = _run_cmd([idevice_id, "-l"], timeout=5)
        if res["ok"]:
            for line in res["stdout"].splitlines():
                udid = line.strip()
                if not udid:
                    continue
                info = {
                    "udid": udid,
                    "source": ["idevice_id"],
                    "frida_visible": False,
                    "name": "iOS Device",
                    "product_type": None,
                    "model_name": None,
                    "ios_version": None,
                    "cpu_arch": None,
                }
                if ideviceinfo:
                    inf = _run_cmd([ideviceinfo, "-u", udid], timeout=5)
                    if inf["ok"]:
                        kv = {}
                        for ln in inf["stdout"].splitlines():
                            if ":" in ln:
                                k, v = ln.split(":", 1)
                                kv[k.strip()] = v.strip()
                        ptype = kv.get("ProductType")
                        info["name"] = kv.get("DeviceName") or info["name"]
                        info["product_type"] = ptype
                        info["model_name"] = IOS_MODEL_NAMES.get(ptype, ptype)
                        info["ios_version"] = kv.get("ProductVersion")
                        info["cpu_arch"] = kv.get("CPUArchitecture")
                devices_by_udid[udid] = info

    if frida_ls:
        res = _run_cmd([frida_ls], timeout=6)
        if res["ok"]:
            for raw in res["stdout"].splitlines():
                ln = raw.strip()
                if not ln or ln.lower().startswith("id ") or set(ln.replace(" ", "")) <= {"-", "="}:
                    continue
                parts = ln.split(None, 2)
                if len(parts) < 3:
                    continue
                dev_id, dev_type, dev_name = parts
                if dev_type.lower() != "usb":
                    continue
                is_ios = bool(APPLE_UDID_RE.match(dev_id)) or bool(
                    re.search(r"\b(iphone|ipad|ipod|apple|ios)\b", dev_name, re.IGNORECASE)
                )
                if not is_ios:
                    continue
                if dev_id in devices_by_udid:
                    devices_by_udid[dev_id]["frida_visible"] = True
                    if "frida-ls-devices" not in devices_by_udid[dev_id]["source"]:
                        devices_by_udid[dev_id]["source"].append("frida-ls-devices")
                else:
                    devices_by_udid[dev_id] = {
                        "udid": dev_id,
                        "source": ["frida-ls-devices"],
                        "frida_visible": True,
                        "name": dev_name.strip(),
                        "product_type": None,
                        "model_name": None,
                        "ios_version": None,
                        "cpu_arch": None,
                    }

    devices = list(devices_by_udid.values())
    if probe_drivers and devices and iproxy_mgr is not None:
        agent_port = int(os.environ.get("IOS_RE_AGENT_PORT", "8099"))
        witchan_port = int(os.environ.get("IOS_RE_WITCHAN_PORT", "8090"))
        zxtouch_port = int(os.environ.get("IOS_RE_ZXTOUCH_PORT", "6000"))
        wda_port = int(os.environ.get("IOS_RE_WDA_PORT", "8100"))
        for dev in devices:
            udid = dev["udid"]
            available = []
            host_a, lport_a, err_a = iproxy_mgr.resolve_endpoint(agent_port, udid=udid)
            if not err_a and host_a:
                resp_a = _http_json(f"http://{host_a}:{lport_a}/health", timeout=1.2)
                if resp_a["ok"] and isinstance(resp_a.get("json"), dict) and resp_a["json"].get("agent") in ("ios-re-agent", "mu_ios_agent"):
                    available.append("ios_re_agent")
                    dev["ios_re_agent"] = resp_a["json"]
                    dev["jb_scheme"] = resp_a["json"].get("jb_scheme")
            frida_port = int(os.environ.get("IOS_RE_FRIDA_PORT", "27042"))
            host_f, lport_f, err_f = iproxy_mgr.resolve_endpoint(frida_port, udid=udid)
            frida_alive = bool(not err_f and host_f and _tcp_tunnel_alive(host_f, lport_f))
            dev["frida_server_running"] = frida_alive
            if dev["frida_visible"] and frida_alive:
                available.append("frida")
            for drv_name, rport, probe_path in (
                ("witchan", witchan_port, "/health"),
                ("wda", wda_port, "/status"),
                ("zxtouch", zxtouch_port, None),
            ):
                host, lport, err = iproxy_mgr.resolve_endpoint(rport, udid=udid)
                if err or not host:
                    continue
                if probe_path:
                    resp = _http_json(f"http://{host}:{lport}{probe_path}", timeout=1.2)
                    if resp["ok"] or resp["status"] in (200, 404, 405):
                        available.append(drv_name)
                elif _tcp_tunnel_alive(host, lport):
                    available.append(drv_name)
            dev["available_ui_drivers"] = available

    tooling = {
        name: {"present": bool(shutil.which(cmd)), "path": shutil.which(cmd)}
        for name, cmd in (
            ("frida", "frida"),
            ("frida_ps", "frida-ps"),
            ("iproxy", "iproxy"),
            ("idevice_id", "idevice_id"),
            ("idevicescreenshot", "idevicescreenshot"),
            ("pymobiledevice3", "pymobiledevice3"),
            ("mitmdump", "mitmdump"),
            ("bagbak", "bagbak"),
            ("lldb", "lldb"),
            ("xcrun", "xcrun"),
            ("swift_vision_ocr", "swift"),
        )
    }

    roothide_notes = [
        "Roothide / Rootless / Rootful supported: Frida scripts auto-strip arm64e PAC bits (iPhone 13 Pro A15 safe).",
        "On Roothide, install `ios_agent/dist/roothide-*.deb` (SpringBoard-only, 127.0.0.1:8099, zero app injection) and enable target app in Roothide/Bootstrap AppList for Frida.",
        "UI Driver priority: `ios_re_agent` (:8099 self-built SpringBoard HID) + `frida` (UIKit target-action IDA addresses) -> `witchan` (:8090) -> `zxtouch` (:6000) -> `wda` (:8100), all with auto-iproxy.",
    ]

    return {
        "ok": True,
        "host_os": platform.system(),
        "devices": devices,
        "device_count": len(devices),
        "tooling": tooling,
        "roothide_and_jb_notes": roothide_notes,
    }


def _resolve_ios_udid(udid=None):
    """Resolve an explicit iOS UDID so Frida never accidentally grabs a co-attached Android USB device."""
    if udid:
        return udid
    idevice_id = shutil.which("idevice_id")
    if idevice_id:
        res = _run_cmd([idevice_id, "-l"], timeout=4)
        if res["ok"]:
            for ln in res["stdout"].splitlines():
                cand = ln.strip()
                if cand:
                    return cand
    frida_ls = shutil.which("frida-ls-devices")
    if frida_ls:
        res = _run_cmd([frida_ls], timeout=5)
        if res["ok"]:
            for raw in res["stdout"].splitlines():
                parts = raw.strip().split(None, 2)
                if len(parts) >= 3 and parts[1].lower() == "usb" and APPLE_UDID_RE.match(parts[0]):
                    return parts[0]
    return None


def list_ios_apps(udid=None):
    """List installed & running apps via `frida-ps` (targeted by iOS UDID) with `pymobiledevice3` fallback."""
    target_udid = _resolve_ios_udid(udid)
    frida_ps = shutil.which("frida-ps")
    frida_err = None
    if frida_ps:
        cmd = [frida_ps, "-D", target_udid, "-ai"] if target_udid else [frida_ps, "-Uai"]
        res = _run_cmd(cmd, timeout=12)
        if res["ok"]:
            apps = []
            for raw in res["stdout"].splitlines():
                ln = raw.strip()
                if not ln or ln.lower().startswith("pid ") or set(ln.replace(" ", "")) <= {"-", "="}:
                    continue
                parts = re.split(r"\s{2,}", ln)
                if len(parts) >= 3:
                    pid_raw, name, identifier = parts[0].strip(), parts[1].strip(), parts[2].strip()
                    pid = int(pid_raw) if pid_raw.isdigit() else None
                    apps.append({"pid": pid, "running": pid is not None, "name": name, "bundle_id": identifier})
            return {"ok": True, "source": "frida-ps", "udid": target_udid, "count": len(apps), "apps": apps}
        frida_err = res["stderr"] or "frida-ps failed"

    pmd3 = shutil.which("pymobiledevice3")
    if pmd3:
        cmd = [pmd3, "apps", "list"]
        if target_udid:
            cmd.extend(["--udid", target_udid])
        res = _run_cmd(cmd, timeout=15)
        if res["ok"] and res["stdout"].strip():
            try:
                raw_apps = json.loads(res["stdout"])
                apps = []
                for bid, meta in raw_apps.items():
                    if not isinstance(meta, dict):
                        continue
                    name = meta.get("CFBundleDisplayName") or meta.get("CFBundleName") or meta.get("CFBundleExecutable") or bid
                    apps.append({
                        "pid": None,
                        "running": False,
                        "name": str(name),
                        "bundle_id": str(bid),
                        "path": meta.get("Path"),
                    })
                return {
                    "ok": True,
                    "source": "pymobiledevice3",
                    "udid": target_udid,
                    "frida_ps_note": frida_err,
                    "count": len(apps),
                    "apps": apps,
                }
            except json.JSONDecodeError:
                pass

    return {"ok": False, "error": frida_err or "Neither frida-ps nor pymobiledevice3 succeeded", "apps": []}


def capture_host_screenshot(output_path, udid=None):
    """Capture an iPhone screenshot from Mac via `pymobiledevice3` or `idevicescreenshot`."""
    target_udid = _resolve_ios_udid(udid)
    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
    pmd3 = shutil.which("pymobiledevice3")
    if pmd3:
        cmd = [pmd3, "developer", "dvt", "screenshot", output_path]
        if target_udid:
            cmd[1:1] = ["--udid", target_udid]
        res = _run_cmd(cmd, timeout=12)
        if res["ok"] and os.path.isfile(output_path) and os.path.getsize(output_path) > 0:
            return {"ok": True, "method": "pymobiledevice3", "path": os.path.abspath(output_path)}

    idev_shot = shutil.which("idevicescreenshot")
    if idev_shot:
        cmd = [idev_shot]
        if target_udid:
            cmd.extend(["-u", target_udid])
        cmd.append(output_path)
        res = _run_cmd(cmd, timeout=12)
        if res["ok"] and os.path.isfile(output_path) and os.path.getsize(output_path) > 0:
            return {"ok": True, "method": "idevicescreenshot", "path": os.path.abspath(output_path)}

    return {"ok": False, "error": "Neither pymobiledevice3 nor idevicescreenshot succeeded"}


def _ensure_vision_ocr_binary():
    """Compile and cache a tiny native Objective-C Vision.framework OCR helper (avoids Swift/Homebrew modulemap clashes)."""
    bin_path = os.path.join(tempfile.gettempdir(), "ios_re_vision_ocr_v1")
    if os.path.isfile(bin_path) and os.access(bin_path, os.X_OK):
        return bin_path, None

    clang_bin = shutil.which("clang") or "/usr/bin/clang"
    xcrun_bin = shutil.which("xcrun") or "/usr/bin/xcrun"
    if not os.path.isfile(clang_bin):
        return None, "clang not found"

    sdk_path = None
    if os.path.isfile(xcrun_bin):
        sdk_res = _run_cmd([xcrun_bin, "--sdk", "macosx", "--show-sdk-path"], timeout=5)
        if sdk_res["ok"]:
            sdk_path = sdk_res["stdout"].strip()

    objc_code = r"""
#import <Foundation/Foundation.h>
#import <Vision/Vision.h>
#import <AppKit/AppKit.h>

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        if (argc < 2) { printf("[]\n"); return 0; }
        NSString *p = [NSString stringWithUTF8String:argv[1]];
        NSImage *img = [[NSImage alloc] initWithContentsOfFile:p];
        CGImageRef cg = [img CGImageForProposedRect:NULL context:nil hints:nil];
        if (!cg) { printf("[]\n"); return 0; }
        double w = (double)CGImageGetWidth(cg);
        double h = (double)CGImageGetHeight(cg);
        VNRecognizeTextRequest *req = [[VNRecognizeTextRequest alloc] init];
        req.recognitionLevel = VNRequestTextRecognitionLevelAccurate;
        req.recognitionLanguages = @[@"zh-Hans", @"en-US"];
        req.usesLanguageCorrection = NO;
        VNImageRequestHandler *handler = [[VNImageRequestHandler alloc] initWithCGImage:cg options:@{}];
        [handler performRequests:@[req] error:nil];
        NSMutableArray *rows = [NSMutableArray array];
        for (VNRecognizedTextObservation *obs in req.results) {
            VNRecognizedText *top = [[obs topCandidates:1] firstObject];
            if (!top) continue;
            CGRect bb = obs.boundingBox;
            NSInteger x = llround(bb.origin.x * w);
            NSInteger y = llround((1.0 - bb.origin.y - bb.size.height) * h);
            NSInteger bw = llround(bb.size.width * w);
            NSInteger bh = llround(bb.size.height * h);
            [rows addObject:@{
                @"text": top.string ?: @"",
                @"confidence": @(top.confidence),
                @"x": @(x), @"y": @(y), @"w": @(bw), @"h": @(bh),
                @"cx": @(x + bw / 2), @"cy": @(y + bh / 2)
            }];
        }
        NSData *json = [NSJSONSerialization dataWithJSONObject:rows options:0 error:nil];
        if (json) {
            fwrite(json.bytes, 1, json.length, stdout);
            printf("\n");
        } else {
            printf("[]\n");
        }
    }
    return 0;
}
"""
    src_path = os.path.join(tempfile.gettempdir(), "ios_re_vision_ocr_v1.m")
    tmp_bin = bin_path + f".tmp.{os.getpid()}"
    with open(src_path, "w", encoding="utf-8") as sf:
        sf.write(objc_code)
    try:
        cmd = [clang_bin, "-fobjc-arc"]
        if sdk_path:
            cmd.extend(["-isysroot", sdk_path])
        cmd.extend(["-framework", "Foundation", "-framework", "Vision", "-framework", "AppKit", src_path, "-o", tmp_bin])
        res = _run_cmd(cmd, timeout=20)
        if not res["ok"]:
            return None, res["stderr"] or "clang Vision helper build failed"
        os.replace(tmp_bin, bin_path)
        return bin_path, None
    finally:
        if os.path.exists(src_path):
            os.remove(src_path)
        if os.path.exists(tmp_bin):
            os.remove(tmp_bin)


def macos_vision_ocr(image_path):
    """Run zero-dependency macOS native Vision.framework OCR on a screenshot PNG/JPG."""
    if platform.system() != "Darwin":
        return {"ok": False, "error": "macOS Vision OCR requires Darwin", "items": []}
    if not os.path.isfile(image_path):
        return {"ok": False, "error": f"Image not found: {image_path}", "items": []}

    abs_img = os.path.abspath(image_path)
    ocr_bin, build_err = _ensure_vision_ocr_binary()
    if ocr_bin:
        res = _run_cmd([ocr_bin, abs_img], timeout=20)
        if res["ok"]:
            try:
                items = json.loads(res["stdout"] or "[]")
                return {"ok": True, "engine": "macOS Vision.framework", "count": len(items), "items": items}
            except json.JSONDecodeError as exc:
                return {"ok": False, "error": f"Vision OCR JSON parse failed: {exc}", "items": []}
        build_err = res["stderr"] or build_err

    swift_bin = shutil.which("swift")
    if not swift_bin:
        return {"ok": False, "error": build_err or "Neither clang nor swift Vision runner available", "items": []}

    swift_code = r"""
import Foundation
import Vision
import AppKit

let args = CommandLine.arguments
guard args.count > 1, let nsImg = NSImage(contentsOfFile: args[1]),
      let cgImg = nsImg.cgImage(forProposedRect: nil, context: nil, hints: nil) else {
    print("[]")
    exit(0)
}
let w = Double(cgImg.width)
let h = Double(cgImg.height)
let req = VNRecognizeTextRequest()
req.recognitionLevel = .accurate
req.recognitionLanguages = ["zh-Hans", "en-US"]
req.usesLanguageCorrection = false
let handler = VNImageRequestHandler(cgImage: cgImg, options: [:])
try? handler.perform([req])
var rows: [[String: Any]] = []
for obs in req.results ?? [] {
    guard let top = obs.topCandidates(1).first else { continue }
    let bb = obs.boundingBox
    let x = Int(round(bb.origin.x * w))
    let y = Int(round((1.0 - bb.origin.y - bb.size.height) * h))
    let bw = Int(round(bb.size.width * w))
    let bh = Int(round(bb.size.height * h))
    rows.append([
        "text": top.string,
        "confidence": Double(top.confidence),
        "x": x, "y": y, "w": bw, "h": bh,
        "cx": x + bw / 2, "cy": y + bh / 2
    ])
}
if let data = try? JSONSerialization.data(withJSONObject: rows, options: []),
   let txt = String(data: data, encoding: .utf8) {
    print(txt)
}
"""
    with tempfile.NamedTemporaryFile("w", suffix=".swift", delete=False, encoding="utf-8") as sf:
        sf.write(swift_code)
        swift_path = sf.name
    try:
        res = _run_cmd([swift_bin, swift_path, abs_img], timeout=20)
        if not res["ok"]:
            return {"ok": False, "error": res["stderr"] or build_err or "Vision OCR failed", "items": []}
        items = json.loads(res["stdout"] or "[]")
        return {"ok": True, "engine": "macOS Vision.framework", "count": len(items), "items": items}
    except Exception as exc:
        return {"ok": False, "error": str(exc), "items": []}
    finally:
        if os.path.exists(swift_path):
            os.remove(swift_path)


class FridaUIDriver:
    """Zero-tweak Frida 17 UIKit + target-action inspector & interactor."""

    def _exec_rpc(self, target_app, method_name, method_args=None, udid=None, timeout=18):
        py_bin = _find_frida_python()
        target_udid = _resolve_ios_udid(udid)
        helper = r"""
import json, sys, frida
cfg = json.loads(sys.stdin.read())
dev = frida.get_device(cfg["udid"], timeout=5) if cfg.get("udid") else frida.get_usb_device(timeout=5)
target = cfg.get("target")
if target is None or target == "":
    front = dev.get_frontmost_application()
    if not front:
        print(json.dumps({"ok": False, "error": "No frontmost application on device; specify bundle_id or pid"}))
        sys.exit(0)
    session = dev.attach(front.pid)
elif isinstance(target, int) or (isinstance(target, str) and target.isdigit()):
    session = dev.attach(int(target))
else:
    procs = [a for a in dev.enumerate_applications() if a.identifier == target or a.name == target]
    running = [a for a in procs if a.pid]
    if running:
        session = dev.attach(running[0].pid)
    else:
        pid = dev.spawn([target])
        session = dev.attach(pid)
        dev.resume(pid)
with open(cfg["agent_path"], "r", encoding="utf-8") as f:
    src = f.read()
script = session.create_script(src)
script.load()
fn = getattr(script.exports_sync, cfg["method"])
out = fn(*cfg.get("args", []))
script.unload()
session.detach()
print(json.dumps(out, ensure_ascii=False))
"""
        payload = json.dumps(
            {
                "udid": target_udid,
                "target": target_app,
                "agent_path": FRIDA_UI_AGENT_PATH,
                "method": method_name,
                "args": method_args or [],
            }
        )
        res = _run_cmd([py_bin, "-c", helper], timeout=timeout, input_text=payload)
        if not res["ok"]:
            return {"ok": False, "error": res["stderr"] or res["stdout"] or "Frida RPC failed"}
        try:
            lines = [ln for ln in res["stdout"].splitlines() if ln.strip()]
            return json.loads(lines[-1]) if lines else {"ok": False, "error": "Empty Frida response"}
        except json.JSONDecodeError as exc:
            return {"ok": False, "error": f"Invalid Frida JSON output ({exc}): {res['stdout'][:200]}"}

    def inspect_screen(self, target_app=None, udid=None, max_elements=80):
        return self._exec_rpc(target_app, "inspect_screen", [{"maxElements": max_elements}], udid=udid)

    def tap_element(self, query, target_app=None, udid=None):
        return self._exec_rpc(target_app, "tap_element", [query], udid=udid)

    def input_text(self, query, text_value, target_app=None, udid=None):
        return self._exec_rpc(target_app, "input_text", [query, text_value], udid=udid)

    def capture_screenshot(self, output_path, target_app=None, udid=None):
        res = self._exec_rpc(target_app, "capture_window_png_base64", [], udid=udid)
        if not res.get("ok") or not res.get("pngBase64"):
            return {"ok": False, "error": res.get("error", "UIKit screenshot failed")}
        os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
        with open(output_path, "wb") as f:
            f.write(base64.b64decode(res["pngBase64"]))
        return {"ok": True, "method": "frida_uikit", "path": os.path.abspath(output_path)}


class IosReAgentDriver:
    """Bridges to our bundled ultra-thin SpringBoard tweak (`com.muyang.iosreagent`, :8099) over USB auto-iproxy or token-authenticated Wi-Fi."""

    def __init__(self, iproxy_mgr):
        self.iproxy = iproxy_mgr
        self.port = int(os.environ.get("IOS_RE_AGENT_PORT", "8099"))

    def _wifi_profile(self, udid=None):
        fleet_p = os.path.expanduser("~/.ios_re_fleet.json")
        if os.path.isfile(fleet_p):
            try:
                with open(fleet_p, "r", encoding="utf-8") as f:
                    reg = json.load(f)
                devs = (reg or {}).get("devices") or {}
                if udid:
                    low = str(udid).strip().lower()
                    for did, d in devs.items():
                        if d.get("platform") != "ios":
                            continue
                        if any(str(v).strip().lower() == low for v in (did, d.get("udid", ""), d.get("alias", ""), d.get("wifi_ip", "")) if v):
                            if d.get("agent_url") and d.get("token"):
                                return d
                else:
                    def_id = reg.get("default_ios") or ""
                    if def_id and def_id in devs and devs[def_id].get("agent_url") and devs[def_id].get("token"):
                        return devs[def_id]
                    for d in devs.values():
                        if d.get("platform") == "ios" and d.get("agent_url") and d.get("token"):
                            return d
            except (OSError, json.JSONDecodeError):
                pass
        p = os.path.expanduser("~/.ios_re_wifi.json")
        try:
            with open(p, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict) and data.get("agent_url") and data.get("token"):
                return data
        except (OSError, json.JSONDecodeError):
            pass
        return None

    def _auth_headers(self, udid=None):
        tok = os.environ.get("IOS_RE_AGENT_TOKEN", "").strip()
        if not tok:
            prof = self._wifi_profile(udid=udid)
            if prof and (
                os.environ.get("IOS_RE_DEVICE_HOST", "").strip()
                or os.environ.get("IOS_RE_USE_WIFI", "").strip().lower() in ("1", "true", "yes")
                or (udid and str(udid).startswith("wifi-"))
            ):
                tok = str(prof.get("token", "")).strip()
        return {"X-Auth-Token": tok} if tok else None

    def _base_url(self, udid=None):
        if os.environ.get("IOS_RE_USE_WIFI", "").strip().lower() in ("1", "true", "yes") and not os.environ.get("IOS_RE_DEVICE_HOST", "").strip():
            prof = self._wifi_profile(udid=udid)
            if prof and prof.get("agent_url"):
                return str(prof["agent_url"]).rstrip("/"), None
        host, lport, err = self.iproxy.resolve_endpoint(self.port, udid=udid)
        if not err and host:
            return f"http://{host}:{lport}", None
        # Fallback cleanly to paired multi-iPhone Wi-Fi profile when USB is unplugged!
        prof = self._wifi_profile(udid=udid)
        if prof and prof.get("agent_url"):
            return str(prof["agent_url"]).rstrip("/"), None
        return None, err

    def _headers_for_base(self, base, udid=None):
        hdrs = self._auth_headers(udid=udid)
        if hdrs:
            return hdrs
        if base and not base.startswith("http://127.0.0.1:"):
            prof = self._wifi_profile(udid=udid)
            if prof and prof.get("token"):
                return {"X-Auth-Token": str(prof["token"])}
        return None

    def health(self, udid=None):
        base, err = self._base_url(udid=udid)
        if err:
            return {"ok": False, "error": err}
        resp = _http_json(f"{base}/health", timeout=3.0, headers=self._headers_for_base(base, udid=udid))
        if not resp["ok"] or not isinstance(resp.get("json"), dict):
            return {"ok": False, "error": resp.get("error") or f"HTTP {resp['status']}"}
        return resp["json"]

    def frontmost(self, udid=None):
        base, err = self._base_url(udid=udid)
        if err:
            return {"ok": False, "error": err}
        resp = _http_json(f"{base}/frontmost", timeout=3.0, headers=self._headers_for_base(base, udid=udid))
        if not resp["ok"] or not isinstance(resp.get("json"), dict):
            return {"ok": False, "error": resp.get("error") or f"HTTP {resp['status']}"}
        return resp["json"]

    def get_clipboard(self, udid=None):
        base, err = self._base_url(udid=udid)
        if err:
            return {"ok": False, "error": err}
        resp = _http_json(f"{base}/clipboard", timeout=3.0, headers=self._headers_for_base(base, udid=udid))
        if not resp["ok"] or not isinstance(resp.get("json"), dict):
            return {"ok": False, "error": resp.get("error") or f"HTTP {resp['status']}"}
        return resp["json"]

    def set_clipboard(self, text, udid=None):
        base, err = self._base_url(udid=udid)
        if err:
            return {"ok": False, "error": err}
        resp = _http_json(f"{base}/clipboard", method="POST", payload={"text": str(text)}, timeout=3.0, headers=self._headers_for_base(base, udid=udid))
        if not resp["ok"] or not isinstance(resp.get("json"), dict):
            return {"ok": False, "error": resp.get("error") or f"HTTP {resp['status']}"}
        return resp["json"]

    def wake(self, udid=None):
        base, err = self._base_url(udid=udid)
        if err:
            return {"ok": False, "error": err}
        resp = _http_json(f"{base}/wake", method="POST", payload={}, timeout=3.0, headers=self._headers_for_base(base, udid=udid))
        if not resp["ok"] or not isinstance(resp.get("json"), dict):
            return {"ok": False, "error": resp.get("error") or f"HTTP {resp['status']}"}
        return resp["json"]

    def screenshot(self, output_path, udid=None):
        base, err = self._base_url(udid=udid)
        if err:
            return {"ok": False, "error": err}
        try:
            req = urllib.request.Request(f"{base}/screenshot", headers=self._headers_for_base(base, udid=udid) or {}, method="GET")
            with urllib.request.urlopen(req, timeout=8.0) as resp:
                data = resp.read()
                if resp.status != 200 or not data:
                    return {"ok": False, "error": f"HTTP {resp.status} empty screenshot"}
            os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
            with open(output_path, "wb") as f:
                f.write(data)
            return {"ok": True, "method": "ios_re_agent", "path": os.path.abspath(output_path), "size": len(data)}
        except Exception as exc:
            return {"ok": False, "error": f"ios-re-agent screenshot error: {exc}"}

    def tap(self, x, y, duration=0.05, udid=None, engine=None):
        base, err = self._base_url(udid=udid)
        if err:
            return {"ok": False, "error": err}
        payload = {"x": float(x), "y": float(y), "duration": float(duration)}
        if engine:
            payload["engine"] = str(engine)
        resp = _http_json(f"{base}/tap", method="POST", payload=payload, headers=self._headers_for_base(base, udid=udid))
        if not resp["ok"] or not isinstance(resp.get("json"), dict):
            return {"ok": False, "error": resp.get("error") or f"HTTP {resp['status']}"}
        return resp["json"]

    def swipe(self, x1, y1, x2, y2, duration=0.3, steps=12, udid=None, engine=None):
        base, err = self._base_url(udid=udid)
        if err:
            return {"ok": False, "error": err}
        payload = {"x1": float(x1), "y1": float(y1), "x2": float(x2), "y2": float(y2), "duration": float(duration), "steps": int(steps)}
        if engine:
            payload["engine"] = str(engine)
        resp = _http_json(f"{base}/swipe", method="POST", payload=payload, timeout=8.0, headers=self._headers_for_base(base, udid=udid))
        if not resp["ok"] or not isinstance(resp.get("json"), dict):
            return {"ok": False, "error": resp.get("error") or f"HTTP {resp['status']}"}
        return resp["json"]

    def press(self, key, udid=None, engine=None):
        base, err = self._base_url(udid=udid)
        if err:
            return {"ok": False, "error": err}
        payload = {"key": str(key)}
        if engine:
            payload["engine"] = str(engine)
        resp = _http_json(f"{base}/press", method="POST", payload=payload, headers=self._headers_for_base(base, udid=udid))
        if not resp["ok"] or not isinstance(resp.get("json"), dict):
            return {"ok": False, "error": resp.get("error") or f"HTTP {resp['status']}"}
        return resp["json"]

    def send_key(self, key=None, code=None, modifiers=None, udid=None):
        base, err = self._base_url(udid=udid)
        if err:
            return {"ok": False, "error": err}
        payload = {}
        if key:
            payload["key"] = str(key)
        if code is not None:
            payload["code"] = int(code)
        if modifiers:
            payload["modifiers"] = list(modifiers)
        resp = _http_json(f"{base}/key", method="POST", payload=payload, headers=self._headers_for_base(base, udid=udid))
        if not resp["ok"] or not isinstance(resp.get("json"), dict):
            return {"ok": False, "error": resp.get("error") or f"HTTP {resp['status']}"}
        return resp["json"]

    def type_text(self, text, method="auto", submit=False, udid=None):
        base, err = self._base_url(udid=udid)
        if err:
            return {"ok": False, "error": err}
        payload = {"text": str(text), "method": str(method or "auto"), "submit": bool(submit)}
        resp = _http_json(f"{base}/type", method="POST", payload=payload, timeout=10.0, headers=self._headers_for_base(base, udid=udid))
        if not resp["ok"] or not isinstance(resp.get("json"), dict):
            return {"ok": False, "error": resp.get("error") or f"HTTP {resp['status']}"}
        return resp["json"]

    def wifi_config(self, enabled=True, rotate_token=False, udid=None):
        base, err = self._base_url(udid=udid)
        if err:
            return {"ok": False, "error": err}
        resp = _http_json(
            f"{base}/wifi",
            method="POST",
            payload={"enabled": bool(enabled), "rotate_token": bool(rotate_token)},
            headers=self._headers_for_base(base, udid=udid),
        )
        if not resp["ok"] or not isinstance(resp.get("json"), dict):
            return {"ok": False, "error": resp.get("error") or f"HTTP {resp['status']}"}
        return resp["json"]

    def launch_app(self, bundle_id, udid=None):
        base, err = self._base_url(udid=udid)
        if err:
            return {"ok": False, "error": err}
        resp = _http_json(f"{base}/launch", method="POST", payload={"bundle_id": str(bundle_id)}, headers=self._headers_for_base(base, udid=udid))
        if not resp["ok"] or not isinstance(resp.get("json"), dict):
            return {"ok": False, "error": resp.get("error") or f"HTTP {resp['status']}"}
        return resp["json"]

    def terminate_app(self, bundle_id, udid=None):
        base, err = self._base_url(udid=udid)
        if err:
            return {"ok": False, "error": err}
        resp = _http_json(f"{base}/terminate", method="POST", payload={"bundle_id": str(bundle_id)}, headers=self._headers_for_base(base, udid=udid))
        if not resp["ok"] or not isinstance(resp.get("json"), dict):
            return {"ok": False, "error": resp.get("error") or f"HTTP {resp['status']}"}
        return resp["json"]


class WitchanDriver:
    """Bridges to `witchan/ios-mcp` HTTP MCP (`:8090`) via auto-managed `iproxy`."""

    def __init__(self, iproxy_mgr):
        self.iproxy = iproxy_mgr
        self.port = int(os.environ.get("IOS_RE_WITCHAN_PORT", "8090"))

    def call_tool(self, tool_name, arguments, udid=None, timeout=10.0):
        host, lport, err = self.iproxy.resolve_endpoint(self.port, udid=udid)
        if err:
            return {"ok": False, "error": err}
        rpc = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments or {}},
        }
        resp = _http_json(f"http://{host}:{lport}/mcp", method="POST", payload=rpc, timeout=timeout)
        if not resp["ok"]:
            return {"ok": False, "error": resp.get("error") or f"HTTP {resp['status']}"}
        return {"ok": True, "driver": "witchan", "response": resp["json"] or resp["raw"]}

    def tap(self, x, y, udid=None):
        return self.call_tool("tap_screen", {"x": int(x), "y": int(y)}, udid=udid)

    def swipe(self, x1, y1, x2, y2, duration=0.3, udid=None):
        return self.call_tool(
            "swipe_screen",
            {"startX": int(x1), "startY": int(y1), "endX": int(x2), "endY": int(y2), "duration": duration},
            udid=udid,
        )

    def input_text(self, text, udid=None):
        return self.call_tool("input_text", {"text": str(text)}, udid=udid)

    def launch_app(self, bundle_id, udid=None):
        return self.call_tool("launch_app", {"bundleId": bundle_id}, udid=udid)


class ZXTouchDriver:
    """Bridges to jailbroken `ZXTouch` TCP touch daemon (`:6000`) via auto-managed `iproxy`."""

    def __init__(self, iproxy_mgr):
        self.iproxy = iproxy_mgr
        self.port = int(os.environ.get("IOS_RE_ZXTOUCH_PORT", "6000"))

    def _send_commands(self, lines, udid=None):
        host, lport, err = self.iproxy.resolve_endpoint(self.port, udid=udid)
        if err:
            return {"ok": False, "error": err}
        try:
            with socket.create_connection((host, lport), timeout=4.0) as sock:
                for line, delay in lines:
                    sock.sendall((line + "\r\n").encode("ascii"))
                    if delay > 0:
                        time.sleep(delay)
            return {"ok": True, "driver": "zxtouch"}
        except OSError as exc:
            return {"ok": False, "error": f"ZXTouch TCP error: {exc}"}

    def tap(self, x, y, udid=None):
        ix, iy = max(0, int(x)), max(0, int(y))
        down = f"101101{ix:05d}{iy:05d}"
        up = f"101001{ix:05d}{iy:05d}"
        return self._send_commands([(down, 0.06), (up, 0.02)], udid=udid)

    def swipe(self, x1, y1, x2, y2, steps=8, udid=None):
        cmds = [(f"101101{int(x1):05d}{int(y1):05d}", 0.03)]
        for i in range(1, steps + 1):
            cx = int(x1 + (x2 - x1) * i / steps)
            cy = int(y1 + (y2 - y1) * i / steps)
            cmds.append((f"101201{cx:05d}{cy:05d}", 0.025))
        cmds.append((f"101001{int(x2):05d}{int(y2):05d}", 0.02))
        return self._send_commands(cmds, udid=udid)


class WdaDriver:
    """Bridges to TrollStore/jailbroken WebDriverAgent (`:8100`) via auto-managed `iproxy` (no go-ios/Appium)."""

    def __init__(self, iproxy_mgr):
        self.iproxy = iproxy_mgr
        self.port = int(os.environ.get("IOS_RE_WDA_PORT", "8100"))
        self._session_id = None

    def _base_url(self, udid=None):
        host, lport, err = self.iproxy.resolve_endpoint(self.port, udid=udid)
        if err:
            return None, err
        return f"http://{host}:{lport}", None

    def _ensure_session(self, base_url):
        if self._session_id:
            return self._session_id, None
        st = _http_json(f"{base_url}/status", timeout=3.0)
        if st["ok"] and isinstance(st["json"], dict) and st["json"].get("sessionId"):
            self._session_id = st["json"]["sessionId"]
            return self._session_id, None
        cr = _http_json(f"{base_url}/session", method="POST", payload={"capabilities": {}}, timeout=6.0)
        if cr["ok"] and isinstance(cr["json"], dict):
            sid = cr["json"].get("sessionId") or (cr["json"].get("value") or {}).get("sessionId")
            if sid:
                self._session_id = sid
                return sid, None
        return None, cr.get("error") or "Failed to create WDA session"

    def tap(self, x, y, udid=None):
        base, err = self._base_url(udid=udid)
        if err:
            return {"ok": False, "error": err}
        sid, serr = self._ensure_session(base)
        if serr:
            return {"ok": False, "error": serr}
        res = _http_json(f"{base}/session/{sid}/wda/tap/0", method="POST", payload={"x": int(x), "y": int(y)})
        return {"ok": res["ok"], "driver": "wda", "error": res.get("error")}

    def swipe(self, x1, y1, x2, y2, duration=0.3, udid=None):
        base, err = self._base_url(udid=udid)
        if err:
            return {"ok": False, "error": err}
        sid, serr = self._ensure_session(base)
        if serr:
            return {"ok": False, "error": serr}
        payload = {"fromX": int(x1), "fromY": int(y1), "toX": int(x2), "toY": int(y2), "duration": duration}
        res = _http_json(f"{base}/session/{sid}/wda/dragfromtoforduration", method="POST", payload=payload)
        return {"ok": res["ok"], "driver": "wda", "error": res.get("error")}

    def screenshot(self, output_path, udid=None):
        base, err = self._base_url(udid=udid)
        if err:
            return {"ok": False, "error": err}
        res = _http_json(f"{base}/screenshot", timeout=6.0)
        if not res["ok"] or not isinstance(res["json"], dict) or not res["json"].get("value"):
            return {"ok": False, "error": res.get("error") or "WDA screenshot failed"}
        os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
        with open(output_path, "wb") as f:
            f.write(base64.b64decode(res["json"]["value"]))
        return {"ok": True, "method": "wda", "path": os.path.abspath(output_path)}


def find_muproxy_core():
    """Locate the self-developed Go `muproxy-core` binary (bundled or freshly compiled)."""
    exe = "muproxy-core.exe" if platform.system() == "Windows" else "muproxy-core"
    candidates = []
    if MEIPASS_DIR:
        candidates.append(os.path.join(MEIPASS_DIR, "bundled_bin", exe))
    candidates.extend([
        os.path.join(PACKAGE_DIR, "bundled_bin", exe),
        os.path.join(PACKAGE_DIR, "muproxy_core", "build", exe),
    ])
    for p in candidates:
        if p and os.path.isfile(p):
            if platform.system() != "Windows" and not os.access(p, os.X_OK):
                try:
                    os.chmod(p, 0o755)
                except OSError:
                    pass
            return p
    return None


def ensure_muproxy_core_built(force=False):
    """Return path to `muproxy-core`, building from Go source automatically if needed."""
    if not force:
        existing = find_muproxy_core()
        if existing:
            return existing
    src_dir = os.path.join(PACKAGE_DIR, "muproxy_core")
    go_bin = shutil.which("go") or ("/usr/local/bin/go" if os.path.isfile("/usr/local/bin/go") else None) or ("/opt/homebrew/bin/go" if os.path.isfile("/opt/homebrew/bin/go") else None)
    if not os.path.isdir(src_dir) or not go_bin:
        return find_muproxy_core()
    exe = "muproxy-core.exe" if platform.system() == "Windows" else "muproxy-core"
    out_dir = os.path.join(src_dir, "build")
    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(out_dir, exe)
    env = os.environ.copy()
    env["CGO_ENABLED"] = "0"
    try:
        subprocess.run(
            [go_bin, "build", "-trimpath", "-ldflags=-s -w", "-o", out_path, "."],
            cwd=src_dir,
            env=env,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=60,
            **win_subprocess_kwargs(hide_window=True),
        )
        return out_path if os.path.isfile(out_path) else None
    except Exception:
        return find_muproxy_core()


def find_mitmdump():
    """Locate `mitmdump` even when launched from Finder/GUI with minimal PATH."""
    found = shutil.which("mitmdump")
    if found:
        return found
    home = os.path.expanduser("~")
    if platform.system() == "Windows":
        candidates = [
            os.path.join(home, ".local", "bin", "mitmdump.exe"),
            os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs", "mitmproxy", "bin", "mitmdump.exe"),
            os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "mitmproxy", "bin", "mitmdump.exe"),
        ]
    else:
        candidates = [
            "/opt/homebrew/bin/mitmdump",
            "/usr/local/bin/mitmdump",
            os.path.join(home, ".local", "bin", "mitmdump"),
            os.path.join(home, ".pyenv", "shims", "mitmdump"),
            os.path.join(home, "miniconda3", "bin", "mitmdump"),
            os.path.join(home, "anaconda3", "bin", "mitmdump"),
            "/usr/bin/mitmdump",
        ]
    for p in candidates:
        if p and os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return None


def _is_usable_lan_ipv4(ip):
    if not ip or "." not in ip:
        return False
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    try:
        nums = [int(x) for x in parts]
    except ValueError:
        return False
    if any(n < 0 or n > 255 for n in nums):
        return False
    a, b = nums[0], nums[1]
    if a in (0, 127):
        return False
    # Reject link-local (169.254.x.x) and VPN/Clash TUN fake-IP range (198.18.0.0/15)
    if a == 169 and b == 254:
        return False
    if a == 198 and b in (18, 19):
        return False
    return True


def _is_rfc1918(ip):
    if not _is_usable_lan_ipv4(ip):
        return False
    a, b = (int(x) for x in ip.split(".")[:2])
    return a == 192 and b == 168 or a == 10 or (a == 172 and 16 <= b <= 31)


def get_lan_ip():
    """Return physical LAN IPv4 address (skipping VPN/TUN 198.18.x.x fake interfaces)."""
    sys_name = platform.system()
    # 1. macOS: prefer real Wi-Fi / Ethernet interface via `ipconfig getifaddr`
    if sys_name == "Darwin":
        for iface in ("en0", "en1", "en2", "en3", "bridge0"):
            res = _run_cmd(["/usr/sbin/ipconfig", "getifaddr", iface], timeout=2)
            cand = (res.get("stdout") or "").strip()
            if _is_rfc1918(cand):
                return cand
        # Fallback: parse `ifconfig` for non-utun RFC1918 IPv4
        res = _run_cmd(["/sbin/ifconfig"], timeout=2)
        if res.get("ok"):
            cur_iface = ""
            for ln in (res.get("stdout") or "").splitlines():
                if ln and not ln[0].isspace() and ":" in ln:
                    cur_iface = ln.split(":", 1)[0]
                elif "inet " in ln and not cur_iface.startswith(("utun", "lo", "awdl", "llw", "gif", "stf")):
                    m = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+)", ln)
                    if m and _is_rfc1918(m.group(1)):
                        return m.group(1)

    # 2. UDP route socket (works fast on Win/Linux when no TUN intercepts)
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            if _is_usable_lan_ipv4(ip):
                return ip
        finally:
            s.close()
    except OSError:
        pass

    # 3. Hostname / getaddrinfo fallback preferring RFC1918 LAN addresses
    try:
        infos = socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)
        cands = [info[4][0] for info in infos if info and info[4]]
        for ip in cands:
            if _is_rfc1918(ip):
                return ip
        for ip in cands:
            if _is_usable_lan_ipv4(ip):
                return ip
    except OSError:
        pass
    return "127.0.0.1"


def _host_matches_patterns(host, patterns):
    h = (host or "").lower()
    for pat in patterns or ():
        p = str(pat or "").strip().lower().lstrip("*.")
        if not p:
            continue
        if h == p or h.endswith("." + p) or p in h:
            return True
    return False


def _decompress_brotli(body_bytes):
    """Decompress Brotli (`Content-Encoding: br`) with zero extra deps on macOS + cross-platform fallbacks."""
    for mod_name in ("brotli", "brotlicffi"):
        try:
            mod = __import__(mod_name)
            return mod.decompress(body_bytes)
        except Exception:
            pass
    if platform.system() == "Darwin":
        try:
            import ctypes

            lib = ctypes.CDLL("/usr/lib/libcompression.dylib")
            lib.compression_decode_buffer.argtypes = [
                ctypes.c_void_p,
                ctypes.c_size_t,
                ctypes.c_void_p,
                ctypes.c_size_t,
                ctypes.c_void_p,
                ctypes.c_int,
            ]
            lib.compression_decode_buffer.restype = ctypes.c_size_t
            cap = max(len(body_bytes) * 6, 4096)
            for _ in range(6):
                dst = ctypes.create_string_buffer(cap)
                n = lib.compression_decode_buffer(dst, cap, body_bytes, len(body_bytes), None, 0xB02)
                if n == 0:
                    break
                if n < cap:
                    return dst.raw[:n]
                cap = min(cap * 4, 32 * 1024 * 1024)
        except Exception:
            pass
    br_cli = shutil.which("brotli")
    if br_cli:
        try:
            proc = subprocess.run(
                [br_cli, "-d", "-c"],
                input=body_bytes,
                capture_output=True,
                timeout=3,
                **win_subprocess_kwargs(hide_window=True),
            )
            if proc.returncode == 0 and proc.stdout:
                return proc.stdout
        except Exception:
            pass
    return body_bytes


def _decompress_zstd(body_bytes):
    try:
        import zstandard  # type: ignore

        return zstandard.ZstdDecompressor().decompress(body_bytes, max_output_size=16 * 1024 * 1024)
    except Exception:
        pass
    zstd_cli = shutil.which("zstd")
    if zstd_cli:
        try:
            proc = subprocess.run(
                [zstd_cli, "-d", "-c"],
                input=body_bytes,
                capture_output=True,
                timeout=3,
                **win_subprocess_kwargs(hide_window=True),
            )
            if proc.returncode == 0 and proc.stdout:
                return proc.stdout
        except Exception:
            pass
    return body_bytes


def _decode_http_body(body_bytes, content_encoding=""):
    if not body_bytes:
        return b""
    enc = (content_encoding or "").lower()
    try:
        if "gzip" in enc:
            return gzip.decompress(body_bytes)
        if "deflate" in enc:
            try:
                return zlib.decompress(body_bytes)
            except zlib.error:
                return zlib.decompress(body_bytes, -zlib.MAX_WBITS)
        if "br" in enc:
            return _decompress_brotli(body_bytes)
        if "zstd" in enc:
            return _decompress_zstd(body_bytes)
    except Exception:
        pass
    return body_bytes


def format_body_preview(body_bytes, content_type="", max_chars=24000):
    """Format raw HTTP body bytes as pretty JSON, schemaless Protobuf, UTF-8 text, or hex dump preview."""
    if not body_bytes:
        return ""
    ct = (content_type or "").lower()
    if any(t in ct for t in ("protobuf", "grpc", "x-proto")):
        if _muproxy_utils is not None:
            ok_pb, pb_txt = _muproxy_utils.decode_protobuf_raw(body_bytes)
            if ok_pb:
                return f"[Protobuf 自动解码 · {len(body_bytes)} bytes]\n{pb_txt[:max_chars]}"
    # Check binary media types early
    if any(t in ct for t in ("image/", "audio/", "video/", "font/", "application/zip")):
        return _hex_preview(body_bytes, max_bytes=512)
    if "application/octet-stream" in ct:
        if _muproxy_utils is not None:
            ok_pb, pb_txt = _muproxy_utils.decode_protobuf_raw(body_bytes)
            if ok_pb:
                return (
                    f"[自动识别为 Protobuf 二进制 · {len(body_bytes)} bytes]\n{pb_txt[:max_chars // 2]}\n\n"
                    f"{_hex_preview(body_bytes, max_bytes=256)}"
                )
        return _hex_preview(body_bytes, max_bytes=512)
    try:
        text = body_bytes.decode("utf-8")
    except UnicodeDecodeError:
        # Check if mostly printable latin-1 vs true binary (try Protobuf wire decode before raw hex!)
        printable = sum(1 for b in body_bytes[:512] if 9 <= b <= 13 or 32 <= b <= 126)
        if body_bytes[:512] and printable / len(body_bytes[:512]) < 0.72:
            if _muproxy_utils is not None:
                ok_pb, pb_txt = _muproxy_utils.decode_protobuf_raw(body_bytes)
                if ok_pb:
                    return (
                        f"[自动识别为 Protobuf 二进制 · {len(body_bytes)} bytes]\n{pb_txt[:max_chars // 2]}\n\n"
                        f"{_hex_preview(body_bytes, max_bytes=256)}"
                    )
            return _hex_preview(body_bytes, max_bytes=512)
        text = body_bytes.decode("utf-8", errors="replace")

    stripped = text.strip()
    if stripped and (stripped.startswith("{") or stripped.startswith("[") or "json" in ct):
        try:
            parsed = json.loads(stripped)
            pretty = json.dumps(parsed, ensure_ascii=False, indent=2)
            return pretty[:max_chars] + ("\n... (已截断)" if len(pretty) > max_chars else "")
        except Exception:
            pass
    return text[:max_chars] + ("\n... (已截断)" if len(text) > max_chars else "")


def _hex_preview(data, max_bytes=512):
    chunk = data[:max_bytes]
    lines = [f"[Binary payload · {len(data)} bytes · showing first {len(chunk)} bytes]"]
    for off in range(0, len(chunk), 16):
        part = chunk[off : off + 16]
        hex_part = " ".join(f"{b:02x}" for b in part).ljust(47)
        asc_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in part)
        lines.append(f"{off:06x}  {hex_part}  |{asc_part}|")
    return "\n".join(lines)


def parse_raw_http_file(path):
    """Parse a saved raw HTTP message (.http or .resp.http) into (first_line, headers_dict, body_bytes)."""
    if not path or not os.path.isfile(path):
        return "", {}, b""
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except OSError:
        return "", {}, b""
    sep_idx = raw.find(b"\r\n\r\n")
    sep_len = 4
    if sep_idx < 0:
        sep_idx = raw.find(b"\n\n")
        sep_len = 2
    if sep_idx < 0:
        head_raw, body = raw, b""
    else:
        head_raw, body = raw[:sep_idx], raw[sep_idx + sep_len :]
    head_lines = head_raw.decode("utf-8", errors="replace").splitlines()
    first_line = head_lines[0].strip() if head_lines else ""
    headers = {}
    for ln in head_lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            headers[k.strip()] = v.strip()
    return first_line, headers, body


def build_curl_command(flow_rec, req_body_text=""):
    """Build a clean, reproducible multi-line cURL command from a captured flow record."""
    method = str(flow_rec.get("method") or "GET").upper()
    if method == "CONNECT":
        host = flow_rec.get("host") or ""
        return f"# HTTPS 隧道连接 ({host}) — 安装 mitmproxy 证书后可解密完整 HTTPS 请求与响应"
    scheme = flow_rec.get("scheme") or "http"
    host = flow_rec.get("host") or ""
    full_path = flow_rec.get("full_path") or flow_rec.get("path") or "/"
    url = flow_rec.get("url") or f"{scheme}://{host}{full_path}"
    lines = [f"curl -X {method} {shlex.quote(url)}"]
    headers = flow_rec.get("request_headers") or {}
    skip = {"host", "content-length", "proxy-connection"}
    for k, v in headers.items():
        if str(k).lower() in skip:
            continue
        lines.append(f"-H {shlex.quote(f'{k}: {v}')}")
    if req_body_text and method not in ("GET", "HEAD"):
        lines.append(f"--data-raw {shlex.quote(req_body_text[:4000])}")
    return " \\\n  ".join(lines)


def set_android_http_proxy(serial, host, port):
    """Configure Android global HTTP proxy via `adb shell settings` (with automatic `adb reverse` firewall bypass)."""
    adb = shutil.which("adb")
    if not adb:
        return {"ok": False, "error": "未找到 adb 命令，请先安装 Android Platform Tools。"}
    p = int(port)
    adb_base = [adb] + (["-s", serial] if serial else [])
    rev_res = _run_cmd(adb_base + ["reverse", f"tcp:{p}", f"tcp:{p}"], timeout=6)
    via_reverse = False
    val = f"{host}:{p}"
    if host and host not in ("127.0.0.1", "localhost"):
        probe = _run_cmd(
            adb_base + ["shell", f"(echo > /dev/tcp/{host}/{p}) >/dev/null 2>&1 && echo LAN_OK || echo LAN_BLOCKED"],
            timeout=5,
        )
        if "LAN_OK" not in (probe.get("stdout") or "") and rev_res.get("ok"):
            val = f"127.0.0.1:{p}"
            via_reverse = True
    cmd = adb_base + ["shell", "settings", "put", "global", "http_proxy", val]
    res = _run_cmd(cmd, timeout=8)
    if res["ok"]:
        return {"ok": True, "proxy": val, "via_adb_reverse": via_reverse}
    return {"ok": False, "error": res.get("stderr") or res.get("stdout") or "adb 设置代理失败"}


def clear_android_http_proxy(serial):
    """Clear Android global HTTP proxy via `adb shell settings` and clean up reverse tunnels."""
    adb = shutil.which("adb")
    if not adb:
        return {"ok": False, "error": "未找到 adb 命令。"}
    adb_base = [adb] + (["-s", serial] if serial else [])
    _run_cmd(adb_base + ["reverse", "--remove-all"], timeout=5)
    res = _run_cmd(adb_base + ["shell", "settings", "put", "global", "http_proxy", ":0"], timeout=8)
    if res["ok"]:
        return {"ok": True}
    return {"ok": False, "error": res.get("stderr") or res.get("stdout") or "adb 清除代理失败"}


def _asn1_read_tlv(buf, idx):
    """Minimal pure-Python DER TLV reader used to extract X.509 raw Subject for OpenSSL subject_hash_old."""
    tag = buf[idx]
    idx += 1
    first = buf[idx]
    idx += 1
    if first & 0x80:
        nlen = first & 0x7F
        length = int.from_bytes(buf[idx : idx + nlen], "big")
        idx += nlen
    else:
        length = first
    return tag, idx, length, idx + length


def compute_x509_subject_hash_old(pem_path):
    """Compute Android CA filename hash (`<8-hex>.0`, OpenSSL `-subject_hash_old`) with pure-Python fallback."""
    if not pem_path or not os.path.isfile(pem_path):
        return ""
    openssl_bin = shutil.which("openssl")
    if openssl_bin:
        res = _run_cmd([openssl_bin, "x509", "-inform", "PEM", "-subject_hash_old", "-in", pem_path, "-noout"], timeout=5)
        h = (res.get("stdout") or "").strip().splitlines()
        if res["ok"] and h and len(h[0].strip()) == 8:
            return h[0].strip().lower()
    # Pure-Python DER X.509 Subject MD5 fallback (works on Windows even without openssl.exe)
    try:
        import base64

        with open(pem_path, "r", encoding="utf-8", errors="replace") as fh:
            b64_lines = [ln.strip() for ln in fh if ln.strip() and not ln.startswith("-----")]
        der = base64.b64decode("".join(b64_lines))
        # Certificate ::= SEQUENCE { tbsCertificate SEQUENCE { [0] version OPTIONAL, serial, sig, issuer, validity, subject, ... } }
        _, c_val, _, _ = _asn1_read_tlv(der, 0)
        _, tbs_val, _, tbs_end = _asn1_read_tlv(der, c_val)
        pos = tbs_val
        tag, _, _, next_pos = _asn1_read_tlv(der, pos)
        if tag == 0xA0:  # Explicit [0] version present
            pos = next_pos
        for _ in range(4):  # Skip serialNumber, signature, issuer, validity -> lands on subject!
            _, _, _, pos = _asn1_read_tlv(der, pos)
        if pos < tbs_end:
            _, _, _, subj_end = _asn1_read_tlv(der, pos)
            raw_subj = der[pos:subj_end]
            digest = hashlib.md5(raw_subj).digest()
            val = int.from_bytes(digest[:4], "little")
            return f"{val:08x}"
    except Exception:
        pass
    return ""


def ensure_muproxy_ca_cert():
    """Ensure `~/.muscrcpy_ca/muproxy-ca.crt` exists on disk, bootstrapping via `muproxy-core` if needed."""
    ca_dir = os.path.join(os.path.expanduser("~"), ".muscrcpy_ca")
    ca_cert = os.path.join(ca_dir, "muproxy-ca.crt")
    if os.path.isfile(ca_cert):
        return ca_cert
    mp = ensure_muproxy_core_built()
    if mp:
        tmp_cap = tempfile.mkdtemp(prefix="muproxy_ca_init_")
        try:
            proc = subprocess.Popen(
                [mp, "--host", "127.0.0.1", "--port", "0", "--control-port", "0", "--ca-dir", ca_dir, "--capture-dir", tmp_cap],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                **win_subprocess_kwargs(hide_window=True),
            )
            try:
                _ = proc.stdout.readline() if proc.stdout else ""
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=2)
                except Exception:
                    proc.kill()
        except Exception:
            pass
        finally:
            shutil.rmtree(tmp_cap, ignore_errors=True)
    return ca_cert if os.path.isfile(ca_cert) else ""


def install_android_system_ca(serial, ca_cert_path=None):
    """One-click install MuProxy Root CA onto Android AND move/mount into System Trusted CA Store (`cacerts`).

    - On Rooted Android (Android 7–15, Magisk / KernelSU / APatch):
      Installs `<hash>.0` into user store `/data/misc/user/0/cacerts-added/`, persistent Magisk module
      store (if present), `/system/etc/security/cacerts/`, AND Android 14+ `/apex/com.android.conscrypt/cacerts/`
      (automatically creating a tmpfs bind-mount + Zygote namespace injection if APEX cacerts is read-only!).
    - On Non-Rooted Android:
      Pushes `/sdcard/Download/MuProxy-Root-CA.crt` and launches Android's native Certificate Installer UI.
    """
    adb = shutil.which("adb")
    if not adb:
        return {"ok": False, "error": "未找到 adb 命令，请先安装 Android Platform Tools。"}
    ca_pem = ca_cert_path if (ca_cert_path and os.path.isfile(ca_cert_path)) else ensure_muproxy_ca_cert()
    if not ca_pem or not os.path.isfile(ca_pem):
        return {"ok": False, "error": "未找到 MuProxy Root CA 证书文件，请先启动一次抓包生成根证书。"}
    subj_hash = compute_x509_subject_hash_old(ca_pem)
    if not subj_hash:
        return {"ok": False, "error": "计算证书 OpenSSL subject_hash_old 失败。"}

    cert_name = f"{subj_hash}.0"
    adb_base = [adb] + (["-s", serial] if serial else [])

    # Check if root (`su`) is granted on device
    su_probe = _run_cmd(adb_base + ["shell", "su -c id"], timeout=8)
    has_root = su_probe["ok"] and "uid=0" in (su_probe.get("stdout") or "")

    if has_root:
        remote_tmp = f"/data/local/tmp/{cert_name}"
        push_res = _run_cmd(adb_base + ["push", ca_pem, remote_tmp], timeout=10)
        if not push_res["ok"]:
            return {"ok": False, "error": f"推送证书失败: {push_res.get('stderr') or push_res.get('stdout')}"}

        script = (
            f"CERT={cert_name}; TMP={remote_tmp}; "
            # 1. User CA store
            "mkdir -p /data/misc/user/0/cacerts-added 2>/dev/null; "
            "cp $TMP /data/misc/user/0/cacerts-added/$CERT 2>/dev/null && chmod 644 /data/misc/user/0/cacerts-added/$CERT; "
            # 2. Persist into MoveCertificate / AlwaysTrustUserCerts Magisk/KSU module if present
            "for mod in /data/adb/modules/MoveCertificate /data/adb/modules/movecert /data/adb/modules/AlwaysTrustUserCerts; do "
            "  if [ -d \"$mod\" ]; then "
            "    mkdir -p \"$mod/system/etc/security/cacerts\" 2>/dev/null; "
            "    cp $TMP \"$mod/system/etc/security/cacerts/$CERT\" 2>/dev/null && chmod 644 \"$mod/system/etc/security/cacerts/$CERT\"; "
            "  fi; "
            "done; "
            # 3. Android 14+ APEX conscrypt cacerts (direct copy if tmpfs rw, else tmpfs bind-mount + Zygote nsenter)
            "if [ -d /apex/com.android.conscrypt/cacerts ]; then "
            "  if ! cp $TMP /apex/com.android.conscrypt/cacerts/$CERT 2>/dev/null; then "
            "    STAGE=/data/local/tmp/mu_apex_cacerts; rm -rf $STAGE; mkdir -p $STAGE; "
            "    mount -t tmpfs tmpfs $STAGE && cp -a /apex/com.android.conscrypt/cacerts/* $STAGE/ 2>/dev/null; "
            "    cp $TMP $STAGE/$CERT && chown -R root:root $STAGE && chmod 755 $STAGE && chmod 644 $STAGE/*; "
            "    chcon -R u:object_r:system_file:s0 $STAGE 2>/dev/null || true; "
            "    mount --bind $STAGE /apex/com.android.conscrypt/cacerts; "
            "    for zp in $(pidof zygote zygote64 2>/dev/null); do "
            "      nsenter --mount=/proc/$zp/ns/mnt -- /bin/mount --bind $STAGE /apex/com.android.conscrypt/cacerts 2>/dev/null || true; "
            "    done; "
            "  fi; "
            "  for adir in /apex/com.android.conscrypt*/cacerts; do "
            "    if [ -d \"$adir\" ]; then "
            "      cp $TMP \"$adir/$CERT\" 2>/dev/null && chmod 644 \"$adir/$CERT\" && chcon u:object_r:system_file:s0 \"$adir/$CERT\" 2>/dev/null || true; "
            "    fi; "
            "  done; "
            "fi; "
            # 4. Legacy /system/etc/security/cacerts (Android 7-13)
            "if [ -d /system/etc/security/cacerts ] && [ ! -f /system/etc/security/cacerts/$CERT ]; then "
            "  cp $TMP /system/etc/security/cacerts/$CERT 2>/dev/null || ("
            "    if [ ! -d /apex/com.android.conscrypt/cacerts ]; then "
            "      S2=/data/local/tmp/mu_sys_cacerts; rm -rf $S2; mkdir -p $S2; "
            "      mount -t tmpfs tmpfs $S2 && cp -a /system/etc/security/cacerts/* $S2/ 2>/dev/null; "
            "      cp $TMP $S2/$CERT && chmod 644 $S2/* && chcon -R u:object_r:system_file:s0 $S2 2>/dev/null; "
            "      mount --bind $S2 /system/etc/security/cacerts 2>/dev/null || true; "
            "    fi"
            "  ); "
            "  chmod 644 /system/etc/security/cacerts/$CERT 2>/dev/null || true; "
            "fi; "
            "rm -f $TMP; "
            "ls -1 /apex/com.android.conscrypt/cacerts/$CERT /system/etc/security/cacerts/$CERT /data/misc/user/0/cacerts-added/$CERT 2>/dev/null"
        )
        ins = _run_cmd(adb_base + ["shell", f"su -c {shlex.quote(script)}"], timeout=18)
        found = [ln.strip() for ln in (ins.get("stdout") or "").splitlines() if cert_name in ln]
        system_trusted = any(("/apex/" in p or "/system/etc/security/cacerts/" in p) for p in found)
        if found:
            return {
                "ok": True,
                "mode": "root_system_trusted" if system_trusted else "root_user_store",
                "system_trusted": system_trusted,
                "cert_hash": cert_name,
                "installed_paths": found,
                "message": (
                    f"已一键将 MuProxy 根证书 ({cert_name}) 装入 Android 系统级受信任目录！"
                    if system_trusted
                    else f"已装入用户证书目录 ({cert_name})，请重启目标 App 生效。"
                ),
            }
        return {"ok": False, "error": f"Root 写入系统证书目录未成功: {ins.get('stderr') or ins.get('stdout')}"}

    # Non-root fallback: push to /sdcard/Download & pop up Android System Credential Installer UI
    dl_path = "/sdcard/Download/MuProxy-Root-CA.crt"
    push_res = _run_cmd(adb_base + ["push", ca_pem, dl_path], timeout=10)
    if not push_res["ok"]:
        return {"ok": False, "error": f"推送证书到手机 Download 目录失败: {push_res.get('stderr') or push_res.get('stdout')}"}
    _run_cmd(
        adb_base
        + [
            "shell",
            "am",
            "start",
            "-a",
            "android.credentials.INSTALL",
            "-t",
            "application/x-x509-ca-cert",
            "-d",
            f"file://{dl_path}",
            "--es",
            "name",
            "MuProxy Root CA",
        ],
        timeout=8,
    )
    return {
        "ok": True,
        "mode": "user_installer_prompt",
        "system_trusted": False,
        "cert_hash": cert_name,
        "installed_paths": [dl_path],
        "message": "该设备未开启 Root (su)，已推送证书到 Download 并弹出系统安装界面，请在手机屏幕点击确认安装（若需系统级信任请在 Magisk 启用 MoveCertificate 或授予 adb shell Root 权限）。",
    }


def get_android_frontmost_package(serial):
    """Detect the currently visible foreground app package on an Android device over ADB."""
    adb = shutil.which("adb")
    if not adb:
        return ""
    adb_base = [adb] + (["-s", serial] if serial else [])
    res = _run_cmd(adb_base + ["shell", "dumpsys activity activities | grep -E 'mResumedActivity|topResumedActivity|ResumedActivity' | head -n 5"], timeout=6)
    ignore = {"com.android.systemui", "com.miui.home", "com.android.launcher", "com.android.launcher3", "com.google.android.apps.nexuslauncher"}
    for m in re.findall(r"([a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z0-9_]+)+)/", res.get("stdout") or ""):
        if m not in ignore:
            return m
    res2 = _run_cmd(adb_base + ["shell", "dumpsys window | grep -E 'mCurrentFocus|mFocusedApp' | head -n 4"], timeout=6)
    for m in re.findall(r"([a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z0-9_]+)+)/", res2.get("stdout") or ""):
        if m not in ignore:
            return m
    return ""


def clear_android_app_cache(serial, package_name=None, full_reset=False, relaunch=True):
    """Clear HTTP/DNS/WebView/OkHttp disk caches (or full app data) of an Android app and optionally cold-relaunch it."""
    adb = shutil.which("adb")
    if not adb:
        return {"ok": False, "error": "未找到 adb 命令。"}
    adb_base = [adb] + (["-s", serial] if serial else [])
    pkg = (package_name or "").strip() or get_android_frontmost_package(serial)
    if not pkg or not re.match(r"^[a-zA-Z][a-zA-Z0-9_.]*$", pkg):
        return {"ok": False, "error": "未检测到前台第三方 App，请先在手机打开目标 App 或手动输入包名。"}

    if full_reset:
        clr = _run_cmd(adb_base + ["shell", "pm", "clear", pkg], timeout=12)
        if not clr["ok"] or "Success" not in (clr.get("stdout") or ""):
            return {"ok": False, "package": pkg, "error": f"重置 App 数据失败: {clr.get('stderr') or clr.get('stdout')}"}
        method = "pm_clear_full"
    else:
        # Safe cache-only clear (preserves user login tokens while wiping network/DNS/QUIC/SSL session caches!)
        _run_cmd(adb_base + ["shell", "am", "force-stop", pkg], timeout=6)
        c1 = _run_cmd(adb_base + ["shell", "pm", "clear", "--cache-only", pkg], timeout=8)
        method = "pm_clear_cache_only" if (c1["ok"] and "Success" in (c1.get("stdout") or "")) else "force_stop_cache"
        su_chk = _run_cmd(adb_base + ["shell", "su -c id"], timeout=5)
        if su_chk["ok"] and "uid=0" in (su_chk.get("stdout") or ""):
            rm_cmd = (
                f"rm -rf /data/data/{pkg}/cache/* /data/data/{pkg}/code_cache/* "
                f"/data/data/{pkg}/app_webview/Default/Cache/* /data/data/{pkg}/app_webview/Default/HTTP* "
                f"/data/user_de/0/{pkg}/cache/* /sdcard/Android/data/{pkg}/cache/* 2>/dev/null || true"
            )
            _run_cmd(adb_base + ["shell", f"su -c {shlex.quote(rm_cmd)}"], timeout=10)
            method = "root_deep_cache_clear"
        else:
            _run_cmd(adb_base + ["shell", f"rm -rf /sdcard/Android/data/{pkg}/cache/* 2>/dev/null || true"], timeout=6)

    if relaunch:
        _run_cmd(adb_base + ["shell", "monkey", "-p", pkg, "-c", "android.intent.category.LAUNCHER", "1"], timeout=8)

    return {
        "ok": True,
        "package": pkg,
        "method": method,
        "full_reset": bool(full_reset),
        "relaunched": bool(relaunch),
        "message": (
            f"已重置 {pkg} 全部数据并冷启动"
            if full_reset
            else f"已清除 {pkg} 缓存（保留登录态，清空网络/QUIC/WebView 缓存）" + ("并重新冷启动" if relaunch else "")
        ),
    }


def _dir_usage_stats(root_paths):
    total_bytes = 0
    total_files = 0
    total_dirs = 0
    for root in root_paths:
        if not root or not os.path.isdir(root):
            continue
        for entry in os.listdir(root):
            if entry == ".DS_Store":
                continue
            full = os.path.join(root, entry)
            if os.path.isdir(full):
                total_dirs += 1
                for dp, _, fns in os.walk(full):
                    for fn in fns:
                        if fn == ".DS_Store":
                            continue
                        try:
                            total_bytes += os.path.getsize(os.path.join(dp, fn))
                            total_files += 1
                        except OSError:
                            pass
            elif os.path.isfile(full):
                try:
                    total_bytes += os.path.getsize(full)
                    total_files += 1
                except OSError:
                    pass
    return {"bytes": total_bytes, "files": total_files, "dirs": total_dirs}


def inspect_local_muscrcpy_cache():
    """Return real-time disk usage breakdown for local traffic captures and AI temporary sessions."""
    home = os.path.expanduser("~")
    cap_root = os.path.join(home, ".muscrcpy_captures")
    sess_roots = [
        os.path.join(home, ".muscrcpy_sessions"),
        os.path.join(home, ".muscrcpy_re_sessions"),
    ]
    cap_st = _dir_usage_stats([cap_root])
    sess_st = _dir_usage_stats(sess_roots)
    return {
        "ok": True,
        "captures_path": cap_root,
        "captures": cap_st,
        "sessions_path": sess_roots[0],
        "sessions": sess_st,
        "total_bytes": cap_st["bytes"] + sess_st["bytes"],
        "total_files": cap_st["files"] + sess_st["files"],
    }


def delete_flow_disk_artifacts(flow_rec):
    """Physically delete raw .http / .resp.http / .ws.jsonl packet files for a single flow record."""
    if not isinstance(flow_rec, dict):
        return 0
    removed_bytes = 0
    cands = set()
    for key in ("raw_http_path", "raw_resp_path", "ws_frames_path"):
        p = str(flow_rec.get(key) or "").strip()
        if p:
            cands.add(p)
            if p.endswith(".req.http"):
                base = p[:-9]
                cands.update([base + ".resp.http", base + ".ws.jsonl"])
            elif p.endswith(".http") and not p.endswith(".resp.http"):
                base = p[:-5]
                cands.update([base + ".resp.http", base + ".ws.jsonl"])
    for fp in cands:
        if os.path.isfile(fp):
            try:
                removed_bytes += os.path.getsize(fp)
            except OSError:
                pass
            try:
                os.remove(fp)
            except OSError:
                pass
    return removed_bytes


def _wipe_capture_dir_payloads(cap_dir):
    """Delete all flow packet files and logs inside a single capture directory while keeping capture_config.json."""
    freed = 0
    removed_files = 0
    if not cap_dir or not os.path.isdir(cap_dir):
        return 0, 0
    flows_sub = os.path.join(cap_dir, "flows")
    if os.path.isdir(flows_sub):
        for dp, _, fns in os.walk(flows_sub):
            for fn in fns:
                fp = os.path.join(dp, fn)
                try:
                    freed += os.path.getsize(fp)
                    removed_files += 1
                except OSError:
                    pass
        shutil.rmtree(flows_sub, ignore_errors=True)
        os.makedirs(flows_sub, exist_ok=True)
    for fn in os.listdir(cap_dir):
        if fn == "capture_config.json":
            continue
        fp = os.path.join(cap_dir, fn)
        if os.path.isfile(fp) and (
            fn in ("flows.jsonl", "muproxy.log", "mitmdump.log", ".DS_Store")
            or fn.endswith((".http", ".jsonl", ".log"))
        ):
            try:
                freed += os.path.getsize(fp)
                removed_files += 1
            except OSError:
                pass
            try:
                if fn in ("muproxy.log", "mitmdump.log"):
                    with open(fp, "wb"):
                        pass
                else:
                    os.remove(fp)
            except OSError:
                pass
    return freed, removed_files


def clear_local_muscrcpy_cache(keep_active_dir=None, target="all", mitm_mgr=None):
    """Purge capture logs (`~/.muscrcpy_captures`) and/or temporary AI session files (`~/.muscrcpy_sessions`) with zero residue."""
    if keep_active_dir is None and mitm_mgr is not None and hasattr(mitm_mgr, "is_running") and mitm_mgr.is_running():
        keep_active_dir = (mitm_mgr.status() or {}).get("capture_dir") or ""
    keep_norm = os.path.abspath(keep_active_dir) if keep_active_dir else ""
    freed_bytes = 0
    removed_dirs = 0
    removed_files = 0
    home = os.path.expanduser("~")

    roots = []
    if target in ("all", "captures"):
        roots.append(os.path.join(home, ".muscrcpy_captures"))
    if target in ("all", "sessions"):
        roots.extend([
            os.path.join(home, ".muscrcpy_sessions"),
            os.path.join(home, ".muscrcpy_re_sessions"),
        ])

    if target in ("all", "captures") and mitm_mgr is not None and hasattr(mitm_mgr, "clear_flows"):
        try:
            r_cf = mitm_mgr.clear_flows(purge_history=False)
            freed_bytes += int(r_cf.get("freed_bytes") or 0)
            removed_files += int(r_cf.get("removed_files") or 0)
        except Exception:
            pass

    for root in roots:
        if not os.path.isdir(root):
            continue
        for entry in os.listdir(root):
            full = os.path.abspath(os.path.join(root, entry))
            if keep_norm and full == keep_norm:
                fb, rf = _wipe_capture_dir_payloads(full)
                freed_bytes += fb
                removed_files += rf
                continue
            if os.path.isdir(full):
                for dp, _, fns in os.walk(full):
                    for fn in fns:
                        try:
                            freed_bytes += os.path.getsize(os.path.join(dp, fn))
                            removed_files += 1
                        except OSError:
                            pass
                shutil.rmtree(full, ignore_errors=True)
                removed_dirs += 1
            elif os.path.isfile(full):
                try:
                    freed_bytes += os.path.getsize(full)
                    removed_files += 1
                    os.remove(full)
                except OSError:
                    pass
    return {
        "ok": True,
        "target": target,
        "removed_dirs": removed_dirs,
        "removed_files": removed_files,
        "freed_bytes": freed_bytes,
        "freed_mb": round(freed_bytes / (1024.0 * 1024.0), 2),
    }


class _ThreadingProxyTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


class FallbackHttpProxyServer:
    """Zero-dependency pure-Python HTTP proxy + HTTPS CONNECT tunnel recorder.

    Used automatically when `mitmdump` is not installed so traffic logging works
    out of the box on macOS / Windows / Linux (full HTTP body + HTTPS domain/tunnel logs).
    """

    def __init__(self, capture_dir, port=8080, host="0.0.0.0"):
        self.capture_dir = os.path.abspath(capture_dir)
        self.port = int(port)
        self.host = host
        self._lock = threading.Lock()
        self._counter = 0
        self._server = None
        self._thread = None

    def _load_config(self):
        cfg_path = os.path.join(self.capture_dir, "capture_config.json")
        if not os.path.isfile(cfg_path):
            return {"paused": False, "include_hosts": [], "exclude_hosts": list(DEFAULT_EXCLUDED_HOSTS), "path_contains": ""}
        try:
            with open(cfg_path, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return {"paused": False, "include_hosts": [], "exclude_hosts": list(DEFAULT_EXCLUDED_HOSTS), "path_contains": ""}

    def _record_flow(self, *, scheme, method, host, full_path, status_code, status_reason,
                     req_headers, req_body, resp_headers, resp_body, duration_ms):
        cfg = self._load_config()
        if cfg.get("paused"):
            return
        excludes = cfg.get("exclude_hosts")
        if excludes is None:
            excludes = list(DEFAULT_EXCLUDED_HOSTS)
        if _host_matches_patterns(host, excludes):
            return
        includes = cfg.get("include_hosts") or []
        if includes and not _host_matches_patterns(host, includes):
            return
        path_filter = str(cfg.get("path_contains") or "").strip()
        if path_filter and path_filter not in full_path:
            return
        methods = [str(m).upper() for m in (cfg.get("methods") or []) if str(m).strip()]
        if methods and method.upper() not in methods:
            return

        with self._lock:
            self._counter += 1
            flow_id = f"flow-{self._counter:06d}"
            flows_dir = os.path.join(self.capture_dir, "flows")
            os.makedirs(flows_dir, exist_ok=True)
            raw_http_path = os.path.join(flows_dir, f"{flow_id}.http")
            raw_resp_path = os.path.join(flows_dir, f"{flow_id}.resp.http")

            cap_limit = 512 * 1024
            req_lines = [f"{method} {full_path} HTTP/1.1", f"Host: {host}"]
            for k, v in (req_headers or {}).items():
                if k.lower() != "host":
                    req_lines.append(f"{k}: {v}")
            req_dec = _decode_http_body(req_body or b"", (req_headers or {}).get("Content-Encoding", ""))
            raw_req_bytes = ("\r\n".join(req_lines) + "\r\n\r\n").encode("utf-8", errors="replace") + req_dec[:cap_limit]
            with open(raw_http_path, "wb") as hf:
                hf.write(raw_req_bytes)

            resp_ct = ""
            resp_enc = ""
            for k, v in (resp_headers or {}).items():
                kl = k.lower()
                if kl == "content-type" and not resp_ct:
                    resp_ct = v.split(";", 1)[0].strip()
                elif kl == "content-encoding" and not resp_enc:
                    resp_enc = v
            resp_dec = _decode_http_body(resp_body or b"", resp_enc)
            if status_code is not None:
                resp_lines = [f"HTTP/1.1 {status_code} {status_reason or ''}".strip()]
                for k, v in (resp_headers or {}).items():
                    resp_lines.append(f"{k}: {v}")
                raw_resp_out = ("\r\n".join(resp_lines) + "\r\n\r\n").encode("utf-8", errors="replace") + resp_dec[:cap_limit]
                with open(raw_resp_path, "wb") as rf:
                    rf.write(raw_resp_out)
            else:
                raw_resp_path = ""

            now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
            url = f"{scheme}://{host}{full_path}" if method != "CONNECT" else f"https://{host}"
            record = {
                "flow_id": flow_id,
                "captured_at": now_iso,
                "epoch": time.time(),
                "correlation_id": cfg.get("correlation_id") or "",
                "scheme": scheme,
                "url": url,
                "method": method,
                "host": host,
                "path": full_path.split("?", 1)[0],
                "full_path": full_path,
                "status_code": status_code,
                "status_reason": status_reason or "",
                "content_type": resp_ct,
                "duration_ms": duration_ms,
                "request_headers": req_headers or {},
                "response_headers": resp_headers or {},
                "request_size": len(req_body or b""),
                "request_sha256": hashlib.sha256(raw_req_bytes).hexdigest(),
                "response_size": len(resp_body or b""),
                "response_sha256": hashlib.sha256(resp_body or b"").hexdigest(),
                "raw_http_path": raw_http_path,
                "raw_resp_path": raw_resp_path,
            }
            index_path = os.path.join(self.capture_dir, "flows.jsonl")
            with open(index_path, "a", encoding="utf-8") as jf:
                jf.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n")

    def start(self):
        parent_proxy = self

        class _Handler(socketserver.StreamRequestHandler):
            def handle(self):
                self.connection.settimeout(12.0)
                try:
                    req_line_b = self.rfile.readline(65536)
                except OSError:
                    return
                if not req_line_b:
                    return
                req_line = req_line_b.decode("iso-8859-1", errors="replace").strip()
                parts = req_line.split()
                if len(parts) < 2:
                    return
                method, target = parts[0].upper(), parts[1]

                headers = {}
                while True:
                    ln = self.rfile.readline(65536)
                    if not ln or ln in (b"\r\n", b"\n"):
                        break
                    decoded = ln.decode("iso-8859-1", errors="replace").strip()
                    if ":" in decoded:
                        k, v = decoded.split(":", 1)
                        headers[k.strip()] = v.strip()

                t0 = time.time()
                if method == "CONNECT":
                    self._handle_connect(target, headers, t0)
                else:
                    self._handle_http(method, target, headers, t0)

            def _handle_connect(self, target, headers, t0):
                if ":" in target:
                    host, p_str = target.rsplit(":", 1)
                    try:
                        port = int(p_str)
                    except ValueError:
                        port = 443
                else:
                    host, port = target, 443
                try:
                    remote = socket.create_connection((host, port), timeout=10.0)
                except OSError as exc:
                    self.wfile.write(f"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n".encode("ascii"))
                    parent_proxy._record_flow(
                        scheme="https", method="CONNECT", host=host, full_path=f":{port}",
                        status_code=502, status_reason=str(exc)[:60],
                        req_headers=headers, req_body=b"", resp_headers={}, resp_body=b"",
                        duration_ms=int((time.time() - t0) * 1000),
                    )
                    return

                self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                self.wfile.flush()
                parent_proxy._record_flow(
                    scheme="https", method="CONNECT", host=host, full_path=f":{port}",
                    status_code=200, status_reason="Tunnel (Install mitmproxy to decrypt HTTPS)",
                    req_headers=headers, req_body=b"", resp_headers={}, resp_body=b"",
                    duration_ms=int((time.time() - t0) * 1000),
                )
                sockets = [self.connection, remote]
                try:
                    self.connection.settimeout(None)
                    remote.settimeout(None)
                    while True:
                        rlist, _, elist = select.select(sockets, [], sockets, 30.0)
                        if elist or not rlist:
                            break
                        for sock in rlist:
                            data = sock.recv(16384)
                            if not data:
                                return
                            other = remote if sock is self.connection else self.connection
                            other.sendall(data)
                except OSError:
                    pass
                finally:
                    try:
                        remote.close()
                    except OSError:
                        pass

            def _handle_http(self, method, target, headers, t0):
                content_len = 0
                for k, v in headers.items():
                    if k.lower() == "content-length":
                        try:
                            content_len = max(0, int(v))
                        except ValueError:
                            content_len = 0
                req_body = self.rfile.read(min(content_len, 4 * 1024 * 1024)) if content_len > 0 else b""

                parsed = urllib.parse.urlsplit(target)
                host_hdr = headers.get("Host") or headers.get("host") or parsed.netloc
                host = parsed.hostname or (host_hdr.split(":")[0] if host_hdr else "")
                port = parsed.port or (int(host_hdr.split(":")[1]) if (host_hdr and ":" in host_hdr and host_hdr.split(":")[1].isdigit()) else 80)
                full_path = parsed.path or "/"
                if parsed.query:
                    full_path += "?" + parsed.query
                if not host:
                    self.wfile.write(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                    return

                fwd_headers = {k: v for k, v in headers.items() if k.lower() not in ("proxy-connection", "connection")}
                fwd_headers["Connection"] = "close"
                conn = http.client.HTTPConnection(host, port, timeout=15.0)
                try:
                    conn.request(method, full_path, body=req_body if req_body else None, headers=fwd_headers)
                    resp = conn.getresponse()
                    resp_body = resp.read()
                    resp_headers = {k: v for k, v in resp.getheaders()}
                    status_code = resp.status
                    status_reason = resp.reason
                except Exception as exc:
                    self.wfile.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                    parent_proxy._record_flow(
                        scheme="http", method=method, host=host, full_path=full_path,
                        status_code=502, status_reason=str(exc)[:60],
                        req_headers=headers, req_body=req_body, resp_headers={}, resp_body=b"",
                        duration_ms=int((time.time() - t0) * 1000),
                    )
                    return
                finally:
                    try:
                        conn.close()
                    except Exception:
                        pass

                host_display = host if port == 80 else f"{host}:{port}"
                parent_proxy._record_flow(
                    scheme="http", method=method, host=host_display, full_path=full_path,
                    status_code=status_code, status_reason=status_reason,
                    req_headers=headers, req_body=req_body,
                    resp_headers=resp_headers, resp_body=resp_body,
                    duration_ms=int((time.time() - t0) * 1000),
                )

                out_lines = [f"HTTP/1.1 {status_code} {status_reason}"]
                for k, v in resp_headers.items():
                    if k.lower() in ("transfer-encoding", "connection", "keep-alive"):
                        continue
                    out_lines.append(f"{k}: {v}")
                out_lines.append(f"Content-Length: {len(resp_body)}")
                out_lines.append("Connection: close")
                try:
                    self.wfile.write(("\r\n".join(out_lines) + "\r\n\r\n").encode("iso-8859-1", errors="replace") + resp_body)
                    self.wfile.flush()
                except OSError:
                    pass

        self._server = _ThreadingProxyTCPServer((self.host, self.port), _Handler)
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, name="muscrcpy-fallback-proxy", daemon=True)
        self._thread.start()
        return self.port

    def is_running(self):
        return self._server is not None and self._thread is not None and self._thread.is_alive()

    def stop(self):
        srv = self._server
        self._server = None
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


class _LanTcpBridge:
    """Binds the external LAN proxy port in the parent app process and forwards streams to localhost muproxy-core.

    This ensures OS firewalls (especially macOS Application Firewall) manage a single user-visible
    `MuScrcpy` app identity rather than silently dropping LAN packets to a hidden child CLI binary.
    """

    def __init__(self, listen_port, target_host="127.0.0.1", target_port=0):
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("0.0.0.0", int(listen_port)))
        self._sock.listen(128)
        self.port = int(self._sock.getsockname()[1])
        self._target_host = target_host
        self._target_port = int(target_port)
        self._stop = threading.Event()
        self._thread = None

    def set_target_port(self, port):
        self._target_port = int(port)

    def start(self):
        self._thread = threading.Thread(target=self._accept_loop, name="muproxy-lan-bridge", daemon=True)
        self._thread.start()

    def _accept_loop(self):
        self._sock.settimeout(0.5)
        while not self._stop.is_set():
            try:
                client, _addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._forward, args=(client,), daemon=True).start()

    def _forward(self, client):
        upstream = None
        try:
            client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            upstream = socket.create_connection((self._target_host, self._target_port), timeout=5.0)
            upstream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            client.setblocking(False)
            upstream.setblocking(False)
            sockets = [client, upstream]
            while sockets and not self._stop.is_set():
                rlist, _, elist = select.select(sockets, [], sockets, 15.0)
                if elist or not rlist:
                    break
                for s in rlist:
                    other = upstream if s is client else client
                    try:
                        data = s.recv(65536)
                    except BlockingIOError:
                        continue
                    except OSError:
                        return
                    if not data:
                        try:
                            other.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass
                        if s in sockets:
                            sockets.remove(s)
                        if not sockets:
                            return
                        continue
                    try:
                        other.setblocking(True)
                        other.sendall(data)
                        other.setblocking(False)
                    except OSError:
                        return
        except OSError:
            pass
        finally:
            try:
                client.close()
            except OSError:
                pass
            if upstream is not None:
                try:
                    upstream.close()
                except OSError:
                    pass

    def stop(self):
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread = None


class MitmCaptureManager:
    """Manages MuScrcpy's self-developed Go `muproxy-core` HTTPS MITM engine (with mitmdump & pure-Python fallback)."""

    def __init__(self):
        self._proc = None
        self._bridge = None
        self._fallback = None
        self._engine = ""
        self._capture_dir = None
        self._port = 8080
        self._ctrl_port = 0
        self._ca_info = {}
        self._rewrite_rules = []
        self._breakpoint_rules = []
        atexit.register(self.stop)

    def is_running(self):
        if self._proc and self._proc.poll() is None:
            return True
        if self._fallback and self._fallback.is_running():
            return True
        return False

    def status(self):
        running = self.is_running()
        return {
            "running": running,
            "engine": self._engine if running else "",
            "https_decrypt": (self._engine in ("muproxy_go", "mitmdump")) if running else False,
            "muproxy_available": bool(find_muproxy_core()),
            "mitmdump_available": bool(find_mitmdump()),
            "port": self._port,
            "control_port": self._ctrl_port if running else 0,
            "lan_ip": get_lan_ip(),
            "capture_dir": self._capture_dir or "",
            "ca_info": dict(self._ca_info) if running else {},
            "rewrite_count": sum(1 for r in self._rewrite_rules if r.get("enabled", True)),
            "breakpoint_count": sum(1 for r in self._breakpoint_rules if r.get("enabled", True)),
        }

    def get_ca_info(self, port=None):
        if self.is_running() and self._ca_info:
            return dict(self._ca_info)
        lan = get_lan_ip()
        p = int(port or self._port or 8080)
        return {
            "portal_url": f"http://{lan}:{p}/cert",
            "ios_profile_url": f"http://{lan}:{p}/muproxy.mobileconfig",
            "android_cert_url": f"http://{lan}:{p}/muproxy-ca.crt",
            "ca_cert": os.path.join(os.path.expanduser("~"), ".muscrcpy_ca", "muproxy-ca.crt"),
            "fingerprint": "",
        }

    def _ctrl_request(self, path, method="GET", payload=None, timeout=12.0):
        if not self._ctrl_port or self._engine != "muproxy_go":
            return {"ok": False, "error": "MuProxy 控制接口未运行（请先启动自研抓包内核）"}
        url = f"http://127.0.0.1:{self._ctrl_port}{path}"
        return _http_json(url, method=method, payload=payload, timeout=timeout)

    def get_rewrite_rules(self):
        return [dict(r) for r in self._rewrite_rules]

    def set_rewrite_rules(self, rules):
        self._rewrite_rules = [dict(r) for r in (rules or [])]
        if self.is_running() and self._engine == "muproxy_go":
            r = self._ctrl_request("/api/rules/rewrite", method="POST", payload={"rules": self._rewrite_rules})
            if r.get("ok") and isinstance(r.get("json"), dict):
                self._rewrite_rules = r["json"].get("rules") or self._rewrite_rules
        return {"ok": True, "rules": self.get_rewrite_rules()}

    def get_breakpoint_rules(self):
        return [dict(r) for r in self._breakpoint_rules]

    def set_breakpoint_rules(self, rules):
        self._breakpoint_rules = [dict(r) for r in (rules or [])]
        if self.is_running() and self._engine == "muproxy_go":
            r = self._ctrl_request("/api/rules/breakpoint", method="POST", payload={"rules": self._breakpoint_rules})
            if r.get("ok") and isinstance(r.get("json"), dict):
                self._breakpoint_rules = r["json"].get("rules") or self._breakpoint_rules
        return {"ok": True, "rules": self.get_breakpoint_rules()}

    def list_pending_breakpoints(self):
        if not self.is_running() or self._engine != "muproxy_go":
            return []
        r = self._ctrl_request("/api/breakpoints/pending", method="GET", timeout=2.5)
        if r.get("ok") and isinstance(r.get("json"), dict):
            return r["json"].get("pending") or []
        return []

    def resolve_breakpoint(self, bp_id, action="continue", headers=None, body=None, status_code=0):
        payload = {"id": bp_id, "action": action}
        if headers is not None:
            payload["headers"] = headers
        if body is not None:
            payload["body"] = body
        if status_code:
            payload["status_code"] = int(status_code)
        r = self._ctrl_request("/api/breakpoints/resolve", method="POST", payload=payload, timeout=5.0)
        return r.get("json") if (r.get("ok") and isinstance(r.get("json"), dict)) else {"ok": False, "error": r.get("error", "resolve failed")}

    def replay_request(self, method, url, headers=None, body=""):
        """Replay / resend an edited HTTP/HTTPS request via `muproxy-core` (or stdlib fallback)."""
        method = str(method or "GET").upper()
        headers = dict(headers or {})
        if self.is_running() and self._engine == "muproxy_go":
            r = self._ctrl_request(
                "/api/replay",
                method="POST",
                payload={"method": method, "url": url, "headers": headers, "body": body or ""},
                timeout=20.0,
            )
            if r.get("ok") and isinstance(r.get("json"), dict):
                return r["json"]
            return {"ok": False, "error": r.get("error") or (r.get("json") or {}).get("error") or "Replay failed"}

        # Direct stdlib replay fallback (works even before starting proxy)
        t0 = time.time()
        try:
            import ssl

            clean_hdrs = {k: v for k, v in headers.items() if k.lower() not in ("host", "content-length")}
            data = (body or "").encode("utf-8") if body and method not in ("GET", "HEAD") else None
            req = urllib.request.Request(url, data=data, headers=clean_hdrs, method=method)
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            try:
                with urllib.request.urlopen(req, timeout=15, context=ctx) as resp:
                    raw = resp.read()
                    status = resp.status
                    rh = dict(resp.headers.items())
            except urllib.error.HTTPError as exc:
                raw = exc.read()
                status = exc.code
                rh = dict(exc.headers.items()) if exc.headers else {}
            dec = _decode_http_body(raw, rh.get("Content-Encoding") or rh.get("content-encoding") or "")
            dur = int((time.time() - t0) * 1000)
            return {
                "ok": True,
                "flow": {
                    "method": method,
                    "url": url,
                    "status_code": status,
                    "duration_ms": dur,
                    "response_headers": rh,
                    "replayed": True,
                },
                "response_body": dec.decode("utf-8", errors="replace"),
            }
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def _write_config(self, capture_dir, config):
        os.makedirs(capture_dir, exist_ok=True)
        cfg_path = os.path.join(capture_dir, "capture_config.json")
        tmp = cfg_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(config, f, ensure_ascii=False, indent=2)
        os.replace(tmp, cfg_path)
        return cfg_path

    def start(self, capture_dir, port=8080, include_hosts=None, exclude_hosts=None,
              path_contains="", methods=None, correlation_id="",
              allow_fallback=False, prefer_fallback=False, prefer_engine=None):
        muproxy_bin = None if (prefer_fallback or prefer_engine == "mitmdump") else ensure_muproxy_core_built()
        mitmdump = None if (prefer_fallback or muproxy_bin) else find_mitmdump()
        if not muproxy_bin and not mitmdump and not allow_fallback and not prefer_fallback:
            return {"ok": False, "error": "Neither muproxy-core nor mitmdump found"}

        capture_dir = os.path.abspath(capture_dir)
        cfg = {
            "paused": False,
            "include_hosts": list(include_hosts or []),
            "exclude_hosts": list(DEFAULT_EXCLUDED_HOSTS if exclude_hosts is None else exclude_hosts),
            "path_contains": path_contains or "",
            "methods": list(methods or []),
            "correlation_id": correlation_id or "",
        }
        self._write_config(capture_dir, cfg)

        if self.is_running() and self._capture_dir == capture_dir and self._port == int(port):
            return {
                "ok": True,
                "running": True,
                "reused": True,
                "engine": self._engine,
                "https_decrypt": self._engine in ("muproxy_go", "mitmdump"),
                "pid": self._proc.pid if self._proc else os.getpid(),
                "port": self._port,
                "control_port": self._ctrl_port,
                "lan_ip": get_lan_ip(),
                "capture_dir": capture_dir,
                "ca_info": dict(self._ca_info),
                "filter": cfg,
            }

        self.stop()
        lan_ip = get_lan_ip()

        # 1. Preferred: Self-developed zero-dependency Go `muproxy-core` HTTPS MITM engine!
        if muproxy_bin:
            log_path = os.path.join(capture_dir, "muproxy.log")
            bridge = None
            stderr_fh = None
            try:
                # Bind external LAN port in parent process so OS firewall tracks MuScrcpy once,
                # while muproxy-core runs safely on 127.0.0.1 loopback.
                bridge = _LanTcpBridge(listen_port=int(port))
                pub_port = bridge.port
                pub_addr = f"{lan_ip}:{pub_port}"
                cmd = [
                    muproxy_bin,
                    "--host",
                    "127.0.0.1",
                    "--port",
                    "0",
                    "--public-addr",
                    pub_addr,
                    "--control-port",
                    "0",
                    "--capture-dir",
                    capture_dir,
                ]
                stderr_fh = open(log_path, "wb")
                proc = subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=stderr_fh,
                    **win_subprocess_kwargs(hide_window=True),
                )
                stderr_fh.close()
                stderr_fh = None
                ready_line = ""
                if proc.stdout is not None:
                    ready_line = proc.stdout.readline().decode("utf-8", errors="replace").strip()
                    try:
                        proc.stdout.close()
                    except Exception:
                        pass
                if ready_line.startswith("{") and proc.poll() is None:
                    ready = json.loads(ready_line)
                    if ready.get("ok"):
                        inner_port = int(ready.get("proxy_port") or 0)
                        bridge.set_target_port(inner_port)
                        bridge.start()
                        self._proc = proc
                        self._bridge = bridge
                        self._capture_dir = capture_dir
                        self._port = pub_port
                        self._ctrl_port = int(ready.get("control_port") or 0)
                        self._engine = "muproxy_go"
                        self._ca_info = {
                            "ca_cert": ready.get("ca_cert") or "",
                            "fingerprint": ready.get("fingerprint") or "",
                            "portal_url": f"http://{pub_addr}/cert",
                            "ios_profile_url": f"http://{pub_addr}/muproxy.mobileconfig",
                            "android_cert_url": f"http://{pub_addr}/muproxy-ca.crt",
                        }
                        if self._rewrite_rules:
                            self.set_rewrite_rules(self._rewrite_rules)
                        if self._breakpoint_rules:
                            self.set_breakpoint_rules(self._breakpoint_rules)
                        return {
                            "ok": True,
                            "running": True,
                            "engine": "muproxy_go",
                            "https_decrypt": True,
                            "pid": proc.pid,
                            "port": self._port,
                            "control_port": self._ctrl_port,
                            "lan_ip": lan_ip,
                            "capture_dir": capture_dir,
                            "ca_info": dict(self._ca_info),
                            "filter": cfg,
                            "iphone_setup_hint": f"Point iPhone Wi-Fi proxy to {pub_addr} and scan QR or open http://{pub_addr}/cert to install MuProxy Root CA.",
                        }
                err_msg = ""
                try:
                    with open(log_path, "r", encoding="utf-8", errors="replace") as lf:
                        err_msg = lf.read(400).strip()
                except OSError:
                    pass
                bridge.stop()
                try:
                    proc.terminate()
                except Exception:
                    pass
                if not allow_fallback:
                    return {"ok": False, "error": f"muproxy-core 启动失败: {err_msg or 'unknown error'}"}
            except OSError as exc:
                if bridge is not None:
                    bridge.stop()
                if stderr_fh is not None:
                    try:
                        stderr_fh.close()
                    except Exception:
                        pass
                if "address already in use" in str(exc).lower() or "only one usage" in str(exc).lower() or getattr(exc, "errno", None) in (48, 98, 10048):
                    return {"ok": False, "error": f"端口 {port} 已被占用，请更换其他端口后重试。"}
                if not allow_fallback:
                    return {"ok": False, "error": f"Failed starting muproxy-core: {exc}"}
            except Exception as exc:
                if bridge is not None:
                    bridge.stop()
                if stderr_fh is not None:
                    try:
                        stderr_fh.close()
                    except Exception:
                        pass
                if not allow_fallback:
                    return {"ok": False, "error": f"Failed starting muproxy-core: {exc}"}

        if mitmdump:
            addon_path = _resolve_mitm_addon_path()
            env = os.environ.copy()
            env["IOS_RE_CAPTURE_DIR"] = capture_dir
            cmd = [
                mitmdump,
                "-q",
                "-p",
                str(port),
                "-s",
                addon_path,
                "--set",
                f"ios_re_capture_dir={capture_dir}",
            ]
            log_path = os.path.join(capture_dir, "mitmdump.log")
            stderr_fh = None
            try:
                stderr_fh = open(log_path, "wb")
                self._proc = subprocess.Popen(
                    cmd,
                    stdout=subprocess.DEVNULL,
                    stderr=stderr_fh,
                    env=env,
                    **win_subprocess_kwargs(hide_window=True),
                )
                stderr_fh.close()
                stderr_fh = None
                self._capture_dir = capture_dir
                self._port = int(port)
                self._engine = "mitmdump"
            except OSError as exc:
                if stderr_fh is not None:
                    try:
                        stderr_fh.close()
                    except Exception:
                        pass
                self._proc = None
                if not allow_fallback:
                    return {"ok": False, "error": f"Failed starting mitmdump: {exc}"}
            else:
                time.sleep(0.5)
                if self._proc.poll() is not None:
                    err = ""
                    try:
                        with open(log_path, "r", encoding="utf-8", errors="replace") as lf:
                            err = lf.read(400).strip()
                    except OSError:
                        pass
                    self._proc = None
                    self._engine = ""
                    if not allow_fallback:
                        return {"ok": False, "error": f"mitmdump exited early: {err[:300]}"}
                else:
                    return {
                        "ok": True,
                        "running": True,
                        "engine": "mitmdump",
                        "https_decrypt": True,
                        "pid": self._proc.pid,
                        "port": self._port,
                        "lan_ip": lan_ip,
                        "capture_dir": capture_dir,
                        "filter": cfg,
                        "iphone_setup_hint": f"Point iPhone Wi-Fi HTTP proxy to {lan_ip}:{self._port} and enable mitmproxy CA in Certificate Trust Settings.",
                    }

        # Built-in pure-Python fallback HTTP + HTTPS CONNECT proxy
        try:
            fb = FallbackHttpProxyServer(capture_dir=capture_dir, port=int(port))
            bound_port = fb.start()
            self._fallback = fb
            self._capture_dir = capture_dir
            self._port = bound_port
            self._engine = "builtin_http"
            return {
                "ok": True,
                "running": True,
                "engine": "builtin_http",
                "https_decrypt": False,
                "pid": os.getpid(),
                "port": bound_port,
                "lan_ip": lan_ip,
                "capture_dir": capture_dir,
                "filter": cfg,
                "iphone_setup_hint": f"Point phone Wi-Fi HTTP proxy to {lan_ip}:{bound_port} (HTTP plaintext + HTTPS domain logs).",
            }
        except OSError as exc:
            return {"ok": False, "error": f"端口 {port} 启动代理失败（可能已被占用）: {exc}"}

    def update_filter(self, capture_dir=None, **updates):
        target_dir = os.path.abspath(capture_dir) if capture_dir else self._capture_dir
        if not target_dir:
            return {"ok": False, "error": "No active capture_dir"}
        cfg_path = os.path.join(target_dir, "capture_config.json")
        cfg = {}
        if os.path.isfile(cfg_path):
            with open(cfg_path, "r", encoding="utf-8") as f:
                cfg = json.load(f)
        for k, v in updates.items():
            if v is not None:
                cfg[k] = v
        self._write_config(target_dir, cfg)
        if self.is_running() and self._engine == "muproxy_go":
            self._ctrl_request("/api/filter", method="POST", payload=cfg, timeout=3.0)
        return {"ok": True, "capture_dir": target_dir, "filter": cfg}

    def clear_flows(self, capture_dir=None, purge_history=True):
        """Clear captured flows AND physically delete all raw packet/log files on disk so zero logs are retained."""
        target_dir = os.path.abspath(capture_dir) if capture_dir else (os.path.abspath(self._capture_dir) if self._capture_dir else "")
        freed_bytes = 0
        removed_files = 0
        removed_dirs = 0

        if self.is_running() and self._engine == "muproxy_go":
            self._ctrl_request("/api/flows/clear", method="POST", payload={}, timeout=4.0)

        if target_dir and os.path.isdir(target_dir):
            fb, rf = _wipe_capture_dir_payloads(target_dir)
            freed_bytes += fb
            removed_files += rf

        if purge_history:
            cap_root = os.path.abspath(os.path.join(os.path.expanduser("~"), ".muscrcpy_captures"))
            should_purge_root = (not target_dir) or (
                os.path.isdir(cap_root) and os.path.commonpath([target_dir, cap_root]) == cap_root
            )
            if should_purge_root and os.path.isdir(cap_root):
                for entry in os.listdir(cap_root):
                    full = os.path.abspath(os.path.join(cap_root, entry))
                    if target_dir and full == target_dir:
                        if not self.is_running():
                            shutil.rmtree(full, ignore_errors=True)
                            removed_dirs += 1
                        continue
                    if os.path.isdir(full):
                        for dp, _, fns in os.walk(full):
                            for fn in fns:
                                try:
                                    freed_bytes += os.path.getsize(os.path.join(dp, fn))
                                    removed_files += 1
                                except OSError:
                                    pass
                        shutil.rmtree(full, ignore_errors=True)
                        removed_dirs += 1
                    elif os.path.isfile(full):
                        try:
                            freed_bytes += os.path.getsize(full)
                            os.remove(full)
                        except OSError:
                            pass

        return {
            "ok": True,
            "capture_dir": target_dir,
            "freed_bytes": freed_bytes,
            "removed_files": removed_files,
            "removed_dirs": removed_dirs,
        }

    def delete_flows(self, flow_records, capture_dir=None):
        """Delete specific flow records AND their raw packet/WS files on disk, rewriting flows.jsonl cleanly."""
        target_dir = os.path.abspath(capture_dir) if capture_dir else (os.path.abspath(self._capture_dir) if self._capture_dir else "")
        records = list(flow_records or [])
        freed = 0
        dead_ids = set()
        dead_paths = set()
        for r in records:
            if not isinstance(r, dict):
                continue
            freed += delete_flow_disk_artifacts(r)
            for k in ("flow_id", "id"):
                if r.get(k):
                    dead_ids.add(str(r[k]))
            if r.get("raw_http_path"):
                dead_paths.add(str(r["raw_http_path"]))

        if target_dir and os.path.isdir(target_dir):
            index_path = os.path.join(target_dir, "flows.jsonl")
            if os.path.isfile(index_path):
                kept_lines = []
                try:
                    with open(index_path, "r", encoding="utf-8", errors="replace") as fh:
                        for ln in fh:
                            s = ln.strip()
                            if not s:
                                continue
                            try:
                                obj = json.loads(s)
                            except json.JSONDecodeError:
                                continue
                            fid = str(obj.get("flow_id") or obj.get("id") or "")
                            rp = str(obj.get("raw_http_path") or "")
                            if (fid and fid in dead_ids) or (rp and rp in dead_paths):
                                freed += delete_flow_disk_artifacts(obj)
                                continue
                            kept_lines.append(s)
                    if kept_lines:
                        tmp_idx = f"{index_path}.tmp.{os.getpid()}"
                        with open(tmp_idx, "w", encoding="utf-8") as fh:
                            fh.write("\n".join(kept_lines) + "\n")
                        os.replace(tmp_idx, index_path)
                    else:
                        os.remove(index_path)
                except OSError:
                    pass
        return {"ok": True, "deleted_count": len(records), "freed_bytes": freed}

    def read_ws_frames(self, flow_rec, limit=300):
        """Read and decode dissected RFC 6455 WebSocket frames for a WS/WSS flow."""
        flow_rec = flow_rec if isinstance(flow_rec, dict) else {}
        ws_path = flow_rec.get("ws_frames_path") or ""
        if not ws_path and flow_rec.get("raw_http_path"):
            base = flow_rec["raw_http_path"]
            if base.endswith(".http"):
                cand = base[:-5] + ".ws.jsonl"
                if os.path.isfile(cand):
                    ws_path = cand
        if not ws_path or not os.path.isfile(ws_path):
            return []
        import base64

        frames = []
        try:
            with open(ws_path, "r", encoding="utf-8", errors="replace") as fh:
                for ln in fh:
                    s = ln.strip()
                    if not s:
                        continue
                    try:
                        fr = json.loads(s)
                    except json.JSONDecodeError:
                        continue
                    raw_b = b""
                    b64 = fr.get("payload_b64") or ""
                    if b64:
                        try:
                            raw_b = base64.b64decode(b64)
                        except Exception:
                            raw_b = b""
                    op = int(fr.get("opcode") or 1)
                    ct_hint = "application/json" if (op == 1 and raw_b[:1] in (b"{", b"[")) else (
                        "application/octet-stream" if op == 2 else "text/plain"
                    )
                    fr["decoded_body"] = format_body_preview(raw_b, ct_hint, max_chars=8000) if raw_b else (fr.get("preview") or "(empty)")
                    frames.append(fr)
                    if limit and len(frames) >= int(limit):
                        break
        except OSError:
            return []
        return frames

    def read_flow_detail(self, flow_rec):
        """Load parsed request & response headers, formatted body previews, WS frames, and cURL for a flow record."""
        flow_rec = flow_rec if isinstance(flow_rec, dict) else {}
        req_first, req_hdrs_file, req_body_bytes = parse_raw_http_file(flow_rec.get("raw_http_path"))
        resp_first, resp_hdrs_file, resp_body_bytes = parse_raw_http_file(flow_rec.get("raw_resp_path"))
        req_headers = flow_rec.get("request_headers") or req_hdrs_file
        resp_headers = flow_rec.get("response_headers") or resp_hdrs_file
        req_ct = ""
        req_enc = ""
        for k, v in req_headers.items():
            kl = k.lower()
            if kl == "content-type":
                req_ct = v
            elif kl == "content-encoding":
                req_enc = v
        resp_ct = flow_rec.get("content_type") or ""
        resp_enc = ""
        for k, v in resp_headers.items():
            kl = k.lower()
            if kl == "content-type" and not resp_ct:
                resp_ct = v
            elif kl == "content-encoding":
                resp_enc = v
        if req_enc:
            req_body_bytes = _decode_http_body(req_body_bytes, req_enc)
        if resp_enc:
            resp_body_bytes = _decode_http_body(resp_body_bytes, resp_enc)
        req_body_preview = format_body_preview(req_body_bytes, req_ct)
        resp_body_preview = format_body_preview(resp_body_bytes, resp_ct)
        req_body_raw_str = req_body_bytes.decode("utf-8", errors="replace") if req_body_bytes else ""
        ws_frames = self.read_ws_frames(flow_rec) if str(flow_rec.get("method") or "").upper() == "WS" else []
        return {
            "request_line": req_first,
            "request_headers": req_headers,
            "request_body": req_body_preview,
            "request_body_raw": req_body_raw_str,
            "response_line": resp_first,
            "response_headers": resp_headers,
            "response_body": resp_body_preview,
            "ws_frames": ws_frames,
            "curl": build_curl_command(flow_rec, req_body_raw_str),
        }

    def list_flows(self, capture_dir=None, since_epoch=None, correlation_id=None, limit=30):
        target_dir = os.path.abspath(capture_dir) if capture_dir else self._capture_dir
        if not target_dir:
            return {"ok": False, "error": "No capture_dir specified or active", "flows": []}
        index_path = os.path.join(target_dir, "flows.jsonl")
        if not os.path.isfile(index_path):
            return {"ok": True, "capture_dir": target_dir, "count": 0, "flows": []}

        flows = []
        with open(index_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if since_epoch is not None and float(item.get("epoch", 0)) < float(since_epoch):
                    continue
                if correlation_id and item.get("correlation_id") != correlation_id:
                    continue
                flows.append(item)

        sliced = flows[-int(limit) :] if limit else flows
        return {"ok": True, "capture_dir": target_dir, "count": len(sliced), "total_matched": len(flows), "flows": sliced}

    def stop(self):
        if self._bridge is not None:
            try:
                self._bridge.stop()
            except Exception:
                pass
            self._bridge = None
        if self._proc and self._proc.poll() is None:
            try:
                self._proc.terminate()
                self._proc.wait(timeout=2.0)
            except Exception:
                try:
                    self._proc.kill()
                except Exception:
                    pass
        self._proc = None
        if self._fallback is not None:
            try:
                self._fallback.stop()
            except Exception:
                pass
            self._fallback = None
        self._engine = ""
        self._ctrl_port = 0
        self._ca_info = {}
        return {"ok": True, "running": False}
