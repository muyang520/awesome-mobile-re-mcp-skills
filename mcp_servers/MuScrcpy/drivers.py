#!/usr/bin/env python3
"""USB Tunneling, Pluggable iOS UI Drivers (Frida / Witchan / ZXTouch / WDA),
macOS Vision OCR, and Bounded mitmproxy Controller for `ios-re-mcp`.

100% Python 3 standard library (no third-party pip dependencies required).
Supports Roothide (arm64e iPhone 13 Pro), Rootless, and Rootful jailbreaks.
"""
import atexit
import base64
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

PACKAGE_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(PACKAGE_DIR))
if PACKAGE_DIR not in sys.path:
    sys.path.insert(0, PACKAGE_DIR)

try:
    import usbmux as _usbmux  # noqa: E402
except Exception:
    _usbmux = None
FRIDA_UI_AGENT_PATH = os.path.join(PACKAGE_DIR, "frida_ui_agent.js")
MITM_ADDON_PATH = os.path.join(PACKAGE_DIR, "mitm_capture_addon.py")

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


def _run_cmd(cmd, timeout=10, input_text=None):
    try:
        extra_env = _clean_frozen_linux_env()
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


class MitmCaptureManager:
    """Manages a scoped `mitmdump` background capture process and live filter config."""

    def __init__(self):
        self._proc = None
        self._capture_dir = None
        self._port = 8080
        atexit.register(self.stop)

    def _write_config(self, capture_dir, config):
        os.makedirs(capture_dir, exist_ok=True)
        cfg_path = os.path.join(capture_dir, "capture_config.json")
        tmp = cfg_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(config, f, ensure_ascii=False, indent=2)
        os.replace(tmp, cfg_path)
        return cfg_path

    def start(self, capture_dir, port=8080, include_hosts=None, exclude_hosts=None, path_contains="", methods=None, correlation_id=""):
        mitmdump = shutil.which("mitmdump")
        if not mitmdump:
            return {"ok": False, "error": "mitmdump not found in PATH"}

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

        if self._proc and self._proc.poll() is None and self._capture_dir == capture_dir and self._port == int(port):
            return {
                "ok": True,
                "running": True,
                "reused": True,
                "pid": self._proc.pid,
                "port": self._port,
                "capture_dir": capture_dir,
                "filter": cfg,
            }

        self.stop()
        env = os.environ.copy()
        env["IOS_RE_CAPTURE_DIR"] = capture_dir
        cmd = [
            mitmdump,
            "-q",
            "-p",
            str(port),
            "-s",
            MITM_ADDON_PATH,
            "--set",
            f"ios_re_capture_dir={capture_dir}",
        ]
        try:
            self._proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=env, **win_subprocess_kwargs(hide_window=True))
            self._capture_dir = capture_dir
            self._port = int(port)
        except OSError as exc:
            return {"ok": False, "error": f"Failed starting mitmdump: {exc}"}

        time.sleep(0.5)
        if self._proc.poll() is not None:
            err = self._proc.stderr.read().decode("utf-8", errors="replace") if self._proc.stderr else ""
            return {"ok": False, "error": f"mitmdump exited early: {err[:300]}"}

        return {
            "ok": True,
            "running": True,
            "pid": self._proc.pid,
            "port": self._port,
            "capture_dir": capture_dir,
            "filter": cfg,
            "iphone_setup_hint": f"Point iPhone Wi-Fi HTTP proxy to <Mac_LAN_IP>:{port} and enable mitmproxy CA in Certificate Trust Settings.",
        }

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
        return {"ok": True, "capture_dir": target_dir, "filter": cfg}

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
        return {"ok": True, "running": False}
