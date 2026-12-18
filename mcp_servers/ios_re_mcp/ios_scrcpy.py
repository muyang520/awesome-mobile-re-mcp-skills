#!/usr/bin/env python3
"""One-command cross-platform launcher for 60 FPS `ios-scrcpy` + `ios-re-agent`.

Pure Python 3 standard library.
- macOS (`--engine auto` / `macapp`): builds & runs native `IosScrcpy.app` (AVSampleBufferDisplayLayer Wi-Fi/USB H.264 60 FPS + CoreMediaIO).
- Windows & Linux (`--engine auto` / `native`, also optional on macOS): builds & runs native C11 + SDL2 + FFmpeg `ios-scrcpy` (`ios_scrcpy_native/`).
- Automatically discovers USB `iproxy` OR saved Wi-Fi profile (`~/.ios_re_wifi.json`).

Usage:
  python3 mcp_servers/ios_re_mcp/ios_scrcpy.py
  python3 mcp_servers/ios_re_mcp/ios_scrcpy.py --wifi
  python3 mcp_servers/ios_re_mcp/ios_scrcpy.py --engine native --wifi
  python3 mcp_servers/ios_re_mcp/ios_scrcpy.py --check --json
"""
import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
import urllib.request

SCRIPT_DIR = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

from drivers import IproxyManager, _NO_PROXY_OPENER, win_subprocess_kwargs  # noqa: E402
import fleet  # noqa: E402
import usbmux  # noqa: E402

SCRCPY_DIR = os.path.join(SCRIPT_DIR, "ios_scrcpy")
BUILD_SCRIPT = os.path.join(SCRCPY_DIR, "build.sh")
SRC_M = os.path.join(SCRCPY_DIR, "IosScrcpy.m")
SRC_PLIST = os.path.join(SCRCPY_DIR, "Info.plist")
_DEFAULT_APP_DIR = os.path.join(SCRCPY_DIR, "build", "IosScrcpy.app")
if getattr(sys, "frozen", False) and platform.system() == "Darwin":
    # Inside standalone `Mobile RE Scrcpy.app/Contents/MacOS/...`, helper lives at `Contents/Helpers/IosScrcpy.app`
    _helper_app = os.path.normpath(os.path.join(os.path.dirname(sys.executable), "..", "Helpers", "IosScrcpy.app"))
    APP_DIR = _helper_app if os.path.isdir(_helper_app) else _DEFAULT_APP_DIR
else:
    APP_DIR = _DEFAULT_APP_DIR
BIN_PATH = os.path.join(APP_DIR, "Contents", "MacOS", "IosScrcpy")

NATIVE_DIR = os.path.join(SCRIPT_DIR, "ios_scrcpy_native")
NATIVE_BUILD_DIR = os.path.join(NATIVE_DIR, "build")


def find_native_binary():
    is_win = platform.system() == "Windows"
    exe = "ios-scrcpy.exe" if is_win else "ios-scrcpy"
    for cand in (
        os.path.join(SCRIPT_DIR, "bundled_bin", exe),
        os.path.join(NATIVE_BUILD_DIR, exe),
        os.path.join(NATIVE_BUILD_DIR, "Release", exe),
    ):
        if os.path.isfile(cand):
            return cand
    return None


def needs_native_build(force=False):
    bin_p = find_native_binary()
    if getattr(sys, "frozen", False) and bin_p:
        return False
    if force or not bin_p:
        return True
    bin_mtime = os.path.getmtime(bin_p)
    watch = [os.path.join(NATIVE_DIR, "CMakeLists.txt")]
    src_dir = os.path.join(NATIVE_DIR, "src")
    if os.path.isdir(src_dir):
        for fn in os.listdir(src_dir):
            if fn.endswith((".c", ".h")):
                watch.append(os.path.join(src_dir, fn))
    for p in watch:
        if os.path.isfile(p) and os.path.getmtime(p) > bin_mtime:
            return True
    return False


def ensure_native_built(force=False, quiet=False):
    if not needs_native_build(force=force):
        return find_native_binary()
    cmake_exe = shutil.which("cmake")
    if not cmake_exe:
        raise RuntimeError(
            "cmake not found in PATH. See `mcp_servers/ios_re_mcp/ios_scrcpy_native/README.md` "
            "to install CMake + SDL2 + FFmpeg (or use `live_viewer.py --wifi --open`)."
        )
    if not quiet:
        print("Building cross-platform native ios-scrcpy (C11 + SDL2 + FFmpeg) ...", flush=True)
    cfg_cmd = [cmake_exe, "-S", NATIVE_DIR, "-B", NATIVE_BUILD_DIR, "-DCMAKE_BUILD_TYPE=Release"]
    vcpkg = os.environ.get("VCPKG_ROOT", "").strip()
    if vcpkg:
        tc = os.path.join(vcpkg, "scripts", "buildsystems", "vcpkg.cmake")
        if os.path.isfile(tc):
            cfg_cmd.append(f"-DCMAKE_TOOLCHAIN_FILE={tc}")
    p1 = subprocess.run(cfg_cmd, capture_output=True, text=True, check=False)
    if p1.returncode != 0:
        raise RuntimeError(f"CMake configure failed:\n{p1.stdout}\n{p1.stderr}")
    p2 = subprocess.run(
        [cmake_exe, "--build", NATIVE_BUILD_DIR, "--config", "Release"],
        capture_output=True,
        text=True,
        check=False,
    )
    if p2.returncode != 0:
        raise RuntimeError(f"CMake build failed:\n{p2.stdout}\n{p2.stderr}")
    bin_p = find_native_binary()
    if not bin_p:
        raise RuntimeError(f"Build finished but ios-scrcpy binary not found in {NATIVE_BUILD_DIR}")
    return bin_p


def build_native_args(
    agent_url,
    token=None,
    width=720,
    bitrate=4500000,
    fps=60,
    always_on_top=False,
    invert_scroll=False,
    max_height=820,
    title=None,
    pos_x=None,
    pos_y=None,
    sync_hub=None,
):
    args = [
        "--agent-url", agent_url,
        "--fps", str(int(fps)),
        "--width", str(int(width)),
        "--bitrate", str(int(bitrate)),
        "--max-height", str(int(max_height)),
    ]
    if token:
        args.extend(["--token", token])
    if title:
        args.extend(["--title", str(title)])
    if pos_x is not None:
        args.extend(["--pos-x", str(int(pos_x))])
    if pos_y is not None:
        args.extend(["--pos-y", str(int(pos_y))])
    if sync_hub:
        args.extend(["--sync-hub", str(sync_hub)])
    if always_on_top:
        args.append("--always-on-top")
    if invert_scroll:
        args.append("--invert-scroll")
    return args


def _clean_linux_ld_env(env, extra_lib_dir=None):
    """Avoid PyInstaller's _MEIPASS LD_LIBRARY_PATH leaking into external Linux binaries (scrcpy/adb/ios-scrcpy)."""
    if platform.system() != "Linux":
        return env
    if getattr(sys, "frozen", False):
        orig = env.get("LD_LIBRARY_PATH_ORIG")
        if orig is not None:
            env["LD_LIBRARY_PATH"] = orig
        else:
            cur = env.get("LD_LIBRARY_PATH", "")
            parts = [p for p in cur.split(":") if p and os.path.abspath(p) != os.path.abspath(SCRIPT_DIR)]
            if parts:
                env["LD_LIBRARY_PATH"] = ":".join(parts)
            else:
                env.pop("LD_LIBRARY_PATH", None)
    if extra_lib_dir and os.path.isdir(extra_lib_dir):
        has_so = any(".so" in fn for fn in os.listdir(extra_lib_dir))
        if has_so:
            cur = env.get("LD_LIBRARY_PATH", "")
            env["LD_LIBRARY_PATH"] = f"{extra_lib_dir}:{cur}" if cur else extra_lib_dir
    return env


def native_subprocess_env(native_exe=None):
    env = os.environ.copy()
    add_dirs = []
    ndir = None
    if native_exe:
        ndir = os.path.dirname(os.path.abspath(native_exe))
        if os.path.isdir(ndir):
            add_dirs.append(ndir)
    for sub in ("bundled_bin", "bundled_scrcpy"):
        p = os.path.join(SCRIPT_DIR, sub)
        if os.path.isdir(p) and p not in add_dirs:
            add_dirs.append(p)
    if add_dirs:
        env["PATH"] = os.pathsep.join(add_dirs) + os.pathsep + env.get("PATH", "")
    return _clean_linux_ld_env(env, extra_lib_dir=ndir)


def run_native_self_test(agent_url, token=None):
    bin_p = ensure_native_built(force=False, quiet=True)
    cmd = [bin_p, "--self-test", "--agent-url", agent_url]
    if token:
        cmd.extend(["--token", token])
    env = native_subprocess_env(bin_p)
    env.setdefault("SDL_VIDEODRIVER", "dummy")
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10, env=env, **win_subprocess_kwargs(hide_window=True))
    if proc.returncode != 0:
        return {"ok": False, "returncode": proc.returncode, "stdout": proc.stdout.strip(), "stderr": proc.stderr.strip()}
    try:
        data = json.loads(proc.stdout.strip())
        data["binary_path"] = bin_p
        return data
    except json.JSONDecodeError:
        return {"ok": False, "error": "invalid self-test json", "stdout": proc.stdout.strip()}


def probe_agent_health(url, timeout=1.5, token=None):
    try:
        headers = {"X-Auth-Token": token} if token else {}
        req = urllib.request.Request(url.rstrip("/") + "/health", headers=headers, method="GET")
        with _NO_PROXY_OPENER.open(req, timeout=timeout) as resp:
            if resp.status == 200:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
                if data.get("ok") and data.get("agent") in ("ios-re-agent", "mu_ios_agent"):
                    return data
    except Exception:
        pass
    return None


def needs_build(force=False):
    if getattr(sys, "frozen", False) and os.path.isfile(BIN_PATH):
        return False
    if force or not os.path.isfile(BIN_PATH):
        return True
    bin_mtime = os.path.getmtime(BIN_PATH)
    for src in (SRC_M, SRC_PLIST):
        if os.path.isfile(src) and os.path.getmtime(src) > bin_mtime:
            return True
    return False


def ensure_built(force=False, quiet=False):
    if platform.system() != "Darwin":
        raise RuntimeError(
            "Native 60 FPS IosScrcpy.app requires macOS (CoreMediaIO/AVFoundation). "
            "On non-macOS hosts, use `live_viewer.py`."
        )
    if not needs_build(force=force):
        return BIN_PATH
    if not os.path.isfile(BUILD_SCRIPT):
        raise RuntimeError(f"Missing build script: {BUILD_SCRIPT}")
    if not quiet:
        print("Building native macOS IosScrcpy.app ...", flush=True)
    proc = subprocess.run(
        ["/bin/bash", BUILD_SCRIPT],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Build failed (rc={proc.returncode}):\n{proc.stdout}\n{proc.stderr}")
    if not quiet and proc.stdout.strip():
        print(proc.stdout.strip(), flush=True)
    return BIN_PATH


def auto_detect_udid():
    # Prefer native zero-iproxy usbmuxd discovery (works without libimobiledevice CLI!)
    try:
        usb_devs = usbmux.list_usb_devices(timeout=1.5)
        if usb_devs:
            return usb_devs[0]["udid"]
    except Exception:
        pass
    exe = shutil.which("idevice_id")
    if not exe:
        return None
    try:
        proc = subprocess.run([exe, "-l"], capture_output=True, text=True, timeout=4, **win_subprocess_kwargs(hide_window=True))
        if proc.returncode == 0:
            lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
            if lines:
                return lines[0]
    except Exception:
        pass
    return None


def load_saved_wifi_profile():
    # Support multi-device fleet registry (~/.ios_re_fleet.json) + legacy ~/.ios_re_wifi.json
    try:
        reg = fleet.load_fleet_registry()
        for dev in reg.get("devices", {}).values():
            if dev.get("platform") == "ios" and dev.get("agent_url"):
                return {
                    "agent_url": dev["agent_url"],
                    "token": dev.get("token", ""),
                    "udid": dev.get("udid", ""),
                    "alias": dev.get("alias", ""),
                }
    except Exception:
        pass
    prof_path = os.path.expanduser("~/.ios_re_wifi.json")
    try:
        with open(prof_path, "r", encoding="utf-8") as f:
            prof = json.load(f)
        if isinstance(prof, dict) and prof.get("agent_url"):
            prof.setdefault("token", "")
            return prof
    except (OSError, json.JSONDecodeError):
        pass
    return None


def resolve_agent_endpoint(agent_url=None, agent_port=8099, udid=None, token=None, prefer_wifi=False):
    """Return (resolved_url, resolved_token, iproxy_mgr_or_None, health_dict_or_None, note)."""
    if agent_url:
        url = agent_url.rstrip("/")
        return url, token, None, probe_agent_health(url, token=token), "explicit --agent-url"

    if prefer_wifi:
        if udid:
            reg = fleet.load_fleet_registry()
            for d in reg.get("devices", {}).values():
                if d.get("platform") == "ios" and (d.get("udid") == udid or d.get("id") == udid) and d.get("agent_url"):
                    url = str(d["agent_url"]).rstrip("/")
                    tok = token or str(d.get("token") or "")
                    return url, tok, None, probe_agent_health(url, timeout=2.0, token=tok), "saved Wi-Fi (~/.ios_re_fleet.json)"
        prof = load_saved_wifi_profile()
        if prof:
            url = str(prof["agent_url"]).rstrip("/")
            tok = token or str(prof["token"])
            return url, tok, None, probe_agent_health(url, timeout=2.0, token=tok), "saved Wi-Fi (~/.ios_re_wifi.json)"

    # Only reuse blind 127.0.0.1:8099 when no specific --udid was requested (prevents multi-iPhone cross-talk!)
    existing_url = f"http://127.0.0.1:{int(agent_port)}"
    if not udid:
        existing_health = probe_agent_health(existing_url, timeout=1.0, token=token)
        if existing_health:
            return existing_url, token, None, existing_health, "reused existing local tunnel"

    target_udid = udid or auto_detect_udid()
    if target_udid:
        mgr = IproxyManager()
        host, port, err = mgr.resolve_endpoint(int(agent_port), udid=target_udid)
        if not err and host:
            url = f"http://{host}:{port}"
            note = f"native usbmuxd -> {target_udid[:12]}:{agent_port}"
            return url, token, mgr, probe_agent_health(url, timeout=2.0, token=token), note
        mgr.cleanup()
        # Fallback to saved Wi-Fi profile for this specific UDID if USB is disconnected
        reg = fleet.load_fleet_registry()
        for d in reg.get("devices", {}).values():
            if d.get("platform") == "ios" and (d.get("udid") == target_udid or d.get("id") == target_udid) and d.get("agent_url"):
                url = str(d["agent_url"]).rstrip("/")
                tok = token or str(d.get("token") or "")
                return url, tok, None, probe_agent_health(url, timeout=2.0, token=tok), "auto Wi-Fi (~/.ios_re_fleet.json)"

    # No USB device found: automatically fall back to saved Wi-Fi profile (~/.ios_re_wifi.json)!
    prof = load_saved_wifi_profile()
    if prof:
        url = str(prof["agent_url"]).rstrip("/")
        tok = token or str(prof["token"])
        return url, tok, None, probe_agent_health(url, timeout=2.0, token=tok), "auto Wi-Fi (~/.ios_re_wifi.json)"

    return existing_url, token, None, None, "no USB device and no saved Wi-Fi profile"


def build_app_args(
    agent_url,
    device_name=None,
    mode="auto",
    always_on_top=False,
    invert_scroll=False,
    max_height=820,
    token=None,
    width=None,
    bitrate=None,
    title=None,
    pos_x=None,
    pos_y=None,
    sync_hub=None,
):
    args = ["--agent-url", agent_url, "--mode", mode, "--max-height", str(int(max_height))]
    if token:
        args.extend(["--token", token])
    if width:
        args.extend(["--width", str(int(width))])
    if bitrate:
        args.extend(["--bitrate", str(int(bitrate))])
    if device_name:
        args.extend(["--device-name", device_name])
    if title:
        args.extend(["--title", str(title)])
    if pos_x is not None:
        args.extend(["--pos-x", str(int(pos_x))])
    if pos_y is not None:
        args.extend(["--pos-y", str(int(pos_y))])
    if sync_hub:
        args.extend(["--sync-hub", str(sync_hub)])
    if always_on_top:
        args.append("--always-on-top")
    if invert_scroll:
        args.append("--invert-scroll")
    return args


_SCRCPY_PROBE_CACHE = {}


def _probe_scrcpy_runnable(exe_path):
    """Verify a scrcpy binary can actually start on this OS (catches Linux glibc mismatch on Ubuntu 20.04)."""
    if not exe_path or not os.path.isfile(exe_path):
        return False, "not found"
    key = os.path.abspath(exe_path)
    if key in _SCRCPY_PROBE_CACHE:
        return _SCRCPY_PROBE_CACHE[key]
    try:
        proc = subprocess.run(
            [exe_path, "--version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=2.5,
            env=scrcpy_subprocess_env(exe_path),
            **win_subprocess_kwargs(hide_window=True),
        )
        ok = proc.returncode == 0
        msg = (proc.stdout or proc.stderr or "").strip().splitlines()
        res = (ok, msg[0] if msg else ("" if ok else f"exit {proc.returncode}"))
    except Exception as exc:
        res = (False, str(exc))
    _SCRCPY_PROBE_CACHE[key] = res
    return res


def _find_system_scrcpy(exclude_dir=None):
    exe = "scrcpy.exe" if platform.system() == "Windows" else "scrcpy"
    excl = os.path.abspath(exclude_dir) if exclude_dir else ""
    seen = set()
    candidates = []
    for d in os.environ.get("PATH", "").split(os.pathsep):
        if not d:
            continue
        ad = os.path.abspath(d)
        if excl and ad == excl:
            continue
        p = os.path.join(d, exe)
        if p not in seen and os.path.isfile(p) and os.access(p, os.X_OK):
            seen.add(p)
            candidates.append(p)
    if platform.system() != "Windows":
        for p in ("/usr/bin/scrcpy", "/usr/local/bin/scrcpy", "/snap/bin/scrcpy", "/opt/homebrew/bin/scrcpy"):
            if p not in seen and os.path.isfile(p) and os.access(p, os.X_OK):
                seen.add(p)
                candidates.append(p)
    return candidates


def probe_scrcpy_status():
    """Return detailed availability & Linux glibc compatibility status for scrcpy."""
    is_win = platform.system() == "Windows"
    is_linux = platform.system() == "Linux"
    exe = "scrcpy.exe" if is_win else "scrcpy"
    bundled_dir = os.path.join(SCRIPT_DIR, "bundled_scrcpy")
    bundled = os.path.join(bundled_dir, exe)
    bundled_err = ""
    glibc_mismatch = False

    if os.path.isfile(bundled):
        if not is_win and not os.access(bundled, os.X_OK):
            try:
                os.chmod(bundled, 0o755)
            except OSError:
                pass
        if not is_linux:
            return {"available": True, "path": bundled, "bundled": True, "error": "", "glibc_mismatch": False}
        ok, msg = _probe_scrcpy_runnable(bundled)
        if ok:
            return {"available": True, "path": bundled, "bundled": True, "error": "", "glibc_mismatch": False}
        bundled_err = msg
        glibc_mismatch = "glibc" in msg.lower()

    for sys_bin in _find_system_scrcpy(exclude_dir=bundled_dir if os.path.isdir(bundled_dir) else None):
        if not is_linux:
            return {"available": True, "path": sys_bin, "bundled": False, "error": "", "glibc_mismatch": False}
        ok, _msg = _probe_scrcpy_runnable(sys_bin)
        if ok:
            return {"available": True, "path": sys_bin, "bundled": False, "error": "", "glibc_mismatch": False}

    return {
        "available": False,
        "path": "",
        "bundled": False,
        "error": bundled_err or "scrcpy not found",
        "glibc_mismatch": glibc_mismatch,
    }


def find_scrcpy_binary():
    st = probe_scrcpy_status()
    return st["path"] or None


def scrcpy_subprocess_env(scrcpy_exe):
    env = os.environ.copy()
    sdir = None
    if scrcpy_exe:
        sdir = os.path.dirname(os.path.abspath(scrcpy_exe))
        env["PATH"] = sdir + os.pathsep + env.get("PATH", "")
        srv = os.path.join(sdir, "scrcpy-server")
        if os.path.isfile(srv):
            env["SCRCPY_SERVER_PATH"] = srv
        adb_name = "adb.exe" if platform.system() == "Windows" else "adb"
        adb_p = os.path.join(sdir, adb_name)
        if os.path.isfile(adb_p):
            if platform.system() != "Windows" and not os.access(adb_p, os.X_OK):
                try:
                    os.chmod(adb_p, 0o755)
                except OSError:
                    pass
            env["ADB"] = adb_p
    return _clean_linux_ld_env(env, extra_lib_dir=sdir)


def launch_android_scrcpy(
    serial,
    title=None,
    pos_x=None,
    pos_y=None,
    always_on_top=False,
    max_size=None,
    video_bit_rate=None,
    max_fps=60,
    wait=False,
):
    exe = find_scrcpy_binary()
    if not exe:
        raise RuntimeError("`scrcpy` not found in PATH. Install it (macOS: `brew install scrcpy`, Win: `winget install Genymobile.scrcpy`).")
    cmd = [exe, "-s", str(serial), "--max-fps", str(int(max_fps))]
    if title:
        cmd.extend(["--window-title", str(title)])
    if pos_x is not None:
        cmd.extend(["--window-x", str(int(pos_x))])
    if pos_y is not None:
        cmd.extend(["--window-y", str(int(pos_y))])
    if always_on_top:
        cmd.append("--always-on-top")
    if max_size:
        cmd.extend(["--max-size", str(int(max_size))])
    if video_bit_rate:
        cmd.extend(["--video-bit-rate", str(int(video_bit_rate))])
    env = scrcpy_subprocess_env(exe)
    # On Windows, CREATE_NO_WINDOW hides the flashing black cmd console while keeping the SDL2 mirror window visible.
    kw = {"env": env, "stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
    kw.update(win_subprocess_kwargs(hide_window=False))
    if wait:
        return subprocess.run(cmd, check=False, **kw)
    return subprocess.Popen(cmd, **kw)


def run_self_test(agent_url, token=None):
    ensure_built(force=False, quiet=True)
    cmd = [BIN_PATH, "--self-test", "--agent-url", agent_url]
    if token:
        cmd.extend(["--token", token])
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=10,
    )
    if proc.returncode != 0:
        return {"ok": False, "returncode": proc.returncode, "stdout": proc.stdout.strip(), "stderr": proc.stderr.strip()}
    try:
        data = json.loads(proc.stdout.strip())
        data["app_path"] = APP_DIR
        return data
    except json.JSONDecodeError:
        return {"ok": False, "error": "invalid self-test json", "stdout": proc.stdout.strip()}


def main():
    ap = argparse.ArgumentParser(description="Cross-platform native 60 FPS iOS mirror, touch & keyboard controller (macOS App / Win+Linux SDL2+FFmpeg)")
    ap.add_argument("--engine", choices=("auto", "native", "macapp"), default="auto", help="Client engine: auto (macOS->IosScrcpy.app, Win/Linux->native SDL2+FFmpeg), native, or macapp")
    ap.add_argument("--list", action="store_true", help="List all discovered iPhones (USB/Wi-Fi) and Androids (USB/Wi-Fi) and exit")
    ap.add_argument("--device", default=None, help="Target device by alias, UDID, Android serial, or Wi-Fi IP")
    ap.add_argument("--all", action="store_true", help="Launch grid-tiled mirror windows for all online iPhones & Androids")
    ap.add_argument("--udid", default=None, help="Target iOS device UDID (native usbmuxd, zero iproxy)")
    ap.add_argument("--agent-port", type=int, default=8099, help="Device ios-re-agent port (default: 8099)")
    ap.add_argument("--agent-url", default=None, help="Existing ios-re-agent URL (or usbmux://<udid>:8099 for native C client)")
    ap.add_argument("--token", default=None, help="X-Auth-Token for Wi-Fi mode (or env IOS_RE_AGENT_TOKEN)")
    ap.add_argument("--wifi", action="store_true", help="Load Wi-Fi endpoint & token from ~/.ios_re_fleet.json / ~/.ios_re_wifi.json")
    ap.add_argument("--device-name", default=None, help="Match specific iOS device name for macOS CoreMediaIO video")
    ap.add_argument("--title", default=None, help="Custom window title")
    ap.add_argument("--pos-x", type=int, default=None, help="Window X position in pixels")
    ap.add_argument("--pos-y", type=int, default=None, help="Window Y position in pixels")
    ap.add_argument("--sync-hub", default=None, help="Local SyncHubServer URL (http://127.0.0.1:PORT/event) for multi-device broadcast")
    ap.add_argument("--mode", choices=("auto", "h264", "usb60", "agent"), default="auto", help="Video mode (default: auto -> Wi-Fi/USB H.264 60FPS)")
    ap.add_argument("--fps", type=int, default=60, choices=(15, 30, 60), help="H.264 target FPS (default: 60)")
    ap.add_argument("--width", type=int, default=720, choices=(420, 540, 720, 900), help="H.264 stream width (default: 720)")
    ap.add_argument("--bitrate", type=int, default=4500000, help="H.264 stream bitrate bps (default: 4500000)")
    ap.add_argument("--max-height", type=int, default=820, help="Initial window max height in points (default: 820)")
    ap.add_argument("--always-on-top", action="store_true", help="Float mirror window above other apps")
    ap.add_argument("--invert-scroll", action="store_true", help="Invert mouse wheel / trackpad scroll direction")
    ap.add_argument("--rebuild", action="store_true", help="Force recompile client binary")
    ap.add_argument("--build-only", action="store_true", help="Compile client binary and exit")
    ap.add_argument("--check", action="store_true", help="Run coordinate math + decoder + agent health self-test")
    ap.add_argument("--json", action="store_true", help="JSON output for --check / --build-only / --list")
    ap.add_argument("--no-wait", action="store_true", help="Return immediately after launching")
    args = ap.parse_args()

    if args.list:
        fm = fleet.FleetManager()
        try:
            devs = fm.discover_all_devices()
            sanitized = [{k: v for k, v in d.items() if k != "token"} for d in devs]
            if args.json:
                print(json.dumps({"ok": True, "count": len(sanitized), "devices": sanitized}, ensure_ascii=False, indent=2))
            else:
                if not sanitized:
                    print("No iOS or Android devices found (plug in USB or pair Wi-Fi).")
                for d in sanitized:
                    st = "ONLINE" if d.get("online") else "OFFLINE"
                    print(f"[{d['platform'].upper():7s}] [{st:7s}] alias={d.get('alias') or '-':14s} id={d['id']} transport={d.get('transport')} os={d.get('os_version') or '-'}")
        finally:
            fm.cleanup()
        return

    use_native = (args.engine == "native") or (args.engine == "auto" and platform.system() != "Darwin")

    if args.all:
        fm = fleet.FleetManager()
        try:
            online = [d for d in fm.discover_all_devices() if d.get("online")]
            if not online:
                print("[ERROR] No online iOS or Android devices found.", file=sys.stderr)
                sys.exit(1)
            positions = fleet.compute_tile_positions(len(online), win_w=380, win_h=min(int(args.max_height), 760))
            built_bin = ensure_native_built(force=args.rebuild, quiet=args.json) if use_native else ensure_built(force=args.rebuild, quiet=args.json)
            procs = []
            for dev, (px, py, _pw, _ph) in zip(online, positions):
                title = dev.get("alias") or dev.get("name") or dev["id"]
                if dev["platform"] == "android":
                    print(f"Tiling Android {title} ({dev['serial']}) @ ({px},{py})", flush=True)
                    procs.append(launch_android_scrcpy(dev["serial"], title=title, pos_x=px, pos_y=py, always_on_top=args.always_on_top, max_fps=args.fps))
                else:
                    url = dev.get("agent_url") or dev.get("wifi_url")
                    tok = "" if (url and url.startswith("http://127.0.0.1:")) else (dev.get("token") or None)
                    print(f"Tiling iOS {title} ({url}) @ ({px},{py})", flush=True)
                    if use_native:
                        nargs = build_native_args(url, token=tok, width=args.width, bitrate=args.bitrate, fps=args.fps, always_on_top=args.always_on_top, invert_scroll=args.invert_scroll, max_height=min(args.max_height, 760), title=title, pos_x=px, pos_y=py, sync_hub=args.sync_hub)
                        procs.append(
                            subprocess.Popen(
                                [built_bin] + nargs,
                                env=native_subprocess_env(built_bin),
                                stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL,
                                **win_subprocess_kwargs(hide_window=False),
                            )
                        )
                    else:
                        aargs = build_app_args(url, mode=args.mode, always_on_top=args.always_on_top, invert_scroll=args.invert_scroll, max_height=min(args.max_height, 760), token=tok, width=args.width, bitrate=args.bitrate, title=title, pos_x=px, pos_y=py, sync_hub=args.sync_hub)
                        procs.append(subprocess.Popen(["/usr/bin/open", "-n", APP_DIR, "--args"] + aargs))
            print(f"Launched {len(procs)} tiled mirror window(s). Press Ctrl+C to clean up USB bridges.", flush=True)
            if not args.no_wait:
                for p in procs:
                    p.wait()
        except KeyboardInterrupt:
            print("\nInterrupted.", flush=True)
        finally:
            fm.cleanup()
        return

    req_url = args.agent_url
    req_token = args.token or os.environ.get("IOS_RE_AGENT_TOKEN", "").strip() or None
    req_udid = args.udid
    req_title = args.title

    # Resolve --device across fleet (iOS alias/UDID/IP OR Android alias/serial/IP)
    if args.device and not req_url:
        fm = fleet.FleetManager()
        matched = fm.resolve_device(args.device)
        if not matched:
            fm.cleanup()
            print(f"[ERROR] Device not found: {args.device}. Run `ios_scrcpy.py --list` to see available devices.", file=sys.stderr)
            sys.exit(1)
        if matched["platform"] == "android":
            fm.cleanup()
            title = req_title or matched.get("alias") or matched["serial"]
            print(f"Launching Android scrcpy for {title} ({matched['serial']})", flush=True)
            launch_android_scrcpy(matched["serial"], title=title, pos_x=args.pos_x, pos_y=args.pos_y, always_on_top=args.always_on_top, max_fps=args.fps, wait=not args.no_wait)
            return
        req_title = req_title or matched.get("alias") or matched.get("name")
        if matched.get("transport") == "wifi" or args.wifi:
            req_url = matched.get("wifi_url") or matched.get("agent_url")
            req_token = req_token or matched.get("token")
            fm.cleanup()
        else:
            req_udid = matched.get("udid") or req_udid
            fm.cleanup()

    try:
        built_bin = ensure_native_built(force=args.rebuild, quiet=args.json) if use_native else ensure_built(force=args.rebuild, quiet=args.json)
    except Exception as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        else:
            print(f"[ERROR] {exc}", file=sys.stderr)
        sys.exit(1)

    if args.build_only:
        if args.json:
            print(json.dumps({"ok": True, "engine": "native" if use_native else "macapp", "binary_path": built_bin, "app_path": None if use_native else APP_DIR}))
        else:
            print(f"Ready: {built_bin}")
        return

    if args.wifi and not req_url and not load_saved_wifi_profile():
        print("[ERROR] No saved Wi-Fi profile at ~/.ios_re_wifi.json. Run live_viewer.py --pair-wifi once over USB.", file=sys.stderr)
        sys.exit(1)

    agent_url, resolved_token, iproxy_mgr, health, note = resolve_agent_endpoint(
        agent_url=req_url, agent_port=args.agent_port, udid=req_udid, token=req_token, prefer_wifi=args.wifi
    )

    try:
        if args.check:
            res = run_native_self_test(agent_url, token=resolved_token) if use_native else run_self_test(agent_url, token=resolved_token)
            res["agent_url"] = agent_url
            res["tunnel_note"] = note
            if health:
                res["agent_health"] = {
                    "version": health.get("version"),
                    "jb_scheme": health.get("jb_scheme"),
                    "arch": health.get("arch"),
                    "ios_version": health.get("ios_version"),
                    "transport": health.get("transport"),
                    "ax_backboard_ready": health.get("ax_backboard_ready"),
                }
            print(json.dumps(res, ensure_ascii=False, indent=2))
            sys.exit(0 if res.get("ok") else 1)

        if use_native:
            print(f"Launching native ios-scrcpy: {built_bin}", flush=True)
            print(f"Agent backend: {agent_url} ({note})", flush=True)
            if health:
                print(
                    f"Connected ios-re-agent v{health.get('version')} "
                    f"({health.get('transport', 'usb')} / {health.get('jb_scheme')} / {health.get('arch')} / iOS {health.get('ios_version')})",
                    flush=True,
                )
            native_args = build_native_args(
                agent_url=agent_url,
                token=resolved_token,
                width=args.width,
                bitrate=args.bitrate,
                fps=args.fps,
                always_on_top=args.always_on_top,
                invert_scroll=args.invert_scroll,
                max_height=args.max_height,
                title=req_title,
                pos_x=args.pos_x,
                pos_y=args.pos_y,
                sync_hub=args.sync_hub,
            )
            cmd = [built_bin] + native_args
            n_env = native_subprocess_env(built_bin)
            if args.no_wait and iproxy_mgr is None:
                subprocess.Popen(cmd, env=n_env, **win_subprocess_kwargs(hide_window=False))
            else:
                subprocess.run(cmd, check=False, env=n_env, **win_subprocess_kwargs(hide_window=False))
            return

        print(f"Launching {APP_DIR}", flush=True)
        print(f"Agent backend: {agent_url} ({note})", flush=True)
        if health:
            print(
                f"Connected ios-re-agent v{health.get('version')} "
                f"({health.get('transport', 'usb')} / {health.get('jb_scheme')} / {health.get('arch')} / iOS {health.get('ios_version')})",
                flush=True,
            )
        else:
            print(
                "[WARN] ios-re-agent is not responding yet; mirror window will still open.",
                flush=True,
            )

        app_args = build_app_args(
            agent_url=agent_url,
            device_name=args.device_name,
            mode=args.mode,
            always_on_top=args.always_on_top,
            invert_scroll=args.invert_scroll,
            max_height=args.max_height,
            token=resolved_token,
            width=args.width,
            bitrate=args.bitrate,
            title=req_title,
            pos_x=args.pos_x,
            pos_y=args.pos_y,
            sync_hub=args.sync_hub,
        )

        # Launch via macOS LaunchServices (`open`) so TCC attributes Camera permission cleanly to IosScrcpy.app.
        cmd = ["/usr/bin/open", "-n"]
        if not args.no_wait:
            cmd.append("-W")
        elif iproxy_mgr is not None:
            print("[WARN] --no-wait cannot keep auto-iproxy alive after exit; keeping foreground wait.", flush=True)
            cmd.append("-W")
        cmd.extend([APP_DIR, "--args"])
        cmd.extend(app_args)
        subprocess.run(cmd, check=False)
    except KeyboardInterrupt:
        print("\nInterrupted.", flush=True)
    finally:
        if iproxy_mgr is not None:
            iproxy_mgr.cleanup()


if __name__ == "__main__":
    main()
