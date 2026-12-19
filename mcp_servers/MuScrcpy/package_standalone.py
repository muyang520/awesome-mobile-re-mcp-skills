#!/usr/bin/env python3
"""Cross-platform standalone executable packager for MuScrcpy (macOS / Windows / Linux).

Packages `mobile_scrcpy_gui.py` + unified native `ios-scrcpy` + icon assets into a
100% self-contained native application (ZERO Python / ZERO Homebrew required on target machine):
  - macOS:   `dist/MuScrcpy.app` (+ optional `--zip` -> `dist/MuScrcpy-macOS-<arch>.zip`)
  - Windows: `dist/MuScrcpy.exe` (single-file standalone with embedded icon & `ios-scrcpy.exe`)
  - Linux:   `dist/MuScrcpy` standalone ELF executable

Usage:
  python3 mcp_servers/MuScrcpy/package_standalone.py
  python3 mcp_servers/MuScrcpy/package_standalone.py --zip
  python3 mcp_servers/MuScrcpy/package_standalone.py --onefile
"""

import argparse
import os
import platform
import plistlib
import shutil
import subprocess
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(SCRIPT_DIR))
DIST_DIR = os.path.join(SCRIPT_DIR, "dist")
WORK_DIR = os.path.join(SCRIPT_DIR, "build", "pyinstaller_work")
ASSETS_DIR = os.path.join(SCRIPT_DIR, "assets")


def _run(cmd, cwd=None):
    print("+", " ".join(cmd), flush=True)
    proc = subprocess.run(cmd, cwd=cwd)
    if proc.returncode != 0:
        raise RuntimeError(f"Command failed (rc={proc.returncode}): {' '.join(cmd)}")


def _ensure_mirror_binaries():
    sys_name = platform.system()
    exe = "ios-scrcpy.exe" if sys_name == "Windows" else "ios-scrcpy"
    native_dir = os.path.join(SCRIPT_DIR, "ios_scrcpy_native")
    native_build = os.path.join(native_dir, "build")
    native_dist = os.path.join(native_dir, "dist", "ios-scrcpy-windows-x64")

    if sys_name == "Darwin":
        bin_p = os.path.join(native_build, exe)
        needs_build = not os.path.isfile(bin_p)
        if not needs_build:
            bin_mt = os.path.getmtime(bin_p)
            src_dir = os.path.join(native_dir, "src")
            watch = [os.path.join(native_dir, "CMakeLists.txt")]
            if os.path.isdir(src_dir):
                for fn in os.listdir(src_dir):
                    if fn.endswith((".c", ".h", ".m")):
                        watch.append(os.path.join(src_dir, fn))
            for src in watch:
                if os.path.isfile(src) and os.path.getmtime(src) > bin_mt:
                    needs_build = True
                    break
        if needs_build and shutil.which("cmake"):
            _run(["cmake", "-S", native_dir, "-B", native_build, "-DCMAKE_BUILD_TYPE=Release"])
            _run(["cmake", "--build", native_build, "--config", "Release"])

    for cand in (
        os.path.join(native_build, exe),
        os.path.join(native_build, "Release", exe),
        os.path.join(native_dist, exe),
    ):
        if os.path.isfile(cand):
            return cand
    return None


def _stage_macos_native_with_dylibs(native_bin, stage_dir):
    """Copy `ios-scrcpy` + all non-system Homebrew dylibs (e.g. libSDL2) and rewrite load paths to `@loader_path`."""
    if os.path.exists(stage_dir):
        shutil.rmtree(stage_dir)
    os.makedirs(stage_dir, exist_ok=True)
    staged_bin = os.path.join(stage_dir, "ios-scrcpy")
    shutil.copy2(native_bin, staged_bin)
    os.chmod(staged_bin, 0o755)

    def _otool_deps(path):
        out = subprocess.check_output(["otool", "-L", path], text=True)
        deps = []
        for ln in out.splitlines()[1:]:
            dep = ln.strip().split(" ")[0]
            if not dep or dep.startswith(("/usr/lib/", "/System/", "@")):
                continue
            if os.path.exists(dep):
                deps.append(dep)
        return deps

    copied = {}  # orig_dep_path -> staged_basename
    queue = [(staged_bin, native_bin)]
    visited_files = {staged_bin}

    while queue:
        cur_staged, cur_orig = queue.pop(0)
        for dep in _otool_deps(cur_orig):
            bn = os.path.basename(dep)
            dst = os.path.join(stage_dir, bn)
            if bn not in copied.values():
                shutil.copy2(os.path.realpath(dep), dst)
                os.chmod(dst, 0o755)
                _run(["install_name_tool", "-id", f"@loader_path/{bn}", dst])
                if dst not in visited_files:
                    visited_files.add(dst)
                    queue.append((dst, os.path.realpath(dep)))
            copied[dep] = bn
            _run(["install_name_tool", "-change", dep, f"@loader_path/{bn}", cur_staged])

    if shutil.which("codesign"):
        for fn in sorted(os.listdir(stage_dir)):
            fp = os.path.join(stage_dir, fn)
            if os.path.isfile(fp):
                _run(["codesign", "--force", "--sign", "-", fp])
    return stage_dir


def main():
    ap = argparse.ArgumentParser(description="Package MuScrcpy as a zero-Python standalone app (macOS/Win/Linux)")
    ap.add_argument("--onefile", action="store_true", help="Build a single-file binary (default on Windows/Linux; on macOS default is .app bundle)")
    ap.add_argument("--zip", action="store_true", help="On macOS, also create a signature-preserving .zip archive of MuScrcpy.app")
    ap.add_argument("--dmg", action="store_true", help="On macOS, optionally create a .dmg disk image")
    ap.add_argument("--native-dll-dir", default=None, help="Optional directory containing extra DLLs for Windows ios-scrcpy.exe")
    ap.add_argument("--scrcpy-dir", default=None, help="Optional directory containing scrcpy/adb binaries & server to bundle for Android mirroring")
    args = ap.parse_args()

    sys_name = platform.system()
    sep = ";" if sys_name == "Windows" else ":"
    native_bin = _ensure_mirror_binaries()

    app_name = "MuScrcpy"
    use_onefile = args.onefile or (sys_name != "Darwin")

    os.makedirs(DIST_DIR, exist_ok=True)
    os.makedirs(WORK_DIR, exist_ok=True)

    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--windowed",
        "--onefile" if use_onefile else "--onedir",
        "--name",
        app_name,
        "--distpath",
        DIST_DIR,
        "--workpath",
        WORK_DIR,
        "--specpath",
        WORK_DIR,
        "--paths",
        SCRIPT_DIR,
    ]

    # Platform icon
    icns = os.path.join(ASSETS_DIR, "AppIcon.icns")
    ico = os.path.join(ASSETS_DIR, "AppIcon.ico")
    if sys_name == "Darwin" and os.path.isfile(icns):
        cmd.extend(["--icon", icns, "--osx-bundle-identifier", "com.muyang.muscrcpy"])
    elif sys_name == "Windows" and os.path.isfile(ico):
        cmd.extend(["--icon", ico])

    # Bundle icon assets + Frida dump script + all 9 Mobile RE Skills (for built-in AI Workbench)
    if os.path.isdir(ASSETS_DIR):
        cmd.extend(["--add-data", f"{ASSETS_DIR}{sep}assets"])
    dump_py = os.path.join(REPO_ROOT, "skills", "ios-macho-re", "scripts", "frida_dump_ipa.py")
    if os.path.isfile(dump_py):
        cmd.extend(["--add-data", f"{dump_py}{sep}bundled_scripts"])
    skills_dir = os.path.join(REPO_ROOT, "skills")
    if os.path.isdir(skills_dir):
        cmd.extend(["--add-data", f"{skills_dir}{sep}bundled_skills"])
    mitm_addon = os.path.join(SCRIPT_DIR, "mitm_capture_addon.py")
    if os.path.isfile(mitm_addon):
        cmd.extend(["--add-data", f"{mitm_addon}{sep}."])

    # Bundle unified native `ios-scrcpy` binary (+ portable SDL2/FFmpeg libs)
    if not native_bin and args.native_dll_dir and sys_name == "Windows":
        cand_exe = os.path.join(os.path.abspath(args.native_dll_dir), "ios-scrcpy.exe")
        if os.path.isfile(cand_exe):
            native_bin = cand_exe
    if native_bin and os.path.isfile(native_bin):
        if sys_name == "Darwin":
            mac_stage = _stage_macos_native_with_dylibs(native_bin, os.path.join(WORK_DIR, "mac_native_stage"))
            for fn in sorted(os.listdir(mac_stage)):
                fp = os.path.join(mac_stage, fn)
                if os.path.isfile(fp):
                    cmd.extend(["--add-binary", f"{fp}{sep}bundled_bin"])
        else:
            cmd.extend(["--add-binary", f"{native_bin}{sep}bundled_bin"])
    bundled_bin_dlls = set()
    if args.native_dll_dir and os.path.isdir(args.native_dll_dir):
        dll_dir = os.path.abspath(args.native_dll_dir)
        for fn in sorted(os.listdir(dll_dir)):
            full_p = os.path.join(dll_dir, fn)
            if not os.path.isfile(full_p):
                continue
            is_shared = (
                fn.lower().endswith(".dll")
                if sys_name == "Windows"
                else (fn.endswith(".so") or ".so." in fn)
            )
            if is_shared:
                cmd.extend(["--add-binary", f"{full_p}{sep}bundled_bin"])
                bundled_bin_dlls.add(fn.lower())
    if args.scrcpy_dir and os.path.isdir(args.scrcpy_dir):
        sc_dir = os.path.abspath(args.scrcpy_dir)
        cmd.extend(["--add-data", f"{sc_dir}{sep}bundled_scrcpy"])
        # MSYS2 sdl2-compat SDL2.dll dynamically calls LoadLibrary("SDL3.dll") (invisible to ldd);
        # ensure SDL3.dll is also present directly inside bundled_bin when available in scrcpy_dir.
        sdl3_p = os.path.join(sc_dir, "SDL3.dll")
        if "sdl2.dll" in bundled_bin_dlls and "sdl3.dll" not in bundled_bin_dlls and os.path.isfile(sdl3_p):
            cmd.extend(["--add-binary", f"{sdl3_p}{sep}bundled_bin"])

    # Bundle self-developed Go `muproxy-core` zero-dependency HTTPS MITM engine
    muproxy_src = os.path.join(SCRIPT_DIR, "muproxy_core")
    muproxy_exe = "muproxy-core.exe" if sys_name == "Windows" else "muproxy-core"
    muproxy_bin = os.path.join(muproxy_src, "build", muproxy_exe)
    go_bin = shutil.which("go") or ("/usr/local/bin/go" if os.path.isfile("/usr/local/bin/go") else None) or ("/opt/homebrew/bin/go" if os.path.isfile("/opt/homebrew/bin/go") else None)
    if os.path.isdir(muproxy_src) and go_bin:
        os.makedirs(os.path.dirname(muproxy_bin), exist_ok=True)
        go_env = os.environ.copy()
        go_env["CGO_ENABLED"] = "0"
        print(f"+ CGO_ENABLED=0 {go_bin} build -trimpath -ldflags=-s -w -o {muproxy_bin} .", flush=True)
        subprocess.run([go_bin, "build", "-trimpath", "-ldflags=-s -w", "-o", muproxy_bin, "."], cwd=muproxy_src, env=go_env, check=True)
    if os.path.isfile(muproxy_bin):
        cmd.extend(["--add-binary", f"{muproxy_bin}{sep}bundled_bin"])

    # Local helper modules
    for mod in ("drivers", "fleet", "ios_scrcpy", "usbmux", "re_agent", "ai_workbench_ui", "traffic_ui", "muproxy_utils", "ui_theme", "mcp_bridge"):
        cmd.extend(["--hidden-import", mod])

    # Trim heavy unused Qt / scientific modules so the standalone app stays lean & fast
    for excl in (
        "tkinter", "unittest", "test", "pdb", "numpy", "scipy", "matplotlib", "PIL", "cv2",
        "PyQt5.QtWebEngine", "PyQt5.QtWebEngineCore", "PyQt5.QtWebEngineWidgets",
        "PyQt5.QtQml", "PyQt5.QtQuick", "PyQt5.QtMultimedia", "PyQt5.QtNetwork",
        "PyQt5.QtSql", "PyQt5.QtBluetooth", "PyQt5.QtNfc", "PyQt5.QtPositioning",
        "PyQt5.QtSensors", "PyQt5.QtSerialPort", "PyQt5.QtTest", "PyQt5.QtXml",
        "PySide6.QtWebEngineCore", "PySide6.QtWebEngineWidgets", "PySide6.QtQml",
        "PySide6.QtQuick", "PySide6.QtMultimedia", "PySide6.Qt3DCore", "PySide6.QtSql",
    ):
        cmd.extend(["--exclude-module", excl])

    cmd.append(os.path.join(SCRIPT_DIR, "mobile_scrcpy_gui.py"))
    _run(cmd)

    if sys_name == "Darwin":
        app_bundle = os.path.join(DIST_DIR, f"{app_name}.app")
        # Ensure embedded ios-scrcpy, muproxy-core & dylibs retain executable bit inside the bundle
        for root_d, _dirs, files in os.walk(app_bundle):
            for fn in files:
                if fn in ("ios-scrcpy", "muproxy-core") or fn.endswith(".dylib"):
                    fp = os.path.join(root_d, fn)
                    os.chmod(fp, 0o755)
        # Patch Info.plist with macOS TCC privacy usage descriptions BEFORE codesign
        # (TCC attributes child ios-scrcpy --usb-watch CoreMediaIO camera requests to parent MuScrcpy.app!)
        info_plist_path = os.path.join(app_bundle, "Contents", "Info.plist")
        if os.path.isfile(info_plist_path):
            with open(info_plist_path, "rb") as fh:
                plist_data = plistlib.load(fh)
            plist_data["CFBundleDisplayName"] = "MuScrcpy"
            plist_data["CFBundleName"] = "MuScrcpy"
            plist_data["CFBundleShortVersionString"] = "1.3.0"
            plist_data["CFBundleVersion"] = "130"
            plist_data["NSCameraUsageDescription"] = (
                "MuScrcpy 需要相机/采集权限，用于通过 macOS 原生 CoreMediaIO 接收 USB 连接 iPhone 的 60 FPS 画面流。"
            )
            plist_data["NSMicrophoneUsageDescription"] = (
                "MuScrcpy 需要采集权限，以兼容 macOS CoreMediaIO 音视频复用通道（iPhone USB 投屏）。"
            )
            plist_data["NSLocalNetworkUsageDescription"] = (
                "MuScrcpy 需要本地网络权限，用于连接局域网内已配对的 iOS / Android 测试设备。"
            )
            with open(info_plist_path, "wb") as fh:
                plistlib.dump(plist_data, fh)
        # Sign bundled_bin executables/dylibs cleanly, then outer app bundle
        if shutil.which("codesign"):
            for root_d, _dirs, files in os.walk(app_bundle):
                if os.path.basename(root_d) == "bundled_bin":
                    for fn in sorted(files):
                        fp = os.path.join(root_d, fn)
                        if os.path.isfile(fp):
                            _run(["codesign", "--force", "--sign", "-", fp])
            _run(["codesign", "--force", "--deep", "--sign", "-", "--identifier", "com.muyang.muscrcpy", app_bundle])
        # Remove raw onedir folder alongside .app so dist/ stays tidy
        raw_dir = os.path.join(DIST_DIR, app_name)
        if os.path.isdir(raw_dir):
            shutil.rmtree(raw_dir, ignore_errors=True)
        print(f"[OK] Standalone macOS app ready -> {app_bundle}", flush=True)

        if args.zip and shutil.which("ditto"):
            arch = platform.machine()
            zip_path = os.path.join(DIST_DIR, f"MuScrcpy-macOS-{arch}.zip")
            if os.path.exists(zip_path):
                os.remove(zip_path)
            _run(["ditto", "-c", "-k", "--sequesterRsrc", "--keepParent", app_bundle, zip_path])
            print(f"[OK] macOS ZIP ready -> {zip_path}", flush=True)

        if args.dmg and shutil.which("hdiutil"):
            arch = platform.machine()
            dmg_path = os.path.join(DIST_DIR, f"MuScrcpy-macOS-{arch}.dmg")
            if os.path.exists(dmg_path):
                os.remove(dmg_path)
            stage_dir = os.path.join(WORK_DIR, "dmg_stage")
            if os.path.exists(stage_dir):
                shutil.rmtree(stage_dir)
            os.makedirs(stage_dir)
            shutil.copytree(app_bundle, os.path.join(stage_dir, f"{app_name}.app"), symlinks=True)
            os.symlink("/Applications", os.path.join(stage_dir, "Applications"))
            _run([
                "hdiutil", "create", "-volname", "MuScrcpy",
                "-srcfolder", stage_dir, "-ov", "-format", "UDZO", dmg_path,
            ])
            shutil.rmtree(stage_dir, ignore_errors=True)
            print(f"[OK] macOS DMG ready -> {dmg_path}", flush=True)
    else:
        out_bin = os.path.join(DIST_DIR, f"{app_name}.exe" if sys_name == "Windows" else app_name)
        print(f"[OK] Standalone executable ready -> {out_bin}", flush=True)


if __name__ == "__main__":
    main()
