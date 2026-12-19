#!/usr/bin/env python3
"""Zero-Gradle Direct Android SDK APK Builder for MuProxyLab.apk (~2s build time).

Uses local JDK + Android SDK build-tools (`aapt2`, `javac`, `d8`, `zipalign`, `apksigner`)
to compile `com.muyang.muproxylab` into a signed installable Android 14 (API 34) APK.
"""

import glob
import os
import shutil
import subprocess
import sys

APP_DIR = os.path.dirname(os.path.abspath(__file__))
BUILD_DIR = os.path.join(APP_DIR, "build")
OUT_APK = os.path.join(BUILD_DIR, "MuProxyLab.apk")


def _find_jdk_home():
    env_jh = os.environ.get("JAVA_HOME", "")
    if env_jh and os.path.isfile(os.path.join(env_jh, "bin", "javac")):
        return env_jh
    cands = sorted(glob.glob("/Library/Java/JavaVirtualMachines/*.jdk/Contents/Home"), reverse=True)
    for c in cands:
        if os.path.isfile(os.path.join(c, "bin", "javac")):
            return c
    javac_p = shutil.which("javac")
    if javac_p:
        return os.path.dirname(os.path.dirname(os.path.realpath(javac_p)))
    raise RuntimeError("JDK (javac) not found")


def _find_android_sdk():
    for candidate in (
        os.environ.get("ANDROID_HOME", ""),
        os.environ.get("ANDROID_SDK_ROOT", ""),
        os.path.expanduser("~/Library/Android/sdk"),
        os.path.expanduser("~/Android/Sdk"),
    ):
        if candidate and os.path.isdir(os.path.join(candidate, "build-tools")):
            return candidate
    raise RuntimeError("Android SDK not found")


def _run(cmd, env=None):
    res = subprocess.run(cmd, capture_output=True, text=True, env=env)
    if res.returncode != 0:
        raise RuntimeError(f"Command failed ({' '.join(cmd)}):\n{res.stdout}\n{res.stderr}")
    return res


def build_apk():
    jdk_home = _find_jdk_home()
    sdk_root = _find_android_sdk()

    bt_versions = sorted(os.listdir(os.path.join(sdk_root, "build-tools")), reverse=True)
    bt_dir = next(
        os.path.join(sdk_root, "build-tools", v)
        for v in bt_versions
        if os.path.isfile(os.path.join(sdk_root, "build-tools", v, "d8"))
    )
    plat_versions = sorted(os.listdir(os.path.join(sdk_root, "platforms")), reverse=True)
    android_jar = next(
        os.path.join(sdk_root, "platforms", v, "android.jar")
        for v in plat_versions
        if os.path.isfile(os.path.join(sdk_root, "platforms", v, "android.jar"))
    )

    javac = os.path.join(jdk_home, "bin", "javac")
    keytool = os.path.join(jdk_home, "bin", "keytool")
    aapt2 = os.path.join(bt_dir, "aapt2")
    d8 = os.path.join(bt_dir, "d8")
    zipalign = os.path.join(bt_dir, "zipalign")
    apksigner = os.path.join(bt_dir, "apksigner")

    env = dict(os.environ)
    env["JAVA_HOME"] = jdk_home
    env["PATH"] = os.path.join(jdk_home, "bin") + os.pathsep + env.get("PATH", "")

    classes_dir = os.path.join(BUILD_DIR, "classes")
    gen_dir = os.path.join(BUILD_DIR, "gen")
    dex_dir = os.path.join(BUILD_DIR, "dex")
    for d in (classes_dir, gen_dir, dex_dir):
        if os.path.isdir(d):
            shutil.rmtree(d)
        os.makedirs(d, exist_ok=True)

    manifest = os.path.join(APP_DIR, "AndroidManifest.xml")
    unaligned_apk = os.path.join(BUILD_DIR, "unaligned.apk")
    aligned_apk = os.path.join(BUILD_DIR, "aligned.apk")

    # 1. Link manifest with aapt2
    _run([aapt2, "link", "-o", unaligned_apk, "-I", android_jar, "--manifest", manifest, "--java", gen_dir], env=env)

    # 2. Compile Java sources
    java_files = glob.glob(os.path.join(APP_DIR, "src", "**", "*.java"), recursive=True) + glob.glob(
        os.path.join(gen_dir, "**", "*.java"), recursive=True
    )
    _run([javac, "--release", "11", "-encoding", "UTF-8", "-cp", android_jar, "-d", classes_dir] + java_files, env=env)

    # 3. Compile .class -> classes.dex with d8
    class_files = glob.glob(os.path.join(classes_dir, "**", "*.class"), recursive=True)
    _run([d8, "--lib", android_jar, "--min-api", "24", "--output", dex_dir] + class_files, env=env)

    # 4. Inject classes.dex into APK zip
    import zipfile

    with zipfile.ZipFile(unaligned_apk, "a", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.write(os.path.join(dex_dir, "classes.dex"), "classes.dex")

    # 5. Zipalign
    if os.path.exists(aligned_apk):
        os.remove(aligned_apk)
    _run([zipalign, "-f", "4", unaligned_apk, aligned_apk], env=env)

    # 6. Sign with local debug keystore (v1 + v2 + v3 Android 14 compatible)
    ks_path = os.path.join(BUILD_DIR, "debug.keystore")
    if not os.path.isfile(ks_path):
        _run(
            [
                keytool,
                "-genkeypair",
                "-v",
                "-keystore",
                ks_path,
                "-storepass",
                "android",
                "-alias",
                "androiddebugkey",
                "-keypass",
                "android",
                "-keyalg",
                "RSA",
                "-keysize",
                "2048",
                "-validity",
                "10000",
                "-dname",
                "CN=Android Debug,O=Android,C=US",
            ],
            env=env,
        )
    if os.path.exists(OUT_APK):
        os.remove(OUT_APK)
    _run(
        [
            apksigner,
            "sign",
            "--ks",
            ks_path,
            "--ks-pass",
            "pass:android",
            "--key-pass",
            "pass:android",
            "--out",
            OUT_APK,
            aligned_apk,
        ],
        env=env,
    )
    print(OUT_APK)
    return OUT_APK


if __name__ == "__main__":
    try:
        build_apk()
    except Exception as exc:
        print(f"[BUILD FAILED] {exc}", file=sys.stderr)
        sys.exit(1)
