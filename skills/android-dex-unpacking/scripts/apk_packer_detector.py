#!/usr/bin/env python3
"""Zero-dependency Android APK Packer, Signature Scheme (V1/V2/V3), and Framework Detector.

Usage:
    python apk_packer_detector.py target.apk [--json]

Exit Codes:
    0 - Valid APK analyzed successfully
    2 - File not found or invalid CLI arguments
    3 - Corrupted or non-ZIP/APK file format
"""
import argparse
import json
import os
import struct
import sys
import zipfile


def _configure_utf8_stdio():
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


PACKER_SIGNATURES = {
    "360 Jiagu (奇虎360加固)": ["libjiagu.so", "libjiagu_a64.so", "libjiagu_x86.so", "libjiagu_ls.so", ".appkey"],
    "Tencent Legu / VasDolly (腾讯乐固/御安全)": ["libshella", "libshellx", "libtup.so", "0000000lllll.dex", "tosversion"],
    "Bangcle / SecNeo (梆梆加固)": ["libSecShell.so", "libSecShell_art.so", "libDexHelper.so", "libDexHelper-x86.so", "assets/secData0.jar"],
    "IJiami (爱加密)": ["libexec.so", "libexecmain.so", "ijiami.dat", "ijiami.ajm"],
    "Naga (娜迦加固)": ["libchaosvmp.so", "libddog.so", "libfdog.so"],
    "NetEase Yidun (网易易盾)": ["libnesec.so", "assets/data.db", "libashield.so"],
    "AlibabaSecurity (阿里聚安全)": ["libsgmain.so", "libsgsecuritybody.so", "libmobisec.so", "libdemolish.so"],
    "Baidu Protect (百度加固)": ["libbaiduprotect.so", "baiduprotect1.jar"],
    "Dingxiang (顶象加固)": ["libx3g.so", "libdxbase.so"],
    "Tongfudun / Payegis (通付盾)": ["libegis.so", "libNSaferOnly.so"],
    "ByteDance / Pangolin (字节安全组件)": ["libmsaoaidsec.so", "libmetasec_ml.so"],
    "KiwiSec (几维安全)": ["libkwscmm.so", "libkwscr.so", "libkwslinker.so"],
    "Virbox / SenseShield (深思数盾)": ["libvirbox32.so", "libvirbox64.so"],
    "ApkProtect": ["libAPKProtect.so"],
    "Secenh (梆梆安全增强版)": ["libsecenh.so", "libsecenh_a64.so"],
    "Rising / Haiyunan (瑞星/海云安)": ["librsprotect.so", "libitsec.so"],
    "Coral Lingyu (珊瑚灵御)": ["libreincp.so", "libreincp_x86.so"],
    "ChinaMobile MogoSec (移动安全加固)": ["libcmvmp.so", "libmogosec_dex.so", "libmogosec_sodecrypt.so"],
}

FRAMEWORK_SIGNATURES = {
    "Flutter": ["libflutter.so", "libapp.so", "flutter_assets/"],
    "Unity IL2CPP": ["libil2cpp.so", "assets/bin/Data/Managed/Metadata/global-metadata.dat"],
    "React Native": ["libreactnativejni.so", "libhermes.so", "assets/index.android.bundle"],
    "UniApp / DCloud": ["libweexcore.so", "io/dcloud/", "assets/apps/"],
    "Cronet / BoringSSL Custom Stack": ["libsscronet.so", "libcronet.", "libttboringssl.so"],
    "Xamarin / .NET MAUI": ["libmonodroid.so", "libmonosgen-2.0.so", "assemblies/blobs.bin"],
}

APK_SIG_BLOCK_MAGIC = b"APK Sig Block 42"
SIG_SCHEME_IDS = {
    0x7109871A: "V2 (APK Signature Scheme v2)",
    0xF05368C0: "V3 (APK Signature Scheme v3)",
    0x1B93AD61: "V3.1 (APK Signature Scheme v3.1)",
}


class TriageError(Exception):
    def __init__(self, code, message, exit_code=3):
        super().__init__(message)
        self.code = code
        self.message = message
        self.exit_code = exit_code


def detect_apk_signing_schemes(apk_path, namelist):
    schemes = []
    if any(n.startswith("META-INF/") and n.upper().endswith((".RSA", ".DSA", ".EC")) for n in namelist):
        schemes.append("V1 (JAR Signature)")

    try:
        with open(apk_path, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            tail_len = min(size, 65557)
            f.seek(size - tail_len)
            tail = f.read(tail_len)
            eocd_pos = tail.rfind(b"PK\x05\x06")
            if eocd_pos == -1 or eocd_pos + 20 > len(tail):
                return schemes
            cd_offset = struct.unpack_from("<I", tail, eocd_pos + 16)[0]
            if cd_offset < 32 or cd_offset > size:
                return schemes

            f.seek(cd_offset - 24)
            footer = f.read(24)
            if len(footer) < 24:
                return schemes
            size_of_block = struct.unpack("<Q", footer[:8])[0]
            magic = footer[8:24]
            if magic != APK_SIG_BLOCK_MAGIC:
                return schemes

            block_start = cd_offset - size_of_block - 8
            if block_start < 0:
                return schemes
            f.seek(block_start)
            size_top = struct.unpack("<Q", f.read(8))[0]
            if size_top != size_of_block:
                return schemes

            pairs_end = cd_offset - 24
            while f.tell() + 12 <= pairs_end:
                pair_len = struct.unpack("<Q", f.read(8))[0]
                if pair_len < 4 or f.tell() + pair_len > pairs_end:
                    break
                pair_id = struct.unpack("<I", f.read(4))[0]
                if pair_id in SIG_SCHEME_IDS and SIG_SCHEME_IDS[pair_id] not in schemes:
                    schemes.append(SIG_SCHEME_IDS[pair_id])
                f.seek(pair_len - 4, os.SEEK_CUR)
    except (OSError, struct.error):
        pass
    return schemes


def inspect_apk(apk_path):
    if not os.path.isfile(apk_path):
        raise TriageError("FILE_NOT_FOUND", f"APK file not found: {apk_path}", exit_code=2)

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            infos = zf.infolist()
            names = [i.filename for i in infos]
            if not names:
                raise TriageError("EMPTY_ARCHIVE", f"Archive contains zero entries: {apk_path}", exit_code=3)

            dex_files = []
            for info in infos:
                if info.filename.endswith(".dex") and "/" not in info.filename:
                    with zf.open(info.filename) as df:
                        header = df.read(112)
                    magic_ok = len(header) >= 8 and header[:4] == b"dex\n"
                    dex_files.append({
                        "name": info.filename,
                        "size_bytes": info.file_size,
                        "valid_dex_magic": magic_ok,
                    })

            hermes_bytecode = False
            hermes_version = None
            unity_metadata_info = None
            engine_artifacts = {}
            if "assets/index.android.bundle" in names:
                with zf.open("assets/index.android.bundle") as bf:
                    bundle_head = bf.read(16)
                hermes_bytecode = len(bundle_head) >= 8 and bundle_head[:8] == b"\xc6\x1f\xbc\x03\xc1\x03\x19\x1f"
                if hermes_bytecode and len(bundle_head) >= 12:
                    hermes_version = struct.unpack_from("<I", bundle_head, 8)[0]
                    engine_artifacts["hermes_bytecode"] = {
                        "entry": "assets/index.android.bundle",
                        "hbc_version": hermes_version,
                    }

            meta_entries = [n for n in names if n.lower().endswith("global-metadata.dat")]
            if meta_entries:
                meta_entry = meta_entries[0]
                with zf.open(meta_entry) as mf:
                    mhead = mf.read(12)
                std_magic = len(mhead) >= 4 and mhead[:4] == b"\xaf\x1b\xb1\xfa"
                meta_ver = struct.unpack_from("<I", mhead, 4)[0] if std_magic and len(mhead) >= 8 else None
                unity_metadata_info = {
                    "entry": meta_entry,
                    "standard_magic": std_magic,
                    "metadata_version": meta_ver,
                    "likely_encrypted": not std_magic,
                }
                engine_artifacts["unity_global_metadata"] = unity_metadata_info

            data_db_is_sqlite = False
            if "assets/data.db" in names:
                with zf.open("assets/data.db") as dbf:
                    data_db_is_sqlite = dbf.read(16) == b"SQLite format 3\x00"
    except zipfile.BadZipFile as exc:
        raise TriageError("INVALID_APK_ZIP", f"Not a valid ZIP/APK archive ({exc}): {apk_path}", exit_code=3)
    except (OSError, RuntimeError, zlib_err()) as exc:
        raise TriageError("CORRUPTED_APK_ENTRY", f"Failed reading APK entries ({exc}): {apk_path}", exit_code=3)

    matched_packers = {}
    for packer, needles in PACKER_SIGNATURES.items():
        hits = [n for n in names if any(nd in n for nd in needles)]
        if packer.startswith("NetEase Yidun") and hits == ["assets/data.db"] and data_db_is_sqlite:
            # Avoid false positive on normal apps bundling a plain SQLite database at assets/data.db
            hits = []
        if hits:
            matched_packers[packer] = hits[:5]

    matched_frameworks = {}
    for fw, needles in FRAMEWORK_SIGNATURES.items():
        hits = [n for n in names if any(nd in n for nd in needles)]
        if hits:
            matched_frameworks[fw] = hits[:5]
    if hermes_bytecode:
        matched_frameworks["React Native Hermes Bytecode (.hbc)"] = ["assets/index.android.bundle"]

    native_abis = sorted({
        n.split("/")[1] for n in names if n.startswith("lib/") and len(n.split("/")) >= 3
    })

    schemes = detect_apk_signing_schemes(apk_path, names)
    stub_dex_suspect = (
        len(dex_files) == 1
        and dex_files[0]["size_bytes"] < 180_000
        and len(native_abis) > 0
    )

    recommendations = []
    if matched_packers or stub_dex_suspect:
        recommendations.append(
            "PACKED APK DETECTED: Dump DEX from runtime memory first (frida-dexdump / Youpk / FART) and locate secondary DexClassLoader."
        )
    if "Flutter" in matched_frameworks:
        recommendations.append("FLUTTER DETECTED: Activate `flutter-https-capture` skill and inspect `libapp.so` with `blutter`.")
    if "Unity IL2CPP" in matched_frameworks:
        if unity_metadata_info and unity_metadata_info.get("likely_encrypted"):
            recommendations.append(
                "UNITY IL2CPP WITH ENCRYPTED METADATA DETECTED: `global-metadata.dat` lacks AF 1B B1 FA magic; "
                "use `il2cpp-hermes-miniapp` (`frida-il2cpp-bridge`) instead of static Il2CppDumper."
            )
        else:
            recommendations.append("UNITY IL2CPP DETECTED: Activate `il2cpp-hermes-miniapp` skill (run Il2CppDumper on libil2cpp.so + global-metadata.dat).")
    if "React Native Hermes Bytecode (.hbc)" in matched_frameworks:
        ver_str = f" (HBC v{hermes_version})" if hermes_version is not None else ""
        recommendations.append(f"HERMES BYTECODE DETECTED{ver_str}: Activate `il2cpp-hermes-miniapp` skill (`hermes-dec` / `hbctool`).")
    elif "React Native" in matched_frameworks:
        recommendations.append("REACT NATIVE DETECTED: Inspect `assets/index.android.bundle` with `engine_artifact_triage.py` (`il2cpp-hermes-miniapp`).")
    if "UniApp / DCloud" in matched_frameworks:
        recommendations.append("UNIAPP / DCLOUD DETECTED: Activate `il2cpp-hermes-miniapp` and inspect `assets/apps/__UNI__*/www/app-service.js`.")
    if "Cronet / BoringSSL Custom Stack" in matched_frameworks:
        recommendations.append("CUSTOM CRONET / BORINGSSL DETECTED: Hook BoringSSL verify callbacks (`android-frida-hook` / `flutter-https-capture`) instead of Java TrustManager.")
    if "Xamarin / .NET MAUI" in matched_frameworks:
        recommendations.append("XAMARIN / .NET MAUI DETECTED: Inspect managed `.dll` / `assemblies/blobs.bin` via `dnSpy-MCP` or `ilspy-mcp-server`.")
    if any("V2" in s or "V3" in s for s in schemes):
        recommendations.append("APK Signature V2/V3 present: Repackaging without bypassing signature verification may trigger tamper checks.")

    return {
        "ok": True,
        "file": os.path.abspath(apk_path),
        "size_mb": round(os.path.getsize(apk_path) / (1024 * 1024), 2),
        "signing_schemes": schemes,
        "native_abis": native_abis,
        "dex_count": len(dex_files),
        "dex_files": dex_files,
        "stub_dex_suspect": stub_dex_suspect,
        "detected_packers": matched_packers,
        "detected_frameworks": matched_frameworks,
        "engine_artifacts": engine_artifacts,
        "recommendations": recommendations,
    }


def zlib_err():
    import zlib
    return zlib.error


def main():
    _configure_utf8_stdio()
    parser = argparse.ArgumentParser(description="Detect Android APK packers, V1/V2/V3 signatures, and frameworks.")
    parser.add_argument("apk", help="Path to target .apk file")
    parser.add_argument("--json", action="store_true", help="Output structured JSON")
    args = parser.parse_args()

    try:
        report = inspect_apk(args.apk)
    except TriageError as err:
        if args.json:
            print(json.dumps({"ok": False, "error_code": err.code, "error": err.message}, ensure_ascii=False, indent=2))
        else:
            print(f"[ERROR] ({err.code}) {err.message}", file=sys.stderr)
        raise SystemExit(err.exit_code)

    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return

    print(f"=== APK Triage Report: {os.path.basename(report['file'])} ({report['size_mb']} MB) ===")
    print(f"Signing Schemes : {', '.join(report['signing_schemes']) or 'None detected'}")
    print(f"Native ABIs     : {', '.join(report['native_abis']) or 'Java-only (no lib/)'}")
    print(f"Root DEX Files  : {report['dex_count']} (Stub suspect: {report['stub_dex_suspect']})")
    print(f"Detected Packers: {', '.join(report['detected_packers'].keys()) or 'None matched'}")
    print(f"Frameworks      : {', '.join(report['detected_frameworks'].keys()) or 'Standard Android SDK'}")
    if report["recommendations"]:
        print("\nNext Actions:")
        for rec in report["recommendations"]:
            print(f"  - {rec}")


if __name__ == "__main__":
    main()
