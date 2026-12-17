#!/usr/bin/env python3
"""Cross-platform iOS IPA & Mach-O Triage Tool (FairPlay `cryptid`, Embedded Frameworks, Tech-Stack Router).

Runs on Windows, Linux, and macOS using 100% Python stdlib (no Xcode `otool` required!).
Automatically inspects:
  1. Main Mach-O + every embedded `Frameworks/*.framework` binary for FairPlay `cryptid` (0 vs 1) & Fat Universal slices
  2. App development tech stack: Native ObjC, Native Swift, Flutter, UniApp (DCloud), React Native (Hermes/Metro),
     Unity IL2CPP (`global-metadata.dat` magic check), and Hybrid WebView (Capacitor/Cordova/Weex)
  3. Recommended Skill & Frida 17 script routing based on detected stack & encryption gate

Usage:
    python macho_ipa_triage.py Target.ipa [--json]
    python macho_ipa_triage.py TargetMachO [--json]

Exit Codes:
    0 - Valid IPA or Mach-O analyzed successfully
    2 - File not found
    3 - Invalid or corrupted IPA / Mach-O binary format
"""
import argparse
import json
import os
import plistlib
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


MH_MAGIC_32 = 0xFEEDFACE
MH_CIGAM_32 = 0xCEFAEDFE
MH_MAGIC_64 = 0xFEEDFACF
MH_CIGAM_64 = 0xCFFAEDFE
FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA

HERMES_HBC_MAGIC = b"\xc6\x1f\xbc\x03\xc1\x03\x19\x1f"
UNITY_METADATA_MAGIC = b"\xaf\x1b\xb1\xfa"

CPU_TYPES = {
    7: "x86",
    0x01000007: "x86_64",
    12: "ARM32",
    0x0100000C: "ARM64",
}

LC_SEGMENT = 0x01
LC_SEGMENT_64 = 0x19
LC_LOAD_DYLIB = 0x0C
LC_CODE_SIGNATURE = 0x1D
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_REEXPORT_DYLIB = 0x8000001F
LC_LOAD_UPWARD_DYLIB = 0x80000023
LC_ENCRYPTION_INFO = 0x21
LC_ENCRYPTION_INFO_64 = 0x2C


class TriageError(Exception):
    def __init__(self, code, message, exit_code=3):
        super().__init__(message)
        self.code = code
        self.message = message
        self.exit_code = exit_code


def _is_macho_header(buf):
    if len(buf) < 28:
        return False
    magic_be = struct.unpack_from(">I", buf, 0)[0]
    if magic_be in (FAT_MAGIC, FAT_CIGAM):
        return True
    magic_le = struct.unpack_from("<I", buf, 0)[0]
    return magic_le in (MH_MAGIC_32, MH_CIGAM_32, MH_MAGIC_64, MH_CIGAM_64)


def parse_macho_bytes(buf, label="binary"):
    if len(buf) < 28:
        raise TriageError("TRUNCATED_MACHO", f"Buffer too small ({len(buf)} bytes) for Mach-O: {label}", exit_code=3)

    magic_be = struct.unpack_from(">I", buf, 0)[0]
    if magic_be in (FAT_MAGIC, FAT_CIGAM):
        endian_fat = ">" if magic_be == FAT_MAGIC else "<"
        nfat = struct.unpack_from(f"{endian_fat}I", buf, 4)[0]
        if nfat == 0 or nfat > 16 or 8 + nfat * 20 > len(buf):
            raise TriageError("INVALID_FAT_HEADER", f"Invalid Fat Mach-O slice count ({nfat}) in {label}", exit_code=3)
        slices = []
        for i in range(nfat):
            cputype, _, offset, size, _ = struct.unpack_from(f"{endian_fat}IIIII", buf, 8 + i * 20)
            if offset == 0 or size == 0 or offset + size > len(buf):
                raise TriageError("OUT_OF_BOUNDS_FAT_SLICE", f"Fat slice #{i} out of bounds in {label}", exit_code=3)
            slices.append(parse_macho_bytes(buf[offset : offset + size], f"{label}[{CPU_TYPES.get(cputype, hex(cputype))}]"))
        if len(slices) == 1:
            return slices[0]
        # Prefer ARM64 slice summary at top level while preserving all slices
        primary = next((s for s in slices if s.get("arch") == "ARM64"), slices[0])
        merged = dict(primary)
        merged["fat_universal"] = True
        merged["slices"] = slices
        return merged

    magic_le = struct.unpack_from("<I", buf, 0)[0]
    if magic_le in (MH_MAGIC_64, MH_CIGAM_64):
        is64 = True
        endian = "<" if magic_le == MH_MAGIC_64 else ">"
        if len(buf) < 32:
            raise TriageError("TRUNCATED_MACHO64", f"Truncated 64-bit Mach-O header in {label}", exit_code=3)
        _, cputype, _, filetype, ncmds, sizeofcmds, flags, _ = struct.unpack_from(f"{endian}IIIIIIII", buf, 0)
        hdr_size = 32
    elif magic_le in (MH_MAGIC_32, MH_CIGAM_32):
        is64 = False
        endian = "<" if magic_le == MH_MAGIC_32 else ">"
        _, cputype, _, filetype, ncmds, sizeofcmds, flags = struct.unpack_from(f"{endian}IIIIIII", buf, 0)
        hdr_size = 28
    else:
        raise TriageError("INVALID_MACHO_MAGIC", f"Unsupported Mach-O magic {hex(magic_le)} in {label}", exit_code=3)

    cryptid = None
    cryptoff = 0
    cryptsize = 0
    dylibs = []
    sections = []
    has_restrict = False
    has_code_signature = False

    pos = hdr_size
    end_cmds = min(len(buf), hdr_size + sizeofcmds)
    for _ in range(min(ncmds, 4096)):
        if pos + 8 > end_cmds:
            break
        cmd, cmdsize = struct.unpack_from(f"{endian}II", buf, pos)
        if cmdsize < 8 or pos + cmdsize > end_cmds:
            break

        if cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64) and cmdsize >= 20:
            _, _, cryptoff, cryptsize, cryptid = struct.unpack_from(f"{endian}IIIII", buf, pos)
        elif cmd == LC_CODE_SIGNATURE:
            has_code_signature = True
        elif cmd in (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LOAD_UPWARD_DYLIB) and cmdsize >= 12:
            str_off = struct.unpack_from(f"{endian}I", buf, pos + 8)[0]
            if str_off < cmdsize:
                raw = buf[pos + str_off : pos + cmdsize].split(b"\x00", 1)[0]
                dylibs.append(raw.decode("utf-8", errors="replace"))
        elif cmd == LC_SEGMENT_64 and is64 and cmdsize >= 72:
            segname = buf[pos + 8 : pos + 24].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
            if segname.upper() == "__RESTRICT":
                has_restrict = True
            nsects = struct.unpack_from(f"{endian}I", buf, pos + 64)[0]
            sect_pos = pos + 72
            for _s in range(min(nsects, 256)):
                if sect_pos + 80 > pos + cmdsize:
                    break
                sectname = buf[sect_pos : sect_pos + 16].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                sections.append(f"{segname},{sectname}")
                sect_pos += 80
        elif cmd == LC_SEGMENT and not is64 and cmdsize >= 56:
            segname = buf[pos + 8 : pos + 24].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
            if segname.upper() == "__RESTRICT":
                has_restrict = True
            nsects = struct.unpack_from(f"{endian}I", buf, pos + 48)[0]
            sect_pos = pos + 56
            for _s in range(min(nsects, 256)):
                if sect_pos + 68 > pos + cmdsize:
                    break
                sectname = buf[sect_pos : sect_pos + 16].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                sections.append(f"{segname},{sectname}")
                sect_pos += 68

        pos += cmdsize

    has_objc = any("__objc_" in s for s in sections)
    has_swift = any("__swift5_" in s for s in sections)

    return {
        "binary": label,
        "arch": CPU_TYPES.get(cputype, hex(cputype)),
        "bits": 64 if is64 else 32,
        "pie_enabled": bool(flags & 0x200000),
        "fairplay_cryptid": cryptid,
        "fairplay_encrypted": cryptid == 1,
        "cryptoff_bytes": cryptoff,
        "cryptsize_bytes": cryptsize,
        "has_objc_metadata": has_objc,
        "has_swift_metadata": has_swift,
        "has_restrict_segment": has_restrict,
        "has_code_signature": has_code_signature,
        "linked_dylibs": dylibs,
    }


def _scan_embedded_frameworks(zf, names, app_dir):
    prefix = f"{app_dir}/Frameworks/"
    framework_dirs = sorted(
        {
            n[len(prefix) :].split("/", 1)[0]
            for n in names
            if n.startswith(prefix) and ".framework/" in n[len(prefix) :]
        }
    )
    name_set = set(names)
    framework_reports = []
    encrypted_frameworks = []

    for fw_dir in framework_dirs:
        fw_name = fw_dir[:-len(".framework")] if fw_dir.endswith(".framework") else fw_dir
        exec_entry = f"{prefix}{fw_dir}/{fw_name}"
        plist_entry = f"{prefix}{fw_dir}/Info.plist"
        if exec_entry not in name_set and plist_entry in name_set:
            try:
                fw_info = plistlib.loads(zf.read(plist_entry))
                alt_exec = fw_info.get("CFBundleExecutable", "")
                if alt_exec and f"{prefix}{fw_dir}/{alt_exec}" in name_set:
                    exec_entry = f"{prefix}{fw_dir}/{alt_exec}"
            except Exception:
                pass

        if exec_entry not in name_set:
            framework_reports.append(
                {
                    "framework": fw_dir,
                    "binary": None,
                    "scanned": False,
                    "fairplay_cryptid": None,
                    "fairplay_encrypted": False,
                }
            )
            continue

        raw = zf.read(exec_entry)
        if not _is_macho_header(raw):
            framework_reports.append(
                {
                    "framework": fw_dir,
                    "binary": exec_entry,
                    "scanned": False,
                    "fairplay_cryptid": None,
                    "fairplay_encrypted": False,
                }
            )
            continue

        try:
            parsed = parse_macho_bytes(raw, exec_entry)
            is_enc = bool(parsed.get("fairplay_encrypted"))
            if is_enc:
                encrypted_frameworks.append(fw_dir)
            framework_reports.append(
                {
                    "framework": fw_dir,
                    "binary": exec_entry,
                    "scanned": True,
                    "arch": parsed.get("arch"),
                    "bits": parsed.get("bits"),
                    "fat_universal": bool(parsed.get("fat_universal")),
                    "fairplay_cryptid": parsed.get("fairplay_cryptid"),
                    "fairplay_encrypted": is_enc,
                    "cryptsize_bytes": parsed.get("cryptsize_bytes", 0),
                    "has_objc_metadata": parsed.get("has_objc_metadata", False),
                    "has_swift_metadata": parsed.get("has_swift_metadata", False),
                }
            )
        except TriageError as exc:
            framework_reports.append(
                {
                    "framework": fw_dir,
                    "binary": exec_entry,
                    "scanned": False,
                    "error": exc.code,
                    "fairplay_cryptid": None,
                    "fairplay_encrypted": False,
                }
            )

    return framework_dirs, framework_reports, encrypted_frameworks


def _classify_tech_stack(main_macho, names=None, zf=None, app_dir=None, embedded_frameworks=None):
    names = names or []
    embedded_frameworks = embedded_frameworks or []
    fw_lower = {f.lower(): f for f in embedded_frameworks}
    dylibs = main_macho.get("linked_dylibs", [])
    dylibs_lower = " ".join(dylibs).lower()
    app_prefix = f"{app_dir}/" if app_dir else ""
    rel_names = [n[len(app_prefix) :] for n in names if not app_prefix or n.startswith(app_prefix)]
    rel_lower = [n.lower() for n in rel_names]

    detected = []
    engine_artifacts = {}

    def add_stack(stack_id, label, category, evidence):
        detected.append(
            {
                "id": stack_id,
                "name": label,
                "category": category,
                "evidence": sorted(set(evidence)),
            }
        )

    # 1. Flutter (Dart AOT / BoringSSL)
    flutter_ev = []
    for key in ("flutter.framework", "app.framework"):
        if key in fw_lower:
            flutter_ev.append(f"Frameworks/{fw_lower[key]}")
    if any("flutter_assets/" in r for r in rel_lower):
        flutter_ev.append("flutter_assets/")
    if "flutter.framework" in dylibs_lower:
        flutter_ev.append("LC_LOAD_DYLIB:Flutter.framework")
    if flutter_ev:
        add_stack("flutter", "Flutter (Dart AOT / BoringSSL)", "cross-platform", flutter_ev)

    # 2. UniApp / DCloud (Pandora / DCUni)
    uniapp_ev = []
    for fw_l, fw_orig in fw_lower.items():
        if any(tok in fw_l for tok in ("dcuni", "pandora", "dcloud", "weex")):
            if "weex" not in fw_l or any("dcuni" in k or "pandora" in k for k in fw_lower):
                uniapp_ev.append(f"Frameworks/{fw_orig}")
    for rel in rel_names:
        rl = rel.lower()
        if "pandora/apps/__uni__" in rl or "/apps/__uni__" in rl or rl.startswith("apps/__uni__"):
            uniapp_ev.append(rel.split("/www/")[0] if "/www/" in rl else rel)
            break
    if any(tok in dylibs_lower for tok in ("dcunibase", "pandoraapi", "libpdrcore")):
        uniapp_ev.append("LC_LOAD_DYLIB:DCloud/UniApp")
    if uniapp_ev:
        add_stack("uniapp", "UniApp / DCloud", "cross-platform", uniapp_ev)

    # 3. Unity IL2CPP (`UnityFramework.framework` + `global-metadata.dat`)
    unity_ev = []
    if "unityframework.framework" in fw_lower:
        unity_ev.append(f"Frameworks/{fw_lower['unityframework.framework']}")
    meta_entries = [n for n in names if n.lower().endswith("global-metadata.dat")]
    if meta_entries:
        meta_path = meta_entries[0]
        unity_ev.append(meta_path[len(app_prefix) :] if app_prefix and meta_path.startswith(app_prefix) else meta_path)
        if zf is not None:
            hdr = zf.read(meta_path)[:12]
            if len(hdr) >= 8:
                std_magic = hdr[:4] == UNITY_METADATA_MAGIC
                meta_ver = struct.unpack_from("<I", hdr, 4)[0] if std_magic else None
                engine_artifacts["unity_global_metadata"] = {
                    "entry": meta_path,
                    "standard_magic": std_magic,
                    "metadata_version": meta_ver,
                    "likely_encrypted": not std_magic,
                }
    if unity_ev:
        add_stack("unity-il2cpp", "Unity IL2CPP", "game-engine", unity_ev)

    # 4. React Native (Hermes Bytecode vs Metro JS)
    rn_hermes_ev = []
    rn_metro_ev = []
    if "hermes.framework" in fw_lower:
        rn_hermes_ev.append(f"Frameworks/{fw_lower['hermes.framework']}")
    jsbundle_entries = [n for n in names if n.lower().endswith((".jsbundle", "index.ios.bundle"))]
    if jsbundle_entries and zf is not None:
        selected_rel = None
        for bundle_path in jsbundle_entries:
            rel_bundle = bundle_path[len(app_prefix) :] if app_prefix and bundle_path.startswith(app_prefix) else bundle_path
            hdr = zf.read(bundle_path)[:16]
            if hdr.startswith(HERMES_HBC_MAGIC) and len(hdr) >= 12:
                hbc_ver = struct.unpack_from("<I", hdr, 8)[0]
                rn_hermes_ev.append(f"{rel_bundle} (Hermes HBC v{hbc_ver})")
                engine_artifacts["hermes_bytecode"] = {"entry": bundle_path, "hbc_version": hbc_ver}
                break
            if selected_rel is None:
                selected_rel = rel_bundle
        if not rn_hermes_ev and selected_rel:
            rn_metro_ev.append(selected_rel)
    if "react.framework" in fw_lower or "react-core" in dylibs_lower:
        (rn_hermes_ev if rn_hermes_ev else rn_metro_ev).append("React.framework")
    if rn_hermes_ev:
        add_stack("react-native-hermes", "React Native (Hermes Bytecode)", "cross-platform", rn_hermes_ev)
    elif rn_metro_ev:
        add_stack("react-native-metro", "React Native (Metro JS)", "cross-platform", rn_metro_ev)

    # 5. Hybrid WebView (Capacitor / Cordova / Standalone Weex)
    hybrid_ev = []
    for key in ("capacitor.framework", "cordova.framework", "weexsdk.framework"):
        if key in fw_lower and not (key == "weexsdk.framework" and uniapp_ev):
            hybrid_ev.append(f"Frameworks/{fw_lower[key]}")
    if any(r in ("capacitor.config.json", "public/index.html", "www/index.html") for r in rel_lower):
        if any(r in ("capacitor.config.json", "config.xml") for r in rel_lower):
            hybrid_ev.append("Hybrid WebView bundle (www/ or public/)")
    if hybrid_ev:
        add_stack("hybrid-webview", "Hybrid WebView (Capacitor/Cordova/Weex)", "hybrid", hybrid_ev)

    # 6. Native Swift
    swift_ev = []
    if main_macho.get("has_swift_metadata"):
        swift_ev.append("__swift5_* Mach-O sections")
    if "libswiftcore" in dylibs_lower or any(k.startswith("libswift") for k in fw_lower):
        swift_ev.append("libswiftCore linkage")
    if swift_ev:
        add_stack("native-swift", "Native Swift", "native", swift_ev)

    # 7. Native Objective-C
    objc_ev = []
    if main_macho.get("has_objc_metadata"):
        objc_ev.append("__objc_* Mach-O sections")
    if "libobjc.a.dylib" in dylibs_lower:
        objc_ev.append("libobjc.A.dylib linkage")
    if objc_ev:
        add_stack("native-objc", "Native Objective-C", "native", objc_ev)

    if not detected:
        add_stack("native-c-cpp", "Native C/C++ Mach-O", "native", ["No ObjC/Swift/cross-platform markers"])

    # Determine primary stack (cross-platform/game engines take routing priority over host Swift/ObjC shell)
    non_native = [s for s in detected if s["category"] != "native"]
    if non_native:
        primary_stack = non_native[0]["id"]
    elif any(s["id"] == "native-swift" for s in detected) and any(s["id"] == "native-objc" for s in detected):
        primary_stack = "native-swift+objc"
    else:
        primary_stack = detected[0]["id"]

    return detected, primary_stack, engine_artifacts


def _build_workflow_routing(primary_stack, detected_stacks, any_encrypted, encrypted_frameworks, engine_artifacts):
    stack_ids = {s["id"] for s in detected_stacks}
    skills = ["ios-macho-re"]
    hints = []

    if any_encrypted:
        if encrypted_frameworks:
            hints.append(
                f"FairPlay cryptid=1 detected (main or frameworks: {', '.join(encrypted_frameworks)}): "
                "STOP static decompilation until decrypted on an authorized test device and re-verified as cryptid=0."
            )
        else:
            hints.append(
                "FairPlay cryptid=1 detected on main executable: STOP static decompilation until decrypted "
                "on an authorized test device and re-verified as cryptid=0."
            )

    if "flutter" in stack_ids:
        skills.append("flutter-https-capture")
        hints.append(
            "Flutter detected: business logic lives in `Frameworks/App.framework` (Dart AOT) and TLS uses BoringSSL "
            "inside `Frameworks/Flutter.framework`. Use `flutter-https-capture` + `frida17_flutter_boringssl_bypass.js`."
        )

    if stack_ids & {"uniapp", "unity-il2cpp", "react-native-hermes", "react-native-metro"}:
        skills.append("il2cpp-hermes-miniapp")
        if "uniapp" in stack_ids:
            hints.append(
                "UniApp / DCloud detected: inspect `apps/__UNI__*/www/app-service.js` and `Pandora`/`DCUni` bridges before reversing native Mach-O."
            )
        if "unity-il2cpp" in stack_ids:
            meta = engine_artifacts.get("unity_global_metadata", {})
            if meta.get("likely_encrypted"):
                hints.append(
                    "Unity IL2CPP detected with NON-STANDARD `global-metadata.dat` magic (likely encrypted): "
                    "use `frida-il2cpp-bridge` runtime dump instead of static `Il2CppDumper`."
                )
            else:
                hints.append(
                    "Unity IL2CPP detected: run `Il2CppDumper` on `UnityFramework` + `global-metadata.dat`, then restore symbols in IDA/Ghidra."
                )
        if "react-native-hermes" in stack_ids:
            hbc_ver = engine_artifacts.get("hermes_bytecode", {}).get("hbc_version")
            hints.append(
                f"React Native Hermes bytecode detected (HBC v{hbc_ver}): decompile `.jsbundle` with `hermes-dec`/`hbctool` "
                "and inspect `RCT_EXPORT_METHOD` native bridges."
            )

    if "native-swift" in stack_ids:
        hints.append(
            "Swift metadata detected: pure Swift `struct`/`final` functions use static direct dispatch (hook via `mod.base.add(offset)` + `frida17_ios_runtime_inspector.js`)."
        )
    if "native-objc" in stack_ids:
        hints.append(
            "Objective-C runtime detected: start with `frida17_ios_network_and_pinning.js` and `frida17_ios_crypto_tracer.js` to capture plaintext HTTP & CommonCrypto vectors."
        )

    skills.append("anti-analysis-bypass")
    skills.append("protocol-sign-reconstruct")

    # Deduplicate while preserving order
    ordered_skills = []
    for sk in skills:
        if sk not in ordered_skills:
            ordered_skills.append(sk)

    return ordered_skills, hints


def _extract_ipa_capture_hints(info, names, app_dir, primary_stack):
    url_schemes = []
    for entry in info.get("CFBundleURLTypes") or []:
        if isinstance(entry, dict):
            for scheme in entry.get("CFBundleURLSchemes") or []:
                if isinstance(scheme, str) and scheme.strip():
                    url_schemes.append(scheme.strip())

    ats = info.get("NSAppTransportSecurity")
    ats_allows_arbitrary = False
    ats_domains = []
    if isinstance(ats, dict):
        ats_allows_arbitrary = bool(ats.get("NSAllowsArbitraryLoads"))
        exc_domains = ats.get("NSExceptionDomains")
        if isinstance(exc_domains, dict):
            ats_domains = sorted(str(k) for k in exc_domains.keys())

    queried_schemes = [
        str(s) for s in (info.get("LSApplicationQueriesSchemes") or []) if isinstance(s, str)
    ][:30]

    plugin_prefix = f"{app_dir}/PlugIns/"
    extensions = sorted(
        {
            n[len(plugin_prefix) :].split("/", 1)[0]
            for n in names
            if n.startswith(plugin_prefix) and ".appex/" in n[len(plugin_prefix) :]
        }
    )

    transport_mode = "flutter_tun_boringssl" if primary_stack == "flutter" else "ios_wifi_proxy_or_nsurlsession_hook"
    pinning_script = (
        "skills/flutter-https-capture/scripts/frida17_flutter_boringssl_bypass.js"
        if primary_stack == "flutter"
        else "skills/ios-macho-re/scripts/frida17_ios_network_and_pinning.js"
    )
    suggested_filter = " | ".join(f"~d {d}" for d in ats_domains[:5]) if ats_domains else None

    return {
        "url_schemes": sorted(set(url_schemes)),
        "queried_schemes": queried_schemes,
        "ats_allows_arbitrary_loads": ats_allows_arbitrary,
        "ats_exception_domains": ats_domains,
        "app_extensions": extensions,
        "recommended_transport": transport_mode,
        "recommended_pinning_script": pinning_script,
        "suggested_mitm_filter": suggested_filter,
    }


def inspect_target(path):
    if not os.path.isfile(path):
        raise TriageError("FILE_NOT_FOUND", f"Target file not found: {path}", exit_code=2)

    if path.lower().endswith(".ipa") or zipfile.is_zipfile(path):
        try:
            with zipfile.ZipFile(path, "r") as zf:
                names = zf.namelist()
                plist_candidates = [
                    n for n in names if n.startswith("Payload/") and n.endswith(".app/Info.plist") and n.count("/") == 2
                ]
                if not plist_candidates:
                    raise TriageError("INVALID_IPA_LAYOUT", f"No Payload/*.app/Info.plist found in archive: {path}", exit_code=3)

                plist_path = plist_candidates[0]
                app_dir = os.path.dirname(plist_path)
                info = plistlib.loads(zf.read(plist_path))
                exec_name = info.get("CFBundleExecutable", "")
                exec_entry = f"{app_dir}/{exec_name}"
                if exec_entry not in names:
                    raise TriageError("MISSING_IPA_EXECUTABLE", f"Executable {exec_entry} missing from IPA", exit_code=3)
                main_macho = parse_macho_bytes(zf.read(exec_entry), exec_entry)

                frameworks, framework_reports, encrypted_frameworks = _scan_embedded_frameworks(zf, names, app_dir)
                tech_stacks, primary_stack, engine_artifacts = _classify_tech_stack(
                    main_macho, names=names, zf=zf, app_dir=app_dir, embedded_frameworks=frameworks
                )
                any_encrypted = bool(main_macho.get("fairplay_encrypted")) or bool(encrypted_frameworks)
                recommended_skills, workflow_hints = _build_workflow_routing(
                    primary_stack, tech_stacks, any_encrypted, encrypted_frameworks, engine_artifacts
                )
                capture_hints = _extract_ipa_capture_hints(info, names, app_dir, primary_stack)

                return {
                    "ok": True,
                    "type": "IPA Archive",
                    "file": os.path.abspath(path),
                    "bundle_id": info.get("CFBundleIdentifier"),
                    "version": info.get("CFBundleShortVersionString"),
                    "min_ios": info.get("MinimumOSVersion"),
                    "primary_stack": primary_stack,
                    "tech_stacks": tech_stacks,
                    "engine_artifacts": engine_artifacts,
                    "any_fairplay_encrypted": any_encrypted,
                    "encrypted_frameworks": encrypted_frameworks,
                    "executable": main_macho,
                    "embedded_frameworks": frameworks,
                    "framework_reports": framework_reports,
                    "capture_hints": capture_hints,
                    "recommended_skills": recommended_skills,
                    "workflow_hints": workflow_hints,
                }
        except zipfile.BadZipFile as exc:
            raise TriageError("CORRUPTED_IPA_ZIP", f"Invalid IPA ZIP archive ({exc}): {path}", exit_code=3)
        except plistlib.InvalidFileException as exc:
            raise TriageError("INVALID_INFO_PLIST", f"Corrupted Info.plist ({exc}): {path}", exit_code=3)

    try:
        with open(path, "rb") as f:
            buf = f.read()
    except OSError as exc:
        raise TriageError("IO_ERROR", f"Cannot read file ({exc}): {path}", exit_code=2)

    main_macho = parse_macho_bytes(buf, os.path.basename(path))
    tech_stacks, primary_stack, engine_artifacts = _classify_tech_stack(main_macho)
    any_encrypted = bool(main_macho.get("fairplay_encrypted"))
    recommended_skills, workflow_hints = _build_workflow_routing(
        primary_stack, tech_stacks, any_encrypted, [], engine_artifacts
    )

    return {
        "ok": True,
        "type": "Mach-O Binary",
        "file": os.path.abspath(path),
        "primary_stack": primary_stack,
        "tech_stacks": tech_stacks,
        "any_fairplay_encrypted": any_encrypted,
        "executable": main_macho,
        "recommended_skills": recommended_skills,
        "workflow_hints": workflow_hints,
    }


def main():
    _configure_utf8_stdio()
    parser = argparse.ArgumentParser(
        description="Inspect iOS IPA / Mach-O FairPlay cryptid, embedded frameworks, and app tech stack."
    )
    parser.add_argument("target", help="Path to .ipa or Mach-O binary")
    parser.add_argument("--json", action="store_true", help="Output JSON")
    args = parser.parse_args()

    try:
        rep = inspect_target(args.target)
    except TriageError as err:
        if args.json:
            print(json.dumps({"ok": False, "error_code": err.code, "error": err.message}, ensure_ascii=False, indent=2))
        else:
            print(f"[ERROR] ({err.code}) {err.message}", file=sys.stderr)
        raise SystemExit(err.exit_code)

    if args.json:
        print(json.dumps(rep, ensure_ascii=False, indent=2))
        return

    exe = rep["executable"]
    print(f"=== iOS Triage Report ({rep['type']}): {os.path.basename(rep['file'])} ===")
    if rep["type"] == "IPA Archive":
        print(f"Bundle ID       : {rep['bundle_id']} (v{rep['version']}, min iOS {rep['min_ios']})")
        print(f"Frameworks ({len(rep['embedded_frameworks'])})  : {', '.join(rep['embedded_frameworks']) or 'None'}")
        if rep["encrypted_frameworks"]:
            print(f"Encrypted FWs   : {', '.join(rep['encrypted_frameworks'])} (cryptid=1!)")
        hints = rep.get("capture_hints") or {}
        if hints.get("ats_exception_domains"):
            print(f"ATS Domains     : {', '.join(hints['ats_exception_domains'])}")
        if hints.get("url_schemes"):
            print(f"URL Schemes     : {', '.join(hints['url_schemes'])}")
        if hints.get("app_extensions"):
            print(f"App Extensions  : {', '.join(hints['app_extensions'])}")
    print(f"Primary Stack   : {rep['primary_stack']}")
    print(f"Detected Stacks : {', '.join(s['name'] for s in rep['tech_stacks'])}")
    print(f"Architecture    : {exe.get('arch')} (Universal Fat: {bool(exe.get('fat_universal'))})")
    print(
        f"FairPlay cryptid: {exe.get('fairplay_cryptid')} -> "
        f"{'ENCRYPTED (STOP STATIC DECOMPILATION!)' if exe.get('fairplay_encrypted') else 'Decrypted (Ready for IDA/Ghidra)'}"
    )
    print(
        f"Metadata        : ObjC={exe.get('has_objc_metadata')} | "
        f"Swift={exe.get('has_swift_metadata')} | __RESTRICT={exe.get('has_restrict_segment')}"
    )
    print(f"Skill Routing   : {' -> '.join(rep['recommended_skills'])}")
    for hint in rep.get("workflow_hints", []):
        print(f"  * {hint}")


if __name__ == "__main__":
    main()
