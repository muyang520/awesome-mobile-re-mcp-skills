#!/usr/bin/env python3
"""Zero-dependency Triage Helper for Unity IL2CPP, React Native Hermes (.hbc), and Mini-Program (.wxapkg) Artifacts.

Usage:
    python engine_artifact_triage.py <artifact_file> [--json]

Exit Codes:
    0 - Artifact inspected successfully
    2 - File not found or invalid CLI arguments
    3 - Unrecognized or truncated artifact format
"""
import argparse
import json
import os
import struct
import sys


def _configure_utf8_stdio():
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


UNITY_METADATA_MAGIC = b"\xaf\x1b\xb1\xfa"
HERMES_HBC_MAGIC = b"\xc6\x1f\xbc\x03\xc1\x03\x19\x1f"
WXAPKG_ENC_MAGIC = b"V1MMWX"


class TriageError(Exception):
    def __init__(self, code, message, exit_code=3):
        super().__init__(message)
        self.code = code
        self.message = message
        self.exit_code = exit_code


def _inspect_unity_metadata(path, data):
    if len(data) < 24:
        raise TriageError("TRUNCATED_METADATA", f"File too small for global-metadata.dat: {path}", exit_code=3)
    std_magic = data[:4] == UNITY_METADATA_MAGIC
    if not std_magic:
        return {
            "ok": True,
            "artifact_type": "unity_global_metadata",
            "file": os.path.abspath(path),
            "size_bytes": len(data),
            "standard_magic": False,
            "magic_hex": data[:8].hex(),
            "likely_encrypted": True,
            "next_action": (
                "Non-standard global-metadata.dat magic (`!= AF 1B B1 FA`). STOP static Il2CppDumper; "
                "use `frida-il2cpp-bridge` or hook `MetadataLoader::LoadMetadataFile` at runtime."
            ),
        }
    version = struct.unpack_from("<I", data, 4)[0]
    str_literal_off, str_literal_sz, str_data_off, str_data_sz = struct.unpack_from("<IIII", data, 8)
    sane_bounds = (
        str_literal_off < len(data)
        and str_literal_off + str_literal_sz <= len(data)
        and str_data_off < len(data)
        and str_data_off + str_data_sz <= len(data)
    )
    return {
        "ok": True,
        "artifact_type": "unity_global_metadata",
        "file": os.path.abspath(path),
        "size_bytes": len(data),
        "standard_magic": True,
        "metadata_version": version,
        "string_literal_count_approx": str_literal_sz // 8 if sane_bounds else None,
        "bounds_sane": sane_bounds,
        "likely_encrypted": not sane_bounds,
        "next_action": (
            f"Run `Il2CppDumper` on binary + `{os.path.basename(path)}` (metadata v{version}) and import `script.json` into IDA/Ghidra."
            if sane_bounds
            else "Header magic matches AF 1B B1 FA, but section offsets look obfuscated/out-of-bounds; verify via `frida-il2cpp-bridge`."
        ),
    }


def _inspect_js_or_hermes(path, data):
    if len(data) >= 12 and data[:8] == HERMES_HBC_MAGIC:
        hbc_version = struct.unpack_from("<I", data, 8)[0]
        file_len = struct.unpack_from("<I", data, 32)[0] if len(data) >= 36 else None
        func_count = struct.unpack_from("<I", data, 36)[0] if len(data) >= 40 else None
        string_count = struct.unpack_from("<I", data, 40)[0] if len(data) >= 44 else None
        return {
            "ok": True,
            "artifact_type": "hermes_bytecode",
            "file": os.path.abspath(path),
            "size_bytes": len(data),
            "hbc_version": hbc_version,
            "declared_file_length": file_len,
            "function_count": func_count,
            "string_count": string_count,
            "next_action": f"Decompile Hermes HBC v{hbc_version} with `hermes-dec` (`hbc-decompiler`) or `hbctool`.",
        }

    head_ascii = data[:256]
    printable = sum(1 for b in head_ascii if 32 <= b <= 126 or b in (9, 10, 13))
    if head_ascii and (printable / len(head_ascii)) >= 0.85:
        return {
            "ok": True,
            "artifact_type": "plain_metro_js",
            "file": os.path.abspath(path),
            "size_bytes": len(data),
            "next_action": "Plain JS/Metro bundle detected. Beautify with `prettier`/`webcrack` and grep `NativeModules` / `fetch` / `axios`.",
        }

    return {
        "ok": True,
        "artifact_type": "unknown_or_encrypted_bundle",
        "file": os.path.abspath(path),
        "size_bytes": len(data),
        "magic_hex": data[:8].hex(),
        "next_action": "Encrypted or custom bundle detected; hook `JSBigFileString` / `Runtime::runBytecode` in memory to dump.",
    }


def _inspect_wxapkg(path, data):
    if data[:6] == WXAPKG_ENC_MAGIC:
        return {
            "ok": True,
            "artifact_type": "wxapkg_encrypted_pc",
            "file": os.path.abspath(path),
            "size_bytes": len(data),
            "encrypted": True,
            "next_action": "PC WeChat encrypted `.wxapkg` (`V1MMWX`). Decrypt with target authorized `wxid` before unpacking.",
        }
    if len(data) < 18 or data[0] != 0xBE or data[13] != 0xED:
        raise TriageError("INVALID_WXAPKG_MAGIC", f"Invalid .wxapkg header in {path}", exit_code=3)

    index_len, body_len = struct.unpack_from(">II", data, 5)
    file_count = struct.unpack_from(">I", data, 14)[0]
    entries = []
    pos = 18
    end_idx = min(len(data), 14 + index_len)
    for _ in range(min(file_count, 500)):
        if pos + 4 > end_idx:
            break
        name_len = struct.unpack_from(">I", data, pos)[0]
        pos += 4
        if name_len > 1024 or pos + name_len + 8 > end_idx:
            break
        name = data[pos : pos + name_len].decode("utf-8", errors="replace")
        pos += name_len
        offset, size = struct.unpack_from(">II", data, pos)
        pos += 8
        entries.append({"name": name, "offset": offset, "size": size})

    return {
        "ok": True,
        "artifact_type": "wxapkg_standard",
        "file": os.path.abspath(path),
        "size_bytes": len(data),
        "encrypted": False,
        "index_length": index_len,
        "body_length": body_len,
        "file_count": file_count,
        "sample_files": [e["name"] for e in entries[:25]],
        "next_action": "Unpack standard `.wxapkg` (`app-service.js`, `app-config.json`) in an authorized audit workspace.",
    }


def inspect_artifact(path):
    if not os.path.isfile(path):
        raise TriageError("FILE_NOT_FOUND", f"Artifact file not found: {path}", exit_code=2)
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError as exc:
        raise TriageError("IO_ERROR", f"Cannot read file ({exc}): {path}", exit_code=2)

    if not data:
        raise TriageError("EMPTY_FILE", f"Artifact file is empty: {path}", exit_code=3)

    lower = os.path.basename(path).lower()
    if lower.endswith("global-metadata.dat") or data[:4] == UNITY_METADATA_MAGIC:
        return _inspect_unity_metadata(path, data)
    if lower.endswith(".wxapkg") or data[:6] == WXAPKG_ENC_MAGIC or (len(data) >= 18 and data[0] == 0xBE and data[13] == 0xED):
        return _inspect_wxapkg(path, data)
    if lower.endswith((".hbc", ".bundle", ".jsbundle", ".js")) or data[:8] == HERMES_HBC_MAGIC:
        return _inspect_js_or_hermes(path, data)

    raise TriageError("UNRECOGNIZED_ARTIFACT", f"Unrecognized IL2CPP/Hermes/wxapkg artifact format: {path}", exit_code=3)


def main():
    _configure_utf8_stdio()
    parser = argparse.ArgumentParser(description="Triage Unity global-metadata.dat, Hermes .hbc/.jsbundle, or .wxapkg artifacts.")
    parser.add_argument("artifact", help="Path to global-metadata.dat, .hbc/.jsbundle, or .wxapkg")
    parser.add_argument("--json", action="store_true", help="Output structured JSON")
    args = parser.parse_args()

    try:
        report = inspect_artifact(args.artifact)
    except TriageError as err:
        if args.json:
            print(json.dumps({"ok": False, "error_code": err.code, "error": err.message}, ensure_ascii=False, indent=2))
        else:
            print(f"[ERROR] ({err.code}) {err.message}", file=sys.stderr)
        raise SystemExit(err.exit_code)

    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return

    print(f"=== Engine Artifact Triage ({report['artifact_type']}): {os.path.basename(report['file'])} ===")
    for k, v in report.items():
        if k not in ("ok", "artifact_type", "file"):
            print(f"  {k:24s}: {v}")


if __name__ == "__main__":
    main()
