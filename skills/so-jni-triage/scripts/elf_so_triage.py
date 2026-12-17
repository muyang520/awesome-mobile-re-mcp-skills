#!/usr/bin/env python3
"""Zero-dependency Android ELF (.so) Packer, PT_DYNAMIC (.init_array), JNI Export & Crypto Scanner.

Parses ELF32 and ELF64 directly via Program Headers (works even when Section Headers are stripped!).
Usage:
    python elf_so_triage.py libtarget.so [--json]

Exit Codes:
    0 - Valid ELF binary analyzed successfully
    2 - File not found
    3 - Invalid or truncated ELF binary format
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


EM_MACHINES = {3: "x86", 40: "ARM32", 62: "x86_64", 183: "ARM64 (AArch64)"}
PT_LOAD, PT_DYNAMIC = 1, 2
DT_NULL, DT_NEEDED, DT_HASH, DT_STRTAB, DT_SYMTAB = 0, 1, 4, 5, 6
DT_SYMENT, DT_INIT, DT_INIT_ARRAY, DT_INIT_ARRAYSZ = 11, 12, 25, 27

CRYPTO_SIGNATURES = {
    "AES Forward S-Box": bytes.fromhex("637c777bf26b6fc53001672bfed7ab76"),
    "AES Inverse S-Box": bytes.fromhex("52096ad53036a538bf40a39e81f3d7fb"),
    "SM4 S-Box": bytes.fromhex("d690e9fecce13db716b614c228fb2c05"),
    "SM3 Initial IV (LE)": bytes.fromhex("6f168073b9b21449d742241700068ada"),
    "SHA-256 Initial IV (LE)": bytes.fromhex("67e6096a85ae67bb72f36e3c3af54fa5"),
    "MD5 Initial IV (LE)": bytes.fromhex("0123456789abcdeffedcba9876543210"),
    "ChaCha20 / Salsa20 Constant": b"expand 32-byte k",
    "TEA / XTEA / XXTEA Delta (LE)": bytes.fromhex("b979379e"),
    "CRC32 Standard Polynomial (LE)": bytes.fromhex("2083b8ed"),
}


class TriageError(Exception):
    def __init__(self, code, message, exit_code=3):
        super().__init__(message)
        self.code = code
        self.message = message
        self.exit_code = exit_code


def vaddr_to_offset(vaddr, load_segments):
    for p_vaddr, _p_memsz, p_offset, p_filesz, _p_flags in load_segments:
        if p_vaddr <= vaddr < p_vaddr + p_filesz:
            return p_offset + (vaddr - p_vaddr)
    return None


def offset_to_vaddr(offset, load_segments):
    for p_vaddr, _p_memsz, p_offset, p_filesz, _p_flags in load_segments:
        if p_offset <= offset < p_offset + p_filesz:
            return p_vaddr + (offset - p_offset)
    return None


def read_cstring(data, offset):
    if offset is None or offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset)
    return data[offset : (end if end != -1 else offset + 256)].decode("utf-8", errors="replace")


def inspect_elf(path):
    if not os.path.isfile(path):
        raise TriageError("FILE_NOT_FOUND", f"ELF file not found: {path}", exit_code=2)

    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError as exc:
        raise TriageError("IO_ERROR", f"Cannot read file ({exc}): {path}", exit_code=2)

    if len(data) < 52 or data[:4] != b"\x7fELF":
        raise TriageError("INVALID_ELF_MAGIC", f"Not a valid ELF binary (missing \\x7fELF header): {path}", exit_code=3)

    ei_class = data[4]  # 1 = 32-bit, 2 = 64-bit
    ei_data = data[5]   # 1 = LE, 2 = BE
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        raise TriageError("UNSUPPORTED_ELF_IDENT", f"Invalid ELF class ({ei_class}) or endianness ({ei_data}): {path}", exit_code=3)

    endian = "<" if ei_data == 1 else ">"
    is64 = ei_class == 2
    min_hdr = 64 if is64 else 52
    if len(data) < min_hdr:
        raise TriageError("TRUNCATED_ELF_HEADER", f"Truncated ELF{'64' if is64 else '32'} header ({len(data)} bytes): {path}", exit_code=3)

    try:
        if is64:
            e_type, e_machine, _, e_entry, e_phoff, e_shoff, _, _, e_phentsize, e_phnum, e_shentsize, e_shnum, _ = (
                struct.unpack_from(f"{endian}HHIQQQIHHHHHH", data, 16)
            )
        else:
            e_type, e_machine, _, e_entry, e_phoff, e_shoff, _, _, e_phentsize, e_phnum, e_shentsize, e_shnum, _ = (
                struct.unpack_from(f"{endian}HHIIIIIHHHHHH", data, 16)
            )
    except struct.error as exc:
        raise TriageError("MALFORMED_ELF_HEADER", f"Malformed ELF header ({exc}): {path}", exit_code=3)

    anomalies = []
    if e_shnum == 0 or e_shoff == 0 or e_shoff >= len(data):
        anomalies.append("Section headers stripped or out-of-bounds (common commercial SO packer / obfuscator trait)")
    if b"UPX!" in data[:4096]:
        anomalies.append("UPX signature (`UPX!`) found in header")

    load_segments = []
    dyn_offset, dyn_size = None, 0
    rwx_segments = 0

    if e_phnum > 0 and e_phentsize >= (56 if is64 else 32):
        for i in range(min(e_phnum, 256)):
            off = e_phoff + i * e_phentsize
            if off + e_phentsize > len(data):
                anomalies.append("Truncated Program Header table")
                break
            try:
                if is64:
                    p_type, p_flags, p_offset, p_vaddr, _, p_filesz, p_memsz, _ = struct.unpack_from(
                        f"{endian}IIQQQQQQ", data, off
                    )
                else:
                    p_type, p_offset, p_vaddr, _, p_filesz, p_memsz, p_flags, _ = struct.unpack_from(
                        f"{endian}IIIIIIII", data, off
                    )
            except struct.error:
                break
            if p_type == PT_LOAD:
                load_segments.append((p_vaddr, p_memsz, p_offset, p_filesz, p_flags))
                if (p_flags & 0x1) and (p_flags & 0x2):
                    rwx_segments += 1
            elif p_type == PT_DYNAMIC:
                dyn_offset, dyn_size = p_offset, p_filesz

    if rwx_segments > 0:
        anomalies.append(f"{rwx_segments} writable+executable (RWX) PT_LOAD segment(s) detected (self-modifying / packed SO)")

    needed_libs = []
    needed_str_offsets = []
    strtab_vaddr = symtab_vaddr = hash_vaddr = init_vaddr = init_array_vaddr = None
    init_array_sz = 0
    syment_size = 24 if is64 else 16
    ptr_size = 8 if is64 else 4

    if dyn_offset is not None and 0 <= dyn_offset < len(data):
        step = 16 if is64 else 8
        fmt = f"{endian}qQ" if is64 else f"{endian}iI"
        end_dyn = min(len(data), dyn_offset + dyn_size)
        for pos in range(dyn_offset, end_dyn, step):
            if pos + step > end_dyn:
                break
            d_tag, d_val = struct.unpack_from(fmt, data, pos)
            if d_tag == DT_NULL:
                break
            elif d_tag == DT_NEEDED:
                needed_str_offsets.append(d_val)
            elif d_tag == DT_HASH:
                hash_vaddr = d_val
            elif d_tag == DT_STRTAB:
                strtab_vaddr = d_val
            elif d_tag == DT_SYMTAB:
                symtab_vaddr = d_val
            elif d_tag == DT_SYMENT and d_val >= syment_size:
                syment_size = d_val
            elif d_tag == DT_INIT:
                init_vaddr = d_val
            elif d_tag == DT_INIT_ARRAY:
                init_array_vaddr = d_val
            elif d_tag == DT_INIT_ARRAYSZ:
                init_array_sz = d_val

    strtab_off = vaddr_to_offset(strtab_vaddr, load_segments) if strtab_vaddr else None
    if strtab_off is not None:
        needed_libs = [read_cstring(data, strtab_off + off) for off in needed_str_offsets]

    init_constructors = []
    if init_vaddr:
        init_constructors.append(hex(init_vaddr))
    if init_array_vaddr and init_array_sz > 0:
        ia_off = vaddr_to_offset(init_array_vaddr, load_segments)
        count = init_array_sz // ptr_size
        if ia_off is not None and ia_off + init_array_sz <= len(data):
            pfmt = f"{endian}{'Q' if is64 else 'I'}"
            for idx in range(min(count, 64)):
                fn = struct.unpack_from(pfmt, data, ia_off + idx * ptr_size)[0]
                if fn:
                    init_constructors.append(hex(fn))

    jni_exports = []
    seen_export_names = set()
    has_jni_onload = False
    expected_sh_size = 64 if is64 else 40
    if e_shnum > 0 and e_shentsize >= expected_sh_size and e_shoff + e_shnum * e_shentsize <= len(data):
        sh_fmt = f"{endian}IIQQQQIIQQ" if is64 else f"{endian}IIIIIIIIII"
        sections = [struct.unpack_from(sh_fmt, data, e_shoff + i * e_shentsize) for i in range(min(e_shnum, 512))]
        for sh in sections:
            if sh[1] == 11:  # SHT_DYNSYM
                sh_offset, sh_size, sh_link, sh_entsize = sh[4], sh[5], sh[6], sh[9]
                sym_min = 24 if is64 else 16
                if sh_link < len(sections) and sh_entsize >= sym_min and sh_offset + sh_size <= len(data):
                    str_sh_offset = sections[sh_link][4]
                    for s_idx in range(min(sh_size // sh_entsize, 20000)):
                        s_pos = sh_offset + s_idx * sh_entsize
                        if is64:
                            st_name, st_info, _, st_shndx, st_value, _ = struct.unpack_from(f"{endian}IBBHQQ", data, s_pos)
                        else:
                            st_name, st_value, _, st_info, _, st_shndx = struct.unpack_from(f"{endian}IIIBBH", data, s_pos)
                        if st_shndx != 0 and st_value != 0:
                            name = read_cstring(data, str_sh_offset + st_name)
                            if name == "JNI_OnLoad":
                                has_jni_onload = True
                                if name not in seen_export_names:
                                    seen_export_names.add(name)
                                    jni_exports.append({"name": name, "vaddr": hex(st_value)})
                            elif name.startswith("Java_") and name not in seen_export_names:
                                seen_export_names.add(name)
                                jni_exports.append({"name": name, "vaddr": hex(st_value)})
    elif symtab_vaddr is not None and strtab_off is not None and hash_vaddr is not None:
        # Stripped section-header fallback via PT_DYNAMIC DT_SYMTAB + DT_HASH nchain
        sym_off = vaddr_to_offset(symtab_vaddr, load_segments)
        hash_off = vaddr_to_offset(hash_vaddr, load_segments)
        if sym_off is not None and hash_off is not None and hash_off + 8 <= len(data):
            _nbucket, nchain = struct.unpack_from(f"{endian}II", data, hash_off)
            for s_idx in range(min(nchain, 20000)):
                s_pos = sym_off + s_idx * syment_size
                if s_pos + (24 if is64 else 16) > len(data):
                    break
                if is64:
                    st_name, _st_info, _, st_shndx, st_value, _ = struct.unpack_from(f"{endian}IBBHQQ", data, s_pos)
                else:
                    st_name, st_value, _, _st_info, _, st_shndx = struct.unpack_from(f"{endian}IIIBBH", data, s_pos)
                if st_shndx != 0 and st_value != 0:
                    name = read_cstring(data, strtab_off + st_name)
                    if name == "JNI_OnLoad":
                        has_jni_onload = True
                        if name not in seen_export_names:
                            seen_export_names.add(name)
                            jni_exports.append({"name": name, "vaddr": hex(st_value)})
                    elif name.startswith("Java_") and name not in seen_export_names:
                        seen_export_names.add(name)
                        jni_exports.append({"name": name, "vaddr": hex(st_value)})
    elif b"JNI_OnLoad\x00" in data:
        has_jni_onload = True

    inline_svc0_count = 0
    if e_machine == 183 and ei_data == 1:
        svc_bytes = b"\x01\x00\x00\xd4"
        for _pv, _pm, p_offset, p_filesz, p_flags in load_segments:
            if (p_flags & 0x1) and p_filesz > 0 and p_offset + p_filesz <= len(data):
                seg = data[p_offset : p_offset + p_filesz]
                pos = 0
                while True:
                    idx = seg.find(svc_bytes, pos)
                    if idx == -1:
                        break
                    if idx % 4 == 0:
                        inline_svc0_count += 1
                    pos = idx + 4

    crypto_hits = {}
    crypto_details = {}
    for label, pattern in CRYPTO_SIGNATURES.items():
        idx = data.find(pattern)
        if idx != -1:
            vaddr = offset_to_vaddr(idx, load_segments)
            crypto_hits[label] = hex(idx)
            crypto_details[label] = {
                "file_offset": hex(idx),
                "vaddr": hex(vaddr) if vaddr is not None else None,
            }

    return {
        "ok": True,
        "file": os.path.abspath(path),
        "size_kb": round(len(data) / 1024, 1),
        "arch": EM_MACHINES.get(e_machine, f"e_machine={e_machine}"),
        "bits": 64 if is64 else 32,
        "needed_libraries": needed_libs,
        "init_constructor_count": len(init_constructors),
        "init_constructors": init_constructors[:16],
        "has_jni_onload": has_jni_onload,
        "jni_exports": jni_exports[:50],
        "inline_svc0_count": inline_svc0_count,
        "crypto_constants": crypto_hits,
        "crypto_constant_details": crypto_details,
        "packer_or_obfuscation_anomalies": anomalies,
    }


def main():
    _configure_utf8_stdio()
    parser = argparse.ArgumentParser(description="Triage Android ELF (.so) binaries without IDA/Ghidra.")
    parser.add_argument("so_file", help="Path to target .so file")
    parser.add_argument("--json", action="store_true", help="Output JSON")
    args = parser.parse_args()

    try:
        rep = inspect_elf(args.so_file)
    except TriageError as err:
        if args.json:
            print(json.dumps({"ok": False, "error_code": err.code, "error": err.message}, ensure_ascii=False, indent=2))
        else:
            print(f"[ERROR] ({err.code}) {err.message}", file=sys.stderr)
        raise SystemExit(err.exit_code)

    if args.json:
        print(json.dumps(rep, ensure_ascii=False, indent=2))
        return

    print(f"=== ELF SO Triage: {os.path.basename(rep['file'])} ({rep['arch']}, {rep['size_kb']} KB) ===")
    print(f"DT_NEEDED       : {', '.join(rep['needed_libraries']) or 'None'}")
    print(f".init_array Ctrs: {rep['init_constructor_count']} {rep['init_constructors'][:5]}")
    print(f"JNI_OnLoad      : {rep['has_jni_onload']} | JNI Exports: {len(rep['jni_exports'])}")
    if rep["inline_svc0_count"]:
        print(f"Inline ARM64 svc: {rep['inline_svc0_count']} `svc #0` site(s) in executable segments")
    crypto_text = ", ".join(
        f"{k}@off:{d['file_offset']}(va:{d['vaddr'] or '?'})" for k, d in rep["crypto_constant_details"].items()
    )
    print(f"Crypto Constants: {crypto_text or 'None matched'}")
    if rep["packer_or_obfuscation_anomalies"]:
        print("Anomalies       :")
        for a in rep["packer_or_obfuscation_anomalies"]:
            print(f"  [!] {a}")


if __name__ == "__main__":
    main()
