#!/usr/bin/env python3
"""Differential HTTP Packet Analyzer for Mobile API Signature Reconstruction.

Compares 2+ raw HTTP request files to isolate static constants, timestamps,
nonces, and candidate signature/encrypted fields.

Usage:
    python http_packet_differ.py req1.http req2.http [req3.http] [--json]

Exit Codes:
    0 - Packets compared successfully
    2 - Missing input file or fewer than 2 packets provided
    3 - Empty or unparseable HTTP capture file
"""
import argparse
import base64
import json
import os
import re
import sys
import urllib.parse


def _configure_utf8_stdio():
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


class TriageError(Exception):
    def __init__(self, code, message, exit_code=2):
        super().__init__(message)
        self.code = code
        self.message = message
        self.exit_code = exit_code


def classify_value(val):
    v = str(val).strip()
    if not v:
        return "empty"
    if v.isdigit() and len(v) == 10 and v.startswith(("16", "17", "18", "19")):
        return "timestamp_unix_sec (10-digit)"
    if v.isdigit() and len(v) == 13 and v.startswith(("16", "17", "18", "19")):
        return "timestamp_unix_ms (13-digit)"
    if UUID_RE.match(v):
        return "uuid_v4_nonce"
    if HEX_RE.match(v):
        bits = len(v) * 4
        algo_map = {
            128: "hex_128bit (MD5 / HMAC-MD5 / AES-block)",
            160: "hex_160bit (SHA-1 / HMAC-SHA1)",
            256: "hex_256bit (SHA-256 / HMAC-SHA256 / SM3)",
            512: "hex_512bit (SHA-512 / HMAC-SHA512)",
        }
        return algo_map.get(bits, f"hex_{len(v)}chars ({bits}-bit)")
    if v.count(".") == 2 and v.startswith("eyJ"):
        return "jwt_token"
    if len(v) >= 24 and re.match(r"^[A-Za-z0-9+/_-]+={0,2}$", v):
        try:
            padded = v + "=" * ((4 - len(v) % 4) % 4)
            raw = base64.urlsafe_b64decode(padded.encode("ascii"))
            if len(raw) % 16 == 0:
                return f"base64_{len(raw)}B_block_aligned (likely AES/SM4 CBC/ECB)"
            return f"base64_{len(raw)}B (likely AES-GCM / Protobuf / custom)"
        except Exception:
            pass
    return "string_or_custom"


def _flatten_json(obj, prefix="json", depth=0, max_depth=4):
    flat = {}
    if depth >= max_depth:
        flat[prefix] = json.dumps(obj, ensure_ascii=False)
        return flat
    if isinstance(obj, dict):
        for k, v in obj.items():
            key_path = f"{prefix}.{k}" if prefix != "json" else f"json:{k}"
            if isinstance(v, dict):
                flat.update(_flatten_json(v, key_path, depth + 1, max_depth))
            elif isinstance(v, list):
                flat[key_path] = json.dumps(v, ensure_ascii=False)
            else:
                flat[key_path] = str(v)
    else:
        flat["body:json"] = json.dumps(obj, ensure_ascii=False)
    return flat


def _looks_like_form_urlencoded(raw_body):
    if "=" not in raw_body:
        return False
    # Avoid misclassifying Base64 ciphertext payloads ending in '=' or '=='
    if re.match(r"^[A-Za-z0-9+/_\r\n-]+={1,2}$", raw_body.strip()):
        return False
    return bool(re.match(r"^[^=\s&]+=[^&]*(?:&[^=\s&]+=[^&]*)*$", raw_body.strip()))


def parse_raw_http(text, source_name="<input>"):
    lines = text.strip().splitlines()
    if not lines:
        raise TriageError("EMPTY_HTTP_PACKET", f"HTTP capture file is empty: {source_name}", exit_code=3)

    first = lines[0].strip()
    parts = first.split()
    if len(parts) < 2 or not (parts[1].startswith("/") or parts[1].startswith("http")):
        raise TriageError("INVALID_HTTP_REQUEST_LINE", f"Malformed HTTP request line in {source_name}: {first[:60]}", exit_code=3)

    method = parts[0].upper()
    raw_target = parts[1]
    path_only = raw_target.split("?", 1)[0]

    query = {}
    if "?" in raw_target:
        qs = raw_target.split("?", 1)[1]
        query = {k: v[0] for k, v in urllib.parse.parse_qs(qs, keep_blank_values=True).items()}

    headers = {}
    cookies = {}
    content_type = ""
    body_start = len(lines)
    for idx, line in enumerate(lines[1:], start=1):
        if line.strip() == "":
            body_start = idx + 1
            break
        if ":" in line:
            k, v = line.split(":", 1)
            k_low = k.strip().lower()
            val = v.strip()
            if k_low == "content-type":
                content_type = val.lower()
            if k_low == "cookie":
                for pair in val.split(";"):
                    if "=" in pair:
                        ck, cv = pair.split("=", 1)
                        cookies[f"cookie:{ck.strip()}"] = cv.strip()
                continue
            if k_low not in ("content-length", "host", "connection", "accept-encoding"):
                headers[f"header:{k_low}"] = val

    raw_body = "\n".join(lines[body_start:]).strip()
    body = {}
    if raw_body:
        try:
            obj = json.loads(raw_body)
            body = _flatten_json(obj)
        except Exception:
            if "application/x-www-form-urlencoded" in content_type or _looks_like_form_urlencoded(raw_body):
                body = {f"form:{k}": v[0] for k, v in urllib.parse.parse_qs(raw_body, keep_blank_values=True).items()}
            else:
                body["body:raw"] = raw_body

    merged = {"request:method": method, "request:path": path_only}
    merged.update({f"query:{k}": v for k, v in query.items()})
    merged.update(headers)
    merged.update(cookies)
    merged.update(body)
    return merged


def diff_packets(parsed_list):
    all_keys = sorted({k for p in parsed_list for k in p.keys()})
    constant_fields = {}
    dynamic_fields = {}

    for k in all_keys:
        vals = [p.get(k, "<MISSING>") for p in parsed_list]
        if len(set(vals)) == 1:
            constant_fields[k] = vals[0]
        else:
            sample = next((v for v in vals if v != "<MISSING>"), "")
            dynamic_fields[k] = {
                "classification": classify_value(sample),
                "samples": vals[:4],
            }

    return {
        "ok": True,
        "packet_count": len(parsed_list),
        "dynamic_field_count": len(dynamic_fields),
        "constant_field_count": len(constant_fields),
        "dynamic_fields": dynamic_fields,
        "constant_fields": constant_fields,
    }


def main():
    _configure_utf8_stdio()
    parser = argparse.ArgumentParser(description="Diff 2+ captured HTTP requests to isolate signature & nonce fields.")
    parser.add_argument("packets", nargs="*", help="2 or more raw HTTP request files")
    parser.add_argument("--json", action="store_true", help="Output JSON")
    args = parser.parse_args()

    try:
        if len(args.packets) < 2:
            raise TriageError("INSUFFICIENT_PACKETS", "Provide at least 2 HTTP request files to compare.", exit_code=2)

        parsed = []
        for p in args.packets:
            if not os.path.isfile(p):
                raise TriageError("FILE_NOT_FOUND", f"HTTP packet file not found: {p}", exit_code=2)
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                parsed.append(parse_raw_http(f.read(), p))
        res = diff_packets(parsed)
    except TriageError as err:
        if args.json:
            print(json.dumps({"ok": False, "error_code": err.code, "error": err.message}, ensure_ascii=False, indent=2))
        else:
            print(f"[ERROR] ({err.code}) {err.message}", file=sys.stderr)
        raise SystemExit(err.exit_code)

    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return

    print(f"=== HTTP Differential Triage ({res['packet_count']} packets) ===")
    print(f"Dynamic Fields ({res['dynamic_field_count']}):")
    for k, info in res["dynamic_fields"].items():
        print(f"  [*] {k:28s} -> {info['classification']} | e.g. {info['samples'][0][:48]}")
    print(f"\nConstant Fields ({res['constant_field_count']}): {', '.join(res['constant_fields'].keys())}")


if __name__ == "__main__":
    main()
