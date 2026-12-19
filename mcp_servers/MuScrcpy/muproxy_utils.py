#!/usr/bin/env python3
"""Pure-stdlib utilities for MuProxy (MuScrcpy's self-developed capture workbench):
1. Schemaless Protobuf wire-format decoder (`decode_protobuf_raw`)
2. Two-flow differential analyzer (`diff_flows`, `build_diff_ai_prompt`)
3. ISO/IEC 18004 scannable QR Code matrix generator (`generate_qr_matrix`)
"""
import difflib
import json
import struct
import urllib.parse


# ---------------------------------------------------------------------------
# 1. Schemaless Protobuf Wire-Format Decoder (No .proto required)
# ---------------------------------------------------------------------------
def _read_varint(buf, pos):
    result = 0
    shift = 0
    end = len(buf)
    while pos < end and shift < 70:
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return result, pos
        shift += 7
    raise ValueError("Truncated varint")


def _parse_protobuf_fields(buf, depth=0, max_depth=5):
    pos = 0
    end = len(buf)
    fields = []
    while pos < end:
        tag, pos = _read_varint(buf, pos)
        field_num = tag >> 3
        wire_type = tag & 0x07
        if field_num <= 0 or field_num > 536870911:
            raise ValueError("Invalid field number")
        if wire_type == 0:  # Varint
            val, pos = _read_varint(buf, pos)
            fields.append((field_num, "varint", val))
        elif wire_type == 1:  # 64-bit
            if pos + 8 > end:
                raise ValueError("Truncated fixed64")
            raw = buf[pos : pos + 8]
            pos += 8
            u64 = struct.unpack("<Q", raw)[0]
            f64 = struct.unpack("<d", raw)[0]
            fields.append((field_num, "fixed64", (u64, f64)))
        elif wire_type == 2:  # Length-delimited
            length, pos = _read_varint(buf, pos)
            if length < 0 or pos + length > end:
                raise ValueError("Truncated length-delimited field")
            chunk = buf[pos : pos + length]
            pos += length
            parsed_val = None
            if depth < max_depth and len(chunk) >= 2:
                try:
                    sub = _parse_protobuf_fields(chunk, depth=depth + 1, max_depth=max_depth)
                    if sub and _looks_plausible_submessage(sub):
                        parsed_val = ("message", sub)
                except ValueError:
                    pass
            if parsed_val is None:
                try:
                    txt = chunk.decode("utf-8")
                    if all(ch == "\n" or ch == "\r" or ch == "\t" or ord(ch) >= 32 for ch in txt):
                        parsed_val = ("string", txt)
                except UnicodeDecodeError:
                    pass
            if parsed_val is None:
                parsed_val = ("bytes", chunk)
            fields.append((field_num, parsed_val[0], parsed_val[1]))
        elif wire_type == 5:  # 32-bit
            if pos + 4 > end:
                raise ValueError("Truncated fixed32")
            raw = buf[pos : pos + 4]
            pos += 4
            u32 = struct.unpack("<I", raw)[0]
            f32 = struct.unpack("<f", raw)[0]
            fields.append((field_num, "fixed32", (u32, f32)))
        else:
            raise ValueError(f"Unsupported wire type {wire_type}")
    return fields


def _looks_plausible_submessage(fields):
    if not fields:
        return False
    # Reject accidental parses of ASCII strings that produce huge sparse field numbers
    for fnum, _kind, _val in fields:
        if fnum > 2000:
            return False
    return True


def _format_pb_fields(fields, indent=0):
    pad = "  " * indent
    lines = []
    for fnum, kind, val in fields:
        if kind == "varint":
            extra = ""
            if val > (1 << 63):
                signed = val - (1 << 64)
                extra = f" (int64={signed})"
            lines.append(f"{pad}field_{fnum} [varint]: {val}{extra}")
        elif kind == "fixed64":
            u64, f64 = val
            lines.append(f"{pad}field_{fnum} [fixed64]: {u64} (double={f64:.6g})")
        elif kind == "fixed32":
            u32, f32 = val
            lines.append(f"{pad}field_{fnum} [fixed32]: {u32} (float={f32:.6g})")
        elif kind == "string":
            lines.append(f"{pad}field_{fnum} [string]: {json.dumps(val, ensure_ascii=False)}")
        elif kind == "bytes":
            hx = val[:64].hex()
            suffix = "..." if len(val) > 64 else ""
            lines.append(f"{pad}field_{fnum} [bytes({len(val)})]: 0x{hx}{suffix}")
        elif kind == "message":
            lines.append(f"{pad}field_{fnum} [message] {{")
            lines.extend(_format_pb_fields(val, indent=indent + 1))
            lines.append(f"{pad}}}")
    return lines


def decode_protobuf_raw(data):
    """Attempt schemaless Protobuf decoding (auto-stripping gRPC 5-byte frame header if present).

    Returns `(ok: bool, formatted_text: str)`.
    """
    if not data or not isinstance(data, (bytes, bytearray)):
        return False, ""
    raw = bytes(data)
    prefix_note = ""
    # Detect gRPC framing: 1 byte compressed flag (0) + 4 byte big-endian length
    if len(raw) >= 5 and raw[0] == 0:
        grpc_len = struct.unpack(">I", raw[1:5])[0]
        if grpc_len > 0 and 5 + grpc_len <= len(raw):
            raw = raw[5 : 5 + grpc_len]
            prefix_note = f"// gRPC frame stripped ({grpc_len} bytes)\n"
    try:
        fields = _parse_protobuf_fields(raw)
        if not fields or not _looks_plausible_submessage(fields):
            return False, ""
        return True, prefix_note + "\n".join(_format_pb_fields(fields))
    except Exception:
        return False, ""


# ---------------------------------------------------------------------------
# 2. Two-Flow Differential Analyzer (Isolate Dynamic Signatures & Tokens)
# ---------------------------------------------------------------------------
def _flatten_json(obj, prefix=""):
    out = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            key = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, (dict, list)):
                out.update(_flatten_json(v, key))
            else:
                out[key] = v
    elif isinstance(obj, list):
        for i, v in enumerate(obj[:50]):
            key = f"{prefix}[{i}]"
            if isinstance(v, (dict, list)):
                out.update(_flatten_json(v, key))
            else:
                out[key] = v
    else:
        out[prefix or "$"] = obj
    return out


def _diff_kv(map_a, map_b):
    changed, added, removed, same = [], [], [], []
    keys = sorted(set(map_a.keys()) | set(map_b.keys()))
    for k in keys:
        in_a = k in map_a
        in_b = k in map_b
        if in_a and in_b:
            va, vb = str(map_a[k]), str(map_b[k])
            if va != vb:
                changed.append({"key": k, "a": va, "b": vb})
            else:
                same.append({"key": k, "val": va})
        elif in_b:
            added.append({"key": k, "b": str(map_b[k])})
        else:
            removed.append({"key": k, "a": str(map_a[k])})
    return {"changed": changed, "added": added, "removed": removed, "same": same}


def _parse_body_dict(body_text):
    s = (body_text or "").strip()
    if not s:
        return None
    if s.startswith("{") or s.startswith("["):
        try:
            return _flatten_json(json.loads(s))
        except Exception:
            return None
    if "=" in s and "\n" not in s and len(s) < 8000:
        pairs = urllib.parse.parse_qsl(s, keep_blank_values=True)
        if pairs:
            return {k: v for k, v in pairs}
    return None


def diff_flows(flow_a, detail_a, flow_b, detail_b):
    """Compare two captured flows to isolate changing signature, nonce, timestamp & token fields."""
    url_a = flow_a.get("url") or f"{flow_a.get('scheme') or 'https'}://{flow_a.get('host') or ''}{flow_a.get('full_path') or '/'}"
    url_b = flow_b.get("url") or f"{flow_b.get('scheme') or 'https'}://{flow_b.get('host') or ''}{flow_b.get('full_path') or '/'}"

    qa = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url_a).query, keep_blank_values=True))
    qb = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url_b).query, keep_blank_values=True))
    query_diff = _diff_kv(qa, qb)

    ha = {str(k): str(v) for k, v in (detail_a.get("request_headers") or flow_a.get("request_headers") or {}).items()}
    hb = {str(k): str(v) for k, v in (detail_b.get("request_headers") or flow_b.get("request_headers") or {}).items()}
    header_diff = _diff_kv(ha, hb)

    ba = (detail_a.get("request_body") or "").strip()
    bb = (detail_b.get("request_body") or "").strip()
    ja, jb = _parse_body_dict(ba), _parse_body_dict(bb)
    if ja is not None and jb is not None:
        body_diff = {"mode": "kv", **_diff_kv(ja, jb)}
    else:
        udiff = list(
            difflib.unified_diff(
                ba.splitlines(),
                bb.splitlines(),
                fromfile="请求 A Body",
                tofile="请求 B Body",
                lineterm="",
            )
        )
        body_diff = {"mode": "text", "lines": udiff, "same": ba == bb}

    dynamic_candidates = []
    for item in query_diff["changed"]:
        dynamic_candidates.append(f"Query.{item['key']}")
    for item in header_diff["changed"]:
        dynamic_candidates.append(f"Header.{item['key']}")
    if body_diff.get("mode") == "kv":
        for item in body_diff.get("changed", []):
            dynamic_candidates.append(f"Body.{item['key']}")

    return {
        "a": {"flow_id": flow_a.get("flow_id"), "method": flow_a.get("method"), "url": url_a, "status": flow_a.get("status_code")},
        "b": {"flow_id": flow_b.get("flow_id"), "method": flow_b.get("method"), "url": url_b, "status": flow_b.get("status_code")},
        "query_diff": query_diff,
        "header_diff": header_diff,
        "body_diff": body_diff,
        "dynamic_candidates": dynamic_candidates,
    }


def format_diff_report(diff_res):
    """Format `diff_flows()` output into a clean human-readable differential analysis report."""
    lines = [
        f"请求 A [{diff_res['a']['flow_id']}] : {diff_res['a']['method']} {diff_res['a']['url']} (HTTP {diff_res['a']['status']})",
        f"请求 B [{diff_res['b']['flow_id']}] : {diff_res['b']['method']} {diff_res['b']['url']} (HTTP {diff_res['b']['status']})",
        "",
    ]
    cands = diff_res.get("dynamic_candidates") or []
    lines.append(f"▶ 检测到 {len(cands)} 个动态变化字段：{', '.join(cands) if cands else '（完全一致）'}")

    def _emit_section(title, d):
        if not (d["changed"] or d["added"] or d["removed"]):
            return
        lines.append("")
        lines.append(f"═══ {title} ═══")
        for it in d["changed"]:
            lines.append(f"  [~] {it['key']}")
            lines.append(f"      A: {it['a'][:240]}")
            lines.append(f"      B: {it['b'][:240]}")
        for it in d["added"]:
            lines.append(f"  [+] {it['key']} = {it['b'][:240]}")
        for it in d["removed"]:
            lines.append(f"  [-] {it['key']} = {it['a'][:240]}")

    _emit_section("Query 参数差异", diff_res["query_diff"])
    _emit_section("Request Headers 差异", diff_res["header_diff"])

    bd = diff_res["body_diff"]
    if bd.get("mode") == "kv":
        _emit_section("Request Body 字段差异", bd)
    elif bd.get("lines"):
        lines.append("")
        lines.append("═══ Request Body 文本差异 ═══")
        lines.extend(bd["lines"][:120])

    return "\n".join(lines)


def build_diff_ai_prompt(diff_res):
    """Build a focused AI reverse-engineering prompt from a two-flow differential report."""
    report = format_diff_report(diff_res)
    cands = ", ".join(diff_res.get("dynamic_candidates") or []) or "动态签名字段"
    return (
        f"我对同一接口的两次真实抓包做了字段差分，定位到变化字段为：{cands}。\n"
        f"请结合下方差分样本分析哪些字段属于签名/加密/时间戳/Nonce，推测可能算法并通过 Frida Hook 与独立 Python 脚本进行 1:1 校验：\n\n"
        f"```\n{report[:3600]}\n```"
    )


# ---------------------------------------------------------------------------
# 3. Pure-Python ISO/IEC 18004 QR Code Generator (Byte Mode, ECC Level L, v1-v6)
# ---------------------------------------------------------------------------
# (version, total_codewords, ec_codewords_per_block, num_blocks, data_capacity_bytes, alignment_centers)
_QR_VERSIONS_L = (
    (1, 26, 7, 1, 17, ()),
    (2, 44, 10, 1, 32, (6, 18)),
    (3, 70, 15, 1, 53, (6, 22)),
    (4, 100, 20, 1, 78, (6, 26)),
    (5, 134, 26, 1, 106, (6, 30)),
    (6, 172, 18, 2, 134, (6, 34)),
)


def _gf_mul(x, y):
    r = 0
    for _ in range(8):
        if y & 1:
            r ^= x
        hi = x & 0x80
        x = (x << 1) & 0xFF
        if hi:
            x ^= 0x1D  # x^8 + x^4 + x^3 + x^2 + 1 (0x11D)
        y >>= 1
    return r


def _rs_generator(degree):
    poly = [1]
    root = 1
    for _ in range(degree):
        nxt = [0] * (len(poly) + 1)
        for i, c in enumerate(poly):
            nxt[i] ^= c
            nxt[i + 1] ^= _gf_mul(c, root)
        poly = nxt
        root = _gf_mul(root, 2)
    return poly


def _rs_remainder(data, ec_len):
    gen = _rs_generator(ec_len)
    rem = [0] * ec_len
    for b in data:
        factor = b ^ rem[0]
        rem = rem[1:] + [0]
        for i in range(ec_len):
            rem[i] ^= _gf_mul(gen[i + 1], factor)
    return rem


def _format_bits(ec_bits, mask_idx):
    data = (ec_bits << 3) | mask_idx
    rem = data
    for _ in range(10):
        rem = (rem << 1) ^ (((rem >> 9) & 1) * 0x537)
    return ((data << 10) | rem) ^ 0x5412


def generate_qr_matrix(text):
    """Encode UTF-8 text (up to 134 bytes) into a 2D boolean QR matrix (True = dark module)."""
    payload = str(text or "").encode("utf-8")
    chosen = None
    for row in _QR_VERSIONS_L:
        if len(payload) <= row[4]:
            chosen = row
            break
    if chosen is None:
        payload = payload[:134]
        chosen = _QR_VERSIONS_L[-1]

    ver, total_cw, ec_per_blk, num_blks, _cap, align_pos = chosen
    data_cw = total_cw - ec_per_blk * num_blks

    # Build bit stream: Mode 0100 (Byte) + 8-bit length + bytes + terminator + pad
    bits = []

    def _push(val, width):
        for sh in range(width - 1, -1, -1):
            bits.append((val >> sh) & 1)

    _push(0b0100, 4)
    _push(len(payload), 8)
    for b in payload:
        _push(b, 8)
    max_bits = data_cw * 8
    term = min(4, max_bits - len(bits))
    _push(0, term)
    while len(bits) % 8 != 0:
        bits.append(0)
    codewords = []
    for i in range(0, len(bits), 8):
        v = 0
        for b in bits[i : i + 8]:
            v = (v << 1) | b
        codewords.append(v)
    pad_bytes = (0xEC, 0x11)
    pi = 0
    while len(codewords) < data_cw:
        codewords.append(pad_bytes[pi & 1])
        pi += 1

    # Split into RS blocks & interleave
    blk_len = data_cw // num_blks
    data_blocks = []
    ec_blocks = []
    for i in range(num_blks):
        blk = codewords[i * blk_len : (i + 1) * blk_len]
        data_blocks.append(blk)
        ec_blocks.append(_rs_remainder(blk, ec_per_blk))

    final_cw = []
    for i in range(blk_len):
        for blk in data_blocks:
            final_cw.append(blk[i])
    for i in range(ec_per_blk):
        for blk in ec_blocks:
            final_cw.append(blk[i])

    # Place function patterns on NxN matrix
    size = ver * 4 + 17
    mat = [[False] * size for _ in range(size)]
    is_func = [[False] * size for _ in range(size)]

    def _set_func(r, c, dark):
        if 0 <= r < size and 0 <= c < size:
            mat[r][c] = dark
            is_func[r][c] = True

    # Finder patterns + separators
    for fr, fc in ((0, 0), (0, size - 7), (size - 7, 0)):
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = fr + dr, fc + dc
                if 0 <= r < size and 0 <= c < size:
                    in_outer = 0 <= dr <= 6 and 0 <= dc <= 6
                    dark = in_outer and (
                        dr in (0, 6) or dc in (0, 6) or (2 <= dr <= 4 and 2 <= dc <= 4)
                    )
                    _set_func(r, c, dark)

    # Timing patterns
    for i in range(8, size - 8):
        _set_func(6, i, (i % 2) == 0)
        _set_func(i, 6, (i % 2) == 0)

    # Alignment patterns
    for ar in align_pos:
        for ac in align_pos:
            if (ar < 9 and ac < 9) or (ar < 9 and ac > size - 10) or (ar > size - 10 and ac < 9):
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    dark = max(abs(dr), abs(dc)) != 1
                    _set_func(ar + dr, ac + dc, dark)

    # Dark module + reserve format info areas
    _set_func(size - 8, 8, True)
    for i in range(9):
        if not is_func[8][i]:
            _set_func(8, i, False)
        if not is_func[i][8]:
            _set_func(i, 8, False)
    for i in range(8):
        _set_func(8, size - 1 - i, False)
        _set_func(size - 1 - i, 8, False)

    # Zig-zag data placement
    bit_stream = []
    for cw in final_cw:
        for sh in range(7, -1, -1):
            bit_stream.append(((cw >> sh) & 1) == 1)

    bi = 0
    col = size - 1
    upward = True
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if upward else range(size)
        for r in rows:
            for dc in (0, -1):
                c = col + dc
                if not is_func[r][c]:
                    mat[r][c] = bit_stream[bi] if bi < len(bit_stream) else False
                    bi += 1
        upward = not upward
        col -= 2

    # Evaluate masks 0..7 and pick lowest penalty score
    mask_fns = (
        lambda r, c: (r + c) % 2 == 0,
        lambda r, c: r % 2 == 0,
        lambda r, c: c % 3 == 0,
        lambda r, c: (r + c) % 3 == 0,
        lambda r, c: (r // 2 + c // 3) % 2 == 0,
        lambda r, c: ((r * c) % 2 + (r * c) % 3) == 0,
        lambda r, c: (((r * c) % 2 + (r * c) % 3) % 2) == 0,
        lambda r, c: (((r + c) % 2 + (r * c) % 3) % 2) == 0,
    )

    def _apply_format(m_grid, mask_idx):
        # Level L format indicator bits = 01
        fb = _format_bits(0b01, mask_idx)
        for i in range(6):
            m_grid[8][i] = ((fb >> (14 - i)) & 1) == 1
        m_grid[8][7] = ((fb >> 8) & 1) == 1
        m_grid[8][8] = ((fb >> 7) & 1) == 1
        m_grid[7][8] = ((fb >> 6) & 1) == 1
        for i in range(6):
            m_grid[5 - i][8] = ((fb >> (5 - i)) & 1) == 1
        for i in range(8):
            m_grid[8][size - 1 - i] = ((fb >> i) & 1) == 1
        for i in range(7):
            m_grid[size - 7 + i][8] = ((fb >> (14 - i)) & 1) == 1

    def _penalty(g):
        score = 0
        for r in range(size):
            run = 1
            for c in range(1, size):
                if g[r][c] == g[r][c - 1]:
                    run += 1
                    if run == 5:
                        score += 3
                    elif run > 5:
                        score += 1
                else:
                    run = 1
        for c in range(size):
            run = 1
            for r in range(1, size):
                if g[r][c] == g[r - 1][c]:
                    run += 1
                    if run == 5:
                        score += 3
                    elif run > 5:
                        score += 1
                else:
                    run = 1
        for r in range(size - 1):
            for c in range(size - 1):
                v = g[r][c]
                if v == g[r][c + 1] == g[r + 1][c] == g[r + 1][c + 1]:
                    score += 3
        dark_cnt = sum(1 for r in range(size) for c in range(size) if g[r][c])
        pct = (dark_cnt * 100) // (size * size)
        score += (abs(pct - 50) // 5) * 10
        return score

    best_mat = None
    best_score = 10**9
    for mi, mfn in enumerate(mask_fns):
        cand = [
            [mat[r][c] ^ (mfn(r, c) if not is_func[r][c] else False) for c in range(size)]
            for r in range(size)
        ]
        _apply_format(cand, mi)
        sc = _penalty(cand)
        if sc < best_score:
            best_score = sc
            best_mat = cand
    return best_mat
