#!/usr/bin/env python3
"""
frida_dump_ipa.py — Zero-SSH, Frida 16/17 FairPlay memory dumper for authorized iOS test devices.

Supports Roothide, Rootless, and Rootful jailbreaks without requiring `bagbak`, `scp`, or SSH passwords:
  - Matches the true main executable via `NSBundle.mainBundle().executablePath()` (immune to Roothide `systemhook-*.dylib` at module index 0).
  - Scans the main executable AND every loaded `Frameworks/*.framework/*` binary for `LC_ENCRYPTION_INFO_64` / `LC_ENCRYPTION_INFO` with `cryptid != 0`.
  - Streams each on-disk binary in 1 MB chunks, patches `[cryptoff, cryptoff + cryptsize)` with live decrypted memory bytes (accounting for Fat Mach-O slice offsets), and zeroes `cryptid`.
  - Outputs either a verified `.ipa` (default: `Info.plist` + decrypted main binary + loaded encrypted/all frameworks; pass `--full` for complete `.app` assets) or a standalone decrypted Mach-O (`--raw-main`).
"""

import argparse
import hashlib
import json
import os
import struct
import sys
import zipfile


FRIDA_DUMP_JS = r"""
'use strict';

var _findGlobalExport = (typeof Module.findGlobalExportByName === 'function')
  ? function (name) { return Module.findGlobalExportByName(name); }
  : function (name) { return Module.findExportByName(null, name); };

var fopenPtr = _findGlobalExport('fopen');
var freadPtr = _findGlobalExport('fread');
var fclosePtr = _findGlobalExport('fclose');

var cFopen = new NativeFunction(fopenPtr, 'pointer', ['pointer', 'pointer']);
var cFread = new NativeFunction(freadPtr, 'ulong', ['pointer', 'ulong', 'ulong', 'pointer']);
var cFclose = new NativeFunction(fclosePtr, 'int', ['pointer']);

function parseEncCommands(modBase) {
  var magic = modBase.readU32();
  var is64 = (magic === 0xfeedfacf);
  var is32 = (magic === 0xfeedface);
  if (!is64 && !is32) {
    return { valid: false, is64: false, encs: [] };
  }
  var ncmds = modBase.add(16).readU32();
  var p = modBase.add(is64 ? 32 : 28);
  var encs = [];
  for (var i = 0; i < ncmds; i++) {
    var cmd = p.readU32();
    var cmdsize = p.add(4).readU32();
    if (cmdsize < 8) break;
    if ((cmd === 0x2c && is64) || (cmd === 0x21 && !is64)) {
      var cryptoff = p.add(8).readU32();
      var cryptsize = p.add(12).readU32();
      var cryptid = p.add(16).readU32();
      encs.push({
        cmd: cmd,
        cmdOffset: p.sub(modBase).toInt32(),
        cryptoff: cryptoff,
        cryptsize: cryptsize,
        cryptid: cryptid,
        cryptidFieldOffset: 16
      });
    }
    p = p.add(cmdsize);
  }
  return { valid: true, is64: is64, encs: encs };
}

function listFilesRecursive(rootPath) {
  var fm = ObjC.classes.NSFileManager.defaultManager();
  var enumerator = fm.enumeratorAtPath_(rootPath);
  var files = [];
  if (!enumerator) return files;
  var rel;
  while ((rel = enumerator.nextObject()) !== null) {
    var relStr = rel.toString();
    var full = rootPath + '/' + relStr;
    var isDirPtr = Memory.alloc(1);
    isDirPtr.writeU8(0);
    if (fm.fileExistsAtPath_isDirectory_(full, isDirPtr) && isDirPtr.readU8() === 0) {
      files.push({ rel: relStr, full: full });
    }
  }
  return files;
}

function getFileSize(pathStr) {
  var fm = ObjC.classes.NSFileManager.defaultManager();
  var attrs = fm.attributesOfItemAtPath_error_(pathStr, ptr(0));
  if (!attrs) return -1;
  return parseInt(attrs.fileSize().toString(), 10);
}

rpc.exports = {
  inspectBundle: function () {
    if (!ObjC.available) {
      throw new Error('Objective-C runtime unavailable');
    }
    var bundle = ObjC.classes.NSBundle.mainBundle();
    var appDir = bundle.bundlePath().toString();
    var exePath = bundle.executablePath().toString();
    var bundleId = bundle.bundleIdentifier() ? bundle.bundleIdentifier().toString() : '';
    var mods = Process.enumerateModules();
    var appMods = [];
    for (var i = 0; i < mods.length; i++) {
      var m = mods[i];
      if (m.path.indexOf(appDir + '/') !== 0 && m.path !== exePath) continue;
      var parsed = parseEncCommands(m.base);
      if (!parsed.valid) continue;
      var hasEnc = parsed.encs.some(function (e) { return e.cryptid !== 0; });
      appMods.push({
        name: m.name,
        path: m.path,
        rel: m.path.substring(appDir.length + 1),
        base: m.base.toString(),
        vmSize: m.size,
        fileSize: getFileSize(m.path),
        isMain: (m.path === exePath),
        is64: parsed.is64,
        encrypted: hasEnc,
        encs: parsed.encs
      });
    }
    return {
      pid: Process.id,
      arch: Process.arch,
      bundleId: bundleId,
      appDir: appDir,
      appName: appDir.split('/').pop(),
      exePath: exePath,
      modules: appMods
    };
  },

  streamFile: function (pathStr, chunkSize) {
    var sz = chunkSize || (1024 * 1024);
    var pPath = Memory.allocUtf8String(pathStr);
    var pMode = Memory.allocUtf8String('rb');
    var fp = cFopen(pPath, pMode);
    if (fp.isNull()) {
      return { ok: false, error: 'fopen failed: ' + pathStr };
    }
    var buf = Memory.alloc(sz);
    var total = 0;
    try {
      while (true) {
        var n = cFread(buf, 1, sz, fp);
        var count = (typeof n === 'number') ? n : n.toNumber();
        if (count <= 0) break;
        send({ type: 'file_chunk', path: pathStr, offset: total, size: count }, buf.readByteArray(count));
        total += count;
      }
    } finally {
      cFclose(fp);
    }
    return { ok: true, total: total };
  },

  streamMemory: function (baseStr, offset, length, chunkSize) {
    var sz = chunkSize || (1024 * 1024);
    var cur = ptr(baseStr).add(offset);
    var rem = length;
    var sent = 0;
    while (rem > 0) {
      var take = Math.min(rem, sz);
      var bytes = cur.readByteArray(take);
      send({ type: 'mem_chunk', offset: sent, size: take }, bytes);
      cur = cur.add(take);
      rem -= take;
      sent += take;
    }
    return { ok: true, total: sent };
  },

  listBundleFiles: function () {
    var appDir = ObjC.classes.NSBundle.mainBundle().bundlePath().toString();
    return listFilesRecursive(appDir);
  }
};
"""


def _configure_stdio():
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def _rpc_call(script, name, *args):
    exports = getattr(script, "exports_sync", None) or script.exports
    fn = getattr(exports, name)
    return fn(*args)


def _find_slice_offset(raw_bytes, is64):
    if len(raw_bytes) < 16:
        return 0
    magic_le = struct.unpack_from("<I", raw_bytes, 0)[0]
    if magic_le in (0xFEEDFACF, 0xFEEDFACE):
        return 0
    magic_be = struct.unpack_from(">I", raw_bytes, 0)[0]
    if magic_be == 0xCAFEBABE:
        nfat = struct.unpack_from(">I", raw_bytes, 4)[0]
        off = 8
        target_cpu = 0x0100000C if is64 else 0x0000000C
        for _ in range(nfat):
            if off + 20 > len(raw_bytes):
                break
            cputype, _cpusub, slice_off, _slice_sz, _align = struct.unpack_from(">IIIII", raw_bytes, off)
            if cputype == target_cpu:
                return slice_off
            off += 20
    return 0


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(1024 * 1024)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def _stream_remote_file(script, remote_path, local_path, collector):
    collector["buf"] = open(local_path, "wb")
    try:
        res = _rpc_call(script, "stream_file", remote_path, 1024 * 1024)
    finally:
        collector["buf"].close()
        collector["buf"] = None
    if not res.get("ok"):
        raise RuntimeError(res.get("error") or f"Failed reading {remote_path}")
    return res["total"]


def _patch_decrypted_binary(script, mod, local_path, collector):
    with open(local_path, "rb+") as f:
        hdr = f.read(4096)
        slice_off = _find_slice_offset(hdr, mod.get("is64", True))
        patched_regions = []
        for enc in mod.get("encs", []):
            cryptoff = int(enc["cryptoff"])
            cryptsize = int(enc["cryptsize"])
            cryptid = int(enc["cryptid"])
            cmd_off = int(enc["cmdOffset"])
            id_field_off = int(enc.get("cryptidFieldOffset", 16))
            if cryptid == 0:
                continue
            mem_tmp = bytearray()
            collector["mem"] = mem_tmp
            try:
                res = _rpc_call(script, "stream_memory", mod["base"], cryptoff, cryptsize, 512 * 1024)
            finally:
                collector["mem"] = None
            if not res.get("ok") or len(mem_tmp) != cryptsize:
                raise RuntimeError(f"Memory dump mismatch for {mod['name']}: got {len(mem_tmp)} expected {cryptsize}")
            f.seek(slice_off + cryptoff)
            f.write(mem_tmp)
            f.seek(slice_off + cmd_off + id_field_off)
            f.write(struct.pack("<I", 0))
            patched_regions.append({
                "slice_offset": slice_off,
                "cryptoff": cryptoff,
                "cryptsize": cryptsize,
                "old_cryptid": cryptid,
                "new_cryptid": 0,
            })
        return patched_regions


def dump_app(args):
    try:
        import frida
    except ImportError as exc:
        raise RuntimeError(f"frida Python package not installed in {sys.executable}: {exc}")

    if getattr(args, "host", None):
        mgr = frida.get_device_manager()
        device = mgr.add_remote_device(args.host)
    elif args.udid:
        device = frida.get_device(args.udid, timeout=8)
    else:
        import re as _re
        _ios_udid_re = _re.compile(r"^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{8}-[0-9a-fA-F]{16})$")
        mgr = frida.get_device_manager()
        ios_usb = [d for d in mgr.enumerate_devices() if d.type == "usb" and _ios_udid_re.match(d.id or "")]
        device = ios_usb[0] if ios_usb else frida.get_usb_device(timeout=8)
    pid = None
    spawned = False

    if args.pid:
        pid = int(args.pid)
    else:
        target_bid = args.bundle_id
        if not target_bid and getattr(args, "frontmost", False):
            fm_app = device.get_frontmost_application()
            if fm_app:
                target_bid = fm_app.identifier
                pid = fm_app.pid
        if pid is None and target_bid:
            for app in device.enumerate_applications():
                if app.identifier == target_bid and app.pid:
                    pid = app.pid
                    break
        if pid is None and args.process:
            for proc in device.enumerate_processes():
                if proc.name == args.process:
                    pid = proc.pid
                    break
        if pid is None:
            if not target_bid:
                raise RuntimeError("Target process not running; pass --bundle-id or open an app on screen.")
            pid = device.spawn([target_bid])
            spawned = True

    session = device.attach(pid)
    collector = {"buf": None, "mem": None}
    script = session.create_script(FRIDA_DUMP_JS)

    def on_message(message, data):
        if message.get("type") == "send" and data is not None:
            payload = message.get("payload") or {}
            mtype = payload.get("type")
            if mtype == "file_chunk" and collector["buf"] is not None:
                collector["buf"].write(data)
            elif mtype == "mem_chunk" and collector["mem"] is not None:
                collector["mem"].extend(data)

    script.on("message", on_message)
    script.load()
    if spawned:
        device.resume(pid)
        import time
        time.sleep(2.0)

    try:
        info = _rpc_call(script, "inspect_bundle")
        app_name = info["appName"]
        app_dir = info["appDir"]
        mods = info["modules"]
        enc_mods = [m for m in mods if m["encrypted"]]

        out_path = os.path.abspath(args.output)
        out_dir = os.path.dirname(out_path)
        os.makedirs(out_dir, exist_ok=True)

        work_stage = os.path.join(out_dir, f".frida_dump_stage_{os.getpid()}")
        os.makedirs(work_stage, exist_ok=True)

        patched_report = []
        raw_main_out = None
        try:
            # Always dump main executable + any encrypted frameworks first
            main_mod = next((m for m in mods if m["isMain"]), None)
            if not main_mod:
                raise RuntimeError("Could not locate main executable module inside app bundle.")

            targets_to_dump = [main_mod]
            seen_rel = {main_mod["rel"]}
            for m in enc_mods:
                if m["rel"] not in seen_rel:
                    targets_to_dump.append(m)
                    seen_rel.add(m["rel"])

            dumped_map = {}
            for m in targets_to_dump:
                local_bin = os.path.join(work_stage, m["rel"].replace("/", "__"))
                fsize = _stream_remote_file(script, m["path"], local_bin, collector)
                regions = _patch_decrypted_binary(script, m, local_bin, collector) if m["encrypted"] else []
                dumped_map[m["rel"]] = local_bin
                patched_report.append({
                    "name": m["name"],
                    "rel": m["rel"],
                    "file_size": fsize,
                    "was_encrypted": m["encrypted"],
                    "patched_regions": regions,
                })
                if m["isMain"] and args.raw_main:
                    raw_main_out = os.path.abspath(args.raw_main)
                    os.makedirs(os.path.dirname(raw_main_out), exist_ok=True)
                    with open(local_bin, "rb") as src_f, open(raw_main_out, "wb") as dst_f:
                        while True:
                            chunk = src_f.read(1024 * 1024)
                            if not chunk:
                                break
                            dst_f.write(chunk)

            if args.raw_main and not out_path.lower().endswith(".ipa"):
                final_path = raw_main_out
            else:
                # Build minimal-or-full verified IPA zip
                with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED, allowZip64=True) as zf:
                    if args.full:
                        all_files = _rpc_call(script, "list_bundle_files")
                        for entry in all_files:
                            rel = entry["rel"]
                            arc = f"Payload/{app_name}/{rel}"
                            if rel in dumped_map:
                                zf.write(dumped_map[rel], arc)
                            else:
                                tmp_f = os.path.join(work_stage, "cur_asset")
                                _stream_remote_file(script, entry["full"], tmp_f, collector)
                                zf.write(tmp_f, arc)
                                os.remove(tmp_f)
                    else:
                        # Fast RE mode: Info.plist + decrypted main + decrypted encrypted frameworks (+ optional extra frameworks)
                        plist_remote = f"{app_dir}/Info.plist"
                        plist_local = os.path.join(work_stage, "Info.plist")
                        _stream_remote_file(script, plist_remote, plist_local, collector)
                        zf.write(plist_local, f"Payload/{app_name}/Info.plist")
                        for rel, local_bin in dumped_map.items():
                            zf.write(local_bin, f"Payload/{app_name}/{rel}")
                final_path = out_path

            report = {
                "ok": True,
                "mode": "full_ipa" if args.full else "fast_re_ipa",
                "bundle_id": info["bundleId"],
                "app_name": app_name,
                "pid": info["pid"],
                "arch": info["arch"],
                "frida_version": getattr(frida, "__version__", "unknown"),
                "output_path": final_path,
                "output_sha256": _sha256_file(final_path),
                "output_size": os.path.getsize(final_path),
                "raw_main_path": raw_main_out,
                "total_app_modules": len(mods),
                "encrypted_modules_found": len(enc_mods),
                "dumped_modules": patched_report,
            }
            return report
        finally:
            import shutil
            shutil.rmtree(work_stage, ignore_errors=True)
    finally:
        session.detach()


def main():
    _configure_stdio()
    parser = argparse.ArgumentParser(description="Zero-SSH Frida 16/17 FairPlay memory dumper for iOS")
    parser.add_argument("--bundle-id", help="Target iOS bundle ID (e.g. com.netease.news)")
    parser.add_argument("--frontmost", action="store_true", help="Auto-detect frontmost foreground iOS app")
    parser.add_argument("--process", help="Optional running process name (e.g. NewsBoard)")
    parser.add_argument("--pid", type=int, help="Optional running PID")
    parser.add_argument("--udid", help="Optional explicit iOS USB UDID")
    parser.add_argument("--host", help="Optional remote Frida host:port over Wi-Fi (e.g. 192.168.0.117:27042)")
    parser.add_argument("-o", "--output", required=True, help="Output decrypted .ipa path")
    parser.add_argument("--raw-main", help="Also copy the standalone decrypted main Mach-O binary here")
    parser.add_argument("--full", action="store_true", help="Include all app bundle assets (slower on large apps)")
    parser.add_argument("--json", action="store_true", help="Output structured JSON")
    args = parser.parse_args()

    if not (args.bundle_id or args.process or args.pid or args.frontmost):
        err = {"ok": False, "error": "Provide at least one of --bundle-id, --process, --pid, or --frontmost"}
        print(json.dumps(err, ensure_ascii=False) if args.json else f"[ERROR] {err['error']}", file=sys.stderr if not args.json else sys.stdout)
        sys.exit(2)

    try:
        rep = dump_app(args)
    except Exception as exc:
        err = {"ok": False, "error_code": "FRIDA_DUMP_FAILED", "error": str(exc)}
        if args.json:
            print(json.dumps(err, ensure_ascii=False, indent=2))
        else:
            print(f"[ERROR] {err['error']}", file=sys.stderr)
        sys.exit(3)

    if args.json:
        print(json.dumps(rep, ensure_ascii=False, indent=2))
    else:
        print(f"[OK] Decrypted {rep['bundle_id']} (PID {rep['pid']}) -> {rep['output_path']} ({rep['output_size']} bytes)")
        print(f"     SHA-256: {rep['output_sha256']}")
        print(f"     Patched encrypted modules: {rep['encrypted_modules_found']} / {rep['total_app_modules']}")


if __name__ == "__main__":
    main()
