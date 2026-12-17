/**
 * Frida 16 & Frida 17 Compatible iOS Runtime Mach-O, ASLR Slide & ObjC/Swift Inspector (Read-Only)
 * Strictly uses NativePointer instance methods (zero removed `Memory.*` calls).
 *
 * Capabilities (100% read-only diagnostics for authorized security audits):
 *   1. Audits the main executable and all embedded app `.framework` Mach-O headers in memory:
 *      prints module base, ASLR slide (`base - 0x100000000` for main exec), and live `LC_ENCRYPTION_INFO_64`
 *      (`cryptid`, `cryptoff`, `cryptsize`) so you can verify decryption status before IDA/Ghidra analysis.
 *   2. Instant IDA <-> Runtime address conversion helpers (`idaToRuntime`, `runtimeToIda`) for Swift direct
 *      dispatch hooks and LLDB breakpoints.
 *   3. Safe bounded ObjC class search (`findClasses`) & method/offset lister (`listMethods`).
 *
 * Usage:
 *   frida -U -F -l skills/ios-macho-re/scripts/frida17_ios_runtime_inspector.js
 */
"use strict";

const MH_MAGIC_64 = 0xfeedfacf;
const MH_EXECUTE = 0x2;
const MH_DYLIB = 0x6;
const LC_SEGMENT_64 = 0x19;
const LC_ENCRYPTION_INFO = 0x21;
const LC_ENCRYPTION_INFO_64 = 0x2c;
const PAGEZERO_BASE = ptr("0x100000000");

function stripPtr(p) {
  if (!p || p.isNull()) return p;
  return typeof p.strip === "function" ? p.strip() : p;
}

function parseLiveMachOHeader(base, isMain) {
  const defaultTextBase = isMain ? PAGEZERO_BASE : ptr(0);
  try {
    const magic = base.readU32();
    if (magic !== MH_MAGIC_64) {
      return { is64: false, filetype: null, textVmaddr: defaultTextBase, cryptid: null, cryptoff: 0, cryptsize: 0 };
    }
    const filetype = base.add(12).readU32();
    const ncmds = base.add(16).readU32();
    const sizeofcmds = base.add(20).readU32();
    let pos = 32;
    const end = 32 + Math.min(sizeofcmds, 0x40000);
    let cryptid = null;
    let cryptoff = 0;
    let cryptsize = 0;
    let textVmaddr = null;

    for (let i = 0; i < Math.min(ncmds, 2048) && pos + 8 <= end; i++) {
      const cmd = base.add(pos).readU32();
      const cmdsize = base.add(pos + 4).readU32();
      if (cmdsize < 8 || pos + cmdsize > end) break;
      if ((cmd === LC_ENCRYPTION_INFO || cmd === LC_ENCRYPTION_INFO_64) && cmdsize >= 20) {
        cryptoff = base.add(pos + 8).readU32();
        cryptsize = base.add(pos + 12).readU32();
        cryptid = base.add(pos + 16).readU32();
      } else if (cmd === LC_SEGMENT_64 && cmdsize >= 72) {
        try {
          const segname = base.add(pos + 8).readCString();
          if (segname === "__TEXT") {
            if (typeof base.add(pos + 24).readU64 === "function") {
              textVmaddr = ptr(base.add(pos + 24).readU64().toString());
            } else {
              textVmaddr = base.add(pos + 24).readPointer();
            }
          }
        } catch (_segErr) {}
      }
      pos += cmdsize;
    }

    if (textVmaddr === null) {
      if (filetype === MH_DYLIB) textVmaddr = ptr(0);
      else if (filetype === MH_EXECUTE) textVmaddr = PAGEZERO_BASE;
      else textVmaddr = defaultTextBase;
    }

    return { is64: true, filetype, textVmaddr, cryptid, cryptoff, cryptsize };
  } catch (_e) {
    return { is64: false, filetype: null, textVmaddr: defaultTextBase, cryptid: null, cryptoff: 0, cryptsize: 0 };
  }
}

function resolveModuleTextBase(mod) {
  const isMain = !mod.path.includes("/Frameworks/") && !mod.path.includes("/PlugIns/");
  return parseLiveMachOHeader(mod.base, isMain).textVmaddr;
}

function inspectAppModules() {
  const mods = Process.enumerateModules().filter(
    (m) => m.path.includes(".app/") || m.path.includes("/private/var/containers/Bundle/Application/")
  );
  const results = [];
  for (let i = 0; i < mods.length; i++) {
    const m = mods[i];
    const isMain = !m.path.includes("/Frameworks/") && !m.path.includes("/PlugIns/");
    const info = parseLiveMachOHeader(m.base, isMain);
    const slide = m.base.sub(info.textVmaddr).toString();
    results.push({
      name: m.name,
      isMain,
      base: m.base.toString(),
      textBase: info.textVmaddr.toString(),
      size: m.size,
      aslrSlide: slide,
      cryptid: info.cryptid,
      cryptoff: info.cryptoff,
      cryptsize: info.cryptsize,
      path: m.path,
    });
  }
  return results;
}

function findClasses(keyword, limit) {
  if (typeof ObjC === "undefined" || !ObjC.available) return [];
  const kw = String(keyword || "").toLowerCase();
  const maxItems = limit || 50;
  const out = [];
  const names = Object.keys(ObjC.classes);
  for (let i = 0; i < names.length && out.length < maxItems; i++) {
    if (!kw || names[i].toLowerCase().includes(kw)) {
      out.push(names[i]);
    }
  }
  return out;
}

function listMethods(className, limit) {
  if (typeof ObjC === "undefined" || !ObjC.available) return [];
  const Cls = ObjC.classes[className];
  if (!Cls) return [];
  const maxItems = limit || 80;
  const own = Cls.$ownMethods || [];
  const out = [];
  for (let i = 0; i < own.length && out.length < maxItems; i++) {
    const sel = own[i];
    try {
      const imp = stripPtr(Cls[sel].implementation);
      const mod = Process.findModuleByAddress(imp);
      const offset = mod ? imp.sub(mod.base).toString() : null;
      const textBase = mod ? resolveModuleTextBase(mod) : null;
      const idaAddr = mod && textBase ? textBase.add(imp.sub(mod.base)).toString() : null;
      out.push({
        selector: sel,
        runtimeAddr: imp.toString(),
        module: mod ? mod.name : null,
        offset,
        idaAddr,
      });
    } catch (_e) {}
  }
  return out;
}

function idaToRuntime(moduleName, idaAddrHex) {
  const mod = Process.findModuleByName(moduleName);
  if (!mod) return null;
  const textBase = resolveModuleTextBase(mod);
  const staticAddr = ptr(idaAddrHex);
  const offset = staticAddr.compare(textBase) >= 0 ? staticAddr.sub(textBase) : staticAddr;
  return mod.base.add(offset).toString();
}

function runtimeToIda(runtimeAddrHex) {
  const addr = stripPtr(ptr(runtimeAddrHex));
  const mod = Process.findModuleByAddress(addr);
  if (!mod) return null;
  const textBase = resolveModuleTextBase(mod);
  const offset = addr.sub(mod.base);
  const idaAddr = textBase.add(offset);
  return { module: mod.name, offset: offset.toString(), textBase: textBase.toString(), idaAddr: idaAddr.toString() };
}

function printStartupSummary() {
  if (Process.platform !== "darwin") {
    console.log(`[iOSRuntimeInspector] Skipped: current platform is ${Process.platform} (expected darwin)`);
    return;
  }
  const report = inspectAppModules();
  console.log(`\n[+] Frida 17 iOS Runtime Inspector — PID=${Process.id} arch=${Process.arch} appModules=${report.length}`);
  for (let i = 0; i < report.length; i++) {
    const r = report[i];
    const tag = r.isMain ? "MAIN" : "FW  ";
    console.log(
      `  [${tag}] ${r.name} | base=${r.base} | textBase=${r.textBase} | slide=${r.aslrSlide} | cryptid=${r.cryptid} (size=${r.cryptsize})`
    );
  }
}

setImmediate(printStartupSummary);

rpc.exports = {
  inspectAppModules,
  findClasses,
  listMethods,
  idaToRuntime,
  runtimeToIda,
};
