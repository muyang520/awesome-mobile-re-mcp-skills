/**
 * Frida 16 & Frida 17 Compatible iOS Jailbreak & Anti-Debug Probe / Authorized-Test Helper
 * Strictly uses NativePointer instance methods (zero removed `Memory.*` calls).
 *
 * Dual Mode:
 *   - MODE = "probe"  (default): non-destructive logging of every detection trigger + caller offset
 *   - MODE = "bypass": neutralizes common software checks on authorized jailbroken test devices
 *   Switch live via `rpc.exports.setMode("bypass")` or edit `CONFIG.MODE` below.
 *
 * Covers:
 *   1. `ptrace(PT_DENY_ATTACH=31)` (`libsystem_kernel.dylib`)
 *   2. `sysctl` `P_TRACED` (`0x800`) debugger flag check (`libsystem_c.dylib`)
 *   3. Filesystem probes (`stat`, `lstat`, `access`, `fopen`) & `NSFileManager - fileExistsAtPath:`
 *   4. URL scheme probes (`UIApplication - canOpenURL:` for `cydia://`, `sileo://`, `zbra://`, `filza://`)
 *   5. `_dyld_get_image_name` scanning for Frida/Substrate/ElleKit/SSLKillSwitch
 *   6. Executable ARM64 inline Darwin `svc #0x80` (`01 10 00 d4`) instruction scanner
 *
 * Usage (Authorized Security Testing Only):
 *   frida -U -f com.example.app -l skills/ios-macho-re/scripts/frida17_ios_anti_detect.js
 */
"use strict";

const CONFIG = {
  MODE: "probe", // "probe" | "bypass"
  SCAN_INLINE_SVC80: true,
};

const JB_PATH_TOKENS = [
  "/applications/cydia.app",
  "/applications/sileo.app",
  "/applications/zebra.app",
  "/applications/filza.app",
  "/library/mobilesubstrate",
  "/usr/sbin/sshd",
  "/usr/libexec/sftp-server",
  "/etc/apt",
  "/private/var/lib/apt",
  "/private/var/stash",
  "/var/jb",
  ".jbroot-",
  "roothide",
  "/bin/bash",
  "/bin/sh",
  "trollstore",
  "dopamine",
  "palera1n",
  "ellekit",
  "libhooker",
  "frida",
  "substitute",
];

const JB_SCHEMES = ["cydia://", "sileo://", "zbra://", "filza://", "undecimus://", "trollstore://"];
const DYLD_TOKENS = ["frida", "substrate", "substitute", "ellekit", "libhooker", "sslkillswitch", "cycript", "roothide", ".jbroot-"];
let fakeSafeDyldName = null;

function safeReadUtf8(p) {
  if (!p || p.isNull()) return "";
  try {
    return p.readUtf8String() || "";
  } catch (_e) {
    return "";
  }
}

function safeReadCString(p) {
  if (!p || p.isNull()) return "";
  try {
    return p.readCString() || "";
  } catch (_e) {
    return "";
  }
}

function findExport(moduleNames, symbolName) {
  for (let i = 0; i < moduleNames.length; i++) {
    const mod = Process.findModuleByName(moduleNames[i]);
    if (mod) {
      const addr = mod.findExportByName(symbolName);
      if (addr) return addr;
    }
  }
  return null;
}

function stripPtr(p) {
  if (!p || p.isNull()) return p;
  return typeof p.strip === "function" ? p.strip() : p;
}

function formatCaller(returnAddress) {
  if (!returnAddress || returnAddress.isNull()) return "unknown";
  const clean = stripPtr(returnAddress);
  const mod = Process.findModuleByAddress(clean);
  return mod ? `${mod.name}!${clean.sub(mod.base)}` : String(clean);
}

function isJailbreakPath(pathStr) {
  if (!pathStr) return false;
  const low = pathStr.toLowerCase();
  for (let i = 0; i < JB_PATH_TOKENS.length; i++) {
    if (low.includes(JB_PATH_TOKENS[i])) return true;
  }
  return false;
}

function hookPtrace() {
  const addr = findExport(["libsystem_kernel.dylib", "libSystem.B.dylib"], "ptrace");
  if (!addr) return;
  Interceptor.attach(addr, {
    onEnter(args) {
      const req = args[0].toInt32();
      if (req === 31) {
        // PT_DENY_ATTACH = 31
        console.log(`[AntiDebug] ptrace(PT_DENY_ATTACH) @ ${formatCaller(this.returnAddress)} (mode=${CONFIG.MODE})`);
        if (CONFIG.MODE === "bypass") {
          args[0] = ptr(0); // neutralize PT_DENY_ATTACH
        }
      }
    },
  });
}

function hookSysctl() {
  const addr = findExport(["libsystem_c.dylib", "libSystem.B.dylib"], "sysctl");
  if (!addr) return;
  // ARM64 Darwin `struct kinfo_proc`: kp_proc.p_flag is at offset 32 (0x20)
  const P_FLAG_OFFSET = 0x20;
  const P_TRACED = 0x00000800;

  Interceptor.attach(addr, {
    onEnter(args) {
      this.isProcQuery = false;
      const mib = args[0];
      const namelen = args[1].toInt32();
      if (mib && !mib.isNull() && namelen >= 3) {
        try {
          const m0 = mib.readS32();
          const m1 = mib.add(4).readS32();
          const m2 = mib.add(8).readS32();
          if (m0 === 1 && m1 === 14 && m2 === 1) {
            // CTL_KERN=1, KERN_PROC=14, KERN_PROC_PID=1
            this.isProcQuery = true;
            this.oldp = args[2];
            this.caller = formatCaller(this.returnAddress);
          }
        } catch (_e) {}
      }
    },
    onLeave(retval) {
      if (!this.isProcQuery || retval.toInt32() !== 0 || !this.oldp || this.oldp.isNull()) return;
      try {
        const flagPtr = this.oldp.add(P_FLAG_OFFSET);
        const flags = flagPtr.readU32();
        if (flags & P_TRACED) {
          console.log(`[AntiDebug] sysctl(KERN_PROC_PID) saw P_TRACED @ ${this.caller} (mode=${CONFIG.MODE})`);
          if (CONFIG.MODE === "bypass") {
            flagPtr.writeU32(flags & ~P_TRACED);
          }
        }
      } catch (_e) {}
    },
  });
}

function hookPosixFileProbes() {
  const syms = [
    { name: "stat", pathIdx: 0, failVal: -1 },
    { name: "lstat", pathIdx: 0, failVal: -1 },
    { name: "access", pathIdx: 0, failVal: -1 },
    { name: "faccessat", pathIdx: 1, failVal: -1 },
    { name: "fopen", pathIdx: 0, failVal: 0 },
  ];
  for (let i = 0; i < syms.length; i++) {
    const spec = syms[i];
    const addr = findExport(["libsystem_kernel.dylib", "libsystem_c.dylib", "libSystem.B.dylib"], spec.name);
    if (!addr) continue;
    Interceptor.attach(addr, {
      onEnter(args) {
        this.hit = false;
        const p = safeReadUtf8(args[spec.pathIdx]);
        if (isJailbreakPath(p)) {
          this.hit = true;
          this.path = p;
          this.caller = formatCaller(this.returnAddress);
        }
      },
      onLeave(retval) {
        if (!this.hit) return;
        console.log(`[JBCheck:${spec.name}] "${this.path}" @ ${this.caller} (mode=${CONFIG.MODE})`);
        if (CONFIG.MODE === "bypass") {
          retval.replace(ptr(spec.failVal));
        }
      },
    });
  }
}

function hookDyldEnumeration() {
  const addr = findExport(["libdyld.dylib", "libSystem.B.dylib"], "_dyld_get_image_name");
  if (!addr) return;
  fakeSafeDyldName = Memory.allocUtf8String("/System/Library/Frameworks/Foundation.framework/Foundation");
  Interceptor.attach(addr, {
    onEnter() {
      this.caller = formatCaller(this.returnAddress);
    },
    onLeave(retval) {
      const name = safeReadCString(retval);
      if (!name) return;
      const low = name.toLowerCase();
      for (let i = 0; i < DYLD_TOKENS.length; i++) {
        if (low.includes(DYLD_TOKENS[i])) {
          console.log(`[DyldCheck] _dyld_get_image_name saw "${name}" @ ${this.caller} (mode=${CONFIG.MODE})`);
          if (CONFIG.MODE === "bypass" && fakeSafeDyldName) {
            retval.replace(fakeSafeDyldName);
          }
          break;
        }
      }
    },
  });
}

function hookObjCProbes() {
  if (typeof ObjC === "undefined" || !ObjC.available) return;

  const NSFileManager = ObjC.classes.NSFileManager;
  if (NSFileManager) {
    for (const fmSel of ["- fileExistsAtPath:", "- fileExistsAtPath:isDirectory:"]) {
      if (NSFileManager[fmSel]) {
        Interceptor.attach(NSFileManager[fmSel].implementation, {
          onEnter(args) {
            this.hit = false;
            if (args[2].isNull()) return;
            try {
              const p = new ObjC.Object(args[2]).toString();
              if (isJailbreakPath(p)) {
                this.hit = true;
                this.path = p;
                this.caller = formatCaller(this.returnAddress);
              }
            } catch (_e) {}
          },
          onLeave(retval) {
            if (!this.hit) return;
            console.log(`[JBCheck:NSFileManager] "${this.path}" @ ${this.caller} (mode=${CONFIG.MODE})`);
            if (CONFIG.MODE === "bypass") retval.replace(ptr(0));
          },
        });
      }
    }
  }

  const UIApplication = ObjC.classes.UIApplication;
  if (UIApplication && UIApplication["- canOpenURL:"]) {
    Interceptor.attach(UIApplication["- canOpenURL:"].implementation, {
      onEnter(args) {
        this.hit = false;
        if (args[2].isNull()) return;
        const u = new ObjC.Object(args[2]).toString().toLowerCase();
        for (let i = 0; i < JB_SCHEMES.length; i++) {
          if (u.startsWith(JB_SCHEMES[i])) {
            this.hit = true;
            this.url = u;
            this.caller = formatCaller(this.returnAddress);
            break;
          }
        }
      },
      onLeave(retval) {
        if (!this.hit) return;
        console.log(`[JBCheck:canOpenURL] "${this.url}" @ ${this.caller} (mode=${CONFIG.MODE})`);
        if (CONFIG.MODE === "bypass") retval.replace(ptr(0));
      },
    });
  }
}

function scanAppInlineSvc80() {
  if (!CONFIG.SCAN_INLINE_SVC80 || Process.arch !== "arm64") return;
  const mods = Process.enumerateModules().filter((m) => m.path.includes("/private/var/containers/") || m.path.includes(".app/"));
  for (let i = 0; i < mods.length; i++) {
    const mod = mods[i];
    const hits = [];
    const ranges = mod.enumerateRanges("r-x");
    for (let r = 0; r < ranges.length; r++) {
      try {
        const found = Memory.scanSync(ranges[r].base, ranges[r].size, "01 10 00 d4");
        for (let k = 0; k < found.length && hits.length < 10; k++) {
          hits.push(found[k].address.sub(mod.base).toString());
        }
      } catch (_e) {}
    }
    if (hits.length > 0) {
      console.log(`[InlineSyscall] ${mod.name} contains ${hits.length}+ ARM64 svc #0x80 site(s): ${hits.join(", ")}`);
    }
  }
}

function initIosAntiDetect() {
  if (Process.platform !== "darwin") {
    console.log(`[iOSAntiDetect] Skipped: current platform is ${Process.platform} (expected darwin)`);
    return;
  }
  hookPtrace();
  hookSysctl();
  hookPosixFileProbes();
  hookDyldEnumeration();
  hookObjCProbes();
  scanAppInlineSvc80();
  console.log(`[+] Frida 17 iOS Anti-Detect helper active (mode=${CONFIG.MODE})`);
}

setImmediate(initIosAntiDetect);

rpc.exports = {
  setMode(mode) {
    if (mode === "probe" || mode === "bypass") {
      CONFIG.MODE = mode;
    }
    return CONFIG.MODE;
  },
  getMode() {
    return CONFIG.MODE;
  },
};
