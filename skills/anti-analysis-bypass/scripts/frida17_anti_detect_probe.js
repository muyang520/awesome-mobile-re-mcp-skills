/**
 * Frida 16 & Frida 17 Non-Destructive Anti-Analysis & Inline Syscall (`svc`) Probe
 * Logs:
 *   1. Watchdog threads spawned inside app modules (`pthread_create` `mod!offset`)
 *   2. Sensitive `/proc/self/*`, root, and Frida paths opened via `openat`
 *   3. System debug/bootloader property checks (`__system_property_get`)
 *   4. Executable ARM64 inline syscall instructions (`svc #0` / Darwin `svc #0x80`) scanned on `dlopen`
 *
 * Usage (Authorized Security Testing Only):
 *   frida -U -f com.example.app -l frida17_anti_detect_probe.js
 */
"use strict";

const SUSPICIOUS_PATH_KEYWORDS = [
  "/proc/self/maps",
  "/proc/self/status",
  "/proc/self/task",
  "/proc/self/fd",
  "/proc/net/tcp",
  "frida",
  "gum-js",
  "magisk",
  "zygisk",
  "kernelsu",
  "/sbin/su",
  "/system/xbin/su",
];

const scannedModules = new Set();

function safeReadUtf8(p) {
  if (!p || p.isNull()) return "";
  try {
    return p.readUtf8String() || "";
  } catch (_e) {
    return "";
  }
}

function isAppModule(mod) {
  if (!mod) return false;
  return (
    mod.path.startsWith("/data/app/") ||
    mod.path.startsWith("/data/data/") ||
    mod.path.startsWith("/data/user/") ||
    mod.path.includes("/private/var/containers/") ||
    mod.path.includes(".app/")
  );
}

function scanModuleInlineSyscalls(mod) {
  if (!mod || Process.arch !== "arm64" || scannedModules.has(mod.name)) return;
  scannedModules.add(mod.name);

  // ARM64 little-endian `svc #0` = 01 00 00 d4 (Android Linux); `svc #0x80` = 01 10 00 d4 (iOS Darwin)
  const svcPattern = Process.platform === "darwin" ? "01 10 00 d4" : "01 00 00 d4";
  const label = Process.platform === "darwin" ? "svc #0x80" : "svc #0";
  const hits = [];

  const ranges = mod.enumerateRanges("r-x");
  for (let i = 0; i < ranges.length; i++) {
    try {
      const matches = Memory.scanSync(ranges[i].base, ranges[i].size, svcPattern);
      for (let j = 0; j < matches.length && hits.length < 12; j++) {
        hits.push(matches[j].address.sub(mod.base).toString());
      }
    } catch (_e) {}
  }

  if (hits.length > 0) {
    console.log(`[InlineSyscall] ${mod.name} contains ${hits.length}+ ${label} site(s): ${hits.join(", ")}`);
  }
}

function probePthreadCreate() {
  const libc = Process.findModuleByName("libc.so") || Process.findModuleByName("libsystem_pthread.dylib");
  if (!libc) return;
  const pthreadCreate = libc.findExportByName("pthread_create");
  if (!pthreadCreate) return;

  Interceptor.attach(pthreadCreate, {
    onEnter(args) {
      const startRoutine = args[2];
      const mod = Process.findModuleByAddress(startRoutine);
      if (isAppModule(mod)) {
        scanModuleInlineSyscalls(mod);
        const offset = startRoutine.sub(mod.base);
        console.log(`[ThreadSpawn] ${mod.name}!${offset} (entry=${startRoutine})`);
      }
    },
  });
}

function probeOpenat() {
  const libc = Process.findModuleByName("libc.so");
  if (!libc) return;
  const openat = libc.findExportByName("openat");
  if (!openat) return;

  Interceptor.attach(openat, {
    onEnter(args) {
      const p = safeReadUtf8(args[1]);
      if (!p) return;
      for (let i = 0; i < SUSPICIOUS_PATH_KEYWORDS.length; i++) {
        if (p.toLowerCase().includes(SUSPICIOUS_PATH_KEYWORDS[i])) {
          const caller = Process.findModuleByAddress(this.returnAddress);
          const callerTag = caller ? `${caller.name}!${this.returnAddress.sub(caller.base)}` : String(this.returnAddress);
          console.log(`[FileCheck] openat("${p}") from ${callerTag}`);
          break;
        }
      }
    },
  });
}

function probeSystemProperties() {
  const libc = Process.findModuleByName("libc.so");
  if (!libc) return;
  const propGet = libc.findExportByName("__system_property_get");
  if (!propGet) return;

  Interceptor.attach(propGet, {
    onEnter(args) {
      try {
        this.key = args[0].isNull() ? "" : args[0].readCString() || "";
      } catch (_e) {
        this.key = "";
      }
    },
    onLeave() {
      if (
        this.key &&
        (this.key.includes("ro.debuggable") ||
          this.key.includes("ro.secure") ||
          this.key.includes("verifiedbootstate") ||
          this.key.includes("qemu"))
      ) {
        console.log(`[PropCheck] __system_property_get("${this.key}")`);
      }
    },
  });
}

function watchAppDlopenForSyscalls() {
  const libdl = Process.findModuleByName("libdl.so");
  const libSys = Process.findModuleByName("libSystem.B.dylib");
  const dlopenPtr =
    (libdl && (libdl.findExportByName("android_dlopen_ext") || libdl.findExportByName("dlopen"))) ||
    (libSys && libSys.findExportByName("dlopen"));
  if (!dlopenPtr) return;

  Interceptor.attach(dlopenPtr, {
    onEnter(args) {
      this.path = safeReadUtf8(args[0]);
    },
    onLeave(retval) {
      if (retval && !retval.isNull() && this.path) {
        const name = this.path.split("/").pop();
        const mod =
          Process.enumerateModules().find((m) => m.path === this.path) ||
          Process.findModuleByName(name);
        if (isAppModule(mod)) {
          scanModuleInlineSyscalls(mod);
        }
      }
    },
  });
}

setImmediate(() => {
  Process.enumerateModules().forEach((m) => {
    if (isAppModule(m)) scanModuleInlineSyscalls(m);
  });
  watchAppDlopenForSyscalls();
  probePthreadCreate();
  probeOpenat();
  probeSystemProperties();
  console.log("[+] Anti-analysis & inline svc probe active (pthread_create, openat, properties, ARM64 svc scan)");
});
