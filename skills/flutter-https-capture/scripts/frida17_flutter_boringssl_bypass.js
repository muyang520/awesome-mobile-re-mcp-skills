/**
 * Frida 16 & Frida 17 Flutter BoringSSL Certificate Verification Bypass Helper
 * Supports Android (`libflutter.so`) and iOS (`Flutter`) with delayed `dlopen` hook.
 *
 * Replace `VERIFY_CERT_CHAIN_OFFSET` with the static offset resolved from IDA/Ghidra/blutter
 * via string XREF `"ssl_client"` / `"handshake_client.cc"`.
 */
"use strict";

let VERIFY_CERT_CHAIN_OFFSET = 0x0; // <-- Set verified static offset here (or call rpc.exports.setVerifyOffset)!
const TARGET_MODULE = Process.platform === "darwin" ? "Flutter" : "libflutter.so";
let hooked = false;

function tryInstallBoringSslHook() {
  if (hooked) return true;
  if (!VERIFY_CERT_CHAIN_OFFSET || VERIFY_CERT_CHAIN_OFFSET === 0x0) {
    console.log("[!] Set VERIFY_CERT_CHAIN_OFFSET from IDA/Ghidra/blutter before attaching (or call rpc.exports.setVerifyOffset).");
    return false;
  }

  const mod = Process.findModuleByName(TARGET_MODULE);
  if (!mod) return false;

  const targetAddr = mod.base.add(VERIFY_CERT_CHAIN_OFFSET);
  console.log(`[+] Hooking ${TARGET_MODULE}!ssl_verify_cert_chain @ ${targetAddr} (base=${mod.base})`);
  Interceptor.attach(targetAddr, {
    onLeave(retval) {
      retval.replace(ptr(0x1));
    },
  });
  hooked = true;
  return true;
}

setImmediate(() => {
  if (tryInstallBoringSslHook()) return;

  const libdl = Process.findModuleByName("libdl.so");
  const libSys = Process.findModuleByName("libSystem.B.dylib");
  const dlopenPtr =
    (libdl && (libdl.findExportByName("android_dlopen_ext") || libdl.findExportByName("dlopen"))) ||
    (libSys && libSys.findExportByName("dlopen"));

  if (!dlopenPtr) {
    console.log(`[!] Waiting via timer for ${TARGET_MODULE}...`);
    const timer = setInterval(() => {
      if (tryInstallBoringSslHook()) clearInterval(timer);
    }, 250);
    return;
  }

  Interceptor.attach(dlopenPtr, {
    onEnter(args) {
      if (!args[0] || args[0].isNull()) {
        this.path = "";
        return;
      }
      try {
        this.path = args[0].readUtf8String() || "";
      } catch (_e) {
        this.path = "";
      }
    },
    onLeave(retval) {
      if (retval && !retval.isNull() && this.path && this.path.includes(TARGET_MODULE)) {
        tryInstallBoringSslHook();
      }
    },
  });
});

rpc.exports = {
  setVerifyOffset(offset) {
    VERIFY_CERT_CHAIN_OFFSET = typeof offset === "string" ? parseInt(offset, 16) : Number(offset);
    return tryInstallBoringSslHook();
  },
  getStatus() {
    const mod = Process.findModuleByName(TARGET_MODULE);
    return {
      targetModule: TARGET_MODULE,
      loaded: Boolean(mod),
      base: mod ? mod.base.toString() : null,
      offset: "0x" + Number(VERIFY_CERT_CHAIN_OFFSET || 0).toString(16),
      hooked,
    };
  },
};
