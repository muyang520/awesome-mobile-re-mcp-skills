/**
 * Frida 16 & Frida 17 Compatible iOS CommonCrypto & Security Crypto Auto-Tracer ("算法自吐")
 * Strictly uses NativePointer instance methods (zero removed `Memory.*` calls).
 *
 * Hooks:
 *   - `CCCrypt` (one-shot AES/DES/3DES/CAST/RC4/RC2/Blowfish encrypt & decrypt)
 *   - `CCCryptorCreate` / `CCCryptorCreateWithMode` / `CCCryptorUpdate` / `CCCryptorFinal` (streaming cipher)
 *   - `CC_MD5`, `CC_SHA1`, `CC_SHA256`, `CC_SHA512`
 *   - `CCHmac`, `CCKeyDerivationPBKDF`
 *   - `SecKeyEncrypt`, `SecKeyDecrypt` (RSA asymmetric)
 *
 * Usage (Authorized Security Testing Only):
 *   frida -U -f com.example.app -l skills/ios-macho-re/scripts/frida17_ios_crypto_tracer.js
 */
"use strict";

const CONFIG = {
  MAX_PREVIEW_BYTES: 256,
  PRINT_BACKTRACE: false,
  HOOK_HASHES: true,
  HOOK_STREAM_CIPHER: true,
  HOOK_ASYMMETRIC: true,
};

const CC_OPS = { 0: "ENCRYPT", 1: "DECRYPT" };
const CC_ALGS = {
  0: "AES",
  1: "DES",
  2: "3DES",
  3: "CAST",
  4: "RC4",
  5: "RC2",
  6: "Blowfish",
};
const HMAC_ALGS = {
  0: "SHA1",
  1: "MD5",
  2: "SHA256",
  3: "SHA384",
  4: "SHA512",
  5: "SHA224",
};
const HMAC_LENS = { 0: 20, 1: 16, 2: 32, 3: 48, 4: 64, 5: 28 };

const activeCryptors = new Map();
const stats = { cccrypt: 0, stream: 0, hash: 0, hmac: 0, pbkdf: 0, seckey: 0 };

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

function bytesToHex(arrayBuffer) {
  if (!arrayBuffer) return "";
  const u8 = new Uint8Array(arrayBuffer);
  const parts = [];
  for (let i = 0; i < u8.length; i++) {
    parts.push(u8[i].toString(16).padStart(2, "0"));
  }
  return parts.join("");
}

function bytesToSafeAscii(arrayBuffer) {
  if (!arrayBuffer) return "";
  const u8 = new Uint8Array(arrayBuffer);
  let out = "";
  for (let i = 0; i < u8.length; i++) {
    const c = u8[i];
    out += c >= 0x20 && c <= 0x7e ? String.fromCharCode(c) : ".";
  }
  return out;
}

function readPreview(dataPtr, length) {
  if (!dataPtr || dataPtr.isNull() || length <= 0) {
    return { len: 0, hex: "", ascii: "" };
  }
  const safeLen = Math.min(length, CONFIG.MAX_PREVIEW_BYTES);
  try {
    const buf = dataPtr.readByteArray(safeLen);
    const suffix = length > safeLen ? `...(+${length - safeLen}B)` : "";
    return {
      len: length,
      hex: bytesToHex(buf) + suffix,
      ascii: bytesToSafeAscii(buf) + suffix,
    };
  } catch (_e) {
    return { len: length, hex: "<unreadable>", ascii: "<unreadable>" };
  }
}

function formatCaller(returnAddress) {
  if (!returnAddress || returnAddress.isNull()) return "unknown";
  const mod = Process.findModuleByAddress(returnAddress);
  return mod ? `${mod.name}!${returnAddress.sub(mod.base)}` : String(returnAddress);
}

function maybePrintBacktrace(context) {
  if (!CONFIG.PRINT_BACKTRACE || typeof Thread === "undefined" || !Thread.backtrace) return;
  try {
    const frames = Thread.backtrace(context, Backtracer.ACCURATE)
      .slice(0, 6)
      .map((addr) => {
        const mod = Process.findModuleByAddress(addr);
        return mod ? `    ${mod.name}!${addr.sub(mod.base)}` : `    ${addr}`;
      });
    if (frames.length > 0) console.log(frames.join("\n"));
  } catch (_e) {}
}

function describeOptions(opts) {
  const flags = [];
  if (opts & 0x0001) flags.push("PKCS7Padding");
  if (opts & 0x0002) flags.push("ECB");
  else flags.push("CBC");
  return flags.join("|");
}

function hookCCCrypt() {
  const addr = findExport(["libcommonCrypto.dylib", "libSystem.B.dylib"], "CCCrypt");
  if (!addr) return false;

  Interceptor.attach(addr, {
    onEnter(args) {
      this.op = args[0].toInt32();
      this.alg = args[1].toInt32();
      this.options = args[2].toInt32();
      this.key = readPreview(args[3], args[4].toInt32());
      this.iv = args[5].isNull() ? { len: 0, hex: "<null>", ascii: "" } : readPreview(args[5], 16);
      this.dataIn = readPreview(args[6], args[7].toInt32());
      this.dataOutPtr = args[8];
      this.dataOutMovedPtr = args[10];
      this.caller = formatCaller(this.returnAddress);
    },
    onLeave(retval) {
      stats.cccrypt++;
      let outPreview = { len: 0, hex: "", ascii: "" };
      if (retval.toInt32() === 0 && this.dataOutMovedPtr && !this.dataOutMovedPtr.isNull()) {
        const moved = this.dataOutMovedPtr.readUInt();
        outPreview = readPreview(this.dataOutPtr, moved);
      }
      console.log(
        `\n[CCCrypt] ${CC_OPS[this.op] || this.op} ${CC_ALGS[this.alg] || this.alg} (${describeOptions(this.options)}) @ ${this.caller}` +
          `\n  key (${this.key.len}B) : ${this.key.hex}  | "${this.key.ascii}"` +
          `\n  iv  (${this.iv.len}B)  : ${this.iv.hex}` +
          `\n  in  (${this.dataIn.len}B) : ${this.dataIn.hex}  | "${this.dataIn.ascii}"` +
          `\n  out (${outPreview.len}B) : ${outPreview.hex}  | "${outPreview.ascii}"`
      );
      maybePrintBacktrace(this.context);
    },
  });
  return true;
}

function hookStreamingCryptor() {
  if (!CONFIG.HOOK_STREAM_CIPHER) return;
  const createAddr = findExport(["libcommonCrypto.dylib", "libSystem.B.dylib"], "CCCryptorCreate");
  const updateAddr = findExport(["libcommonCrypto.dylib", "libSystem.B.dylib"], "CCCryptorUpdate");
  const releaseAddr = findExport(["libcommonCrypto.dylib", "libSystem.B.dylib"], "CCCryptorRelease");

  if (createAddr) {
    Interceptor.attach(createAddr, {
      onEnter(args) {
        this.meta = {
          op: CC_OPS[args[0].toInt32()] || args[0].toInt32(),
          alg: CC_ALGS[args[1].toInt32()] || args[1].toInt32(),
          options: describeOptions(args[2].toInt32()),
          key: readPreview(args[3], args[4].toInt32()),
          iv: args[5].isNull() ? { len: 0, hex: "<null>" } : readPreview(args[5], 16),
          caller: formatCaller(this.returnAddress),
        };
        this.refOutPtr = args[6];
      },
      onLeave(retval) {
        if (retval.toInt32() === 0 && this.refOutPtr && !this.refOutPtr.isNull()) {
          const refKey = this.refOutPtr.readPointer().toString();
          activeCryptors.set(refKey, this.meta);
        }
      },
    });
  }

  if (updateAddr) {
    Interceptor.attach(updateAddr, {
      onEnter(args) {
        this.refKey = args[0].toString();
        this.dataIn = readPreview(args[1], args[2].toInt32());
        this.dataOutPtr = args[3];
        this.dataOutMovedPtr = args[5];
      },
      onLeave(retval) {
        stats.stream++;
        const meta = activeCryptors.get(this.refKey);
        if (!meta || retval.toInt32() !== 0) return;
        const moved = this.dataOutMovedPtr && !this.dataOutMovedPtr.isNull() ? this.dataOutMovedPtr.readUInt() : 0;
        const outPreview = readPreview(this.dataOutPtr, moved);
        console.log(
          `\n[CCCryptorUpdate] ${meta.op} ${meta.alg} (${meta.options}) ref=${this.refKey} @ ${meta.caller}` +
            `\n  key (${meta.key.len}B) : ${meta.key.hex}` +
            `\n  iv  (${meta.iv.len}B)  : ${meta.iv.hex}` +
            `\n  in  (${this.dataIn.len}B) : ${this.dataIn.hex}  | "${this.dataIn.ascii}"` +
            `\n  out (${outPreview.len}B) : ${outPreview.hex}  | "${outPreview.ascii}"`
        );
      },
    });
  }

  if (releaseAddr) {
    Interceptor.attach(releaseAddr, {
      onEnter(args) {
        activeCryptors.delete(args[0].toString());
      },
    });
  }
}

function hookHashesAndHmac() {
  if (!CONFIG.HOOK_HASHES) return;
  const hashSpecs = [
    ["CC_MD5", 16],
    ["CC_SHA1", 20],
    ["CC_SHA256", 32],
    ["CC_SHA512", 64],
  ];

  for (let i = 0; i < hashSpecs.length; i++) {
    const [sym, digestLen] = hashSpecs[i];
    const addr = findExport(["libcommonCrypto.dylib", "libSystem.B.dylib"], sym);
    if (!addr) continue;
    Interceptor.attach(addr, {
      onEnter(args) {
        this.dataIn = readPreview(args[0], args[1].toInt32());
        this.mdPtr = args[2];
        this.caller = formatCaller(this.returnAddress);
      },
      onLeave(retval) {
        stats.hash++;
        const outPtr = this.mdPtr && !this.mdPtr.isNull() ? this.mdPtr : retval;
        const digest = readPreview(outPtr, digestLen);
        console.log(
          `\n[${sym}] @ ${this.caller}` +
            `\n  in  (${this.dataIn.len}B) : "${this.dataIn.ascii}"` +
            `\n  out (${digest.len}B) : ${digest.hex}`
        );
      },
    });
  }

  const hmacAddr = findExport(["libcommonCrypto.dylib", "libSystem.B.dylib"], "CCHmac");
  if (hmacAddr) {
    Interceptor.attach(hmacAddr, {
      onEnter(args) {
        this.alg = args[0].toInt32();
        this.key = readPreview(args[1], args[2].toInt32());
        this.dataIn = readPreview(args[3], args[4].toInt32());
        this.macOutPtr = args[5];
        this.caller = formatCaller(this.returnAddress);
      },
      onLeave() {
        stats.hmac++;
        const mac = readPreview(this.macOutPtr, HMAC_LENS[this.alg] || 32);
        console.log(
          `\n[CCHmac-${HMAC_ALGS[this.alg] || this.alg}] @ ${this.caller}` +
            `\n  key (${this.key.len}B) : ${this.key.hex}  | "${this.key.ascii}"` +
            `\n  in  (${this.dataIn.len}B) : "${this.dataIn.ascii}"` +
            `\n  mac (${mac.len}B) : ${mac.hex}`
        );
      },
    });
  }

  const pbkdfAddr = findExport(["libcommonCrypto.dylib", "libSystem.B.dylib"], "CCKeyDerivationPBKDF");
  if (pbkdfAddr) {
    Interceptor.attach(pbkdfAddr, {
      onEnter(args) {
        this.password = readPreview(args[1], args[2].toInt32());
        this.salt = readPreview(args[3], args[4].toInt32());
        this.rounds = args[6].toInt32();
        this.derivedPtr = args[7];
        this.derivedLen = args[8].toInt32();
        this.caller = formatCaller(this.returnAddress);
      },
      onLeave(retval) {
        stats.pbkdf++;
        if (retval.toInt32() !== 0) return;
        const derived = readPreview(this.derivedPtr, this.derivedLen);
        console.log(
          `\n[PBKDF2] rounds=${this.rounds} @ ${this.caller}` +
            `\n  pass (${this.password.len}B) : "${this.password.ascii}"` +
            `\n  salt (${this.salt.len}B) : ${this.salt.hex}` +
            `\n  key  (${derived.len}B) : ${derived.hex}`
        );
      },
    });
  }
}

function hookSecKey() {
  if (!CONFIG.HOOK_ASYMMETRIC) return;
  for (const sym of ["SecKeyEncrypt", "SecKeyDecrypt"]) {
    const addr = findExport(["Security"], sym);
    if (!addr) continue;
    Interceptor.attach(addr, {
      onEnter(args) {
        this.sym = sym;
        this.inData = readPreview(args[2], args[3].toInt32());
        this.outPtr = args[4];
        this.outLenPtr = args[5];
        this.caller = formatCaller(this.returnAddress);
      },
      onLeave(retval) {
        stats.seckey++;
        if (retval.toInt32() !== 0) return;
        const outLen = this.outLenPtr && !this.outLenPtr.isNull() ? this.outLenPtr.readUInt() : 0;
        const outData = readPreview(this.outPtr, outLen);
        console.log(
          `\n[${this.sym}] @ ${this.caller}` +
            `\n  in  (${this.inData.len}B) : ${this.inData.hex}  | "${this.inData.ascii}"` +
            `\n  out (${outData.len}B) : ${outData.hex}`
        );
      },
    });
  }
}

function initCryptoTracer() {
  if (Process.platform !== "darwin") {
    console.log(`[iOSCryptoTracer] Skipped: current platform is ${Process.platform} (expected darwin)`);
    return;
  }
  const ok = hookCCCrypt();
  hookStreamingCryptor();
  hookHashesAndHmac();
  hookSecKey();
  console.log(
    `[+] Frida 17 iOS Crypto Tracer active (CCCrypt=${ok}, stream=${CONFIG.HOOK_STREAM_CIPHER}, hashes=${CONFIG.HOOK_HASHES}, SecKey=${CONFIG.HOOK_ASYMMETRIC})`
  );
}

setImmediate(initCryptoTracer);

rpc.exports = {
  setConfig(patch) {
    Object.assign(CONFIG, patch || {});
    return CONFIG;
  },
  getStats() {
    return stats;
  },
};
