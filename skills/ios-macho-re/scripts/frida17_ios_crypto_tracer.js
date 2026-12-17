/**
 * Frida 16 & Frida 17 Compatible iOS CommonCrypto & Security Crypto Auto-Tracer ("算法自吐")
 * Strictly uses NativePointer instance methods (zero removed `Memory.*` calls).
 *
 * Hooks:
 *   - `CCCrypt` (one-shot AES/DES/3DES/CAST/RC4/RC2/Blowfish encrypt & decrypt)
 *   - `CCCryptorCreate` / `CCCryptorCreateWithMode` / `CCCryptorUpdate` / `CCCryptorFinal` / `CCCryptorRelease`
 *   - `CC_MD5`, `CC_SHA1`, `CC_SHA256`, `CC_SHA512` + streaming `*_Init` / `*_Update` / `*_Final`
 *   - `CCHmac`, `CCHmacInit` / `CCHmacUpdate` / `CCHmacFinal`, `CCKeyDerivationPBKDF`
 *   - `SecKeyEncrypt` / `SecKeyDecrypt` + modern `SecKeyCreateEncryptedData` / `SecKeyCreateDecryptedData` / `SecKeyCreateSignature`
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
const CC_MODES = {
  1: "ECB",
  2: "CBC",
  3: "CFB",
  4: "CTR",
  7: "RC4",
  10: "OFB",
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
const activeHashes = new Map();
const activeHmacs = new Map();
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

function argToSize(arg) {
  if (!arg) return 0;
  try {
    const raw = typeof arg.toString === "function" ? arg.toString() : String(arg);
    const parsed = raw.startsWith("0x") ? parseInt(raw, 16) : parseInt(raw, 10);
    if (!Number.isFinite(parsed) || parsed <= 0 || parsed > 64 * 1024 * 1024) return 0;
    return parsed;
  } catch (_e) {
    return 0;
  }
}

function readSizeT(ptrOut) {
  if (!ptrOut || ptrOut.isNull()) return 0;
  try {
    if (Process.pointerSize === 8 && typeof ptrOut.readU64 === "function") {
      const v = Number(ptrOut.readU64());
      return Number.isFinite(v) && v >= 0 ? v : 0;
    }
    return ptrOut.readUInt();
  } catch (_e) {
    return 0;
  }
}

function getIvBlockLength(alg) {
  if (alg === 4) return 0; // RC4 stream cipher uses no IV
  if (alg === 1 || alg === 2 || alg === 3 || alg === 5 || alg === 6) return 8; // DES/3DES/CAST/RC2/Blowfish
  return 16; // AES default
}

function readIvPreview(ivPtr, alg) {
  const ivLen = getIvBlockLength(alg);
  if (!ivPtr || ivPtr.isNull() || ivLen <= 0) {
    return { len: 0, hex: "<null>", ascii: "" };
  }
  return readPreview(ivPtr, ivLen);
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

function readCFDataPreview(cfDataPtr) {
  if (!cfDataPtr || cfDataPtr.isNull() || typeof ObjC === "undefined" || !ObjC.available) {
    return { len: 0, hex: "<null>", ascii: "" };
  }
  try {
    const obj = new ObjC.Object(cfDataPtr);
    const len = obj.length().valueOf();
    const bytesPtr = obj.bytes();
    return readPreview(bytesPtr, len);
  } catch (_e) {
    return { len: 0, hex: "<unreadable CFData>", ascii: "" };
  }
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
      this.key = readPreview(args[3], argToSize(args[4]));
      this.iv = readIvPreview(args[5], this.alg);
      this.dataIn = readPreview(args[6], argToSize(args[7]));
      this.dataOutPtr = args[8];
      this.dataOutMovedPtr = args[10];
      this.caller = formatCaller(this.returnAddress);
    },
    onLeave(retval) {
      if (retval.toInt32() !== 0) return;
      stats.cccrypt++;
      const moved = readSizeT(this.dataOutMovedPtr);
      const outPreview = readPreview(this.dataOutPtr, moved);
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
  const createModeAddr = findExport(["libcommonCrypto.dylib", "libSystem.B.dylib"], "CCCryptorCreateWithMode");
  const updateAddr = findExport(["libcommonCrypto.dylib", "libSystem.B.dylib"], "CCCryptorUpdate");
  const finalAddr = findExport(["libcommonCrypto.dylib", "libSystem.B.dylib"], "CCCryptorFinal");
  const releaseAddr = findExport(["libcommonCrypto.dylib", "libSystem.B.dylib"], "CCCryptorRelease");

  if (createAddr) {
    Interceptor.attach(createAddr, {
      onEnter(args) {
        const alg = args[1].toInt32();
        this.meta = {
          op: CC_OPS[args[0].toInt32()] || args[0].toInt32(),
          alg: CC_ALGS[alg] || alg,
          options: describeOptions(args[2].toInt32()),
          key: readPreview(args[3], argToSize(args[4])),
          iv: readIvPreview(args[5], alg),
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

  if (createModeAddr) {
    Interceptor.attach(createModeAddr, {
      onEnter(args) {
        const op = args[0].toInt32();
        const mode = args[1].toInt32();
        const alg = args[2].toInt32();
        const padding = args[3].toInt32();
        const padLabel = padding === 1 ? "PKCS7Padding" : "NoPadding";
        this.meta = {
          op: CC_OPS[op] || op,
          alg: CC_ALGS[alg] || alg,
          options: `${CC_MODES[mode] || `mode=${mode}`}|${padLabel}`,
          key: readPreview(args[5], argToSize(args[6])),
          iv: readIvPreview(args[4], alg),
          caller: formatCaller(this.returnAddress),
        };
        this.refOutPtr = args[11];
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
        this.dataIn = readPreview(args[1], argToSize(args[2]));
        this.dataOutPtr = args[3];
        this.dataOutMovedPtr = args[5];
      },
      onLeave(retval) {
        const meta = activeCryptors.get(this.refKey);
        if (!meta || retval.toInt32() !== 0) return;
        stats.stream++;
        const moved = readSizeT(this.dataOutMovedPtr);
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

  if (finalAddr) {
    Interceptor.attach(finalAddr, {
      onEnter(args) {
        this.refKey = args[0].toString();
        this.dataOutPtr = args[1];
        this.dataOutMovedPtr = args[3];
      },
      onLeave(retval) {
        const meta = activeCryptors.get(this.refKey);
        if (!meta || retval.toInt32() !== 0) return;
        const moved = readSizeT(this.dataOutMovedPtr);
        if (moved <= 0) return;
        stats.stream++;
        const outPreview = readPreview(this.dataOutPtr, moved);
        console.log(
          `\n[CCCryptorFinal] ${meta.op} ${meta.alg} (${meta.options}) ref=${this.refKey} @ ${meta.caller}` +
            `\n  tail (${outPreview.len}B) : ${outPreview.hex}  | "${outPreview.ascii}"`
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
    if (addr) {
      Interceptor.attach(addr, {
        onEnter(args) {
          this.dataIn = readPreview(args[0], argToSize(args[1]));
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

    const initAddr = findExport(["libcommonCrypto.dylib", "libSystem.B.dylib"], `${sym}_Init`);
    const updAddr = findExport(["libcommonCrypto.dylib", "libSystem.B.dylib"], `${sym}_Update`);
    const finAddr = findExport(["libcommonCrypto.dylib", "libSystem.B.dylib"], `${sym}_Final`);
    if (initAddr && updAddr && finAddr) {
      Interceptor.attach(initAddr, {
        onEnter(args) {
          if (args[0] && !args[0].isNull()) {
            activeHashes.set(args[0].toString(), {
              sym,
              totalLen: 0,
              previewAscii: "",
              caller: formatCaller(this.returnAddress),
            });
          }
        },
      });
      Interceptor.attach(updAddr, {
        onEnter(args) {
          const st = args[0] ? activeHashes.get(args[0].toString()) : null;
          if (!st) return;
          const len = argToSize(args[2]);
          st.totalLen += len;
          if (st.previewAscii.length < CONFIG.MAX_PREVIEW_BYTES && len > 0) {
            const p = readPreview(args[1], Math.min(len, CONFIG.MAX_PREVIEW_BYTES - st.previewAscii.length));
            st.previewAscii += p.ascii;
          }
        },
      });
      Interceptor.attach(finAddr, {
        onEnter(args) {
          this.mdPtr = args[0];
          this.ctxKey = args[1] ? args[1].toString() : "";
        },
        onLeave() {
          const st = activeHashes.get(this.ctxKey);
          if (!st) return;
          activeHashes.delete(this.ctxKey);
          stats.hash++;
          const digest = readPreview(this.mdPtr, digestLen);
          console.log(
            `\n[${st.sym}_Stream] @ ${st.caller}` +
              `\n  in  (${st.totalLen}B) : "${st.previewAscii}${st.totalLen > st.previewAscii.length ? "..." : ""}"` +
              `\n  out (${digest.len}B) : ${digest.hex}`
          );
        },
      });
    }
  }

  const hmacAddr = findExport(["libcommonCrypto.dylib", "libSystem.B.dylib"], "CCHmac");
  if (hmacAddr) {
    Interceptor.attach(hmacAddr, {
      onEnter(args) {
        this.alg = args[0].toInt32();
        this.key = readPreview(args[1], argToSize(args[2]));
        this.dataIn = readPreview(args[3], argToSize(args[4]));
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

  const hmacInit = findExport(["libcommonCrypto.dylib", "libSystem.B.dylib"], "CCHmacInit");
  const hmacUpd = findExport(["libcommonCrypto.dylib", "libSystem.B.dylib"], "CCHmacUpdate");
  const hmacFin = findExport(["libcommonCrypto.dylib", "libSystem.B.dylib"], "CCHmacFinal");
  if (hmacInit && hmacUpd && hmacFin) {
    Interceptor.attach(hmacInit, {
      onEnter(args) {
        if (!args[0] || args[0].isNull()) return;
        const alg = args[1].toInt32();
        activeHmacs.set(args[0].toString(), {
          alg,
          key: readPreview(args[2], argToSize(args[3])),
          totalLen: 0,
          previewAscii: "",
          caller: formatCaller(this.returnAddress),
        });
      },
    });
    Interceptor.attach(hmacUpd, {
      onEnter(args) {
        const st = args[0] ? activeHmacs.get(args[0].toString()) : null;
        if (!st) return;
        const len = argToSize(args[2]);
        st.totalLen += len;
        if (st.previewAscii.length < CONFIG.MAX_PREVIEW_BYTES && len > 0) {
          const p = readPreview(args[1], Math.min(len, CONFIG.MAX_PREVIEW_BYTES - st.previewAscii.length));
          st.previewAscii += p.ascii;
        }
      },
    });
    Interceptor.attach(hmacFin, {
      onEnter(args) {
        this.ctxKey = args[0] ? args[0].toString() : "";
        this.macOutPtr = args[1];
      },
      onLeave() {
        const st = activeHmacs.get(this.ctxKey);
        if (!st) return;
        activeHmacs.delete(this.ctxKey);
        stats.hmac++;
        const mac = readPreview(this.macOutPtr, HMAC_LENS[st.alg] || 32);
        console.log(
          `\n[CCHmacStream-${HMAC_ALGS[st.alg] || st.alg}] @ ${st.caller}` +
            `\n  key (${st.key.len}B) : ${st.key.hex}  | "${st.key.ascii}"` +
            `\n  in  (${st.totalLen}B) : "${st.previewAscii}${st.totalLen > st.previewAscii.length ? "..." : ""}"` +
            `\n  mac (${mac.len}B) : ${mac.hex}`
        );
      },
    });
  }

  const pbkdfAddr = findExport(["libcommonCrypto.dylib", "libSystem.B.dylib"], "CCKeyDerivationPBKDF");
  if (pbkdfAddr) {
    Interceptor.attach(pbkdfAddr, {
      onEnter(args) {
        this.password = readPreview(args[1], argToSize(args[2]));
        this.salt = readPreview(args[3], argToSize(args[4]));
        this.rounds = args[6].toInt32();
        this.derivedPtr = args[7];
        this.derivedLen = argToSize(args[8]);
        this.caller = formatCaller(this.returnAddress);
      },
      onLeave(retval) {
        if (retval.toInt32() !== 0) return;
        stats.pbkdf++;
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
        this.inData = readPreview(args[2], argToSize(args[3]));
        this.outPtr = args[4];
        this.outLenPtr = args[5];
        this.caller = formatCaller(this.returnAddress);
      },
      onLeave(retval) {
        if (retval.toInt32() !== 0) return;
        stats.seckey++;
        const outLen = readSizeT(this.outLenPtr);
        const outData = readPreview(this.outPtr, outLen);
        console.log(
          `\n[${this.sym}] @ ${this.caller}` +
            `\n  in  (${this.inData.len}B) : ${this.inData.hex}  | "${this.inData.ascii}"` +
            `\n  out (${outData.len}B) : ${outData.hex}`
        );
      },
    });
  }

  for (const sym of ["SecKeyCreateEncryptedData", "SecKeyCreateDecryptedData", "SecKeyCreateSignature"]) {
    const addr = findExport(["Security"], sym);
    if (!addr) continue;
    Interceptor.attach(addr, {
      onEnter(args) {
        this.sym = sym;
        this.alg =
          args[1] && !args[1].isNull() && typeof ObjC !== "undefined" && ObjC.available
            ? new ObjC.Object(args[1]).toString()
            : "<unknown-alg>";
        this.inData = readCFDataPreview(args[2]);
        this.caller = formatCaller(this.returnAddress);
      },
      onLeave(retval) {
        if (!retval || retval.isNull()) return;
        stats.seckey++;
        const outData = readCFDataPreview(retval);
        console.log(
          `\n[${this.sym}] alg=${this.alg} @ ${this.caller}` +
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
