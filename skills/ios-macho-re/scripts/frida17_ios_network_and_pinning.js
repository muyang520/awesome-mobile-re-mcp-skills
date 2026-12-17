/**
 * Frida 16 & Frida 17 Compatible iOS Plaintext HTTP Tracer & Native TLS Pinning Helper
 * Strictly uses NativePointer instance methods (zero removed `Memory.*` calls).
 *
 * Capabilities:
 *   1. Plaintext HTTP request/header/body logging on `NSURLSession` and `NSMutableURLRequest`
 *      (`setValue:forHTTPHeaderField:` pinpoints dynamic `sign`/`token`/`authorization` headers + callers)
 *   2. Native iOS TLS pinning observation & optional authorized-test bypass (`ENABLE_PINNING_BYPASS`):
 *      - `SecTrustEvaluateWithError` (`Security`)
 *      - `SecTrustEvaluate` (`Security`)
 *      - `nw_tls_create_peer_trust` (`libboringssl.dylib` / `Network` telemetry)
 *      - `AFSecurityPolicy - evaluateServerTrust:forDomain:` (when AFNetworking is linked)
 *
 * Usage (Authorized Security Testing Only):
 *   frida -U -f com.example.app -l skills/ios-macho-re/scripts/frida17_ios_network_and_pinning.js
 */
"use strict";

const CONFIG = {
  ENABLE_HTTP_TRACE: true,
  ENABLE_PINNING_BYPASS: true, // Set false for read-only pinning telemetry
  HOST_FILTER: "", // Optional substring filter, e.g. "api.example.com"
  INTERESTING_HEADERS: ["sign", "signature", "token", "authorization", "nonce", "timestamp", "x-"],
  MAX_BODY_PREVIEW: 512,
};

const stats = { httpLogged: 0, headersLogged: 0, pinningEvents: 0 };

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

function readNsDataPreview(nsDataObj) {
  if (!nsDataObj || nsDataObj.isNull()) return "<empty>";
  try {
    const len = nsDataObj.length().valueOf();
    if (!len || len <= 0) return "<empty>";
    const safeLen = Math.min(len, CONFIG.MAX_BODY_PREVIEW);
    const bytesPtr = nsDataObj.bytes();
    if (!bytesPtr || bytesPtr.isNull()) return `<${len}B>`;
    const buf = bytesPtr.readByteArray(safeLen);
    const u8 = new Uint8Array(buf);
    let text = "";
    let printable = 0;
    for (let i = 0; i < u8.length; i++) {
      const c = u8[i];
      if ((c >= 0x20 && c <= 0x7e) || c === 0x0a || c === 0x0d || c === 0x09) {
        text += String.fromCharCode(c);
        printable++;
      } else {
        text += ".";
      }
    }
    if (printable / u8.length >= 0.75) {
      return `${text}${len > safeLen ? `...(+${len - safeLen}B)` : ""}`;
    }
    const hex = [];
    for (let i = 0; i < u8.length; i++) {
      hex.push(u8[i].toString(16).padStart(2, "0"));
    }
    return `hex(${len}B):${hex.join("")}${len > safeLen ? "..." : ""}`;
  } catch (_e) {
    return "<unreadable NSData>";
  }
}

function dumpNSURLRequest(reqPtr, tag, caller) {
  if (!reqPtr || reqPtr.isNull()) return;
  try {
    const req = new ObjC.Object(reqPtr);
    const urlObj = req.URL();
    const urlStr = urlObj ? urlObj.absoluteString().toString() : "<nil URL>";
    if (CONFIG.HOST_FILTER && !urlStr.includes(CONFIG.HOST_FILTER)) return;
    const method = req.HTTPMethod() ? req.HTTPMethod().toString() : "GET";
    const headers = req.allHTTPHeaderFields() ? req.allHTTPHeaderFields().toString() : "{}";
    const body = readNsDataPreview(req.HTTPBody());
    stats.httpLogged++;
    console.log(
      `\n[iOS-HTTP:${tag}] ${method} ${urlStr} @ ${caller}` +
        `\n  headers: ${headers}` +
        `\n  body   : ${body}`
    );
  } catch (_e) {}
}

function logInterestingHeader(key, val, caller) {
  const keyLow = key.toLowerCase();
  for (let i = 0; i < CONFIG.INTERESTING_HEADERS.length; i++) {
    if (keyLow.includes(CONFIG.INTERESTING_HEADERS[i])) {
      stats.headersLogged++;
      console.log(`[HeaderSet] ${key}: ${val} @ ${caller}`);
      return;
    }
  }
}

function hookObjCNetworking() {
  if (!CONFIG.ENABLE_HTTP_TRACE || typeof ObjC === "undefined" || !ObjC.available) return;

  const NSURLSession = ObjC.classes.NSURLSession;
  if (NSURLSession) {
    const reqSelectors = [
      "- dataTaskWithRequest:completionHandler:",
      "- dataTaskWithRequest:",
      "- uploadTaskWithRequest:fromData:completionHandler:",
      "- downloadTaskWithRequest:completionHandler:",
      "- downloadTaskWithRequest:",
    ];
    for (let i = 0; i < reqSelectors.length; i++) {
      const sel = reqSelectors[i];
      if (NSURLSession[sel]) {
        Interceptor.attach(NSURLSession[sel].implementation, {
          onEnter(args) {
            dumpNSURLRequest(args[2], sel.slice(2, 22), formatCaller(this.returnAddress));
          },
        });
      }
    }

    const urlSelectors = ["- dataTaskWithURL:completionHandler:", "- dataTaskWithURL:"];
    for (let i = 0; i < urlSelectors.length; i++) {
      const sel = urlSelectors[i];
      if (NSURLSession[sel]) {
        Interceptor.attach(NSURLSession[sel].implementation, {
          onEnter(args) {
            if (!args[2] || args[2].isNull()) return;
            try {
              const urlStr = new ObjC.Object(args[2]).absoluteString().toString();
              if (CONFIG.HOST_FILTER && !urlStr.includes(CONFIG.HOST_FILTER)) return;
              stats.httpLogged++;
              console.log(`\n[iOS-HTTP:dataTaskWithURL] GET ${urlStr} @ ${formatCaller(this.returnAddress)}`);
            } catch (_e) {}
          },
        });
      }
    }
  }

  const NSMutableURLRequest = ObjC.classes.NSMutableURLRequest;
  if (NSMutableURLRequest) {
    for (const hSel of ["- setValue:forHTTPHeaderField:", "- addValue:forHTTPHeaderField:"]) {
      if (NSMutableURLRequest[hSel]) {
        Interceptor.attach(NSMutableURLRequest[hSel].implementation, {
          onEnter(args) {
            if (args[2].isNull() || args[3].isNull()) return;
            try {
              const val = new ObjC.Object(args[2]).toString();
              const key = new ObjC.Object(args[3]).toString();
              logInterestingHeader(key, val, formatCaller(this.returnAddress));
            } catch (_e) {}
          },
        });
      }
    }

    if (NSMutableURLRequest["- setAllHTTPHeaderFields:"]) {
      Interceptor.attach(NSMutableURLRequest["- setAllHTTPHeaderFields:"].implementation, {
        onEnter(args) {
          if (args[2].isNull()) return;
          try {
            const dict = new ObjC.Object(args[2]);
            const keys = dict.allKeys();
            const count = keys.count().valueOf();
            const caller = formatCaller(this.returnAddress);
            for (let i = 0; i < count; i++) {
              const k = keys.objectAtIndex_(i).toString();
              const v = dict.objectForKey_(k).toString();
              logInterestingHeader(k, v, caller);
            }
          } catch (_e) {}
        },
      });
    }
  }
}

function hookNativeTlsPinning() {
  // 1. Modern iOS Security.framework API: bool SecTrustEvaluateWithError(SecTrustRef trust, CFErrorRef *error)
  const evalWithErr = findExport(["Security"], "SecTrustEvaluateWithError");
  if (evalWithErr) {
    Interceptor.attach(evalWithErr, {
      onEnter(args) {
        this.errOutPtr = args[1];
        this.caller = formatCaller(this.returnAddress);
      },
      onLeave(retval) {
        const orig = retval.toInt32();
        if (orig === 0) {
          stats.pinningEvents++;
          console.log(`[TLS] SecTrustEvaluateWithError failed @ ${this.caller} (bypass=${CONFIG.ENABLE_PINNING_BYPASS})`);
          if (CONFIG.ENABLE_PINNING_BYPASS) {
            if (this.errOutPtr && !this.errOutPtr.isNull()) {
              try {
                this.errOutPtr.writePointer(ptr(0));
              } catch (_e) {}
            }
            retval.replace(ptr(1));
          }
        }
      },
    });
  }

  // 2. Legacy iOS Security.framework API: OSStatus SecTrustEvaluate(SecTrustRef trust, SecTrustResultType *result)
  const evalLegacy = findExport(["Security"], "SecTrustEvaluate");
  if (evalLegacy) {
    Interceptor.attach(evalLegacy, {
      onEnter(args) {
        this.resultPtr = args[1];
        this.caller = formatCaller(this.returnAddress);
      },
      onLeave(retval) {
        if (!this.resultPtr || this.resultPtr.isNull()) return;
        try {
          const res = this.resultPtr.readU32();
          if (res !== 1 && res !== 4) {
            stats.pinningEvents++;
            console.log(
              `[TLS] SecTrustEvaluate result=${res} @ ${this.caller} (bypass=${CONFIG.ENABLE_PINNING_BYPASS})`
            );
            if (CONFIG.ENABLE_PINNING_BYPASS) {
              this.resultPtr.writeU32(1); // kSecTrustResultProceed
              retval.replace(ptr(0)); // errSecSuccess
            }
          }
        } catch (_e) {}
      },
    });
  }

  // 3. Low-level Network.framework / BoringSSL telemetry checkpoint
  const nwTrust = findExport(["libboringssl.dylib", "Network", "libnetwork.dylib"], "nw_tls_create_peer_trust");
  if (nwTrust) {
    Interceptor.attach(nwTrust, {
      onEnter() {
        this.caller = formatCaller(this.returnAddress);
      },
      onLeave(retval) {
        if (retval.toInt32() !== 0) {
          stats.pinningEvents++;
          console.log(`[TLS] nw_tls_create_peer_trust status=${retval.toInt32()} @ ${this.caller}`);
        }
      },
    });
  }

  // 4. AFNetworking AFSecurityPolicy (when statically/dynamically linked)
  if (typeof ObjC !== "undefined" && ObjC.available && ObjC.classes.AFSecurityPolicy) {
    const afSel = "- evaluateServerTrust:forDomain:";
    if (ObjC.classes.AFSecurityPolicy[afSel]) {
      Interceptor.attach(ObjC.classes.AFSecurityPolicy[afSel].implementation, {
        onEnter(args) {
          this.domain = args[3].isNull() ? "<nil>" : new ObjC.Object(args[3]).toString();
        },
        onLeave(retval) {
          if (retval.toInt32() === 0) {
            stats.pinningEvents++;
            console.log(`[TLS] AFSecurityPolicy rejected ${this.domain} (bypass=${CONFIG.ENABLE_PINNING_BYPASS})`);
            if (CONFIG.ENABLE_PINNING_BYPASS) retval.replace(ptr(1));
          }
        },
      });
    }
  }
}

function initNetworkAndPinning() {
  if (Process.platform !== "darwin") {
    console.log(`[iOSNetworkPinning] Skipped: current platform is ${Process.platform} (expected darwin)`);
    return;
  }
  hookObjCNetworking();
  hookNativeTlsPinning();
  console.log(
    `[+] Frida 17 iOS Network & TLS helper active (httpTrace=${CONFIG.ENABLE_HTTP_TRACE}, pinningBypass=${CONFIG.ENABLE_PINNING_BYPASS})`
  );
}

setImmediate(initNetworkAndPinning);

rpc.exports = {
  setConfig(patch) {
    Object.assign(CONFIG, patch || {});
    return CONFIG;
  },
  getStats() {
    return stats;
  },
};
