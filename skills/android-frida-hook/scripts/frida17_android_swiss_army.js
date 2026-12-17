/**
 * Frida 16 & Frida 17 Compatible Android Instrumentation Swiss-Army Script
 * Strictly uses NativePointer instance methods (zero removed `Memory.*` calls).
 *
 * Dual Mode:
 *   1. Immediate Startup Recon + Auto-Hooks when loaded via `frida -U -f <pkg> -l frida17_android_swiss_army.js`
 *   2. Interactive RPC / REPL exports (`rpc.exports.hookAllOverloads(...)`, `bypassProxyAndVpnChecks()`)
 */
"use strict";

// Optional declarative targets executed automatically on load:
const AUTO_BYPASS_PROXY_AND_VPN = true;
const MAX_PREVIEW_BYTES = 256;
const AUTO_HOOK_TARGETS = [
  // Example: { className: "okhttp3.CertificatePinner", methodName: "check", printStack: false }
];

function bytesToHex(javaByteArray) {
  if (!javaByteArray) return "null";
  const u8 = Java.array("byte", javaByteArray);
  const limit = Math.min(u8.length, MAX_PREVIEW_BYTES);
  const hex = [];
  for (let i = 0; i < limit; i++) {
    hex.push(((u8[i] & 0xff) >>> 0).toString(16).padStart(2, "0"));
  }
  const suffix = u8.length > limit ? `...(+${u8.length - limit}B)` : "";
  return hex.join("") + suffix;
}

function findClassWithFallback(className, callback) {
  Java.perform(() => {
    try {
      callback(Java.use(className));
      return;
    } catch (_) {
      let found = false;
      Java.enumerateClassLoaders({
        onMatch(loader) {
          if (found) return;
          try {
            if (loader.findClass(className)) {
              console.log(`[+] Found ${className} in secondary ClassLoader: ${loader}`);
              found = true;
              if (Java.ClassFactory && typeof Java.ClassFactory.get === "function") {
                callback(Java.ClassFactory.get(loader).use(className));
              } else {
                const prev = Java.classFactory.loader;
                Java.classFactory.loader = loader;
                try {
                  callback(Java.use(className));
                } finally {
                  Java.classFactory.loader = prev;
                }
              }
            }
          } catch (_e) {}
        },
        onComplete() {
          if (!found) {
            console.log(`[!] Class not loaded yet: ${className}`);
          }
        },
      });
    }
  });
}

function hookAllOverloads(className, methodName, printStack) {
  findClassWithFallback(className, (Target) => {
    const Throwable = Java.use("java.lang.Throwable");
    const Log = Java.use("android.util.Log");

    if (!Target[methodName]) {
      console.log(`[!] Method ${methodName} not found on ${className}`);
      return;
    }

    const overloads = Target[methodName].overloads;
    overloads.forEach((ov, idx) => {
      const argTypes = ov.argumentTypes.map((t) => t.className);
      console.log(`[+] Hooking ${className}.${methodName}(${argTypes.join(", ")}) [#${idx}]`);

      ov.implementation = function (...args) {
        const renderedArgs = args.map((val, i) => {
          if (val === null || val === undefined) return `arg${i}=null`;
          if (argTypes[i] === "[B") return `arg${i}(hex)=${bytesToHex(val)}`;
          return `arg${i}=${val}`;
        });

        const ret = ov.apply(this, args);
        const retRendered = ov.returnType.className === "[B" ? bytesToHex(ret) : String(ret);
        console.log(`\n[*] ${className}.${methodName}(${renderedArgs.join(", ")}) => ${retRendered}`);
        if (printStack) {
          console.log(Log.getStackTraceString(Throwable.$new()));
        }
        return ret;
      };
    });
  });
}

function bypassProxyAndVpnChecks() {
  Java.perform(() => {
    const System = Java.use("java.lang.System");
    const getProp = System.getProperty.overload("java.lang.String");
    getProp.implementation = function (key) {
      if (
        key === "http.proxyHost" ||
        key === "http.proxyPort" ||
        key === "https.proxyHost" ||
        key === "https.proxyPort"
      ) {
        console.log(`[ProxyBypass] Hid System.getProperty("${key}")`);
        return null;
      }
      return getProp.call(this, key);
    };

    const NetworkCapabilities = Java.use("android.net.NetworkCapabilities");
    const hasTransport = NetworkCapabilities.hasTransport.overload("int");
    hasTransport.implementation = function (transportType) {
      if (transportType === 4) {
        return false;
      }
      return hasTransport.call(this, transportType);
    };
    console.log("[+] Installed System proxy & VPN capability bypass");
  });
}

function runStartupRecon() {
  if (typeof Java === "undefined" || !Java.available) {
    console.log(`[Recon] Native-only process PID=${Process.id} arch=${Process.arch}`);
    return;
  }
  Java.perform(() => {
    const ActivityThread = Java.use("android.app.ActivityThread");
    const BuildVersion = Java.use("android.os.Build$VERSION");
    let pkg = "<spawning>";
    try {
      pkg = ActivityThread.currentPackageName() || "<spawning>";
    } catch (_e) {}
    const appLibs = Process.enumerateModules()
      .filter((m) => m.path.startsWith("/data/"))
      .map((m) => m.name);
    console.log(
      `[Recon] Attached PID=${Process.id} pkg=${pkg} SDK=${BuildVersion.SDK_INT.value} appSOs=[${appLibs.slice(0, 10).join(", ")}]`
    );

    if (AUTO_BYPASS_PROXY_AND_VPN) {
      bypassProxyAndVpnChecks();
    }
    for (let i = 0; i < AUTO_HOOK_TARGETS.length; i++) {
      const t = AUTO_HOOK_TARGETS[i];
      hookAllOverloads(t.className, t.methodName, Boolean(t.printStack));
    }
  });
}

setImmediate(runStartupRecon);

rpc.exports = {
  hookAllOverloads,
  bypassProxyAndVpnChecks,
  runStartupRecon,
};
