---
name: ios-macho-re
description: >-
  End-to-end iOS IPA and Mach-O reverse engineering workflow for authorized security testing.
  Use when automatically classifying iOS app tech stacks (Objective-C, Swift, Flutter, UniApp, React Native Hermes, Unity IL2CPP),
  checking FairPlay cryptid across the main binary and embedded frameworks, running Frida 17 iOS crypto/HTTP/pinning/anti-detect/runtime
  inspection scripts, or calculating LLDB/IDA ASLR slides.
---

# iOS IPA & Mach-O Reverse Engineering SOP

Never start static decompilation on an iOS binary without checking FairPlay encryption (`cryptid`) across **both** the main executable and embedded `Frameworks/*.framework` binaries, and always classify the app's real tech stack before writing hooks.

---

## Step 1: Mandatory Tech-Stack Router & FairPlay `cryptid` Gate (0.2s)

Run the bundled cross-platform IPA/Mach-O analyzer first (runs on **Windows, Linux, and macOS** using 100% Python stdlib — no Xcode `otool` required):
```bash
python skills/ios-macho-re/scripts/macho_ipa_triage.py Target.ipa --json
```
- **Bundled CLI**: [macho_ipa_triage.py](./scripts/macho_ipa_triage.py)

It automatically outputs:
1. **FairPlay `cryptid` Gate (Main + Every Embedded Framework)**:
   - `any_fairplay_encrypted == false` (`cryptid == 0`) -> Safe to load into `ida-pro-mcp`, `GhidraMCP`, `radare2-mcp`, or `ipsw`.
   - `any_fairplay_encrypted == true` (`cryptid == 1` on main executable or `encrypted_frameworks`) -> **STOP static decompilation.** Encrypted `__TEXT,__text` produces garbage pseudocode; obtain an authorized unencrypted test build or complete authorized decryption and re-verify `cryptid == 0` on both the main binary and every target framework.
2. **Automatic App Tech-Stack Classification & Routing (`primary_stack` + `recommended_skills`)**:
   - **Flutter (`Flutter.framework` / `App.framework`)** -> Route to `flutter-https-capture` + `frida17_flutter_boringssl_bypass.js` (Dart AOT business logic lives in `App.framework`).
   - **UniApp / DCloud (`DCUniBase` / `Pandora` / `apps/__UNI__*`)** -> Route to `il2cpp-hermes-miniapp` (inspect `www/app-service.js` and DCloud bridges first).
   - **Unity IL2CPP (`UnityFramework` + `global-metadata.dat`)** -> Route to `il2cpp-hermes-miniapp` (checks `AF 1B B1 FA` magic to detect encrypted metadata).
   - **React Native Hermes (`.jsbundle` `C6 1F BC 03` HBC magic)** -> Route to `il2cpp-hermes-miniapp` (`hermes-dec` + `RCT_EXPORT_METHOD` native bridges).
   - **Native Objective-C / Swift** -> Continue with Steps 2–5 below.

---

## Step 2: Bundled Frida 16 & 17 iOS Practical Script Suite (`scripts/`)

All bundled iOS scripts strictly use Frida 17 `NativePointer` instance methods (zero removed `Memory.read*` APIs) and expose `rpc.exports` for live control during authorized testing:

| Script | Purpose | Typical Command |
| :--- | :--- | :--- |
| [frida17_ios_runtime_inspector.js](./scripts/frida17_ios_runtime_inspector.js) | **Read-Only Runtime Audit & ASLR Mapper**: prints main binary + all embedded framework bases, ASLR slides, live in-memory `cryptid`, plus `idaToRuntime` / `runtimeToIda` / `findClasses` / `listMethods` RPC helpers | `frida -U -F -l skills/ios-macho-re/scripts/frida17_ios_runtime_inspector.js` |
| [frida17_ios_network_and_pinning.js](./scripts/frida17_ios_network_and_pinning.js) | **Plaintext HTTP Hook Capture & Native TLS Pinning Helper**: traces `NSURLSession` requests/bodies and `NSMutableURLRequest` signature headers (`setValue:forHTTPHeaderField:`), with toggleable `SecTrustEvaluateWithError` / `SecTrustEvaluate` / `nw_tls_create_peer_trust` / `AFSecurityPolicy` pinning helper | `frida -U -f <bundle_id> -l skills/ios-macho-re/scripts/frida17_ios_network_and_pinning.js` |
| [frida17_ios_crypto_tracer.js](./scripts/frida17_ios_crypto_tracer.js) | **CommonCrypto & Security Auto-Tracer ("算法自吐")**: captures `CCCrypt`, streaming `CCCryptorCreate`/`Update`/`Release`, `CC_MD5`/`CC_SHA1`/`CC_SHA256`/`CC_SHA512`, `CCHmac`, `CCKeyDerivationPBKDF`, and `SecKeyEncrypt`/`Decrypt` with key/IV/plaintext/ciphertext previews & caller offsets | `frida -U -f <bundle_id> -l skills/ios-macho-re/scripts/frida17_ios_crypto_tracer.js` |
| [frida17_ios_anti_detect.js](./scripts/frida17_ios_anti_detect.js) | **iOS Jailbreak & Anti-Debug Probe / Helper**: defaults to non-destructive `MODE = "probe"` (switchable to `"bypass"` via RPC on authorized jailbroken test devices); covers `ptrace(PT_DENY_ATTACH)`, `sysctl(P_TRACED)`, `stat`/`lstat`/`access`/`fopen`, `NSFileManager`, `canOpenURL`, `_dyld_get_image_name`, and ARM64 inline `svc #0x80` scanning | `frida -U -f <bundle_id> -l skills/ios-macho-re/scripts/frida17_ios_anti_detect.js` |

---

## Step 3: Static Symbol & Dispatch Triage (ObjC vs Swift)

Even stripped iOS binaries retain rich runtime metadata:

1. **Objective-C Classes & Selectors**:
   - Inspect `__DATA,__objc_classlist`, `__RODATA,__objc_methname`, and `__DATA,__objc_selrefs`.
   - ARM64 `objc_msgSend` ABI:
     - `X0` = `self` (`id` receiver object or `Class` meta-object)
     - `X1` = `_cmd` (`SEL` C-string selector, e.g. `"signRequestWithParams:timestamp:"`)
     - `X2 .. X7` = explicit method arguments `arg1 .. arg6`
2. **Swift Targets**:
   - Check `swift*` sections (`__TEXT,__swift5_types`, `__swift5_fieldmd`, `__swift5_proto`).
   - Demangle symbols (`xcrun swift-demangle` or IDA/Ghidra Swift demangler). Pure Swift `struct` and `final` methods use **direct static dispatch** (not `objc_msgSend`), requiring native `Interceptor.attach(mod.base.add(offset))` — use `frida17_ios_runtime_inspector.js` (`idaToRuntime`) to compute the exact runtime address!

### Universal Targeted Objective-C Method Tracer
```javascript
if (ObjC.available) {
  const clsName = "TargetNetworkManager";
  const selName = "- signWithDictionary:secretKey:";
  const Cls = ObjC.classes[clsName];

  if (!Cls || !Cls[selName]) {
    console.log(`[!] ${clsName}[${selName}] not found`);
  } else {
    Interceptor.attach(Cls[selName].implementation, {
      onEnter(args) {
        const receiver = new ObjC.Object(args[0]);
        const sel = ObjC.selectorAsString(args[1]);
        const param1 = args[2].isNull() ? "nil" : new ObjC.Object(args[2]).toString();
        const param2 = args[3].isNull() ? "nil" : new ObjC.Object(args[3]).toString();
        console.log(`\n[+] ${receiver.$className} ${sel}\n    arg0: ${param1}\n    arg1: ${param2}`);
      },
      onLeave(retval) {
        const ret = retval.isNull() ? "nil" : new ObjC.Object(retval).toString();
        console.log(`    => return: ${ret}`);
      }
    });
  }
}
```

---

## Step 4: iOS Network Capture & SSL Pinning Triage

When iOS HTTPS traffic fails under MITM (`mitmproxy` / `Charles` / `Reqable` with trusted root profile enabled in *Settings -> General -> About -> Certificate Trust Settings*):

1. **Native `NSURLSession` / `AFNetworking` / `Alamofire` Pinning**:
   - Load [frida17_ios_network_and_pinning.js](./scripts/frida17_ios_network_and_pinning.js) to log plaintext requests, pinpoint `setValue:forHTTPHeaderField:` callers, and diagnose/handle `SecTrustEvaluateWithError`, `SecTrustEvaluate`, `nw_tls_create_peer_trust`, and `AFSecurityPolicy`.
2. **Cross-Platform Engines inside `Frameworks/`**:
   - Rely on `macho_ipa_triage.py` `primary_stack` output: switch to `flutter-https-capture` when `Flutter.framework` is detected, or inspect custom BoringSSL (`libcronet.framework` / `TTNet`) directly in IDA/Ghidra.

---

## Step 5: LLDB (`lldb-mcp`) ASLR Slide Formula

When debugging live with `debugserver` + `lldb` (`FYTJ/lldb-mcp-server` or `stass/lldb-mcp`):
1. Run `image list -o -f` in LLDB (or inspect startup output of `frida17_ios_runtime_inspector.js`) to obtain the runtime ASLR slide:
   - `[  0] 0x0000000004a1c000 /private/var/containers/Bundle/Application/.../TargetApp` -> `slide = 0x4a1c000`
2. Convert IDA/Ghidra static address (`0x1000284ac`, where `__PAGEZERO` base is `0x100000000`) to runtime address:
   - `runtime_addr = static_addr + slide` -> `br s -a 0x104a444ac`
3. Inspect ObjC registers at breakpoint: `po $x0` (self), `x/s $x1` (selector), `po $x2` (first argument).
