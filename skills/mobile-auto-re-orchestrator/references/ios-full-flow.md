# iOS Full-Flow Auto-RE Reference

Use this reference when `mobile-auto-re-orchestrator` is applied to an authorized iOS app (by bundle ID on a test iPhone) or a local `.ipa` file.
It is the iOS branch of the evidence loop, not a claim that arbitrary App Store apps can always be dynamically instrumented.

> **Script Path Rule**: Resolve bundled scripts relative to each skill's folder (e.g., `<ios-macho-re>/scripts/macho_ipa_triage.py`, `<orchestrator>/scripts/evidence_bus.py`), or via `skills/...` when running from the repository root.

## Required MCP Stack & Device Setup (How Clicking & Analysis Work)

### Option A (Recommended for Jailbroken Roothide / Rootless / Rootful): `ios-jb-auto-re` (Only 3 Servers!)

Mount `configs/mcp_config.ios-jb-auto-re.json` (**3 servers total — zero Xcode WDA signing, zero `go-ios`, zero Appium**):

| MCP Server | Role in iOS Loop | Key Real-Device Prerequisites |
| :--- | :--- | :--- |
| **`muscrcpy-mcp` / `ios-re-mcp`** (`mcp_servers/MuScrcpy/mcp_bridge.py` 14-tool unified iOS+Android+MuProxy server on `stdio` or `http://127.0.0.1:18099/mcp`; or iOS-focused `mcp_servers/MuScrcpy/server.py`, pure Python stdlib) | **Unified Mobile RE & MuProxy engine**: real-device observe/act across iOS & Android, reverse-engineering UI inspection (`topViewController` + `UIControl` `target-action` IDA addresses), pluggable click drivers (**bundled `mu_ios_agent:8099` single-dylib SpringBoard `.deb` v1.3.0 for Roothide/Rootless/Rootful using `AXBackBoardServer` normalized `[0.0, 1.0]` touch + HID/IME keyboard + bidirectional `/clipboard` + `/wake` + auto-rotation pipelined NV12 60 FPS H.264 stream over zero-`iproxy` native `usbmuxd` USB or token-authenticated Wi-Fi `en0`** -> `frida` 0-tweak -> `witchan:8090` -> `zxtouch:6000` -> `wda:8100`), plus `MuScrcpy` (`mobile_scrcpy_gui.py`) desktop console with built-in **`MuProxy`** (Go `muproxy-core` HTTPS/HTTP2 MITM, WebSocket single-frame dissection, same-port HTTP + SOCKS5 proxy, HTTP/3 `Alt-Svc` downgrade, Brotli/Protobuf decoding, and `.mobileconfig` QR cert portal), Mac-native Vision OCR, 1-call `ios_act_and_capture` + `http_packet_differ` / `muscrcpy_traffic_diff` field confirmation, Frida 16/17 `arm64e` PAC-safe runtime probes, ASLR math, and `evidence_bus` | Authorized jailbroken iPhone (**Roothide / Rootless / Rootful**, `arm64e` PAC safe for iPhone 13 Pro+) + USB cable (zero-`iproxy` native `usbmuxd`) or paired Wi-Fi `en0` + `frida-server` (Mac Frida major version **must match** device `frida-server`, and pass explicit device UDID when Android devices are co-connected) + `ios_agent/dist/com.muyang.muiosagent_1.3.0_*.deb` (install & Respring only — no Userspace Reboot). On Roothide, ensure the target app is enabled in Roothide/Bootstrap AppList. |
| **`ida-pro-mcp`** (`mrexodia/ida-pro-mcp`) | Static decompilation, xrefs, `setValue:forHTTPHeaderField:` callers | Decrypted `cryptid == 0` Mach-O loaded in IDA Pro (`ida-pro-mcp --install`) |
| **`lldb-mcp`** (`FYTJ/lldb-mcp-server`) | Live breakpoints & watchpoints using `runtime = static + slide` | macOS + Xcode `lldb` + `debugserver` |

### Option B (Non-Jailbroken / Generic WDA Setup): `ios-auto-re` (5 Servers)

Mount `configs/mcp_config.ios-auto-re.json`:

| MCP Server | Role in iOS Loop | Key Real-Device Prerequisites |
| :--- | :--- | :--- |
| **`mobile-mcp`** (`@mobilenext/mobile-mcp`) | Clicks & reads physical iPhone via Accessibility Tree | macOS + iOS **Developer Mode** ON + USB trust + Xcode-signed **WebDriverAgent (WDA)** running on device + `go-ios` (`ios tunnel start --userspace` and `ios forward 8100 8100`, or `iproxy 8100 8100`) |
| **`frida`** (`frida-mobile-mcp`) | App list (`frida-ps -Uai`), ObjC/Swift/CommonCrypto/TLS Frida 17 runtime hooks | Authorized jailbroken `frida-server` or Frida Gadget build |
| **`mitmproxy-mcp`** (`snapspecter/mitmproxy-mcp`) | Starts proxy, filters by target domain/path, inspects & replays HTTP/HTTPS | iPhone Wi-Fi HTTP proxy -> `<Mac_IP>:8080` + human enables CA under *Settings -> General -> About -> Certificate Trust Settings* (or TUN/VPN for Flutter) |
| **`ida-pro-mcp`** (`mrexodia/ida-pro-mcp`) | Static decompilation & xrefs | Decrypted `cryptid == 0` Mach-O loaded in IDA Pro |
| **`lldb-mcp`** (`FYTJ/lldb-mcp-server`) | Live breakpoints & watchpoints | macOS + Xcode `lldb` + `debugserver` |

*(For Xcode iOS **Simulator** instead of a physical iPhone, `ios-simulator-mcp` may substitute for `mobile-mcp`.)*

## Platform and Authorization Gate

Record these facts before starting:

- Written authorization, authorized bundle ID, test account, allowed domains and data classes, and device ownership.
- Host OS, `python install.py --doctor --profile ios-auto-re`, `python install.py --device-info --json` (checks `go-ios`, `iproxy`, `idevice_id`, `pymobiledevice3`, `bagbak`, `xcrun`, `lldb`, and Frida device visibility).
- Whether the device is a simulator, an authorized jailbroken device with `frida-server`, or an authorized test build with Frida Gadget or equivalent instrumentation.

Platform boundary:

- macOS + Xcode is required for the full UI, network, Frida and LLDB dynamic loop.
- Windows and Linux support the static IPA/Mach-O portion only. They can inspect `Info.plist`, architecture, linked libraries and FairPlay `cryptid`, but cannot claim dynamic evidence.
- An ordinary non-jailbroken App Store install does not automatically permit dynamic instrumentation. A trusted jailbroken test device, an authorized Gadget-injected test build, or equivalent authorized tooling is required.

## Step 0.5: On-Device App -> Local Decrypted IPA Acquisition (砸壳到电脑)

When the user provides an **installed app name or bundle ID on the phone** instead of an existing local `.ipa`:

1. **Resolve exact `bundle_id` and state**:
   - Run `python install.py --device-info --json` and `frida-ps -Uai` (or `frida` MCP `list_applications`).
   - Confirm written authorization for that exact `bundle_id`.
2. **Acquire decrypted/unencrypted IPA onto macOS (`./work/<bundle_id>/Target.ipa`)**:
   - **Automatic Frida Dump Rule (when user has NOT given a decrypted `.ipa` path)**: Do NOT stall asking the user to manually export first — run the bundled zero-SSH Frida 16/17 FairPlay memory dumper over USB immediately (matching Mac Frida major version to device `frida-server`):
     ```bash
     python3 skills/ios-macho-re/scripts/frida_dump_ipa.py --bundle-id <bundle_id> -o ./work/<bundle_id>/Target.ipa --raw-main ./work/<bundle_id>/<Executable> --json
     ```
     (Immune to Roothide `systemhook-*.dylib` at module index 0; patches `cryptid=1` regions across main + embedded frameworks in memory and needs no SSH password or `bagbak`. Use `--full` when complete `.app` assets are required.)
   - **Alternatives**: Use an authorized unencrypted dev/TestFlight/TrollStore build, `bagbak`, `frida-ios-dump`, or on-device `TrollDecrypt` + `pymobiledevice3`/`scp`.
3. **Mandatory Post-Pull Verification**:
   - Immediately proceed to Step 1 (`macho_ipa_triage.py Target.ipa --json`) and verify **both** the main executable AND every embedded `Frameworks/*.framework` required for analysis report `cryptid == 0` (`any_fairplay_encrypted == false`).

Initialize one evidence case and use a stable `correlation_id` such as `journey-ios-account-query-01`:

```bash
python skills/mobile-auto-re-orchestrator/scripts/evidence_bus.py init \
  --root evidence/case-ios-001 \
  --case-id case-ios-001 \
  --target Target.ipa \
  --scope "authorized enterprise security audit"
```

## Step 1: IPA Artifact Intake & Stack Routing

Record the IPA SHA-256, bundle ID, version, minimum iOS, architectures, executable name, linked libraries, signer, and FairPlay state as one `artifact` event.

Run the cross-platform helper first:

```bash
python skills/ios-macho-re/scripts/macho_ipa_triage.py Target.ipa --json
```

The helper scans the main executable **and every embedded `Frameworks/<Name>.framework/<Name>` Mach-O binary**, classifies the app tech stack (`primary_stack`: Objective-C, Swift, Flutter, UniApp/DCloud, React Native Hermes/Metro, Unity IL2CPP, Hybrid WebView), checks `PlugIns/*.appex` extensions, extracts `capture_hints` (`ats_exception_domains`, `url_schemes`, `recommended_transport`), and returns `any_fairplay_encrypted` and `encrypted_frameworks`. Verify both `executable.fairplay_cryptid` and `framework_reports[*].fairplay_cryptid`.

FairPlay gate:

- `cryptid=0`: static decompilation in IDA/Ghidra/radare2 may proceed.
- `cryptid=1`: stop static decompilation. Do not treat encrypted `__TEXT,__text` as meaningful code. Obtain an authorized unencrypted build or complete authorized decryption, then confirm `cryptid=0` on both the main executable and each relevant embedded framework before continuing.

Append fields such as:

```text
sha256=<ipa-sha256>
bundle_id=<bundle-id>
version=<version>
min_ios=<minimum-ios>
executable=<main-executable>
main_cryptid=<0-or-1>
framework_cryptids=<framework:0-or-1,...>
primary_stack=<primary-stack>
```

## Step 2: Device and App Baseline

Read target state without tapping or attaching:

```bash
python install.py --device-info --json
frida-ls-devices
frida-ps -Uai
```

Record:

- trusted device identifier and connection transport;
- iOS version, architecture, simulator/jailbreak/Gadget state, and signing state;
- bundle ID, PID, executable path, main module base, and foreground state;
- a timestamped screenshot and UI summary (`muscrcpy-mcp` `muscrcpy_screen_observe` / `ios-re-mcp` `ios_screen_inspect` + `mu_ios_agent /screenshot` in Option A; or accessibility tree from `mobile-mcp` in Option B).

Resolve the bundle ID from `Info.plist`, Frida, device metadata, or an installed-app query. Never infer it from OCR, the visible app title, or a guessed package name.

Use `muscrcpy-mcp` / `ios-re-mcp` (`muscrcpy_screen_observe` / `ios_device_preflight` / `ios_screen_inspect`, Option A) or `mobile-mcp` (Option B) immediately before the first controlled action. If the app is not foregrounded, record how it was launched (e.g., `mu_ios_agent` `POST /launch` or `muscrcpy_device_act` `action="launch_app"`). Do not silently reinstall, patch, or replace the target.

Append the structured baseline as `screen`, for example:

```bash
python skills/mobile-auto-re-orchestrator/scripts/evidence_bus.py append \
  --root evidence/case-ios-001 \
  --stage screen \
  --kind device-ui-baseline \
  --correlation-id journey-ios-account-query-01 \
  --file artifacts/ios-baseline.png \
  --ingest \
  --data bundle_id=<bundle-id> \
  --data pid=<pid> \
  --data ios_version=<version> \
  --data main_module_base=<address>
```

## Step 3: Controlled UI Journey (`ios-re-mcp` / `mobile-mcp`)

Choose one narrow, reversible journey. Prefer accessibility identifiers / `UIControl` selectors and Mac Vision OCR text labels before raw coordinates.

For every meaningful action:

1. Read UI state (`ios_screen_inspect` + screenshot in Option A; accessibility tree in Option B).
2. Record the intended element and action.
3. Capture a before screenshot (`mu_ios_agent` `GET /screenshot` over native `usbmuxd` USB `:8099` or paired Wi-Fi `en0:8099` provides on-demand JPEG/PNG frames for the agent; for live human viewing, full iOS touch gestures including long-press, and direct PC keyboard/Chinese IME typing during login/OTP/CAPTCHA checkpoints, launch the `MuScrcpy` desktop workbench `python3 mcp_servers/MuScrcpy/mobile_scrcpy_gui.py` — backed by the unified cross-platform C/SDL2+FFmpeg 60 FPS `ios-scrcpy` player on macOS/Windows/Linux or the native macOS CoreMediaIO mirror `ios_scrcpy.py`).
4. Perform one tap, long-press, swipe, or bounded text input through `muscrcpy-mcp` (`muscrcpy_device_act`) / `ios-re-mcp` (`driver="auto"` -> `mu_ios_agent:8099` `AXBackBoardServer` normalized `[0.0, 1.0]` touch / `frida` fallback) or `mobile-mcp` (Option B).
5. Wait for a stable state.
6. Capture an after screenshot and the changed UI summary.
7. Append one `screen` event to the same `correlation_id`.

Stable identifiers are stronger evidence than screen coordinates. If a coordinate tap is unavoidable, record the accessibility failure reason, screen dimensions, and the screenshot hash.

Stop for a human checkpoint before credentials, 2FA/OTP, Face ID or Touch ID, CAPTCHA, consent, purchases, account deletion, or any irreversible action. Prepare the action and hand control to the human; do not bypass the control.

## Step 4: Targeted Network Capture Specification & Certificate Trust

Before starting capture, explicitly declare the **Capture Specification** (do not dump noisy background traffic):

- **Target Domains / Hosts**: derive from the user prompt and `macho_ipa_triage.py` `capture_hints.ats_exception_domains` / static strings (e.g., `~d api\.target\.com`); exclude `*.apple.com`, `*.icloud.com`, `*.mzstatic.com`, `*.crashlytics.com`, and telemetry SDKs.
- **Target Endpoints / Actions**: specify the exact user journey (e.g., login, search, submit query) and expected target headers/fields (`Authorization`, `X-Sign`, `X-Nonce`, encrypted JSON body).
- **Proxy / Trust Setup**:
  1. Start `MuProxy` via `muscrcpy-mcp` (`muscrcpy_proxy_control` `action="start"`, supporting HTTPS/HTTP2 MITM, WebSocket single-frame dissection, same-port HTTP + SOCKS5, and HTTP/3 `Alt-Svc` downgrade), `ios-re-mcp` (`ios_capture_control`, Option A), or `mitmproxy-mcp` (Option B) with the target domain filter.
  2. Configure iPhone Wi-Fi HTTP proxy (or Shadowrocket SOCKS5/HTTP) -> `<Mac_IP>:8080`, scan the `MuProxy` QR code (`http://muproxy.local/cert.mobileconfig` / `http://<Mac_IP>:8080/cert.mobileconfig`) to install the CA profile, and have the human enable full trust in `Settings -> General -> About -> Certificate Trust Settings`.
  3. **macOS Firewall / H3 QUIC Cache / TUN Check (0-flow fast fallback)**: If proxy capture shows **0 flows**, check macOS Application Firewall allowlist for `muproxy-core` / `mitmdump`, cold-restart the target app so cached HTTP/3 QUIC `Alt-Svc` sessions fall back to TCP TLS, and check active TUN/Clash interfaces. When proxy traffic is still blocked on an authorized jailbroken device, pivot immediately to **pre-TLS plaintext hook capture** via `skills/ios-macho-re/scripts/frida17_ios_network_and_pinning.js` rather than stalling.
  4. Trigger the controlled UI journey (e.g., 1-call `ios_act_and_capture` in Option A, or `mobile-mcp` in Option B) and capture at least:
     - Request A and Request B with the same action repeated a few seconds apart;
     - Request C with exactly one controlled field changed, such as `page=1` to `page=2`.

Record method, host, path, status, timestamps, request/response SHA-256 hashes, and changed fields. Never dump the full proxy history into the model. Never synthesize a request if capture fails.

Append the bounded set as `traffic` under the same `correlation_id`:

```bash
python skills/mobile-auto-re-orchestrator/scripts/evidence_bus.py append \
  --root evidence/case-ios-001 \
  --stage traffic \
  --kind http-window \
  --correlation-id journey-ios-account-query-01 \
  --file artifacts/ios-http-window.json \
  --ingest \
  --data method=GET \
  --data host=<host> \
  --data path=<path> \
  --data request_sha256=<hash> \
  --data response_sha256=<hash>
```

## Step 4.5: Target Field Confirmation Gate (Interactive Focus)

Immediately run the differential analyzer on the captured requests A, B, and C:

```bash
python skills/protocol-sign-reconstruct/scripts/http_packet_differ.py reqA.http reqB.http reqC.http --json
```

- **If the user already told you which endpoint/field(s) to reverse engineer** (e.g. `X-Sign`, `sign`, `body.data`): confirm the matched candidate field from `http_packet_differ.py` and continue directly to Step 5/6.
- **If the user did NOT specify target fields upfront**: list the discovered endpoints and dynamic/encrypted candidates (field name, sample value, length/encoding classification such as `hex_256bit`, `base64_64B_block_aligned`, `timestamp_unix_ms`) and **ask the user which field(s) to reverse engineer** before launching heavy static/dynamic RE!

## Step 5: TLS Pinning Triage

If traffic fails after the CA is trusted, inspect the app and relevant frameworks statically:

- `NSURLSession:didReceiveChallenge:completionHandler:`
- `SecTrustEvaluateWithError`
- AFNetworking `AFSecurityPolicy`
- Alamofire `ServerTrustManager`
- custom `NSURLSessionDelegate` or `URLSessionDelegate` implementations;
- embedded Flutter/BoringSSL, Cronet, TTNet, Unity or other engine-owned trust stacks.

Search the main executable and each embedded framework separately. If the transport is Flutter/BoringSSL, use the `flutter-https-capture` workflow (`skills/flutter-https-capture/scripts/frida17_flutter_boringssl_bypass.js` paired with TUN/VPN forwarding). For native `NSURLSession` / `Security.framework` / `AFSecurityPolicy` pinning and pre-TLS plaintext request tracing, use `skills/ios-macho-re/scripts/frida17_ios_network_and_pinning.js`, and record the exact image, selector or symbol, and caller offset before claiming capture completion.

A failed pinning attempt is evidence. Record the error, timestamp, target process, and attempted hook location. Do not claim a successful capture merely because the connection was attempted.

## Step 6: Static Location

Start from exact wire values or confirmed target field names observed in the bounded capture:

- endpoint path or host constant;
- header key or value;
- JSON field name;
- error code or signature prefix;
- nonce, salt, or known constant.

Search in `ida-pro-mcp` / `GhidraMCP` for:

- `setValue:forHTTPHeaderField:`, `addValue:forHTTPHeaderField:`, `setAllHTTPHeaderFields:`
- `allHTTPHeaderFields`
- `SecTrustEvaluateWithError`
- endpoint constant references and xrefs;
- `NSURLSession`, AFNetworking and Alamofire call sites;
- crypto and encoding APIs reached from those call sites.

For an Objective-C hit, record image/framework, class, selector, static address, caller chain, and a bounded code slice. For Swift, record the demangled symbol and whether dispatch is direct/static or Objective-C bridged. If the wire string belongs to an embedded framework, analyze that framework as its own binary (remember embedded `.framework` Mach-O static `__TEXT` base is typically `0x0`, not `0x100000000`).

Append `static` with enough identity to reproduce the location:

```text
image=<main-or-framework>
symbol=<selector-or-demangled-symbol>
static_address=<address>
caller_chain=<bounded-chain>
search_string=<exact-captured-value>
code_slice_sha256=<hash>
```

## Step 7: Dynamic Ground Truth

Attach only after the static boundary is identified and only inside the authorized test conditions. **When the user has NOT specified which tool/method to use on obfuscated/OLLVM/VMP native routines, prioritize `Unicorn` emulation / `Frida` (`Interceptor` + `Stalker`) FIRST** to isolate real inputs, timestamps/RNG, and VMP bytecode entrypoints before manual static de-obfuscation in IDA/Ghidra.

### Real-Device Frida & Unicorn Stability Rules (`arm64e` iOS 16+)
- **Match Frida major versions**: Check `frida-server` version on device vs Mac Python environment (e.g., `frida-server 16.x` requires `frida 16.x` on Mac; `frida 17.x` fails with remote protocol mismatch). Always pass explicit device UDID when Android devices are co-attached.
- **Avoid hanging/crashing hooks**: Do **not** hook hot libc/Foundation functions (`snprintf`, `NSString stringWithUTF8String:`), do **not** iterate all `ObjC.classes × $ownMethods` or call `ObjC.chooseSync` blindly, and do **not** hook mid-function instruction offsets on `arm64e` — use static Mach-O parsing + real function entries + explicit pointer-range guards (`isSafe(p)`).
- **Watch `__TEXT` vs `__DATA` bounds**: Frida `mod.size` reflects `__TEXT` span only; C++ vtable pointers inside `__DATA` (e.g., custom buffer structs) can legitimately live beyond `mod.base.add(mod.size)`.
- **VMP / OLLVM fast path**: For VMP-protected SDKs (such as `metasec_ml`), inspect the VMP native bridge table in the Mach-O to hook the small real crypto/transform helpers directly via Frida, and emulate self-contained OLLVM native functions (e.g., custom RC4/permutation/hash wrappers) in **Unicorn** on Mac with lightweight `malloc`/`memset`/buffer stubs to recover exact key layouts and transforms without manual de-obfuscation.

Use the bundled Frida 16/17 iOS helpers instead of rewriting boilerplate from scratch:

- `skills/ios-macho-re/scripts/frida17_ios_runtime_inspector.js`: read-only runtime module bases, `__TEXT` `vmaddr`-aware ASLR slides, live `cryptid` verification, and accurate `idaToRuntime` / `runtimeToIda` address conversion for both main binaries and embedded frameworks;
- `skills/ios-macho-re/scripts/frida17_ios_crypto_tracer.js`: CommonCrypto (`CCCrypt`, streaming `CCCryptorCreate`/`CreateWithMode`/`Update`/`Final`, one-shot & streaming `CC_MD5`/`CC_SHA*`, `CCHmac*`, `CCKeyDerivationPBKDF`) and `SecKey*` ground-truth vector capture;
- `skills/ios-macho-re/scripts/frida17_ios_anti_detect.js`: non-destructive `probe` (or authorized-device `bypass`) for `ptrace`, `sysctl`, jailbreak path/URL probes, DYLD checks, and ARM64 inline `svc #0x80` sites.

For Objective-C on ARM64:

- `x0` = `self`;
- `x1` = `_cmd`;
- `x2` through `x7` = the first six explicit method arguments.

For Swift native functions, identify direct/static dispatch and hook the native function by module base plus offset:

```javascript
const mod = Process.getModuleByName("<framework-or-app>");
const target = mod.base.add(<static-offset>);
Interceptor.attach(target, {
  onEnter(args) {
    console.log(`pid=${Process.id} target=${target} arg0=${args[0]}`);
  }
});
```

For LLDB, obtain the runtime image information:

```text
image list -o -f
```

Use the reported slide:

```text
runtime_address = static_address + aslr_slide
```

Record PID, module base, hook target, ASLR slide, timestamp, and hook script SHA-256. For a crypto or signature boundary, collect one complete vector:

- raw plaintext hex and readable canonical text;
- key hex, IV, nonce, mode, padding, and relevant flags;
- exact expected wire output;
- target process/module identity;
- hook script hash.

If Frida or LLDB attach crashes the app, append the crash/error window and pivot to `ios-macho-re`, `anti-analysis-bypass`, or a more appropriate static path. Never hide failed attempts.

## Step 8: Independent Verification

Write a standalone deterministic Python implementation and compare the captured wire value with the implementation:

```python
expected = "<captured-wire-value>"
actual = compute_sign(sample)
assert actual == expected, f"Mismatch!\nExpected: {expected}\nActual:   {actual}"
```

Both values must be non-empty exact strings. Do not normalize, truncate, lowercase, or coerce the target output just to make the assertion pass.

Append `verification` under the same `correlation_id`:

```bash
python skills/mobile-auto-re-orchestrator/scripts/evidence_bus.py append \
  --root evidence/case-ios-001 \
  --stage verification \
  --kind exact-match \
  --correlation-id journey-ios-account-query-01 \
  --data expected=<captured-wire-value> \
  --data actual=<standalone-python-output>
```

Then run:

```bash
python skills/mobile-auto-re-orchestrator/scripts/evidence_bus.py validate \
  --root evidence/case-ios-001
python skills/mobile-auto-re-orchestrator/scripts/evidence_bus.py report \
  --root evidence/case-ios-001 --format markdown
```

Completion requires `complete: true`, no missing stages, and at least one verified correlation ID. The same `correlation_id` must contain `artifact`, `screen`, `traffic`, `static`, `dynamic`, and a passing `verification`. If validation is incomplete, the case status remains **INCOMPLETE**.

## Step 9: Final Report Contract

Report only what the validated evidence proves:

1. IPA SHA-256, bundle ID, version, and target architecture.
2. Device identity, iOS version, simulator/jailbreak/Gadget/signing state.
3. Process identity, executable path, PID, and main module base.
4. Controlled UI actions, selectors, screenshots, and before/after states.
5. Bounded network window, request/response hashes, and the one field changed between requests.
6. Framework/image, selector or demangled symbol, static address, caller chain, and code-slice hash.
7. Frida/LLDB vector, ASLR slide, hook script SHA-256, and verification result.
8. Explicit limitations: human checkpoints, encrypted or undecrypted frameworks, anti-tamper boundaries, unobserved protocols, unsupported non-Darwin dynamic stages, missing coverage, and failed attempts.

The final status is **COMPLETE** only after `evidence_bus.py validate` returns `complete: true`. Otherwise report the missing stages and the next authorized step.
