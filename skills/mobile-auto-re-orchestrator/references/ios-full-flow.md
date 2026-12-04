# iOS Full-Flow Auto-RE Reference

Use this reference when `mobile-auto-re-orchestrator` is applied to an authorized iOS IPA or installed app.
It is the iOS branch of the evidence loop, not a separate claim that arbitrary App Store apps can always be
dynamically instrumented.

## Platform and Authorization Gate

Record these facts before starting:

- Written authorization, authorized bundle ID, test account, allowed domains and data classes, and device ownership.
- Host OS, Xcode/`xcrun` availability, Python version, Frida host version, and IDA/Ghidra availability.
- Whether the device is a simulator, an authorized jailbroken device with `frida-server`, or an authorized test build
  with Frida Gadget or equivalent instrumentation.

Platform boundary:

- macOS + Xcode is required for the full UI, network, Frida and LLDB dynamic loop.
- Windows and Linux support the static IPA/Mach-O portion only. They can inspect `Info.plist`, architecture,
  linked libraries and FairPlay `cryptid`, but cannot claim dynamic evidence.
- An ordinary non-jailbroken App Store install does not automatically permit dynamic instrumentation. A trusted
  jailbroken test device, an authorized Gadget-injected test build, or equivalent authorized tooling is required.

Initialize one evidence case and use a stable `correlation_id` such as `journey-ios-account-query-01`:

```bash
python skills/mobile-auto-re-orchestrator/scripts/evidence_bus.py init \
  --root evidence/case-ios-001 \
  --case-id case-ios-001 \
  --target Target.ipa \
  --scope "authorized enterprise security audit"
```

## Step 1: IPA Artifact Intake

Record the IPA SHA-256, bundle ID, version, minimum iOS, architectures, executable name, linked libraries, signer,
and FairPlay state as one `artifact` event.

Run the cross-platform helper first:

```bash
python skills/ios-macho-re/scripts/macho_ipa_triage.py Target.ipa --json
```

The helper scans the main executable **and every embedded `Frameworks/<Name>.framework/<Name>` Mach-O binary**,
automatically classifies the app tech stack (`primary_stack`: Objective-C, Swift, Flutter, UniApp/DCloud, React Native
Hermes/Metro, Unity IL2CPP, Hybrid WebView), and returns `recommended_skills`, `any_fairplay_encrypted`, and
`encrypted_frameworks`. Verify both `executable.fairplay_cryptid` and `framework_reports[*].fairplay_cryptid`, and
re-run `macho_ipa_triage.py --json` after obtaining an authorized unencrypted build or completing authorized decryption.

FairPlay gate:

- `cryptid=0`: static decompilation in IDA/Ghidra/radare2 may proceed.
- `cryptid=1`: stop static decompilation. Do not treat encrypted `__TEXT,__text` as meaningful code. On an authorized
  jailbroken/TrollStore test device, decrypt in memory with the approved workflow, then confirm `cryptid=0` on both
  the main executable and each relevant embedded framework before continuing.

Append fields such as:

```text
sha256=<ipa-sha256>
bundle_id=<bundle-id>
version=<version>
min_ios=<minimum-ios>
executable=<main-executable>
main_cryptid=<0-or-1>
framework_cryptids=<framework:0-or-1,...>
signer=<signing-identity>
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
- a timestamped screenshot and the accessibility tree from `mobile-mcp`.

Resolve the bundle ID from `Info.plist`, Frida, device metadata, or an installed-app query. Never infer it from OCR,
the visible app title, or a guessed package name.

Use `mobile-mcp` immediately before the first controlled action. If the app is not foregrounded, record how it was
launched. Do not silently reinstall, patch, or replace the target.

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

## Step 3: Controlled UI Journey

Choose one narrow, reversible journey. Prefer accessibility identifiers and labels, then stable visible text, and use
coordinates only after the accessibility tree fails.

For every meaningful action:

1. Read the accessibility tree.
2. Record the intended element and action.
3. Capture a before screenshot.
4. Perform one tap, swipe, or bounded text input through `mobile-mcp`.
5. Wait for a stable state.
6. Capture an after screenshot and the changed accessibility summary.
7. Append one `screen` event to the same `correlation_id`.

Stable identifiers are stronger evidence than screen coordinates. If a coordinate tap is unavoidable, record the
accessibility failure reason, screen dimensions, and the screenshot hash.

Stop for a human checkpoint before credentials, 2FA/OTP, Face ID or Touch ID, CAPTCHA, consent, purchases, account
deletion, or any irreversible action. Prepare the action and hand control to the human; do not bypass the control.

## Step 4: Network Evidence and Certificate Trust

1. Install the mitmproxy CA profile on the authorized test device.
2. The human must explicitly enable trust in:
   `Settings -> General -> About -> Certificate Trust Settings`.
3. Browse to the exact target screen and capture a bounded domain/process/time window.
4. Keep the proxy history bounded and exclude unrelated apps and domains.

For the target endpoint, collect at least:

- request A and request B with the same action repeated a few seconds apart;
- request C with exactly one controlled field changed, such as `page=1` to `page=2`.

Record method, host, path, status, timestamps, request/response SHA-256 hashes, and changed fields. Never dump the full
proxy history into the model. Never synthesize a request if capture fails.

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

## Step 5: TLS Pinning Triage

If traffic fails after the CA is trusted, inspect the app and relevant frameworks statically:

- `NSURLSession:didReceiveChallenge:completionHandler:`
- `SecTrustEvaluateWithError`
- AFNetworking `AFSecurityPolicy`
- Alamofire `ServerTrustManager`
- custom `NSURLSessionDelegate` or `URLSessionDelegate` implementations;
- embedded Flutter/BoringSSL, Cronet, TTNet, Unity or other engine-owned trust stacks.

Search the main executable and each embedded framework separately. If the transport is Flutter/BoringSSL, use the
`flutter-https-capture` workflow (`skills/flutter-https-capture/scripts/frida17_flutter_boringssl_bypass.js`). For
native `NSURLSession` / `Security.framework` / `AFSecurityPolicy` pinning and plaintext request tracing, use
`skills/ios-macho-re/scripts/frida17_ios_network_and_pinning.js`, and record the exact image, selector or symbol, and
caller offset before claiming capture completion.

A failed pinning attempt is evidence. Record the error, timestamp, target process, and attempted hook location. Do not
claim a successful capture merely because the connection was attempted.

## Step 6: Static Location

Start from exact wire values observed in the bounded capture:

- endpoint path or host constant;
- header key or value;
- JSON field name;
- error code or signature prefix;
- nonce, salt, or known constant.

Search for:

- `setValue:forHTTPHeaderField:`
- `allHTTPHeaderFields`
- `SecTrustEvaluateWithError`
- endpoint constant references and xrefs;
- `NSURLSession`, AFNetworking and Alamofire call sites;
- crypto and encoding APIs reached from those call sites.

For an Objective-C hit, record image/framework, class, selector, static address, caller chain, and a bounded code
slice. For Swift, record the demangled symbol and whether dispatch is direct/static or Objective-C bridged. If the
wire string belongs to an embedded framework, analyze that framework as its own binary.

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

Attach only after the static boundary is identified and only inside the authorized test conditions. Use the bundled
Frida 17 iOS helpers instead of rewriting boilerplate from scratch:

- `skills/ios-macho-re/scripts/frida17_ios_runtime_inspector.js`: read-only runtime module bases, ASLR slides, live
  `cryptid` verification, and `idaToRuntime` / `runtimeToIda` address conversion;
- `skills/ios-macho-re/scripts/frida17_ios_crypto_tracer.js`: CommonCrypto (`CCCrypt`, streaming `CCCryptor*`,
  `CC_MD5`/`CC_SHA*`, `CCHmac`, `CCKeyDerivationPBKDF`) and `SecKey*` ground-truth vector capture;
- `skills/ios-macho-re/scripts/frida17_ios_anti_detect.js`: non-destructive `probe` (or authorized-device `bypass`) for
  `ptrace`, `sysctl`, jailbreak path/URL probes, DYLD checks, and ARM64 inline `svc #0x80` sites.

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

Record PID, module base, hook target, ASLR slide, timestamp, and hook script SHA-256. For a crypto or signature
boundary, collect one complete vector:

- raw plaintext hex and readable canonical text;
- key hex, IV, nonce, mode, padding, and relevant flags;
- exact expected wire output;
- target process/module identity;
- hook script hash.

If Frida or LLDB attach crashes the app, append the crash/error window and pivot to `ios-macho-re`,
`anti-analysis-bypass`, or a more appropriate static path. Never hide failed attempts.

## Step 8: Independent Verification

Write a standalone deterministic Python implementation and compare the captured wire value with the implementation:

```python
expected = "<captured-wire-value>"
actual = compute_sign(sample)
assert actual == expected, f"Mismatch!\nExpected: {expected}\nActual:   {actual}"
```

Both values must be non-empty exact strings. Do not normalize, truncate, lowercase, or coerce the target output just
to make the assertion pass.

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
```

Completion requires `complete: true`, no missing stages, and at least one verified correlation ID. The same
`correlation_id` must contain `artifact`, `screen`, `traffic`, `static`, `dynamic`, and a passing `verification`.
If validation is incomplete, the case status remains **INCOMPLETE**.

## Step 9: Final Report Contract

Report only what the validated evidence proves:

1. IPA SHA-256, bundle ID, version, and target architecture.
2. Device identity, iOS version, simulator/jailbreak/Gadget/signing state.
3. Process identity, executable path, PID, and main module base.
4. Controlled UI actions, selectors, screenshots, and before/after states.
5. Bounded network window, request/response hashes, and the one field changed between requests.
6. Framework/image, selector or demangled symbol, static address, caller chain, and code-slice hash.
7. Frida/LLDB vector, ASLR slide, hook script SHA-256, and verification result.
8. Explicit limitations: human checkpoints, encrypted or undecrypted frameworks, anti-tamper boundaries, unobserved
   protocols, unsupported non-Darwin dynamic stages, missing coverage, and failed attempts.

The final status is **COMPLETE** only after `evidence_bus.py validate` returns `complete: true`. Otherwise report the
missing stages and the next authorized step.
