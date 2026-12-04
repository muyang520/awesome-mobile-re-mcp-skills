# Changelog

All notable changes to **Awesome Mobile Reverse Engineering MCP & Agent Skills** are documented in this file.
This project adheres to [Semantic Versioning](https://semver.org/).

---

## [2.3.0] - 2026-12-04

### Added
- **iOS IPA Full Tech-Stack Auto-Router & Embedded Framework `cryptid` Scanner (`macho_ipa_triage.py`)**: Automatically scans both the main Mach-O executable and every embedded `Frameworks/*.framework` binary for FairPlay `cryptid`, classifies **Native Objective-C, Native Swift, Flutter, UniApp (DCloud), React Native (Hermes `.hbc` version / Metro JS), Unity IL2CPP (`global-metadata.dat` magic check), and Hybrid WebView (Capacitor/Cordova/Weex)**, and outputs `primary_stack`, `recommended_skills`, and `workflow_hints`.
- **4 Production Frida 16 & 17 iOS Analysis Scripts (`skills/ios-macho-re/scripts/`)**:
  - `frida17_ios_crypto_tracer.js`: CommonCrypto (`CCCrypt`, streaming `CCCryptorCreate`/`Update`/`Release`, `CC_MD5`/`CC_SHA1`/`CC_SHA256`/`CC_SHA512`, `CCHmac`, `CCKeyDerivationPBKDF`) and `SecKeyEncrypt`/`SecKeyDecrypt` auto-tracer with key/IV/input/output previews and caller offsets.
  - `frida17_ios_network_and_pinning.js`: `NSURLSession` / `NSMutableURLRequest` plaintext request & dynamic header capture plus toggleable `SecTrustEvaluateWithError`, `SecTrustEvaluate`, `nw_tls_create_peer_trust`, and `AFSecurityPolicy` TLS pinning diagnostics/helpers.
  - `frida17_ios_anti_detect.js`: Dual-mode (`probe` / `bypass`) iOS jailbreak & anti-debug helper covering `ptrace(PT_DENY_ATTACH)`, `sysctl(P_TRACED)`, POSIX filesystem probes (`stat`/`lstat`/`access`/`fopen`), `NSFileManager`, `UIApplication - canOpenURL:`, `_dyld_get_image_name`, and ARM64 inline `svc #0x80` scanning.
  - `frida17_ios_runtime_inspector.js`: Read-only runtime Mach-O `LC_ENCRYPTION_INFO_64` status audit, ASLR slide table, `idaToRuntime` / `runtimeToIda` address converter, and bounded ObjC `findClasses` / `listMethods` RPC helpers.

### Changed
- **iOS Skills & Full-Flow Orchestration**: Updated `ios-macho-re/SKILL.md`, `mobile-auto-re-orchestrator/references/ios-full-flow.md`, `anti-analysis-bypass/SKILL.md`, `il2cpp-hermes-miniapp/SKILL.md`, `plugin.json`, `.claude-plugin/plugin.json`, `README.md`, `README_EN.md`, and `llms.txt` to integrate automatic iOS tech-stack routing and the 4 new Frida 17 iOS scripts.
- **Test Suite (`tests/test_all.py`)**: Expanded V8 mock runtime execution to verify all **8** Frida 17 JS scripts under both Linux/Android and Darwin/iOS (`ObjC`, `libcommonCrypto.dylib`, `Security`, Mach-O header) sandboxes, and added comprehensive `.ipa` tech-stack + encrypted embedded-framework fixtures.

---

## [2.2.0] - 2026-12-01

### Added
- **Evidence-Driven Auto-RE Orchestrator (`mobile-auto-re-orchestrator`)**: Adds one `correlation_id` timeline across APK/IPA intake, real-device UI actions and screenshots, bounded mitmproxy traffic, PID/logcat context, JADX/IDA static locations, Frida ground-truth vectors, and exact Python verification.
- **SHA-256 File-Integrity Evidence Bus (`evidence_bus.py`)**: Standard-library `init`, `append`, `list`, and `validate` commands record event IDs, UTC timestamps, relative/ingested files, file-integrity hashes, and stage coverage. Validation exits non-zero unless one correlation contains artifact, screen, traffic, static, dynamic, and a passing `expected == actual` verification.
- **Auto-RE MCP Profiles**: Adds `android-auto-re` (`mobile-mcp` + ADB + Frida + mitmproxy + JADX) and Darwin-only `ios-auto-re` (`mobile-mcp` + Frida + mitmproxy + IDA + LLDB), each limited to five active servers.
- **Read-Only Target Preflight (`install.py --device-info`)**: Reports connected/authorized Android devices, manufacturer/model, Android release/SDK, CPU ABI, debuggability, read-only `su` presence, `/data/local/tmp/frida-server` presence/version, Frida host/device visibility, and host support for static versus dynamic iOS workflows. Supports `--json` and leaves the device and host configuration unchanged.
- **Honest No-Device and iOS Contracts**: Empty inventories return explicit hints instead of fabricated device data; iOS dynamic analysis is marked unsupported outside Darwin, while cross-platform IPA/Mach-O static triage remains available.

### Changed
- **Agent Surface and Docs**: The Skill catalog expands from 8 to 9, adds real-device screen/action orchestration, documents the human checkpoint for login/OTP/CAPTCHA/payment/destructive actions, and clarifies that only a validated evidence chain can end in a "reconstructed" claim.
- **Complete iOS Auto-RE Flow**: The orchestrator now links a full iOS reference covering FairPlay checks for the main executable and embedded frameworks, structured device/process baseline, Certificate Trust Settings, NSURLSession/AFNetworking/Alamofire pinning triage, Objective-C/Swift and LLDB ground truth, exact verification, and the macOS-versus-static-only platform boundary. Claude, VS Code, and Codex iOS Auto-RE configs share the same five-server profile.
- **Device Documentation**: README and README_EN now show realistic Android preflight output and the structured JSON shapes returned by ADB/Frida MCP tools.
- **Evidence Bus & Installer Hardening**: `evidence_bus.py validate` now verifies `case.json` `target` existence/size/SHA-256, rejects hollow events lacking both `--file` and non-empty `--data`, checks file sizes, and blocks relative/ingested path escapes outside the case root. `install.py` now isolates `--auto-device` between Android ADB and iOS Frida UDIDs, fixes strict `>` semver range checks, adds Apple UDID format detection for renamed iPhones, and trims `plugin.json` `suggestedPrompts` to the 3-item UI limit.
- **Visual & Release Alignment**: Updated `assets/architecture.jpg` to reflect `v2.2` and all 9 skills, synchronized GitHub repository metadata, and published the official `v2.2.0` GitHub Release.

---

## [2.1.0] - 2026-11-30

### Added
- **Pinned Dependency Lockfile (`configs/dependencies.lock.json`)**: Locks exact PyPI package versions (`==`), npm versions (`@x.y.z`), 40-character Git commit SHAs, Python/Node engine requirements, and companion host tool constraints (e.g., Ghidra `>= 12.1.4`, Node `>= 22.12` / `>= 24`).
- **Multi-Client MCP Configuration Generator (`install.py render-mcp`)**: Renders placeholder-free, ready-to-launch MCP configurations directly from `dependencies.lock.json` across **Claude Code / Antigravity / Cursor (`mcpServers` JSON)**, **VS Code (`.vscode/mcp.json` `servers` JSON)**, and **OpenAI Codex (`~/.codex/config.toml` TOML)** with optional live `adb devices` serial auto-detection.
- **Real MCP Stdio Handshake Smoke Test & Strict Doctor (`install.py --doctor --strict --smoke-mcp`)**: Validates tool exit codes, minimum semantic versions, Node/Python engine compatibility, host-vs-device `frida-server` version parity, and JSON-RPC 2.0 `initialize` MCP handshakes.
- **External Link Auditor & Snapshot (`scripts/check_links.py`, `.github/workflows/link_audit.yml`, `configs/link_status_snapshot.json`)**: Weekly cron and manual workflows refresh the link snapshot and publish both the JSON snapshot and Markdown report as artifacts. The audit verifies repository URL reachability, not full MCP protocol/functionality coverage.
- **Expanded Packer & Framework Signatures**: `apk_packer_detector.py` now covers **18 commercial Android packers** and **6 cross-platform frameworks** (24 total signatures, enforced by unit test assertions).
- **Governance & Release Engineering**: Added `CHANGELOG.md`, `SECURITY.md`, and `.github/` Issue & Pull Request templates.

### Changed
- **Transactional Installer (`install.py`)**: Refuses to overwrite modified user directories by default (displays a SHA-256 file diff summary and exits with code `2`); `--force` creates a complete timestamped backup, syncs each file with an atomic `os.replace`, and automatically restores the backup if synchronization fails.
- **Config Output Protection & Codex Merge (`install.py`)**: Existing non-Codex MCP config files are left untouched when their content differs unless `--force` is passed. Codex `config.toml` files use a managed block that preserves user settings and rejects duplicate generated MCP tables outside the block.
- **UTF-8 Everywhere & Structured CLI Error Handling**: Explicit UTF-8 stream reconfiguration fixes `UnicodeDecodeError` on default Chinese Windows (`cp936` GBK) terminals; all 4 triage CLIs now return stable exit codes (`0` OK, `2` missing file/args, `3` malformed binary) and `--json` error objects instead of raw Python tracebacks.
- **Frida 17 Scripts**: `frida17_android_swiss_army.js` now executes immediate startup reconnaissance when loaded via `frida -l` alongside RPC exports; `frida17_anti_detect_probe.js` now performs in-memory ARM64 `svc #0` / `svc #0x80` instruction scanning on loaded app modules.
- **iOS MCP Profile**: Trimmed `configs/mcp_config.ios-re.json` to `<= 5` active servers to strictly match the context-budget rule across all scenario profiles.
- **Cross-Platform CI Matrix**: Upgraded `.github/workflows/validate.yml` to run across **Ubuntu, Windows, and macOS** (`Python 3.8 / 3.11 / 3.13` + Node.js V8 Frida script execution tests + malformed binary negative tests).

### Fixed
- **No False-Green Doctor Results**: Doctor requirements are now derived from the lockfile and selected profile, including JADX/Java, IDA, Ghidra, LLDB, Xcrun, `r2pm`, and platform gates such as `ios-re` requiring Darwin.
- **Safer Existing-Directory Upgrades**: The installer no longer moves the active destination directory out of the way before an upgrade; interrupted writes fall back to a verified snapshot instead of leaving the installation path missing.
- **Codex Managed-Block Boundaries**: Re-rendering a Codex config no longer consumes the newline before user content appended after the managed block.
- **Documentation Accuracy**: Replaced claims about zero-context skills, blanket live verification, and a five-server `full` profile with the actual progressive-disclosure, HTTP link-audit, and reference-dictionary behavior.

---

## [2.0.0] - 2026-11-30

### Added
- Expanded to **8 domain-specific Mobile RE Agent Skills** (`android-dex-unpacking`, `flutter-https-capture`, `android-frida-hook`, `so-jni-triage`, `ios-macho-re`, `anti-analysis-bypass`, `il2cpp-hermes-miniapp`, `protocol-sign-reconstruct`).
- Added 4 zero-dependency Python 3 stdlib triage CLIs (`apk_packer_detector.py`, `elf_so_triage.py`, `macho_ipa_triage.py`, `http_packet_differ.py`) and 4 Frida 17 instrumentation scripts.
- Expanded curated MCP matrix to **50+ repositories periodically audited for HTTP link reachability**, with transport and token-cost annotations.

---

## [1.1.0] - 2026-11-30

### Added
- Added `protocol-sign-reconstruct` skill, `CONTRIBUTING.md`, Windows PowerShell guide, and initial GitHub Actions workflow.

---

## [1.0.0] - 2026-11-30

### Added
- Initial release with 4 core Mobile RE Agent Skills (`flutter-https-capture`, `android-frida-hook`, `so-jni-triage`, `ios-macho-re`), bilingual guides, `llms.txt`, and scenario MCP profiles.
