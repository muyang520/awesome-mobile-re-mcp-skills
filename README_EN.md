# MuReverse-Mobile-AI-Agent · AI-Native Mobile Reverse Engineering Workbench

<p align="center">
  <strong>Rust + Tauri v2 AI Reverse Engineering Agent Workbench (`MuScrcpy v2.0`), 60FPS iOS/Android Multi-Device Mirroring, Go `MuProxy` MITM Interceptor, SQLite Persistence, 9 Production-Grade Agent Skills & 50+ HTTP-Audited MCP Matrix</strong>
</p>

<p align="center">
  <a href="./README_EN.md">English</a> ·
  <a href="./README.md">简体中文</a> ·
  <a href="./mcp_servers/MuScrcpy/">MuScrcpy & MuProxy Source</a> ·
  <a href="./ios_agent/">iOS On-Device Agent</a> ·
  <a href="./skills/">9 Original RE Skills</a> ·
  <a href="./configs/">MCP Config Profiles</a> ·
  <a href="./install.py">One-Click Installer & Doctor</a> ·
  <a href="./CHANGELOG.md">Changelog</a>
</p>

<p align="center">
  <a href="https://github.com/muyang520/MuReverse-Mobile-AI-Agent/actions/workflows/validate.yml"><img src="https://github.com/muyang520/MuReverse-Mobile-AI-Agent/actions/workflows/validate.yml/badge.svg" alt="Validate Skills & Configs" /></a>
  <img src="https://img.shields.io/badge/Core-Rust%20%2B%20Tauri%20v2%20%2B%20Go%20%2B%20C%2FSDL2-2563EB?style=flat-square" alt="Rust + Tauri v2 + Go + C/SDL2" />
  <img src="https://img.shields.io/badge/AI%20Agent-Claude%20%7C%20Codex%20%7C%20Gemini%20%7C%20MuAgent-7C3AED?style=flat-square" alt="Multi-Engine AI Agent" />
  <img src="https://img.shields.io/badge/Agent%20Skills-9%20Domain%20SOPs%20%2B%2015%20MCP%20Tools-10B981?style=flat-square" alt="9 Skills + 15 MCP Tools" />
  <a href="https://github.com/muyang520/MuReverse-Mobile-AI-Agent/stargazers"><img src="https://img.shields.io/github/stars/muyang520/MuReverse-Mobile-AI-Agent?style=flat-square&color=F59E0B" alt="GitHub Stars" /></a>
  <a href="./CONTRIBUTING.md"><img src="https://img.shields.io/badge/PRs-Welcome-brightgreen?style=flat-square" alt="PRs Welcome" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue?style=flat-square" alt="MIT License" /></a>
</p>

<p align="center">
  <img src="./assets/architecture.jpg" width="880" alt="MuReverse Mobile AI Agent Architecture" />
</p>

---

## Core Workbench: MuScrcpy v2.0 AI Mobile RE Agent (`./mcp_servers/MuScrcpy/tauri_app/`)

**MuReverse-Mobile-AI-Agent** unifies real-device 60FPS screen control, full-protocol MITM packet interception, codec/hash analysis, and multi-engine AI Agent reasoning into a single native `Rust + Tauri v2` desktop workbench:

- **60FPS Native iOS & Android Fleet Control (`C/SDL2` + `mu_ios_agent` + `ADB`)**: Sub-20ms 4K/60FPS hardware-accelerated mirroring for jailbroken iOS (Rootful/Rootless/Roothide over Wi-Fi & USB), non-jailbroken iOS USB viewing, and multi-Android devices, with direct keyboard typing, 3D-Touch long-press gestures, master-slave group sync, APK/IPA installer, and 1-click Frida `.ipa` decryption.
- **Self-Developed Go MITM Engine (`MuProxy`)**: Same-port protocol multiplexing across **HTTP, HTTPS, HTTP/2, WebSocket RFC6455 frame dissection, SOCKS5, and HTTP/3 QUIC downgrade**, paired with a **9-in-1 ProxyPin-grade Configuration Center** (domain whitelist/blacklist, SSL passthrough, request blocking, regex header/body rewrite, Map Local file/JSON, Map Remote, live interactive breakpoints, Hosts mapping, weak-network throttling/packet-loss simulation, upstream proxy chaining, 1-click Android 7–15 system CA injection, `.har` export, and zero-residue purge).
- **Multi-Engine AI RE Agent & Provider Hub**: Directly reads native `Claude Code`, `OpenAI Codex`, and `Gemini CLI` configurations while embedding **`MuAgent`** (a pure-Rust streaming ReAct agent requiring zero external CLI) and a built-in multi-provider relay switcher, persistent conversation history (`--resume`), side-by-side Codec Toolbox + AI split dock, embedded 15-tool Streamable HTTP MCP server (`127.0.0.1:18099/mcp`), and full SQLite WAL persistence (`~/.muscrcpy/muscrcpy.db`).

---

## Why This Toolkit Exists

Generic "Awesome Reverse Engineering MCP" lists focus on desktop ELF/PE crackmes without testing commercial **Android APKs** and **iOS IPAs** (enterprise packers, Flutter/IL2CPP/Hermes cross-platform engines, dynamic `RegisterNatives`, OLLVM control-flow flattening, Frida 17 API removals, inline `svc` syscalls, and API signature verification). Raw LLMs hit four predictable walls on real mobile targets:

1. **Frida 17 Breaking API Hallucinations**: Generating removed `Memory.readUtf8String(p)` calls instead of `p.readUtf8String()`;
2. **OLLVM Context Blowups**: Pulling thousands of lines of flattened `while-switch` pseudocode into context while misidentifying key schedules;
3. **Skipping Binary Pre-Gates**: Decompiling iOS binaries with FairPlay `cryptid=1`, packed stub DEXes, encrypted Unity `global-metadata.dat`, or Android `.so` files prior to `.init_array` string decryption;
4. **Unverified Crypto Guessing**: Delivering Python AES/HMAC scripts without checking `assert actual == expected` against a captured ground-truth packet vector.

**v2.3** combines **9 domain-specific `SKILL.md` runbooks**, **6 zero-dependency Python 3 stdlib triage/evidence scripts**, **8 Frida 17 Android & iOS scripts**, **`install.py --doctor` host diagnostics**, **`install.py --device-info` read-only target preflight**, and **50+ curated MCP repository links** with periodic HTTP link audits, graded by transport and token footprint.

---

## End-to-End AI × Mobile RE Decision Flow

```mermaid
flowchart LR
    A["Input APK / IPA / SO"] --> O["mobile-auto-re-orchestrator: evidence case"]
    O --> B["Step 0: Zero-Dep Triage CLI (0.2s)"]
    B --> C{"Packer / cryptid / Engine Gate"}
    C -->|"Packed APK / cryptid=1"| D["android-dex-unpacking / ios-macho-re (Memory Dump First)"]
    C -->|"Flutter / IL2CPP / Hermes"| E["flutter-https-capture / il2cpp-hermes-miniapp"]
    C -->|"Unpacked DEX + Native SO"| F["Mount Scenario MCP Profile (<= 5 Servers)"]
    D --> F
    E --> F
    F --> G{"OLLVM or Anti-Frida Crash?"}
    G -->|"Crash on Spawn"| H["anti-analysis-bypass (Thread & svc #0 Probe)"]
    G -->|"Heavy OLLVM State Machine"| I["so-jni-triage (Unidbg + trace-ui Backward Taint)"]
    G -->|"Standard Obfuscation"| J["android-frida-hook (Capture Live Ground-Truth Vector)"]
    H --> J
    I --> K
    J --> K["protocol-sign-reconstruct (1:1 Python assert Verification)"]
    K --> V{"evidence_bus validate: complete?"}
    V -->|"Yes"| Z["Auditable result / explicit limits"]
    V -->|"No"| D
```

---

## 1. Included 9 Original Mobile RE Skills & Executable Helpers (`./skills/`)

Every bundled Python tool uses **100% Python 3 standard library** (runs on Windows, Linux, and macOS with zero `pip` installs), and every Frida script is verified for **Frida 16 & 17 compatibility**. Progressive disclosure keeps only frontmatter and description potentially resident in context; skill bodies and scripts load on demand:

| # | Skill | Bundled Scripts (`scripts/`) | Core Engineering Capability |
| :---: | :--- | :--- | :--- |
| **01** | **[`android-dex-unpacking`](./skills/android-dex-unpacking/SKILL.md)** | [`apk_packer_detector.py`](./skills/android-dex-unpacking/scripts/apk_packer_detector.py) | Parses `APK Sig Block 42` (V1/V2/V3/V3.1 schemes), fingerprints **18 commercial packers + 6 cross-platform frameworks (24 signatures)** in 0.2s, and routes Gen 1–4 unpacking (`frida-dexdump` vs `FART`/`Youpk` vs `dex2c`). |
| **02** | **[`flutter-https-capture`](./skills/flutter-https-capture/SKILL.md)** | [`frida17_flutter_boringssl_bypass.js`](./skills/flutter-https-capture/scripts/frida17_flutter_boringssl_bypass.js) | Enforces Layer-3 VPN/TUN routing + QUIC blocking, checks all 4 hard boundaries of `mitmproxy --emudhra` (post-Oct 2026 CA revocations), `reFlutter` V2/V3 checks, and delayed `dlopen` BoringSSL hooking. |
| **03** | **[`android-frida-hook`](./skills/android-frida-hook/SKILL.md)** | [`frida17_android_swiss_army.js`](./skills/android-frida-hook/scripts/frida17_android_swiss_army.js) | Eliminates Frida 17 `Memory.*` crashes, iterates obfuscated `.overloads`, serializes `byte[]` safely as Hex, auto-switches secondary `DexClassLoader`s, and bypasses proxy/VPN checks. |
| **04** | **[`so-jni-triage`](./skills/so-jni-triage/SKILL.md)** | [`elf_so_triage.py`](./skills/so-jni-triage/scripts/elf_so_triage.py)<br>[`frida17_jni_and_init_tracer.js`](./skills/so-jni-triage/scripts/frida17_jni_and_init_tracer.js) | Parses ELF32/64 `PT_DYNAMIC` even when section headers are stripped, scans `.init_array` & AES/SM4/SHA256/ChaCha20/TEA constants, resolves `RegisterNatives` IDA offsets in 2s, and pivots OLLVM to `Unidbg + trace-ui`. |
| **05** | **[`ios-macho-re`](./skills/ios-macho-re/SKILL.md)** | [`macho_ipa_triage.py`](./skills/ios-macho-re/scripts/macho_ipa_triage.py)<br>[`frida17_ios_crypto_tracer.js`](./skills/ios-macho-re/scripts/frida17_ios_crypto_tracer.js)<br>[`frida17_ios_network_and_pinning.js`](./skills/ios-macho-re/scripts/frida17_ios_network_and_pinning.js)<br>[`frida17_ios_anti_detect.js`](./skills/ios-macho-re/scripts/frida17_ios_anti_detect.js)<br>[`frida17_ios_runtime_inspector.js`](./skills/ios-macho-re/scripts/frida17_ios_runtime_inspector.js) | Cross-platform `.ipa` tech-stack auto-router (**ObjC, Swift, Flutter, UniApp, React Native Hermes, Unity IL2CPP, Hybrid WebView**) + FairPlay `cryptid` inspection across main binary & **every embedded `.framework`**, plus 4 Frida 17 iOS scripts for CommonCrypto auto-tracing, `NSURLSession`/TLS pinning capture, jailbreak/anti-debug probing (`probe`/`bypass`), and read-only ASLR slide / ObjC mapping. |
| **06** | **[`anti-analysis-bypass`](./skills/anti-analysis-bypass/SKILL.md)** | [`frida17_anti_detect_probe.js`](./skills/anti-analysis-bypass/scripts/frida17_anti_detect_probe.js) | Non-destructive telemetry logging `pthread_create` (`mod!offset`), `/proc/self/*` `openat` callers, and inline `svc #0` / `svc #0x80` syscalls, plus honest TEE Key Attestation hardware boundaries. |
| **07** | **[`il2cpp-hermes-miniapp`](./skills/il2cpp-hermes-miniapp/SKILL.md)** | [`engine_artifact_triage.py`](./skills/il2cpp-hermes-miniapp/scripts/engine_artifact_triage.py) | Dedicated workflows & standalone artifact checker for **Unity IL2CPP** (`global-metadata.dat` magic gate, `Il2CppDumper`, `frida-il2cpp-bridge`), **React Native Hermes** (`.hbc` bytecode `c6 1f bc 03` decompilation), and `.wxapkg`/Hybrid bundles. |
| **08** | **[`protocol-sign-reconstruct`](./skills/protocol-sign-reconstruct/SKILL.md)** | [`http_packet_differ.py`](./skills/protocol-sign-reconstruct/scripts/http_packet_differ.py) | Diffs 2+ raw HTTP captures (case-insensitive headers, nested JSON flattening, Cookie pairs, Base64-padding safe), confirms target fields interactively when unspecified, and enforces 1:1 Frida verification (`assert actual == expected`). |
| **09** | **[`mobile-auto-re-orchestrator`](./skills/mobile-auto-re-orchestrator/SKILL.md)** | [`evidence_bus.py`](./skills/mobile-auto-re-orchestrator/scripts/evidence_bus.py)<br>[Full iOS flow](./skills/mobile-auto-re-orchestrator/references/ios-full-flow.md) | Links APK/IPA intake (including authorized on-device iOS IPA acquisition & embedded framework `cryptid` verification), real-device clicks (`mobile-mcp` + WDA/`go-ios` on iOS), scoped mitmproxy traffic, interactive target-field confirmation, JADX/IDA locations, and Frida/LLDB vectors under one `correlation_id`; `validate` and `report` enforce SHA-256 integrity and `expected == actual`. |

---

## 2. Safe Installer, Multi-Client Config Generator & Toolchain Doctor (`install.py`)

```bash
git clone https://github.com/muyang520/MuReverse-Mobile-AI-Agent.git
cd MuReverse-Mobile-AI-Agent

# Strict version, exit-code, Frida device parity & JSON-RPC 2.0 MCP stdio handshake check
python install.py --doctor --profile android-re --strict --smoke-mcp

# Read-only target preflight: Android properties, su/frida-server, Frida-visible iOS devices
python install.py --device-info
python install.py --device-info --json

# Safe installation: modified skill dirs are protected by default; --force creates a full backup, then syncs files atomically and rolls back on failure
python install.py --target antigravity                 # Google Antigravity global plugin
python install.py --target claude                      # Claude Code (~/.claude/skills/)
python install.py --target workspace --dir /path/proj  # Project workspace (.agents/skills/ for Cursor / Windsurf / Codex)

# Render pinned, placeholder-free MCP configs; differing JSON/TOML outputs require --force
python install.py --render-mcp --profile android-re --client claude --auto-device
python install.py --render-mcp --profile android-re --client vscode --output .vscode/mcp.json
python install.py --render-mcp --profile android-re --client codex --output ~/.codex/config.toml
```

### Practical Auto-RE Prompt

> `Use mobile-auto-re-orchestrator. Create an evidence case and record target.apk's SHA-256, then read the test device's current screen and process baseline. Operate only inside the authorized scope and stop for human confirmation before login, OTP, CAPTCHA, payment, or destructive actions. Link every tap to screenshots, logcat, and a bounded mitmproxy capture under one correlation_id. Pivot from exact wire strings into JADX, collect a Frida ground-truth vector, and record the standalone Python expected and actual values in evidence_bus. Continue until evidence_bus validate returns complete=true; do not fill missing evidence with guesses.`

### Full iOS Auto-RE Prompt

> `Use mobile-auto-re-orchestrator and follow references/ios-full-flow.md. Create an evidence case and record the IPA SHA-256, bundle ID, version, and minimum iOS. Run macho_ipa_triage.py against the main executable and every relevant embedded framework executable; stop static decompilation when cryptid=1. In an authorized Darwin environment, read the mobile-mcp accessibility tree and structured Frida device baseline. A human must handle login, 2FA, Face ID, CAPTCHA, trust-profile approval, and irreversible actions. Link controlled UI actions, a bounded mitmproxy window, NSURLSession certificate-validation locations, an Objective-C/Swift Frida or LLDB vector, and a standalone Python expected/actual verification under one correlation_id. Continue until evidence_bus validate returns complete=true; otherwise report INCOMPLETE.`

### What Does a Connected Android or iOS Target Look Like?

`--doctor` checks the **host toolchain**. `--device-info` checks whether the **target device is connected, authorized, and visible to ADB/Frida**. The inventory command is read-only: it does not install `frida-server`, invoke `su`, or attach to a process.

An authorized Android device produces a compact text summary like this (the normal text mode redacts the serial to its last four characters; `--json` keeps the full value):

```text
=== Mobile Target Preflight (read-only) ===
Host: Windows 11 AMD64
Dynamic support: Android=yes | iOS=no | iOS static=yes

Android ADB entries: 1 (active/queryable: 1)
  [ANDROID] serial=****c42a state=device connection=usb
    model=Google Pixel 8 | Android=15 SDK=35 | ABI=arm64-v8a
    debuggable=no secure=yes | su=no | frida-server=17.14.1

iOS devices visible to Frida: 0
  [IOS] no iOS device could be identified from frida-ls-devices
```

If ADB sees the phone but USB debugging has not been authorized, preflight stops with an explicit state:

```text
Android ADB entries: 1 (active/queryable: 0)
  [ANDROID] serial=****c42a state=unauthorized connection=usb

Hint: ADB sees a device but it is unauthorized. Unlock the phone and accept the USB debugging RSA prompt.
```

With no target connected, JSON mode returns empty arrays instead of fabricating a model:

```json
{
  "ok": true,
  "read_only": true,
  "android_devices": [],
  "android_adb_entries": [],
  "frida_devices": [],
  "ios_devices": [],
  "targets_detected": 0,
  "hint": "No authorized Android ADB target or Frida-visible iOS target detected. Connect a test device, accept USB debugging/trust, and rerun."
}
```

After that preflight, real analysis evidence comes from the selected MCP tools rather than one synthetic report:

| Target | Typical tools | Actual output shape |
| :--- | :--- | :--- |
| Android + `FlashZ/adb-mcp` | `get_devices`, `get_device_properties`, `get_package_info`, `logcat_dump` | Structured JSON for serial, model, Android/SDK, ABI, package state, and log rows `{time,pid,tid,level,tag,message}`. |
| Android/iOS + `monkeywave/frida-mobile-mcp` | `get_app_info`, `explore_app`, `hook_method`, `frida_server_status` | Successful results usually include `result`, `evidence_id`, `limitations[]`, `coverage`, `session_context`, and `suggested_next`; errors include `code`, `category`, `retryable`, and `remediation`. |
| iOS static binary | `macho_ipa_triage.py Target.ipa --json` | Cross-platform Mach-O/IPA triage on Windows/Linux/macOS: `bundle_id`, version, minimum iOS, `fairplay_cryptid`, encrypted state, CPU slices, and symbol features. |
| iOS live device | `frida-mobile-mcp` + `lldb-mcp` | Full workflow requires macOS/Darwin plus a trusted iPhone and jailbroken `frida-server` or Frida Gadget. Windows reports `ios_dynamic_supported=false` and does not mislabel an ordinary USB device as an injectable iPhone. |

Recommended order: run `--device-info` to prove target visibility, run `--doctor` to prove host readiness, then render a device-bound MCP config with `--render-mcp --auto-device`.

Existing non-Codex MCP config files with different content are left unchanged unless `--force` is passed. Codex `config.toml` files are updated through a managed block that preserves user settings and refuses conflicts with the same MCP tables outside that block.

---

## 3. Curated 50+ Reverse Engineering MCP Repositories & Link Audit Matrix

> Repository links are periodically checked over HTTP by [`scripts/check_links.py`](./scripts/check_links.py) and [`.github/workflows/link_audit.yml`](./.github/workflows/link_audit.yml). The audit verifies link reachability only; it does not perform a JSON-RPC handshake or functional test for every listed MCP server.

### 3.1 Static Decompilers & Bytecode Analyzers

| Repository | Engine | Transport / Tokens | Best For & Field Pitfalls | Rating |
| :--- | :--- | :---: | :--- | :---: |
| **[mrexodia/ida-pro-mcp](https://github.com/mrexodia/ida-pro-mcp)** | IDA Pro (8.3 / 9.x) | `stdio/SSE` · Low | Primary `.so` & `Mach-O` static MCP. Match IDA's active Python interpreter with `ida-pro-mcp --install`. | ⭐⭐⭐⭐⭐ |
| **[zinja-coder/jadx-ai-mcp](https://github.com/zinja-coder/jadx-ai-mcp)** | JADX-GUI | `stdio` · Med | Live APK Java/Smali search & XREFs. Narrow multi-DEX targets via string search first. | ⭐⭐⭐⭐⭐ |
| **[dawnslab/jebmcp](https://github.com/dawnslab/jebmcp)** | JEB Pro | `stdio` · Low | Superior DEX deobfuscation on heavy commercial apps. Alternatives: **[xihan123/jebmcp](https://github.com/xihan123/jebmcp)**, **[dPhoeniixx/dJEB_mcp_server](https://github.com/dPhoeniixx/dJEB_mcp_server)**. | ⭐⭐⭐⭐⭐ |
| **[LaurieWired/GhidraMCP](https://github.com/LaurieWired/GhidraMCP)** | Ghidra (>=12.1.4) | `stdio/HTTP` · Med | Free cross-platform decompiler (pinned SHA via `uvx`). Upstream currently requires **Ghidra `>= 12.1.4`**; wait for Auto-Analysis completion on large `libflutter.so`. Fork: **[bethington/ghidra-mcp](https://github.com/bethington/ghidra-mcp)**. | ⭐⭐⭐⭐⭐ |
| **[radareorg/radare2-mcp](https://github.com/radareorg/radare2-mcp)** | radare2 (`r2mcp`) | `stdio` · Very Low | Official C server (`r2pm -Uci r2mcp`)—fastest way to scan `svc #0` bytes (`/x 010000d4`) and headers without GUI overhead. | ⭐⭐⭐⭐⭐ |
| **[rizinorg/rizin-mcp](https://github.com/rizinorg/rizin-mcp)** | Rizin / RzGhidra | `stdio` · Low | Official Rust server; pair with **[kd992102/rizin-mcp](https://github.com/kd992102/rizin-mcp)** for Mandiant **`capa`** capability mapping. | ⭐⭐⭐⭐ |
| **[fosdickio/binary_ninja_mcp](https://github.com/fosdickio/binary_ninja_mcp)** | Binary Ninja | `stdio/HTTP` · Med | MLIL/HLIL scripted deobfuscation. Alternatives: **[MCPPhalanx/binaryninja-mcp](https://github.com/MCPPhalanx/binaryninja-mcp)**, **[symgraph/BinAssistMCP](https://github.com/symgraph/BinAssistMCP)**. | ⭐⭐⭐⭐ |
| **[ZeraTS/dnSpy-MCP](https://github.com/ZeraTS/dnSpy-MCP)** | dnSpyEx / .NET | `stdio` · Low | Inspect `Il2CppDumper` `DummyDll` & .NET/Xamarin assemblies. Cross-platform CLI alternative: **[Borealin/ilspy-mcp-server](https://github.com/Borealin/ilspy-mcp-server)**. | ⭐⭐⭐⭐ |
| **[sandbornm/angr_mcp](https://github.com/sandbornm/angr_mcp)** | angr | `stdio` · Med | Symbolic execution & CFG recovery for isolated check functions. | ⭐⭐⭐⭐ |

### 3.2 Dynamic Hooking, Emulation & Backward Taint Tracing

| Repository | Engine | Transport / Tokens | Best For & Field Pitfalls | Rating |
| :--- | :--- | :---: | :--- | :---: |
| **[monkeywave/frida-mobile-mcp](https://github.com/monkeywave/frida-mobile-mcp)** | Frida 17.x (`npx`) | `stdio` · Med | Mobile-first Frida MCP with `doctor` checks & Gadget config helpers. Keep host `frida` & device `frida-server` on matching `17.x` major version. | ⭐⭐⭐⭐⭐ |
| **[dnakov/frida-mcp](https://github.com/dnakov/frida-mcp)** | Frida | `stdio` · Very Low | Compact low-token server. Alternatives: **[majimboo/rexd-frida-mcp](https://github.com/majimboo/rexd-frida-mcp)**, Go binary **[crissyfield/super-trouper](https://github.com/crissyfield/super-trouper)**. | ⭐⭐⭐⭐ |
| **[zhkl0228/unidbg](https://github.com/zhkl0228/unidbg)** | Unidbg (ARM32/64) | Framework / `SSE` | Desktop emulation of Android `.so` & iOS `Mach-O`, bypassing device ptrace/proc anti-debugging. | ⭐⭐⭐⭐⭐ |
| **[imj01y/trace-ui](https://github.com/imj01y/trace-ui)** | Unidbg / GumTrace MCP | `stdio/HTTP` · Low | High-speed ARM64 trace viewer with built-in MCP **backward taint tracking** & crypto constant detection—best weapon against OLLVM. | ⭐⭐⭐⭐⭐ |
| **[misslng/WebTraceView](https://github.com/misslng/WebTraceView)** | Unidbg Trace MCP | `HTTP/SSE` · Low | Web instruction trace analyzer with MCP memory/watchpoint queries. Query sliced ranges rather than raw multi-GB trace logs. | ⭐⭐⭐⭐⭐ |

### 3.3 Debuggers & Mobile Device Bridges

| Repository | Engine | Transport / Tokens | Best For & Field Pitfalls | Rating |
| :--- | :--- | :---: | :--- | :---: |
| **[FlashZ/adb-mcp](https://github.com/FlashZ/adb-mcp)** | Android ADB | `stdio` · Med | ~90 structured JSON ADB tools. Set `ADB_SERIAL` on multi-device hosts. Extended suite: **[fullread/DeepADB](https://github.com/fullread/DeepADB)**. | ⭐⭐⭐⭐⭐ |
| **[stass/lldb-mcp](https://github.com/stass/lldb-mcp)** | LLDB | `stdio` · Low | Remote `debugserver` / `lldb-server` debugging; add ASLR slide (`image list -o -f`) before setting static breakpoints. Extended: **[FYTJ/lldb-mcp-server](https://github.com/FYTJ/lldb-mcp-server)**. | ⭐⭐⭐⭐ |
| **[joshuayoes/ios-simulator-mcp](https://github.com/joshuayoes/ios-simulator-mcp)** | `xcrun simctl` / IDB | `stdio` · Low | iOS Simulator UI tree & interaction control; cross-platform Android+iOS bridge: **[mobile-next/mobile-mcp](https://github.com/mobile-next/mobile-mcp)**. | ⭐⭐⭐⭐ |
| **[mobile-next/mobile-mcp](https://github.com/mobile-next/mobile-mcp)** | Android / iOS device | `stdio` · Med | **Real-device UI automation bridge**: accessibility tree, screenshots, taps, swipes, text input, app lifecycle, logs/crashes, and recording. Pair coordinate taps with screenshots; prefer stable selectors. | ⭐⭐⭐⭐⭐ |
| **[duty1g/x64dbg-mcp-server](https://github.com/duty1g/x64dbg-mcp-server)** | x64dbg (Zig) | `HTTP/SSE` · Low | Zero-dependency Windows debugger plugin. Alternatives: **[bromoket/x64dbg_mcp](https://github.com/bromoket/x64dbg_mcp)**, **[bivex/x64dbgMCP-Reworked](https://github.com/bivex/x64dbgMCP-Reworked)**. | ⭐⭐⭐⭐ |

### 3.4 MITM Traffic, Raw PCAP & Deterministic Crypto Tools

| Repository | Engine | Transport / Tokens | Best For & Field Pitfalls | Rating |
| :--- | :--- | :---: | :--- | :---: |
| **[snapspecter/mitmproxy-mcp](https://github.com/snapspecter/mitmproxy-mcp)** | mitmproxy | `stdio` · Low | Live HTTPS capture filtering, header diffing & replay. Offline `.mitm`: **[u33pk/mitmproxy-mcp](https://github.com/u33pk/mitmproxy-mcp)**; gRPC/WS: **[usk6666/yorishiro-proxy](https://github.com/usk6666/yorishiro-proxy)**. | ⭐⭐⭐⭐⭐ |
| **[PortSwigger/mcp-server](https://github.com/PortSwigger/mcp-server)** | Burp Suite Official | `SSE/stdio` · Low | Official BApp extension. Pro REST/Scanner suites: **[Den-Sec/burp-mcp](https://github.com/Den-Sec/burp-mcp)**, **[Cy-S3c/BurpMCP-Ultra](https://github.com/Cy-S3c/BurpMCP-Ultra)**, **[Cyreslab-AI/burpsuite-mcp-server](https://github.com/Cyreslab-AI/burpsuite-mcp-server)**. | ⭐⭐⭐⭐⭐ |
| **[WayneCui/wireshark_mcp](https://github.com/WayneCui/wireshark_mcp)** | Wireshark / `tshark` | `stdio` · Low | Essential for non-HTTP custom binary TCP/UDP/QUIC protocols via `.pcap` display filters. Alternatives: **[mixelpixx/Wireshark-MCP](https://github.com/mixelpixx/Wireshark-MCP)**, **[bx33661/wireshark-mcp](https://github.com/bx33661/wireshark-mcp)**. | ⭐⭐⭐⭐⭐ |
| **[doublegate/CyberChef-MCP](https://github.com/doublegate/CyberChef-MCP)** | GCHQ CyberChef | `stdio` · Med | 500+ deterministic cipher/encoding/compression/Protobuf operations so LLMs never hallucinate byte math. | ⭐⭐⭐⭐⭐ |

### 3.5 Unpacking, Forensics & Orchestrators
- **APK Resource & Manifest Decoding**: **[zinja-coder/apktool-mcp-server](https://github.com/zinja-coder/apktool-mcp-server)** · **[SecFathy/APktool-MCP](https://github.com/SecFathy/APktool-MCP)**
- **Mobile Vulnerability Reconnaissance**: **[plur1bu5/mobsf-mcp](https://github.com/plur1bu5/mobsf-mcp)**
- **YARA, capa & Firmware Extraction**: **[Amz34/rekit](https://github.com/Amz34/rekit)** · **[cyproxio/mcp-for-security](https://github.com/cyproxio/mcp-for-security)**
- **Workflows & Community Indexes**: **[morluto/rea](https://github.com/morluto/rea)** · **[Masriyan/Claude-Code-CyberSecurity-Skill](https://github.com/Masriyan/Claude-Code-CyberSecurity-Skill)** · **[wshobson/agents](https://github.com/wshobson/agents)** · **[zhuyansen/awesome-ai-reverse-engineering](https://github.com/zhuyansen/awesome-ai-reverse-engineering)** · **[crowdere/Awesome-RE-MCP](https://github.com/crowdere/Awesome-RE-MCP)**

---

## 4. Scenario-Split MCP Profiles + Full Reference Dictionary (`./configs/`)

All profiles are rendered from [`configs/dependencies.lock.json`](./configs/dependencies.lock.json) (exact PyPI `==`, npm `@x.y.z`, and 40-char Git commit SHAs with zero `/PATH/TO` placeholders). Every scenario profile keeps active MCP servers `<= 5`; `full` is an 11-server reference dictionary, not a profile intended to be mounted as a whole.
- **Android RE Stack (5 servers)** -> [`configs/mcp_config.android-re.json`](./configs/mcp_config.android-re.json) · [VS Code](./configs/vscode/mcp.android-re.json) · [Codex TOML](./configs/codex/config.android-re.toml)
- **iOS RE Stack (5 servers)** -> [`configs/mcp_config.ios-re.json`](./configs/mcp_config.ios-re.json)
- **Native SO / OLLVM / Crypto Specialist Stack (4 servers)** -> [`configs/mcp_config.so-ollvm-crypto.json`](./configs/mcp_config.so-ollvm-crypto.json)
- **Android Auto-RE Stack (5 servers)** -> [`configs/mcp_config.android-auto-re.json`](./configs/mcp_config.android-auto-re.json) · [VS Code](./configs/vscode/mcp.android-auto-re.json) · [Codex TOML](./configs/codex/config.android-auto-re.toml): `mobile-mcp` UI evidence + `adb` + `frida` + `mitmproxy-mcp` + `jadx-mcp-server`
- **iOS Jailbroken Auto-RE Stack (3 servers, Darwin — Roothide / Rootless / Rootful, zero Xcode/WDA/`go-ios`)** -> [`configs/mcp_config.ios-jb-auto-re.json`](./configs/mcp_config.ios-jb-auto-re.json) · [VS Code](./configs/vscode/mcp.ios-jb-auto-re.json) · [Codex TOML](./configs/codex/config.ios-jb-auto-re.toml) · [`ios-re-mcp` guide](./mcp_servers/MuScrcpy/README.md) · [`ios-re-agent` 46 KB v1.3.0 `.deb` tweak](./ios_agent/README.md) · [`QtScrcpy`-style multi-iPhone + multi-Android GUI `mobile_scrcpy_gui.py`](./mcp_servers/MuScrcpy/mobile_scrcpy_gui.py) · [Cross-platform Win/Linux/macOS zero-`iproxy` native SDL2+FFmpeg & macOS `ios_scrcpy.py`](./mcp_servers/MuScrcpy/ios_scrcpy.py) ([native build](./mcp_servers/MuScrcpy/ios_scrcpy_native/README.md)) · [Web fallback `live_viewer.py`](./mcp_servers/MuScrcpy/live_viewer.py): bundled stdlib `ios-re-mcp` (11 tools: `arm64e` PAC-safe UI `target-action` inspection, bundled `ios_re_agent` + pluggable `frida`/`witchan`/`zxtouch`/`wda` click drivers with native `usbmuxd`, macOS Vision OCR, scoped `mitmproxy`, 1-call `ios_act_and_capture` + field diff, Frida probes & evidence bus) + `ida-pro-mcp` + `lldb-mcp`
- **iOS Auto-RE Stack (5 servers, Darwin — Generic WDA)** -> [`configs/mcp_config.ios-auto-re.json`](./configs/mcp_config.ios-auto-re.json) · [VS Code](./configs/vscode/mcp.ios-auto-re.json) · [Codex TOML](./configs/codex/config.ios-auto-re.toml) · [Full iOS flow](./skills/mobile-auto-re-orchestrator/references/ios-full-flow.md): `mobile-mcp` + `frida` + `mitmproxy-mcp` + `ida-pro-mcp` + `lldb-mcp`
- **Full Locked Reference Dictionary (11 servers; select only what you need)** -> [`configs/mcp_config.full.json`](./configs/mcp_config.full.json)

---

## 5. Maintainer & Community

Maintained by **Muyang ([@muyang520](https://github.com/muyang520))**:

- **YouTube**: [@muyang520](https://www.youtube.com/@muyang520)
- **Bilibili**: [space.bilibili.com/439348342](https://space.bilibili.com/439348342)
- **X (Twitter)**: [@muyang9459486](https://x.com/muyang9459486)
- **Medium / Dev.to**: [@muyang520](https://medium.com/@muyang520) · [dev.to/muyang](https://dev.to/muyang)
- **WeChat Official Account**: `沐阳逆向学习` ｜ **WeChat**: `Ays971124`

<p>
  <img src="./assets/wechat_qr.jpg" width="200" alt="WeChat QR Code" />
</p>

<p align="center">
  <a href="https://star-history.com/#muyang520/MuReverse-Mobile-AI-Agent&Date">
    <img src="https://api.star-history.com/svg?repos=muyang520/MuReverse-Mobile-AI-Agent&type=Date" width="680" alt="Star History Chart" />
  </a>
</p>

---

## 6. Legal & Authorized Security Research Notice

All documentation, local triage scripts, MCP configurations, and Agent Skills in this repository are provided **strictly for authorized security auditing, defensive hardening of applications you own or have explicit written permission to test, academic research, and CTF competitions**. Users are solely responsible for complying with all applicable laws and regulations.
