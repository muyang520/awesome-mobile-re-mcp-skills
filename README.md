# MuReverse-Mobile-AI-Agent · AI 真机同屏移动逆向工作台

<p align="center">
  <strong>Android / iOS 60FPS 多机同屏群控 × 自研 Go 全协议抓包拦截内核 × 多引擎 AI 逆向 Agent 工作台（内置 15 项真机/抓包 MCP 工具、SQLite 持久化、9 大防幻觉逆向 Skills 与 50+ MCP 矩阵）</strong>
</p>

<p align="center">
  <a href="./README.md">简体中文</a> ·
  <a href="./README_EN.md">English</a> ·
  <a href="./mcp_servers/MuScrcpy/">MuScrcpy 桌面端 & MuProxy 源码</a> ·
  <a href="./ios_agent/">iOS 真机驱动 (mu_ios_agent)</a> ·
  <a href="./skills/">9 大内置逆向 Skills</a> ·
  <a href="./configs/">分场景 MCP 配置</a> ·
  <a href="./install.py">一键安装与 Doctor 自检</a> ·
  <a href="./CHANGELOG.md">更新日志</a>
</p>

<p align="center">
  <a href="https://github.com/muyang520/MuReverse-Mobile-AI-Agent/actions/workflows/validate.yml"><img src="https://github.com/muyang520/MuReverse-Mobile-AI-Agent/actions/workflows/validate.yml/badge.svg" alt="Validate Skills & Configs" /></a>
  <img src="https://img.shields.io/badge/Core-Rust%20%2B%20Tauri%20v2%20%2B%20Go%20%2B%20C%2FSDL2-2563EB?style=flat-square" alt="Rust + Tauri v2 + Go + C/SDL2" />
  <img src="https://img.shields.io/badge/AI%20Agent-Claude%20%7C%20Codex%20%7C%20Gemini%20%7C%20MuAgent-7C3AED?style=flat-square" alt="Multi-Engine AI Agent" />
  <img src="https://img.shields.io/badge/Agent%20Skills-9%20Domain%20SOPs%20%2B%2015%20Built--in%20MCP%20Tools-10B981?style=flat-square" alt="9 Skills + 15 MCP Tools" />
  <a href="https://github.com/muyang520/MuReverse-Mobile-AI-Agent/stargazers"><img src="https://img.shields.io/github/stars/muyang520/MuReverse-Mobile-AI-Agent?style=flat-square&color=F59E0B" alt="GitHub Stars" /></a>
  <a href="./CONTRIBUTING.md"><img src="https://img.shields.io/badge/PRs-Welcome-brightgreen?style=flat-square" alt="PRs Welcome" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue?style=flat-square" alt="MIT License" /></a>
</p>

<p align="center">
  <img src="./assets/architecture.jpg" width="880" alt="MuReverse Mobile AI Agent Architecture" />
</p>

---

## 核心架构：MuScrcpy v2.0 AI 真机同屏逆向工作台

**MuReverse-Mobile-AI-Agent** 是面向 Android 与 iOS 商业级应用安全审计的一体化 **AI 逆向 Agent 桌面工作台**（源码位于 [`./mcp_servers/MuScrcpy/tauri_app/`](./mcp_servers/MuScrcpy/tauri_app/)），将原本割裂的「真机投屏控制 + HTTPS/SOCKS5 抓包改包 + 编码哈希拆解 + AI Agent 自动逆向推理」融合在同一原生桌面客户端中：

| 核心模块 | 技术栈与实现 | 核心实战能力 |
| :--- | :--- | :--- |
| **1. 双平台 60FPS 原生同屏群控** | `C / SDL2` (`ios-scrcpy`) + `Objective-C` (`mu_ios_agent`) + `ADB` | 支持越狱 iOS（Rootful / Rootless / Roothide 免线 Wi-Fi & USB）与未越狱 iOS USB 同屏，以及多台 Android 真机 4K 原画 60FPS 平铺多开、键盘零延迟直通输入、3D-Touch 长按手势、主从同步群控、一键安装 APK/IPA 与越狱 iOS 一键 Frida `.ipa` 脱壳。 |
| **2. 自研全协议抓包内核 `MuProxy`** | `Go` (`muproxy-core`) + 动态 X.509 CA + Android 7~15 系统证书注入 | 同端口智能复用 **HTTP / HTTPS MITM / HTTP2 / WebSocket RFC6455 单帧拆解 / SOCKS5 / HTTP3(QUIC) 强制降级**；内置 **9 合 1 抓包配置中心**（域名黑白名单、SSL 透传、请求屏蔽、正则重写、Map Local 本地文件/JSON、Map Remote、实时断点拦截改包、Hosts 定向、弱网限速丢包模拟、外部二级代理链、一键设本机系统代理、导出 `.har` 及 `Z` 键零残留销毁）。 |
| **3. 多引擎 AI 逆向 Agent 工作台** | `Rust` 流式 Agent 总线 + 原生 CLI 直读 + 内置免 CLI `MuAgent` | 自动读取本机已配置的 `Claude Code`、`OpenAI Codex`、`Gemini CLI`，同时内置免装 CLI 的纯 Rust 流式 ReAct 引擎 **`MuAgent`** 与独立**多供应商中转切换中心**；支持思考强度调节（低/中/高/超高）、抓包报文与真机截图一键投喂、A/B 动态签名差分、历史逆向会话无缝 `--resume` 续聊及右侧「编码签名箱 + AI 逆向台」并排双开。 |
| **4. 内嵌 MCP 总线 + SQLite 持久化** | `Streamable HTTP MCP` (`:18099/mcp`) + 内置 `SQLite WAL` (`rusqlite`) | 启动即自动暴露 15 项真机操控与抓包分析 MCP 工具（外部 Claude / Cursor / Antigravity 也可一键挂载），所有界面布局、真机备注、抓包规则、AI 供应商与历史对话全量存入 `~/.muscrcpy/muscrcpy.db`。 |

```bash
# 本地编译运行 MuScrcpy v2.0 (Rust + Tauri v2 桌面工作台)
cd mcp_servers/MuScrcpy/tauri_app
bun install
bun run tauri dev      # 开发调试
bun run tauri build    # 打包原生桌面客户端
```

---

## 为什么做这个 AI Agent 逆向工程体系？

市面上大多数逆向 MCP 清单只罗列桌面端 ELF/PE 或 CTF 工具链接。而在真实的 **Android / iOS 商业级应用安全审计**（企业加固壳、Flutter/IL2CPP/Hermes 跨端框架、JNI 动态注册、OLLVM 控制流平坦化、Frida 17 断代升级、内联 `svc` 反调试、接口 `sign` 算法还原）中，裸连大模型必踩 **四大深坑**：

1. **Frida 17 断代 API 幻觉**：模型默认输出 Frida 15/16 已移除的 `Memory.readUtf8String()`，在 Frida 17 下直接崩溃；
2. **OLLVM 与多 DEX 瞬间烧穿上下文**：不对目标做前置判壳与切片，Agent 连续拉取几千行 `while-switch` 平坦化伪代码，烧光额度仍输出错误逻辑；
3. **跨端与加密盲区**：未校验 iOS FairPlay `cryptid`、安卓 `.init_array` 字符串加密、Unity `global-metadata.dat` 魔数或 Hermes `.hbc` 字节码就直接静态反编译；
4. **签名还原无真值对账**：AI 凭猜想生成 Python AES/HMAC 脚本，因 Hex 大小写、JSON 紧凑序列化或有符号 `byte` 细节差异，算出的结果与真实抓包完全不一致。

为此，本仓库提供一套真正工程闭环的 **「9 大移动端逆向 `SKILL.md` + 6 个零依赖 Python 初筛/证据脚本 + 8 个 Frida 17 安卓/iOS 实战脚本 + `install.py --doctor` 主机诊断 + `install.py --device-info` 真机目标预检 + 50+ 定期 HTTP 巡验的逆向 MCP 链接矩阵」**。

---

## AI × 移动逆向实战决策全流程

```mermaid
flowchart LR
    A["输入目标 APK / IPA / SO"] --> O["mobile-auto-re-orchestrator: 建立证据 case"]
    O --> B["Step 0: 零依赖初筛 CLI (0.2s)"]
    B --> C{"查壳 / cryptid / 框架指纹"}
    C -->|"加固壳 / cryptid=1"| D["android-dex-unpacking / ios-macho-re (先内存脱壳)"]
    C -->|"Flutter / IL2CPP / Hermes"| E["flutter-https-capture / il2cpp-hermes-miniapp"]
    C -->|"常规 DEX + Native SO"| F["挂载对应场景 MCP (<= 5 个)"]
    D --> F
    E --> F
    F --> G{"目标函数是否强 OLLVM / 反调试?"}
    G -->|"闪退 / 反 Frida"| H["anti-analysis-bypass (定位线程与 svc)"]
    G -->|"强平坦化状态机"| I["so-jni-triage (Unidbg + trace-ui 逆向污点)"]
    G -->|"常规混淆逻辑"| J["android-frida-hook (抓真实入参出参向量)"]
    H --> J
    I --> K
    J --> K["protocol-sign-reconstruct (Python assert 1:1 真值对账)"]
    K --> V{"evidence_bus validate: complete?"}
    V -->|"是"| Z["可复核结论 / 精确限定边界"]
    V -->|"否"| D
```

---

## 目录

- [核心架构：MuScrcpy v2.0 AI 真机同屏逆向工作台](#核心架构muscrcpy-v20-ai-真机同屏逆向工作台)
- [一、内置 9 大原创移动逆向 Agent Skills 与配套脚本](#一内置-9-大原创移动逆向-agent-skills-与配套脚本)
- [二、一键安装与 `--doctor` 环境自检（Windows / macOS / Linux）](#二一键安装与---doctor-环境自检windows--macos--linux)
- [三、开箱即用实战 Prompt 模板（MCP + Skill + 脚本联动）](#三开箱即用实战-prompt-模板mcp--skill--脚本联动)
- [四、50+ 逆向工程 MCP Server 精选与链接巡检矩阵](#四50-逆向工程-mcp-server-精选与链接巡检矩阵)
  - [4.1 静态反编译与多语言字节码分析](#41-静态反编译与多语言字节码分析)
  - [4.2 动态 Hook、模拟执行与指令级逆向污点追踪](#42-动态-hook模拟执行与指令级逆向污点追踪)
  - [4.3 原生调试器与真机/模拟器控制桥](#43-原生调试器与真机模拟器桥接)
  - [4.4 抓包拦截、私有协议分析与密码学确定性运算](#44-抓包拦截私有协议分析与密码学确定性运算)
  - [4.5 解包重打包、固件提取与移动安全初筛](#45-解包重打包固件提取与移动安全初筛)
  - [4.6 综合 AI 逆向编排器与社区参考库](#46-综合-ai-逆向编排器与社区参考库)
- [五、场景 MCP 配置与全量参考字典（`configs/`）](#五场景-mcp-配置与全量参考字典configs)
- [六、实战总结：AI + MCP 辅助逆向的 5 大铁律](#六实战总结ai--mcp-辅助逆向的-5-大铁律)
- [七、维护者与交流渠道](#七维护者与交流渠道)
- [八、合规与免责声明](#八合规与免责声明)

---

## 一、内置 9 大原创移动逆向 Agent Skills 与配套脚本

所有 Skill 均遵循标准渐进式披露（Progressive Disclosure：仅 frontmatter 与 description 可能常驻上下文，正文和配套脚本按需加载），且配套脚本 **100% 基于 Python 3 标准库与 Frida 17 标准语法（零第三方 pip 依赖，已通过自动化单元测试与 `node --check` 语法校验）**：

| # | Skill 名称 | 配套可执行脚本（`scripts/`） | 解决的核心痛点与工程能力 |
| :---: | :--- | :--- | :--- |
| **01** | **[`android-dex-unpacking`](./skills/android-dex-unpacking/SKILL.md)** | [`apk_packer_detector.py`](./skills/android-dex-unpacking/scripts/apk_packer_detector.py) | **0.2 秒 APK 查壳、签名块解析与脱壳分流**：二进制级解析 `APK Sig Block 42`（精准识别 V1/V2/V3/V3.1 签名），内置 **18 类商业加固壳 + 6 类跨端框架（共 24 组指纹）**，按四代壳机制（整体落地、抹头、指令抽取 `nop`、`dex2c`/VMP）给出脱壳路径。 |
| **02** | **[`flutter-https-capture`](./skills/flutter-https-capture/SKILL.md)** | [`frida17_flutter_boringssl_bypass.js`](./skills/flutter-https-capture/scripts/frida17_flutter_boringssl_bypass.js) | **Flutter 抓包三层诊断流**：强制前置排查 VPN/TUN 透明路由与 UDP `:443` QUIC 阻断；完整内置 `mitmproxy --emudhra` 四大硬边界（含 2026.10 系统 CA 吊销检查）、`reFlutter` 签名排错与 BoringSSL 延迟加载 Hook 脚本。 |
| **03** | **[`android-frida-hook`](./skills/android-frida-hook/SKILL.md)** | [`frida17_android_swiss_army.js`](./skills/android-frida-hook/scripts/frida17_android_swiss_army.js) | **Frida 16/17 兼容安卓 Hook 规范**：彻底拦截已废弃的 `Memory.*` 崩溃调用；自动遍历混淆重载（`.overloads`）、安全 Hex 序列化 `byte[]` 密文、多 `DexClassLoader` 自动回退切换，以及 VPN/代理检测绕过模板。 |
| **04** | **[`so-jni-triage`](./skills/so-jni-triage/SKILL.md)** | [`elf_so_triage.py`](./skills/so-jni-triage/scripts/elf_so_triage.py)<br>[`frida17_jni_and_init_tracer.js`](./skills/so-jni-triage/scripts/frida17_jni_and_init_tracer.js) | **安卓 Native SO 与 OLLVM 破局**：纯 Python 直接从 `PT_DYNAMIC` 解析被抹节表的加壳 SO（提取 `.init_array` 构造器、`JNI_OnLoad` 与 AES/SM4/SHA256/ChaCha20/TEA 常量）；2 秒打印 `RegisterNatives` 静态偏移；遇到平坦化立即引导切换 `Unidbg + trace-ui` 逆向污点追踪。 |
| **05** | **[`ios-macho-re`](./skills/ios-macho-re/SKILL.md)** | [`macho_ipa_triage.py`](./skills/ios-macho-re/scripts/macho_ipa_triage.py)<br>[`frida17_ios_crypto_tracer.js`](./skills/ios-macho-re/scripts/frida17_ios_crypto_tracer.js)<br>[`frida17_ios_network_and_pinning.js`](./skills/ios-macho-re/scripts/frida17_ios_network_and_pinning.js)<br>[`frida17_ios_anti_detect.js`](./skills/ios-macho-re/scripts/frida17_ios_anti_detect.js)<br>[`frida17_ios_runtime_inspector.js`](./skills/ios-macho-re/scripts/frida17_ios_runtime_inspector.js) | **iOS 全技术栈自动分流与成套 Frida 17 实战脚本**：无需 macOS `otool`，跨平台解析主二进制及全部内嵌 `.framework` 的 FairPlay `cryptid`，自动识别 **OC / Swift / Flutter / UniApp / React Native (Hermes) / Unity IL2CPP / Hybrid WebView** 并路由工作流；配套 **CommonCrypto 算法自吐、NSURLSession 明文抓包与原生 TLS Pinning 辅助、越狱/反调试探针（probe/bypass 双模式）及运行时 ASLR Slide/ObjC 映射脚本**。 |
| **06** | **[`anti-analysis-bypass`](./skills/anti-analysis-bypass/SKILL.md)** | [`frida17_anti_detect_probe.js`](./skills/anti-analysis-bypass/scripts/frida17_anti_detect_probe.js) | **反调试、反 Frida 与环境风控无损探针**：3 秒定位退前拉起的监控线程（`pthread_create` `mod!offset`）、敏感文件扫描（`/proc/self/maps`）及内联 `svc #0` / `svc #0x80` 系统调用字节码特征，客观划清软件检测与硬件 TEE Key Attestation 的真实边界。 |
| **07** | **[`il2cpp-hermes-miniapp`](./skills/il2cpp-hermes-miniapp/SKILL.md)** | [`engine_artifact_triage.py`](./skills/il2cpp-hermes-miniapp/scripts/engine_artifact_triage.py) | **三大非原生跨端引擎逆向**：覆盖 **Unity IL2CPP**（`global-metadata.dat` `AF 1B B1 FA` 加密校验、`Il2CppDumper` 与 `frida-il2cpp-bridge`）、**React Native Hermes**（`.hbc` 字节码魔数/函数数识别与反编译）及小程序 `.wxapkg`/UniApp 解包流。 |
| **08** | **[`protocol-sign-reconstruct`](./skills/protocol-sign-reconstruct/SKILL.md)** | [`http_packet_differ.py`](./skills/protocol-sign-reconstruct/scripts/http_packet_differ.py) | **HTTP 接口签名差分与 1:1 真值对账还原**：自动归一化 Header 大小写、展平嵌套 JSON 与拆分 Cookie，按位长与熵特征分类时间戳、UUID、MD5/SHA256/AES 字段；抓包后支持交互确认目标字段，并强制用 Frida 实测向量通过 Python `assert actual == expected` 做字节级校验收尾。 |
| **09** | **[`mobile-auto-re-orchestrator`](./skills/mobile-auto-re-orchestrator/SKILL.md)** | [`evidence_bus.py`](./skills/mobile-auto-re-orchestrator/scripts/evidence_bus.py)<br>[完整 iOS 全流程](./skills/mobile-auto-re-orchestrator/references/ios-full-flow.md) | **Android / iOS 真机 UI × 抓包 × 静态 × 动态证据闭环**：用同一 `correlation_id` 关联 APK/IPA 基线、屏幕截图、受控点击（`mobile-mcp`）、指定域名/动作的 mitmproxy 流量、目标字段确认门禁、ADB/Frida 或 iOS 设备/PID、JADX/IDA 定位和 Frida 真值；iOS 额外覆盖在机 IPA 解密获取、嵌入式 Framework `cryptid` 复检、证书信任、NSURLSession Pinning 分流及 LLDB ASLR；文件做 SHA-256 完整性校验，缺少任一阶段或 `expected != actual` 时只报告未完成。 |

---

## 二、一键安装与 `--doctor` 环境自检（Windows / macOS / Linux）

本仓库根目录内置了零依赖跨平台安装与配置引擎 [`install.py`](./install.py)，采用 **SHA-256 校验防误删覆盖**：本地已修改的 Skills 默认拒绝覆盖；`--force` 会先创建完整备份，再逐文件原子同步，中途失败自动回滚。MCP 配置输出默认保护已有不同内容并返回退出码 `2`，仅 `--force` 允许原子覆盖；Codex `config.toml` 使用 managed block 合并，保留用户已有设置，遇到块外同名 MCP table 时拒绝写入。同时支持 **严格版环境门禁** 与 **多客户端锁版本 MCP 配置导出**：

```bash
git clone https://github.com/muyang520/MuReverse-Mobile-AI-Agent.git
cd MuReverse-Mobile-AI-Agent

# 1. 严格版工具链与 MCP 协议握手自检（校验退出码、Node/Python 最低版本、真机 Frida 版本对齐与 JSON-RPC 2.0 握手）
python install.py --doctor --profile android-re --strict --smoke-mcp

# 2. 插上测试机后的只读预检：Android 设备属性、su/frida-server、Frida 可见的 iOS 设备
python install.py --device-info
python install.py --device-info --json

# 3. 安全安装全部 9 个 Skills（含配套 scripts/；若本地已有修改默认保护不覆盖，强制升级加 --force 自动备份）
python install.py --target antigravity                 # 安装为 Google Antigravity 全局插件
python install.py --target claude                      # 安装到 Claude Code (~/.claude/skills/)
python install.py --target workspace --dir /path/proj  # 安装到指定项目 (.agents/skills/，适配 Cursor / Windsurf / Codex)

# 4. 基于 configs/dependencies.lock.json 导出多客户端无占位符配置（支持 --auto-device 自动注入当前连接手机序列号）
python install.py --render-mcp --profile android-re --client claude --auto-device
python install.py --render-mcp --profile android-re --client vscode --output .vscode/mcp.json
python install.py --render-mcp --profile android-re --client codex --output ~/.codex/config.toml
```

### 运行环境与上游版本兼容矩阵

| 组件 / 依赖 | 最低 / 兼容版本要求 | 说明与注意事项 |
| :--- | :--- | :--- |
| **本地初筛脚本与安装器** | `Python 3.8 – 3.13`（Windows / macOS / Linux） | 100% 标准库实现，强制 UTF-8 输出（兼容中文 Windows 默认 GBK 终端），坏输入返回稳定退出码 `2`/`3` 与 `--json` 错误结构。 |
| **Python 系 MCP（`uvx` 托管）** | `uv >= 0.4.0`（自动拉取隔离 `Python 3.12`） | 即使宿主机默认 Python 为 3.8，配置已显式锁定 `uvx --python 3.12` 与固定包版本 / 40 位 Commit SHA。 |
| **Node 系 MCP（`npx` 托管）** | `Node.js >= 22.12`（启用 `cyberchef` 需 `>= 24.0`） | `frida-mobile-mcp@0.7.3` 要求 `>=22.12`；`cyberchef-mcp` 上游 `4.x` 锁死 Node 26，本仓已锁定兼容 LTS 的 `3.11.0`。 |
| **伴随逆向宿主软件** | `IDA >= 8.3` · `Ghidra >= 12.1.4` · `Frida 16/17` · `mitmproxy >= 11.0.0` | `mitmproxy --emudhra` 需 `>= 12.3.0`；iOS 真机点击 (`mobile-mcp`) 需 `go-ios` + WebDriverAgent + 开发者模式；真机 `frida-server` 主版本号必须与宿主机对齐。 |

### 插上 Android 或 iOS 后，实际输出什么样？

`--doctor` 检查的是**主机工具链**；`--device-info` 检查的是**目标设备是否真的连上、授权并可被 ADB/Frida 看见**。两者不能互相替代。该命令只读，不会安装 `frida-server`、不会执行 `su`、不会附加进程。

Android 设备连接并授权后，文本模式会给出类似下面的摘要（序列号在普通文本中只保留末 4 位，`--json` 保留完整值）：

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

如果手机已经出现在 ADB 列表但尚未授权，输出会明确停在预检阶段：

```text
Android ADB entries: 1 (active/queryable: 0)
  [ANDROID] serial=****c42a state=unauthorized connection=usb

Hint: ADB sees a device but it is unauthorized. Unlock the phone and accept the USB debugging RSA prompt.
```

没有设备时，`--device-info --json` 不会编造机型，而是返回空数组和明确提示：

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

设备连上后，真正的内容由 MCP 工具按需返回，而不是安装器一次性生成一份“看起来很完整”的逆向报告：

| 目标 | 典型调用 | 实际输出形态 |
| :--- | :--- | :--- |
| Android + `FlashZ/adb-mcp` | `get_devices`、`get_device_properties`、`get_package_info`、`logcat_dump` | 结构化 JSON：序列号、型号、Android/SDK、ABI、包信息、安装状态、日志字段 `{time,pid,tid,level,tag,message}`。 |
| Android/iOS + `monkeywave/frida-mobile-mcp` | `get_app_info`、`explore_app`、`hook_method`、`frida_server_status` | 成功结果通常含 `result`、`evidence_id`、`limitations[]`、`coverage`、`session_context`、`suggested_next`；错误含 `code`、`category`、`retryable`、`remediation`。 |
| iOS 静态文件 | `macho_ipa_triage.py Target.ipa --json` | 跨 Windows/Linux/macOS 的 Mach-O/IPA 初筛：`bundle_id`、版本、最低 iOS、`fairplay_cryptid`、`fairplay_encrypted`、CPU slice 与符号特征。 |
| iOS 真机动态 | `frida-mobile-mcp` + `lldb-mcp` | 仅在 macOS/Darwin 下完整可用，需要已信任的 iPhone、越狱设备上的 `frida-server` 或 Frida Gadget；输出为设备/进程、ObjC Hook 参数、TLS 抓包和 LLDB 断点结果。Windows 只会提示 `ios_dynamic_supported=false`，不会把普通 USB 设备误判为已可注入 iPhone。 |

因此，最稳妥的顺序是：先跑 `--device-info` 确认真机可见性，再跑 `--doctor` 确认主机工具，最后用 `--render-mcp --auto-device` 生成只面向当前设备的 MCP 配置。

<details>
<summary>展开查看纯手动复制命令（Windows PowerShell / macOS / Linux）</summary>

**Windows PowerShell：**
```powershell
Copy-Item -Recurse -Force .\awesome-mobile-re-mcp-skills "$HOME\.gemini\config\plugins\awesome-mobile-re-mcp-skills"
New-Item -ItemType Directory -Force "$HOME\.claude\skills" | Out-Null
Copy-Item -Recurse -Force .\awesome-mobile-re-mcp-skills\skills\* "$HOME\.claude\skills\"
```

**macOS / Linux：**
```bash
cp -r awesome-mobile-re-mcp-skills ~/.gemini/config/plugins/awesome-mobile-re-mcp-skills
mkdir -p ~/.claude/skills && cp -r MuReverse-Mobile-AI-Agent/skills/* ~/.claude/skills/
```
</details>

---

## 三、开箱即用实战 Prompt 模板（MCP + Skill + 脚本联动）

- **场景 0：把一个 APK 交给 AI，做可复核的真机自动逆向**
  > `请使用 mobile-auto-re-orchestrator。先创建 case 并记录 target.apk 的 SHA-256，再读取真机当前屏幕和进程基线；只在已授权测试范围内操作，登录/验证码/支付必须停下来等我确认。每次点击后用 correlation_id 关联截图、logcat 和 mitmproxy 流量，然后从精确接口字符串回溯 JADX，调用 Frida 抓明文/密钥/expected，最后把 Python 的 expected 与 actual 写入 evidence_bus 并运行 validate。validate 不返回 complete=true 就继续定位，不要猜测。`

- **场景 0B：把一个 IPA 交给 AI，做完整 iOS 自动逆向**
  > `请使用 mobile-auto-re-orchestrator，并严格按 references/ios-full-flow.md 执行。先创建 evidence case，记录 IPA SHA-256、bundle ID、版本和最低 iOS，运行 macho_ipa_triage.py 检查主可执行文件与需要分析的嵌入式 Framework 的 FairPlay cryptid；cryptid=1 时停止静态反编译。仅在已授权的 Darwin 环境读取 mobile-mcp 屏幕/无障碍树和结构化 Frida 设备基线，人工完成登录、2FA、Face ID、验证码、证书信任和不可逆操作。用 correlation_id 关联受控 UI 动作、有限时间窗 mitmproxy 流量、NSURLSession/证书校验静态定位、ObjC/Swift Frida 或 LLDB 动态真值，最后运行 evidence_bus validate；complete 不为 true 时只报告 INCOMPLETE。`

- **场景 1：拿到陌生商业 APK 后的全自动首轮体检**
  > `请先调用 android-dex-unpacking 里的 apk_packer_detector.py --json 扫描 target.apk，若未加壳则对 lib/arm64-v8a/ 下的核心业务 SO 运行 elf_so_triage.py --json，汇总签名机制、跨端框架、.init_array 数量与加密常量后给出下一步最优逆向路线。`

- **场景 2：定位并 1:1 复现混淆签名参数（联动 `mitmproxy-mcp` + `jadx-ai-mcp` + `frida`）**
  > `请结合 protocol-sign-reconstruct 与 android-frida-hook 规范：先对比 mitmproxy 最近 3 条接口请求隔离动态签名字段，在 JADX 中反查拦截器注入位置，用 Frida 17 安全重载脚本抓一组真实明文与密钥向量，最后编写独立 Python 脚本并通过实测真值 assert 校验。`

- **场景 3：秒破 SO 动态注册与重度 OLLVM 混淆（联动 `ida-pro-mcp` + `frida` + `trace-ui`）**
  > `请按 so-jni-triage 流程分析 libencrypt.so：运行 frida17_jni_and_init_tracer.js 获取目标 JNI 方法在 IDA 中的静态偏移；若反编译发现强 OLLVM 平坦化分发器，立即停止拉取伪代码，改用 Unidbg 配合 trace-ui MCP 从输出密文做逆向污点追踪。`

- **场景 4：Frida 附加即闪退的无损排障**
  > `目标 App 使用 frida spawn 启动后 2 秒内直接退出。请按 anti-analysis-bypass 流程先注入 frida17_anti_detect_probe.js 定位是哪个 SO 偏移拉起了监控线程或扫描了 /proc/self/maps，再检查是否存在内联 svc #0 系统调用。`

---

## 四、50+ 逆向工程 MCP Server 精选与链接巡检矩阵

> 全部外部 GitHub 仓库链接均由 [`scripts/check_links.py`](./scripts/check_links.py) 与定时巡检工作流 [`.github/workflows/link_audit.yml`](./.github/workflows/link_audit.yml) 定期执行 HTTP 检查，并记录状态快照于 [`configs/link_status_snapshot.json`](./configs/link_status_snapshot.json)。该巡检只验证仓库链接可访问性，不等同于逐一完成各 MCP Server 的协议握手或功能实测。新增 **传输方式** 与 **Token 开销** 评估列，助你精准控制上下文成本。

### 4.1 静态反编译与多语言字节码分析

| 项目仓库 | 对接引擎 | 传输 / Token 开销 | 适用场景与实战避坑提醒 | 推荐度 |
| :--- | :--- | :---: | :--- | :---: |
| **[mrexodia/ida-pro-mcp](https://github.com/mrexodia/ida-pro-mcp)** | IDA Pro (8.3 / 9.x) | `stdio/SSE` · 低 | **★ 移动端主力**：`.so` / `Mach-O` 伪代码、交叉引用、结构体标注与 IDAPython 执行。需对齐 IDA 内置 Python 与 `ida-pro-mcp --install` 环境。 | ⭐⭐⭐⭐⭐ |
| **[zinja-coder/jadx-ai-mcp](https://github.com/zinja-coder/jadx-ai-mcp)** | JADX-GUI | `stdio` · 中 | **★ 安卓主力**：APK Java/Smali 实时检索与调用链追踪。需在 JADX 装 `.jar` 插件并用 `uv` 启动；超大包先搜特征串缩小范围。 | ⭐⭐⭐⭐⭐ |
| **[dawnslab/jebmcp](https://github.com/dawnslab/jebmcp)** | JEB Pro | `stdio` · 低 | **★ 强混淆 DEX 利器**：JEB 对抗重度控制流混淆与异常表假指令往往优于 JADX。同赛道另有 **[xihan123/jebmcp](https://github.com/xihan123/jebmcp)** 与 **[dPhoeniixx/dJEB_mcp_server](https://github.com/dPhoeniixx/dJEB_mcp_server)**。 | ⭐⭐⭐⭐⭐ |
| **[LaurieWired/GhidraMCP](https://github.com/LaurieWired/GhidraMCP)** | Ghidra (>=12.1.4) | `stdio/HTTP` · 中 | 免费跨平台反编译（本仓已锁固定 SHA 启动）。注意当前上游要求 **Ghidra `>= 12.1.4`**，且分析大体积 `libflutter.so` 务必等后台分析跑完再查交叉引用。增强分支见 **[bethington/ghidra-mcp](https://github.com/bethington/ghidra-mcp)**。 | ⭐⭐⭐⭐⭐ |
| **[radareorg/radare2-mcp](https://github.com/radareorg/radare2-mcp)** | radare2 (`r2mcp`) | `stdio` · 极低 | 官方原生 C 实现（`r2pm -Uci r2mcp`），免开重型 GUI 极速搜 `svc #0` 机器码（`/x 010000d4`）、节表与导入导出表。 | ⭐⭐⭐⭐⭐ |
| **[rizinorg/rizin-mcp](https://github.com/rizinorg/rizin-mcp)** | Rizin / RzGhidra | `stdio` · 低 | 官方 Rust 高性能实现；若需直接联动 Mandiant **`capa`** 识别二进制攻击/加密行为规则，推荐搭配 **[kd992102/rizin-mcp](https://github.com/kd992102/rizin-mcp)**。 | ⭐⭐⭐⭐ |
| **[fosdickio/binary_ninja_mcp](https://github.com/fosdickio/binary_ninja_mcp)** | Binary Ninja | `stdio/HTTP` · 中 | 利用 MLIL/HLIL 中间表示做脚本化反混淆。备选：**[MCPPhalanx/binaryninja-mcp](https://github.com/MCPPhalanx/binaryninja-mcp)**、**[symgraph/BinAssistMCP](https://github.com/symgraph/BinAssistMCP)**。 | ⭐⭐⭐⭐ |
| **[ZeraTS/dnSpy-MCP](https://github.com/ZeraTS/dnSpy-MCP)** | dnSpyEx / .NET | `stdio` · 低 | **★ Unity / Xamarin 必备**：解析 `Il2CppDumper` 生成的 `DummyDll` 或 Mono 程序集；跨平台 `ilspycmd` 方案见 **[Borealin/ilspy-mcp-server](https://github.com/Borealin/ilspy-mcp-server)**。 | ⭐⭐⭐⭐ |
| **[sandbornm/angr_mcp](https://github.com/sandbornm/angr_mcp)** | angr | `stdio` · 中 | 独立校验分支的符号执行与约束求解；切勿直接对完整商业安全 SDK 全量跑，防止路径爆炸。 | ⭐⭐⭐⭐ |

---

### 4.2 动态 Hook、模拟执行与指令级逆向污点追踪

| 项目仓库 | 核心引擎 | 传输 / Token 开销 | 适用场景与实战避坑提醒 | 推荐度 |
| :--- | :--- | :---: | :--- | :---: |
| **[monkeywave/frida-mobile-mcp](https://github.com/monkeywave/frida-mobile-mcp)** | Frida 17.x (`npx`) | `stdio` · 中 | **★ 移动端主力**：原生面向 Android / iOS，自带 `doctor` 环境自检、进程接管与 Gadget 配置生成。测试机 `frida-server` 必须对齐宿主机 `17.x` 大版本。 | ⭐⭐⭐⭐⭐ |
| **[dnakov/frida-mcp](https://github.com/dnakov/frida-mcp)** | Frida | `stdio` · 极低 | 工具精简、极省上下文 Token。备选：**[majimboo/rexd-frida-mcp](https://github.com/majimboo/rexd-frida-mcp)** 与 Go 单文件版 **[crissyfield/super-trouper](https://github.com/crissyfield/super-trouper)**。 | ⭐⭐⭐⭐ |
| **[zhkl0228/unidbg](https://github.com/zhkl0228/unidbg)** | Unidbg (ARM32/64) | 本地框架 / `SSE` | **★ 算法还原基石**：在 PC 上离线模拟执行安卓 `.so` 与 iOS `Mach-O`，天然免疫绝大部分真机反调试；用真机 Frida 抓真实环境值喂给 AI 补 `AbstractJni` 最快。 | ⭐⭐⭐⭐⭐ |
| **[imj01y/trace-ui](https://github.com/imj01y/trace-ui)** | Unidbg / GumTrace MCP | `stdio/HTTP` · 低 | **★ OLLVM 降维打击**：高性能 ARM64 指令 Trace 可视化，**内置 MCP Server** 支持对百万行指令流做**逆向污点追踪**与密码学特征识别。 | ⭐⭐⭐⭐⭐ |
| **[misslng/WebTraceView](https://github.com/misslng/WebTraceView)** | Unidbg Trace MCP | `HTTP/SSE` · 低 | Web 端指令级 Trace 分析器，支持对话式内存检索与读写断点；务必按地址切片查询，严禁把几百 MB 原始 `.trace` 直接塞进对话框。 | ⭐⭐⭐⭐⭐ |

---

### 4.3 原生调试器与真机/模拟器桥接

| 项目仓库 | 核心引擎 | 传输 / Token 开销 | 适用场景与实战避坑提醒 | 推荐度 |
| :--- | :--- | :---: | :--- | :---: |
| **[FlashZ/adb-mcp](https://github.com/FlashZ/adb-mcp)** | Android ADB | `stdio` · 中 | **★ 安卓日常必备**：约 90 个结构化 JSON 工具（拉取 APK/SO、读 `logcat`、端口转发）。多设备插电脑务必设 `ADB_SERIAL`；重度诊断见 **[fullread/DeepADB](https://github.com/fullread/DeepADB)**。 | ⭐⭐⭐⭐⭐ |
| **[stass/lldb-mcp](https://github.com/stass/lldb-mcp)** | LLDB | `stdio` · 低 | **★ iOS / NDK 真机调试**：对接 `debugserver` / `lldb-server` 下硬件读写断点。下静态地址断点前必先 `image list -o -f` 加 ASLR 偏移！增强版见 **[FYTJ/lldb-mcp-server](https://github.com/FYTJ/lldb-mcp-server)**。 | ⭐⭐⭐⭐ |
| **[joshuayoes/ios-simulator-mcp](https://github.com/joshuayoes/ios-simulator-mcp)** | `xcrun simctl` / IDB | `stdio` · 低 | macOS 下驱动 iOS 模拟器视图树解析与交互触发；Android + iOS 真机统一桥接见 **[mobile-next/mobile-mcp](https://github.com/mobile-next/mobile-mcp)**。 | ⭐⭐⭐⭐ |
| **[mobile-next/mobile-mcp](https://github.com/mobile-next/mobile-mcp)** | Android / iOS device | `stdio` · 中 | **★ 真机 UI 自动化主力**：读取无障碍树、截图、点击、滑动、输入、启停 App、日志/崩溃与录屏；坐标点击必须绑定截图，优先使用元素选择器。 | ⭐⭐⭐⭐⭐ |
| **[duty1g/x64dbg-mcp-server](https://github.com/duty1g/x64dbg-mcp-server)** | x64dbg (Zig) | `HTTP/SSE` · 低 | Windows 端 PC 逆向与模拟器进程调试，零依赖单文件插件。同赛道另有 **[bromoket/x64dbg_mcp](https://github.com/bromoket/x64dbg_mcp)** 与 **[bivex/x64dbgMCP-Reworked](https://github.com/bivex/x64dbgMCP-Reworked)**。 | ⭐⭐⭐⭐ |

---

### 4.4 抓包拦截、私有协议分析与密码学确定性运算

| 项目仓库 | 核心引擎 | 传输 / Token 开销 | 适用场景与实战避坑提醒 | 推荐度 |
| :--- | :--- | :---: | :--- | :---: |
| **[snapspecter/mitmproxy-mcp](https://github.com/snapspecter/mitmproxy-mcp)** | mitmproxy | `stdio` · 低 | **★ HTTP/HTTPS 协议主力**：实时按域名过滤流量、自动比对多次请求差异并重放。离线 `.mitm` 存档推荐 **[u33pk/mitmproxy-mcp](https://github.com/u33pk/mitmproxy-mcp)**；gRPC/WebSocket 多协议见 **[usk6666/yorishiro-proxy](https://github.com/usk6666/yorishiro-proxy)**。 | ⭐⭐⭐⭐⭐ |
| **[PortSwigger/mcp-server](https://github.com/PortSwigger/mcp-server)** | Burp Suite 官方 | `SSE/stdio` · 低 | 官方出品稳定连接 Proxy History 与 Repeater。需深度调 Pro API 可看 **[Den-Sec/burp-mcp](https://github.com/Den-Sec/burp-mcp)**、**[Cy-S3c/BurpMCP-Ultra](https://github.com/Cy-S3c/BurpMCP-Ultra)**（工具多注意 Token 开销）或 **[Cyreslab-AI/burpsuite-mcp-server](https://github.com/Cyreslab-AI/burpsuite-mcp-server)**。 | ⭐⭐⭐⭐⭐ |
| **[WayneCui/wireshark_mcp](https://github.com/WayneCui/wireshark_mcp)** | Wireshark / `tshark` | `stdio` · 低 | **★ 私有 TCP/UDP/QUIC 协议必备**：当 App 走非 HTTP 长连接或游戏二进制帧时，直接用 `tshark` 过滤器切片解析 `.pcap`。备选：**[mixelpixx/Wireshark-MCP](https://github.com/mixelpixx/Wireshark-MCP)**、**[bx33661/wireshark-mcp](https://github.com/bx33661/wireshark-mcp)**。 | ⭐⭐⭐⭐⭐ |
| **[doublegate/CyberChef-MCP](https://github.com/doublegate/CyberChef-MCP)** | GCHQ CyberChef | `stdio` · 中 | **★ 根治大模型算错编解码**：封装 500+ 确定性算法（AES/SM4/XOR/Protobuf/Gzip/JWT/熵计算），让 AI 调用确定性算子代替心算字节运算。 | ⭐⭐⭐⭐⭐ |

---

### 4.5 解包重打包、固件提取与移动安全初筛

| 项目仓库 | 核心引擎 | 传输 / Token 开销 | 适用场景与实战避坑提醒 | 推荐度 |
| :--- | :--- | :---: | :--- | :---: |
| **[zinja-coder/apktool-mcp-server](https://github.com/zinja-coder/apktool-mcp-server)** | Apktool | `stdio` · 低 | 与 `jadx-ai-mcp` 同作者配套出品，解包 `AndroidManifest.xml`、`network_security_config.xml` 与 Smali 资源。备选：**[SecFathy/APktool-MCP](https://github.com/SecFathy/APktool-MCP)**。 | ⭐⭐⭐⭐ |
| **[plur1bu5/mobsf-mcp](https://github.com/plur1bu5/mobsf-mcp)** | MobSF | `stdio` · 中 | 自动化生成 APK / IPA 合规漏洞与硬编码密钥初筛报告。 | ⭐⭐⭐⭐ |
| **[Amz34/rekit](https://github.com/Amz34/rekit)** | YARA + capa + Ghidra | `stdio` · 低 | 只读安全分析套件，适合快速对可疑 Native 模块跑 YARA 规则与行为映射。固件/Binwalk 提取可参考 **[cyproxio/mcp-for-security](https://github.com/cyproxio/mcp-for-security)**。 | ⭐⭐⭐⭐ |

---

### 4.6 综合 AI 逆向编排器与社区参考库

- **[morluto/rea](https://github.com/morluto/rea)**（Reverse Engineer Anything）：串联静态反编译与 GDB/动态验证的统一编排 CLI。
- **[Masriyan/Claude-Code-CyberSecurity-Skill](https://github.com/Masriyan/Claude-Code-CyberSecurity-Skill)** & **[wshobson/agents](https://github.com/wshobson/agents)**：通用桌面二进制安全 Agent Skills 参考。
- **[zhuyansen/awesome-ai-reverse-engineering](https://github.com/zhuyansen/awesome-ai-reverse-engineering)** & **[crowdere/Awesome-RE-MCP](https://github.com/crowdere/Awesome-RE-MCP)**：泛二进制安全英文社区索引。

---

## 五、场景 MCP 配置与全量参考字典（`configs/`）

所有配置均由锁版本清单 [`configs/dependencies.lock.json`](./configs/dependencies.lock.json)（锁定 PyPI `==`、npm `@x.y.z` 与 40 位 Git Commit SHA，**零 `/PATH/TO` 占位符**）自动生成。所有实际场景配置均严格遵循 **单会话 `<= 5` 个 MCP** 原则；`full` 是 11 个服务器的参考字典，不适合整组常驻挂载。

1. **安卓逆向黄金 5 件套** 👉 [`configs/mcp_config.android-re.json`](./configs/mcp_config.android-re.json)（另附 [VS Code 格式](./configs/vscode/mcp.android-re.json) 与 [Codex TOML 格式](./configs/codex/config.android-re.toml)）
2. **iOS 逆向黄金 5 件套** 👉 [`configs/mcp_config.ios-re.json`](./configs/mcp_config.ios-re.json)（`ida-pro-mcp` + `GhidraMCP` + `frida-mobile-mcp` + `lldb-mcp-server` + `mitmproxy-mcp`）
3. **重度 SO 混淆与密码学专攻 4 件套** 👉 [`configs/mcp_config.so-ollvm-crypto.json`](./configs/mcp_config.so-ollvm-crypto.json)（`ida-pro-mcp` + `r2mcp` + `frida-mobile-mcp` + `cyberchef-mcp@3.11.0`，建议按需再挂 `trace-ui`）
4. **Android 真机自动逆向 5 件套** 👉 [`configs/mcp_config.android-auto-re.json`](./configs/mcp_config.android-auto-re.json)（另附 [VS Code 格式](./configs/vscode/mcp.android-auto-re.json) 与 [Codex TOML 格式](./configs/codex/config.android-auto-re.toml)）：`mobile-mcp` 读屏/操作 + `adb` + `frida` + `mitmproxy-mcp` + `jadx-mcp-server`
5. **iOS 越狱逆向极简 3 件套（Roothide / Rootless / Rootful 推荐，免 WDA/Xcode/`go-ios`）** 👉 [`configs/mcp_config.ios-jb-auto-re.json`](./configs/mcp_config.ios-jb-auto-re.json)（另附 [VS Code 格式](./configs/vscode/mcp.ios-jb-auto-re.json) 与 [Codex TOML 格式](./configs/codex/config.ios-jb-auto-re.toml)，说明见 [`mcp_servers/MuScrcpy/README.md`](./mcp_servers/MuScrcpy/README.md) 与配套 46 KB 三架构 SpringBoard `.deb v1.3.0` [`ios_agent/README.md`](./ios_agent/README.md)，内置 `QtScrcpy` 风格**多 iPhone + 多 Android 可视化群控中心** [`mobile_scrcpy_gui.py`](./mcp_servers/MuScrcpy/mobile_scrcpy_gui.py)、零 `iproxy` 原生 `usbmuxd` + **Win/Linux/macOS 原生 C11+SDL2+FFmpeg** / macOS 原生 60 FPS 投屏直控 [`ios_scrcpy.py`](./mcp_servers/MuScrcpy/ios_scrcpy.py) / [`ios_scrcpy_native`](./mcp_servers/MuScrcpy/ios_scrcpy_native/README.md) 与浏览器备用 [`live_viewer.py`](./mcp_servers/MuScrcpy/live_viewer.py)）：内置纯标准库 `ios-re-mcp`（11 工具集成 `arm64e` PAC 安全逆向读屏 / `ios-re-agent` + 多驱动热插拔点击 + 零 `iproxy` 直连 + Mac 原生 Vision OCR + 有界 `mitmproxy` + `ios_act_and_capture` 候选字段差分 + Frida 16/17 探针 + 证据总线）+ `ida-pro-mcp` + `lldb-mcp`
6. **iOS 真机自动逆向 5 件套（Darwin / 非越狱通用 WDA）** 👉 [`configs/mcp_config.ios-auto-re.json`](./configs/mcp_config.ios-auto-re.json)（另附 [VS Code 格式](./configs/vscode/mcp.ios-auto-re.json) 与 [Codex TOML 格式](./configs/codex/config.ios-auto-re.toml)，完整流程见 [`ios-full-flow.md`](./skills/mobile-auto-re-orchestrator/references/ios-full-flow.md)）：`mobile-mcp` + `frida` + `mitmproxy-mcp` + `ida-pro-mcp` + `lldb-mcp`
7. **全量锁版本参考字典（11 个服务器，仅供按需挑选）** 👉 [`configs/mcp_config.full.json`](./configs/mcp_config.full.json)

---

## 六、实战总结：AI + MCP 辅助逆向的 5 大铁律

1. **先跑 0.2 秒本地初筛脚本，再开重型 MCP**：先用内置的 `apk_packer_detector.py`、`elf_so_triage.py` 或 `macho_ipa_triage.py` 摸清壳、签名、`cryptid` 和跨端引擎，能直接避开 80% 的无效静态分析。
2. **单次会话挂载 MCP 严控在 5 个以内**：工具定义过多不仅每轮白烧上万 Token，还会显著拉低工具选择准确率。**9 个内置 Skills 可常驻开启（只有 frontmatter/description 可能进入上下文，正文按需加载），MCP 按场景切换。**
3. **遇到强 OLLVM 平坦化立即停调 `decompile`**：不要把几千行 `while-switch` 塞给模型硬猜——先用 Frida 抓清入参出参，再切 **Unidbg + `trace-ui` MCP** 从最终密文反向做污点追踪。
4. **锁死 Frida 17 语法与重载遍历规范**：始终通过 `android-frida-hook` / `ios-macho-re` 约束模型使用 `ptr.readUtf8String()` 与 `.overloads` 遍历，脚本一次跑通率可稳定在 90% 以上。
5. **无实测向量 `assert` 通过，绝不宣布算法还原完成**：字节编码、Hex 大小写和 JSON 空格差一字节就是错，必须严格走完 `protocol-sign-reconstruct` 的真值对账闭环。

---

## 七、维护者与交流渠道

本仓库由 **沐阳（[@muyang520](https://github.com/muyang520)）** 长期维护与实测更新：

- **Bilibili**：[space.bilibili.com/439348342](https://space.bilibili.com/439348342)
- **YouTube**：[@muyang520](https://www.youtube.com/@muyang520)
- **X (Twitter)**：[@muyang9459486](https://x.com/muyang9459486)
- **Medium / Dev.to**：[@muyang520](https://medium.com/@muyang520) · [dev.to/muyang](https://dev.to/muyang)
- **微信公众号**：`沐阳逆向学习` ｜ **交流微信**：`Ays971124`

<p>
  <img src="./assets/wechat_qr.jpg" width="200" alt="沐阳微信交流二维码" />
</p>

> 如果这套工具箱帮你省下了配环境和排坑的时间，欢迎点一颗 **Star ⭐** 支持持续更新！欢迎参阅 [贡献指南](./CONTRIBUTING.md) 提交 Issue 或 PR 共建。

<p align="center">
  <a href="https://star-history.com/#muyang520/MuReverse-Mobile-AI-Agent&Date">
    <img src="https://api.star-history.com/svg?repos=muyang520/MuReverse-Mobile-AI-Agent&type=Date" width="680" alt="Star History Chart" />
  </a>
</p>

---

## 八、合规与免责声明

本仓库收录的所有开源工具、本地初筛脚本、配置模板及 `SKILL.md` 工作流**仅限用于合法授权的安全测试、企业自有应用防御加固审计、学术研究及 CTF 竞赛**。使用者必须严格遵守所在地法律法规（包括但不限于《中华人民共和国网络安全法》《数据安全法》及相关司法解释），严禁将相关技术用于任何未经授权的抓包、脱壳、数据爬取或破坏计算机信息系统行为，一切违规使用后果由使用者自行承担。
